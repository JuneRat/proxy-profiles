#!/usr/bin/env node
/**
 * 上游规则源与图标健康巡检脚本（零第三方依赖，仅使用 Node.js 内置模块）
 *
 * 自动从 `shared/` 提取全部远程 URL 并校验：
 * 1. 所有 FlClash 规则集、Egern 规则集、GeoIP 数据库与策略组图标均可访问（HTTP 200 且非空）
 * 2. 所有 Egern 文本规则集不含缺失 `no-resolve` 的裸 IP-CIDR 规则（防止意外触发 DNS 解析）
 * 3. 各版本 Egern 纯文本规则总体积不超过项目预算
 * 4. 用下载的真实规则核对常用域名的首个命中策略（FlClash 需 MIHOMO_BIN 解码 MRS）
 * 5. 使用 --published 时，核对各版本 Egern 主配置实际引用的线上模块与本地产物
 *
 * 用法：
 *   node scripts/check-upstreams.mjs [--published]
 */

import { readFileSync } from 'node:fs';
import { EGERN_BASE, ICONS } from '../shared/common.mjs';
import { EGERN_RULESETS, FLCLASH_RULE_PROVIDERS } from '../shared/rulesets.mjs';
import { EDITIONS } from '../shared/editions.mjs';
import { checkRouting } from './check-routing.mjs';

const REQUEST_TIMEOUT_MS = 25000;
const MAX_RETRIES = 2;
const CONCURRENCY = 4;

// Egern 各版本纯文本规则总大小警戒阈值（KB），不等于运行时内存用量
const EGERN_TEXT_BUDGET_KB = {
  lite: 450,
  default: 550,
  full: 750,
};

async function fetchWithRetry(url, method = 'GET') {
  let lastErr;
  for (let attempt = 1; attempt <= MAX_RETRIES + 1; attempt++) {
    try {
      const res = await fetch(url, {
        method,
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      if (method === 'HEAD') {
        return { status: res.status, bytes: Number(res.headers.get('content-length') || 0), text: '' };
      }
      const buf = Buffer.from(await res.arrayBuffer());
      return { status: res.status, bytes: buf.length, buf };
    } catch (err) {
      lastErr = err;
      if (attempt <= MAX_RETRIES) {
        await new Promise((r) => setTimeout(r, 800 * attempt));
      }
    }
  }
  throw lastErr;
}

async function runPool(items, worker, limit = CONCURRENCY) {
  const results = new Array(items.length);
  let nextIdx = 0;
  async function runner() {
    while (nextIdx < items.length) {
      const i = nextIdx++;
      results[i] = await worker(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, runner));
  return results;
}

function inspectClassicalText(text) {
  let ruleCount = 0;
  const bareIpLines = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) continue;
    ruleCount++;
    const ruleType = line.split(',')[0].trim();
    if (/^IP-CIDR6?$/i.test(ruleType) && !/no-resolve/i.test(line)) {
      bareIpLines.push(line);
    }
  }
  return { ruleCount, bareIpLines };
}

async function main() {
  const failures = [];

  // 1. 收集并巡检全部规则集 + GeoIP（去重 URL）
  const urlEntries = new Map();
  for (const [id, def] of Object.entries(FLCLASH_RULE_PROVIDERS)) {
    urlEntries.set(def.url, { url: def.url, kind: 'flclash', ids: [id], isBinary: def.url.endsWith('.mrs') });
  }
  for (const [id, def] of Object.entries(EGERN_RULESETS)) {
    const existing = urlEntries.get(def.url);
    if (existing) {
      existing.ids.push(`egern:${id}`);
      existing.egernIds = [...(existing.egernIds || []), id];
    } else {
      urlEntries.set(def.url, {
        url: def.url,
        kind: 'egern',
        ids: [`egern:${id}`],
        egernIds: [id],
        isBinary: false,
      });
    }
  }
  urlEntries.set(EGERN_BASE.geoip_db_url, {
    url: EGERN_BASE.geoip_db_url,
    kind: 'geoip',
    ids: ['egern:geoip_db'],
    isBinary: true,
  });

  const egernSizeByKey = new Map();
  const downloads = new Map();
  const ruleChecks = await runPool([...urlEntries.values()], async (entry) => {
    try {
      const { bytes, buf } = await fetchWithRetry(entry.url, 'GET');
      if (entry.kind !== 'geoip') downloads.set(entry.url, buf);
      if (bytes <= 0) {
        failures.push(`空响应: ${entry.url}`);
      }

      let ruleCount = null;
      if (!entry.isBinary) {
        const text = buf.toString('utf8');
        const inspected = inspectClassicalText(text);
        ruleCount = inspected.ruleCount;
        if (ruleCount === 0) {
          failures.push(`规则条数为 0: ${entry.url}`);
        }
        if (entry.egernIds && inspected.bareIpLines.length > 0) {
          failures.push(
            `Egern 规则集含 ${inspected.bareIpLines.length} 条缺失 no-resolve 的 IP 规则: ${entry.url} (示例: ${inspected.bareIpLines[0]})`,
          );
        }
      }

      for (const egId of entry.egernIds || []) {
        egernSizeByKey.set(egId, { kb: bytes / 1024, ruleCount });
      }
      return { ok: true, entry, kb: bytes / 1024, ruleCount };
    } catch (err) {
      failures.push(`请求失败 [${entry.ids.join(', ')}] ${entry.url} -> ${err.message}`);
      return { ok: false, entry, error: err.message };
    }
  });

  // 2. 巡检全部策略组图标（HEAD 校验 HTTP 200）
  const iconUrls = [...new Set(Object.values(ICONS))];
  const iconChecks = await runPool(iconUrls, async (url) => {
    try {
      await fetchWithRetry(url, 'HEAD');
      return { ok: true, url };
    } catch (err) {
      failures.push(`图标不可访问: ${url} -> ${err.message}`);
      return { ok: false, url, error: err.message };
    }
  });

  // 3. 统计各版本 Egern 远程纯文本规则总体积并对比预算
  const editionReports = [];
  for (const edition of EDITIONS) {
    const keys = edition.egern.ruleProviders;
    let totalKb = 0;
    let totalRules = 0;
    for (const k of keys) {
      const stat = egernSizeByKey.get(k);
      if (stat) {
        totalKb += stat.kb;
        totalRules += stat.ruleCount || 0;
      }
    }
    const budget = EGERN_TEXT_BUDGET_KB[edition.id] ?? 800;
    if (totalKb > budget) {
      failures.push(
        `Egern [${edition.id}] 纯文本规则总体积 ${totalKb.toFixed(1)} KB 超出预算上限 ${budget} KB`,
      );
    }
    editionReports.push({ id: edition.id, count: keys.length, totalKb, totalRules, budget });
  }

  // 未发布的分支不能用 main 的 CDN 缓存做一致性检查。
  if (process.argv.includes('--published')) {
    await runPool(EDITIONS, async ({ id, egern }) => {
      const { url } = egern.module;
      try {
        const { buf } = await fetchWithRetry(url);
        const expected = readFileSync(new URL(`../egern/modules/${id}.yaml`, import.meta.url));
        if (!buf.equals(expected)) {
          failures.push(`Egern [${id}] 线上模块与本地产物不同，请检查发布版本与 CDN 缓存 ${url}`);
        } else {
          console.log(`  Egern [${id}] 线上模块与本地产物一致`);
        }
      } catch (err) {
        failures.push(`Egern [${id}] 模块检查失败 ${url} -> ${err.message}`);
      }
    });
  }

  // 输出巡检摘要
  const okRules = ruleChecks.filter((r) => r.ok).length;
  const okIcons = iconChecks.filter((r) => r.ok).length;
  console.log(`\n上游巡检结果：规则源/GeoIP ${okRules}/${ruleChecks.length} 正常 | 图标 ${okIcons}/${iconChecks.length} 正常\n`);
  for (const rep of editionReports) {
    console.log(
      `  Egern [${rep.id.padEnd(7)}] 规则集=${String(rep.count).padStart(2)} | 总条数=${String(rep.totalRules).padStart(5)} | 总文本=${rep.totalKb.toFixed(1).padStart(5)} KB (上限 ${rep.budget} KB)`,
    );
  }

  if (ruleChecks.every((result) => result.ok || result.entry.kind === 'geoip')) {
    if (!process.env.MIHOMO_BIN) console.log('  未指定 MIHOMO_BIN，跳过 FlClash MRS 域名匹配检查');
    checkRouting(downloads, failures, process.env.MIHOMO_BIN);
  }

  if (failures.length > 0) {
    console.error('\n❌ 发现异常：');
    for (const msg of failures) console.error(`  - ${msg}`);
    process.exit(1);
  }

  console.log('\n✅ 上游规则源、图标、no-resolve、Egern 文本体积和域名匹配巡检通过\n');
}

main();
