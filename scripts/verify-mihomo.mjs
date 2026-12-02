#!/usr/bin/env node
/**
 * Mihomo 真核心校验脚本（零第三方依赖，仅使用 Node.js 内置模块）
 *
 * 使用真实的 `mihomo -t` 对所有 FlClash 产物执行端到端解析与规则集加载校验：
 * 1. `flclash/profiles/{full,default,lite}.yaml`
 *    - 仅在临时副本中将占位符 `AllNodes` 替换为本地 mock 节点文件，并将 `rule-providers` 的
 *      拉取策略改为 `DIRECT`（使 `mihomo -t` 能直连下载并解析真实 `.mrs`/`.txt` 规则集）
 * 2. `flclash/overrides/{full,default,lite}.js`
 *    - 在隔离 VM 沙箱中分别对「含 ✨ 全品类订阅」与「无 ✨ 裁剪空组订阅」执行 `main(config)`，
 *      将输出的完整配置交由真实 `mihomo -t` 校验（Go RE2 正则、DNS 策略、规则语法与 `.mrs` 加载）
 *
 * 用法：
 *   npm run test:mihomo
 *   MIHOMO_BIN=/path/to/mihomo node scripts/verify-mihomo.mjs
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import { SUB_STORE_PLACEHOLDER } from '../shared/common.mjs';
import { EDITIONS } from '../shared/editions.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const MIHOMO_BIN = process.env.MIHOMO_BIN || 'mihomo';

// 覆盖所有地区/特性/精选/高倍/信息过滤分支的合法 Mihomo 测试节点（使用 RFC 5737 保留网段）
const MOCK_PROXIES_FULL = [
  {
    name: '剩余流量：100 GB',
    type: 'ss',
    server: '198.51.100.1',
    port: 443,
    cipher: 'aes-128-gcm',
    password: 'test-password',
    udp: true,
  },
  {
    name: '🇺🇸 ✨ 美国原生 01',
    type: 'vless',
    server: '198.51.100.2',
    port: 443,
    uuid: '00000000-0000-4000-8000-000000000001',
    tls: true,
    servername: 'example.com',
    udp: true,
  },
  {
    name: '🇭🇰 香港 01',
    type: 'ss',
    server: '198.51.100.3',
    port: 443,
    cipher: 'aes-128-gcm',
    password: 'test-password',
    udp: true,
  },
  {
    name: '東京 01',
    type: 'trojan',
    server: '198.51.100.4',
    port: 443,
    password: 'test-password',
    sni: 'example.com',
    udp: true,
  },
  {
    name: '🇸🇬 新加坡 01',
    type: 'ss',
    server: '198.51.100.5',
    port: 443,
    cipher: 'aes-128-gcm',
    password: 'test-password',
    udp: true,
  },
  {
    name: '洛杉矶 01',
    type: 'vless',
    server: '198.51.100.6',
    port: 443,
    uuid: '00000000-0000-4000-8000-000000000002',
    tls: true,
    servername: 'example.com',
    udp: true,
  },
  {
    name: '法兰克福 01',
    type: 'trojan',
    server: '198.51.100.7',
    port: 443,
    password: 'test-password',
    sni: 'example.com',
    udp: true,
  },
  {
    name: '🇰🇷 韩国 01',
    type: 'ss',
    server: '198.51.100.8',
    port: 443,
    cipher: 'aes-128-gcm',
    password: 'test-password',
    udp: true,
  },
  {
    name: '🇸🇬 新加坡 家宽 01',
    type: 'trojan',
    server: '198.51.100.9',
    port: 443,
    password: 'test-password',
    sni: 'example.com',
    udp: true,
  },
  {
    name: '🇭🇰 香港 2x',
    type: 'ss',
    server: '198.51.100.10',
    port: 443,
    cipher: 'aes-128-gcm',
    password: 'test-password',
    udp: true,
  },
];

// 无 ✨ 且缺部分地区/特性节点的精简订阅（用于真核验覆写脚本的空组裁剪结果）
const MOCK_PROXIES_PRUNED = MOCK_PROXIES_FULL.filter((p) =>
  ['剩余流量：100 GB', '🇭🇰 香港 01', '東京 01', '洛杉矶 01'].includes(p.name),
);

function runMihomoTest(tmpDir, configPath, label) {
  try {
    execFileSync(MIHOMO_BIN, ['-d', tmpDir, '-t', '-f', configPath], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    console.log(`  ✅ ${label}`);
  } catch (err) {
    console.error(`  ❌ ${label} 校验失败`);
    if (err.stdout) console.error(err.stdout.trim());
    if (err.stderr) console.error(err.stderr.trim());
    throw err;
  }
}

function patchProfileForMihomoTest(yamlText, relPath) {
  const providerBlock = `  AllNodes:\n    type: http\n    url: '${SUB_STORE_PLACEHOLDER}'`;
  if (!yamlText.includes(providerBlock)) {
    throw new Error(`${relPath}: 未找到预期的 AllNodes 占位块`);
  }
  let patched = yamlText.replace(providerBlock, '  AllNodes:\n    type: file');

  const proxyMatches = patched.match(/^    proxy: 节点选择$/gm) || [];
  if (proxyMatches.length === 0) {
    throw new Error(`${relPath}: 未找到 rule-providers 锚点中的 proxy: 节点选择`);
  }
  patched = patched.replace(/^    proxy: 节点选择$/gm, '    proxy: DIRECT');
  return patched;
}

function runOverrideScript(relPath, proxies) {
  const jsSource = fs.readFileSync(path.join(ROOT_DIR, relPath), 'utf8');
  const sandbox = { console };
  vm.createContext(sandbox);
  new vm.Script(jsSource, { filename: relPath }).runInContext(sandbox);
  if (typeof sandbox.main !== 'function') {
    throw new Error(`${relPath}: 未导出全局 function main(config)`);
  }
  const result = sandbox.main({ proxies: structuredClone(proxies) });
  for (const [name, rp] of Object.entries(result['rule-providers'] || {})) {
    if (rp.proxy !== '节点选择') {
      throw new Error(`${relPath}: rule-provider[${name}] 预期 proxy 为 节点选择，实际为 ${rp.proxy}`);
    }
    rp.proxy = 'DIRECT';
  }
  return result;
}

function main() {
  let versionLine;
  try {
    versionLine = execFileSync(MIHOMO_BIN, ['-v'], { encoding: 'utf8' }).trim().split(/\r?\n/)[0];
  } catch (err) {
    console.error(
      `❌ 无法执行 Mihomo 二进制 (${MIHOMO_BIN}): ${err.message}\n` +
        '   请先安装 mihomo 或通过 MIHOMO_BIN=/path/to/mihomo 指定路径后再运行。',
    );
    process.exit(1);
  }

  console.log(`\n使用真核心校验 FlClash 产物：${versionLine}\n`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxy-profiles-mihomo-'));
  try {
    // 写入 mock proxy-provider（YAML 1.2 原生兼容 JSON）
    const providerDir = path.join(tmpDir, 'proxy-providers');
    fs.mkdirSync(providerDir, { recursive: true });
    fs.writeFileSync(
      path.join(providerDir, 'all-nodes.yaml'),
      JSON.stringify({ proxies: MOCK_PROXIES_FULL }, null, 2),
      'utf8',
    );

    // 优先校验 full 版以一次性缓存全部 25 个 .mrs/.txt 规则集，后续版本直接复用缓存
    const orderedEditions = [
      ...EDITIONS.filter((e) => e.id === 'full'),
      ...EDITIONS.filter((e) => e.id !== 'full'),
    ];

    for (const edition of orderedEditions) {
      // 1. 校验 YAML 模板
      const profileRel = `flclash/profiles/${edition.id}.yaml`;
      const profileYaml = fs.readFileSync(path.join(ROOT_DIR, profileRel), 'utf8');
      const patchedProfile = patchProfileForMihomoTest(profileYaml, profileRel);
      const tmpProfile = path.join(tmpDir, `profile-${edition.id}.yaml`);
      fs.writeFileSync(tmpProfile, patchedProfile, 'utf8');
      runMihomoTest(tmpDir, tmpProfile, `${profileRel} (template)`);

      // 2. 校验覆写脚本（含 ✨ 全品类 + 无 ✨ 空组裁剪）
      const overrideRel = `flclash/overrides/${edition.id}.js`;
      for (const [variant, proxies] of [
        ['with-star', MOCK_PROXIES_FULL],
        ['pruned-no-star', MOCK_PROXIES_PRUNED],
      ]) {
        const cfg = runOverrideScript(overrideRel, proxies);
        const tmpOverride = path.join(tmpDir, `override-${edition.id}-${variant}.yaml`);
        fs.writeFileSync(tmpOverride, JSON.stringify(cfg, null, 2), 'utf8');
        runMihomoTest(tmpDir, tmpOverride, `${overrideRel} (${variant})`);
      }
    }

    console.log('\n✅ 全部 FlClash 模板与覆写脚本均通过真实 Mihomo 核心校验\n');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main();
