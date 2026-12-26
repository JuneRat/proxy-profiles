#!/usr/bin/env node
/**
 * 共用模拟订阅，检查 FlClash 原始产物（Concord 桌面和 Android）
 * 以及 README 中的标准 Mihomo 兼容模式（url-test）。
 * npm run test:concord / npm run test:mihomo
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
const concord = process.argv.includes('--concord');
const binary = concord ? process.env.CONCORD_BIN || 'concord' : process.env.MIHOMO_BIN || 'mihomo';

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

function checkCore(tmpDir, configPath, label) {
  const variants = concord
    ? [['-t', '-c', configPath], ['-t', '-c', configPath, '--android']]
    : [['-d', tmpDir, '-t', '-f', configPath]];
  for (const args of variants) {
    const output = execFileSync(binary, args, { cwd: tmpDir, encoding: 'utf8', timeout: 120000 });
    if (concord) {
      const { warnings, error } = JSON.parse(output);
      const problems = warnings?.filter((entry) => entry.level !== 'info');
      if (error || !problems || problems.length) throw new Error(label + ': ' + (error || JSON.stringify(problems)));
    }
    console.log('  ✅ ' + label + (args.includes('--android') ? ' Android' : ''));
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
  if (!patched.includes('    type: smart')) throw new Error('模板缺少 Smart 组');
  return patched.replace('    type: smart', '    type: url-test');
}

function runOverrideScript(relPath, proxies) {
  const jsSource = fs.readFileSync(path.join(ROOT_DIR, relPath), 'utf8') +
    (concord ? '' : '\nUSER_OPTIONS.useSmart = false;');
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
    if (!concord) rp.proxy = 'DIRECT';
  }
  return result;
}

function main() {
  if (!concord) console.log(execFileSync(binary, ['-v'], { encoding: 'utf8' }).split('\n')[0]);
  console.log(concord ? 'Concord 桌面与 Android' : '标准 Mihomo 兼容模式');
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

    // 优先校验 full 版，复用已下载的规则集
    const orderedEditions = [
      ...EDITIONS.filter((e) => e.id === 'full'),
      ...EDITIONS.filter((e) => e.id !== 'full'),
    ];

    for (const edition of orderedEditions) {
      // 1. 校验 YAML 模板
      const profileRel = `flclash/profiles/${edition.id}.yaml`;
      const profileYaml = fs.readFileSync(path.join(ROOT_DIR, profileRel), 'utf8');
      const patchedProfile = concord
        ? profileYaml.replace(SUB_STORE_PLACEHOLDER, 'https://example.invalid/subscription')
        : patchProfileForMihomoTest(profileYaml, profileRel);
      const tmpProfile = path.join(tmpDir, `profile-${edition.id}.yaml`);
      fs.writeFileSync(tmpProfile, patchedProfile, 'utf8');
      checkCore(tmpDir, tmpProfile, `${profileRel} (template)`);

      // 2. 校验覆写脚本（含 ✨ 全品类 + 无 ✨ 空组裁剪）
      const overrideRel = `flclash/overrides/${edition.id}.js`;
      for (const [variant, proxies] of [
        ['with-star', MOCK_PROXIES_FULL],
        ['pruned-no-star', MOCK_PROXIES_PRUNED],
        ['collision', [{ ...MOCK_PROXIES_FULL[2], name: '节点选择' }, MOCK_PROXIES_FULL[2]]],
      ]) {
        const cfg = runOverrideScript(overrideRel, proxies);
        const tmpOverride = path.join(tmpDir, `override-${edition.id}-${variant}.yaml`);
        fs.writeFileSync(tmpOverride, JSON.stringify(cfg, null, 2), 'utf8');
        checkCore(tmpDir, tmpOverride, `${overrideRel} (${variant})`);
      }
    }

    console.log('\n✅ 全部模板与覆写脚本通过当前内核校验\n');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main();
