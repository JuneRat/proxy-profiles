// 默认仅预览。GitHub Actions 在 main 推送通过校验后传入 --execute。
import { execFileSync } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { EDITIONS } from '../shared/editions.mjs';

const PUBLIC_FILES = [
  ...EDITIONS.flatMap(({ id }) => [
    `egern/modules/${id}.yaml`, `egern/profiles/${id}.yaml`,
    `flclash/overrides/${id}.js`, `flclash/profiles/${id}.yaml`,
  ]),
  'rules/direct.list', 'rules/proxy.list', 'rules/reject.list',
  'scripts/substore-inject.js', 'scripts/substore-fingerprint.js',
];

function snapshot(sha, cwd) {
  const tree = execFileSync('git', [
    'ls-tree', '-r', '--format=%(objectname) %(path)', `${sha}^{commit}`, '--', ...PUBLIC_FILES,
  ], { cwd, encoding: 'utf8' });
  const files = new Map();
  for (const line of tree.trim().split('\n')) {
    const [blob, file] = line.split(' ');
    if (file) files.set(file, blob);
  }
  return files;
}

export function changedFiles(before, after, cwd) {
  if (![before, after].every(sha => /^[0-9a-f]{40}$/.test(sha)) || /^0+$/.test(after)) {
    throw new Error('请提供推送前后的完整 Git 提交 SHA');
  }
  // 按两端的内容比较，忽略权限变化、重复修改和推送中已撤销的改动。
  const previous = /^0+$/.test(before) ? new Map() : snapshot(before, cwd);
  const current = snapshot(after, cwd);
  return PUBLIC_FILES.filter(file => previous.get(file) !== current.get(file));
}

async function purge(path, request) {
  const url = `https://purge.jsdelivr.net${path}`;
  for (let attempt = 1; ; attempt++) {
    const res = await request(url, { signal: AbortSignal.timeout(15000), redirect: 'error' });
    if (res.status >= 500 && attempt < 2) {
      await sleep(2000);
      continue;
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = await res.json();
    const result = body.paths?.[path];
    if (result?.throttled) throw new Error('jsDelivr 限流，请稍后重试');
    const providers = Object.values(result?.providers ?? {});
    if (body.status !== 'finished' || !providers.length || !providers.every(ok => ok === true)) {
      throw new Error(`jsDelivr 未确认刷新成功 (status=${body.status}, result=${JSON.stringify(result)})`);
    }
    return;
  }
}

export async function refresh(before, after, { cwd, execute = false, request = fetch, log } = {}) {
  const files = changedFiles(before, after, cwd);
  log?.(`jsDelivr ${execute ? '刷新' : '预览'} · 变动文件 ${files.length} 个`);
  const failures = [];
  for (const file of files) {
    const path = `/gh/JuneRat/proxy-profiles@main/${file}`;
    log?.(`https://cdn.jsdelivr.net${path}`);
    if (!execute) continue;
    try {
      await purge(path, request);
    } catch (err) {
      failures.push(`${file} · ${err.message}`);
    }
  }
  if (failures.length) throw new Error(`以下文件刷新失败\n${failures.join('\n')}`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [before, after, mode] = process.argv.slice(2);
  await refresh(before, after, { execute: mode === '--execute', log: console.log });
}
