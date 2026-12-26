import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { changedFiles, refresh } from './purge-cdn.mjs';

const moduleFile = 'egern/modules/default.yaml';
const profile = 'egern/profiles/default.yaml';
const override = 'flclash/overrides/lite.js';
const base = 'https://purge.jsdelivr.net/gh/JuneRat/proxy-profiles@main/';

function repo(t) {
  const cwd = mkdtempSync(join(tmpdir(), 'test-cdn-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const git = (...args) => execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
  git('init', '-q', '--template=');
  function commit(files) {
    for (const [file, value] of Object.entries(files)) {
      const target = join(cwd, file);
      if (value === null) rmSync(target);
      else {
        mkdirSync(dirname(target), { recursive: true });
        writeFileSync(target, value);
      }
    }
    git('add', '-A');
    git('-c', 'user.name=test', '-c', 'user.email=test@example.com', '-c', 'commit.gpgSign=false',
      'commit', '-qm', 'fixture');
    return git('rev-parse', 'HEAD');
  }
  return { cwd, commit, git };
}

function response(url, result = { throttled: false, providers: { CF: true, FY: true } }) {
  return { ok: true, status: 200, json: async () => ({
    status: 'finished', paths: { [new URL(url).pathname]: result },
  }) };
}

test('整次推送只刷新净变化，重复修改只请求一次，已撤销的改动不请求', async t => {
  const { cwd, commit } = repo(t);
  const before = commit({ [moduleFile]: 'v1', [profile]: 'same' });
  commit({ [moduleFile]: 'v2', [profile]: 'temporary', [override]: 'v1' });
  const after = commit({ [moduleFile]: 'v3', [profile]: 'same', 'README.md': 'docs' });
  const calls = [];
  await refresh(before, after, { cwd, execute: true, request(url) {
    calls.push(url);
    return response(url);
  } });
  assert.deepEqual(calls.sort(), [base + moduleFile, base + override]);
});

test('单改模块不刷新主配置或其他版本，默认预览不联网', async t => {
  const { cwd, commit } = repo(t);
  const before = commit({ [moduleFile]: 'old', [profile]: 'same', 'egern/modules/full.yaml': 'same' });
  const after = commit({ [moduleFile]: 'new' });
  assert.deepEqual(changedFiles(before, after, cwd), [moduleFile]);
  await refresh(before, after, { cwd, request: assert.fail });
});

test('文档、构建脚本、未发布文件和权限改动都跳过', async t => {
  const { cwd, commit, git } = repo(t);
  const before = commit({ [override]: 'same' });
  chmodSync(join(cwd, override), 0o755);
  const after = commit({ 'README.md': 'new', 'scripts/build.mjs': 'new', 'shared/common.mjs': 'new',
    'egern/profiles/other.yaml': 'new', 'egern/modules/.gitkeep': '' });
  assert.equal(git('diff', '--summary', before, after, '--', override), `mode change 100644 => 100755 ${override}`);
  await refresh(before, after, { cwd, execute: true, request: assert.fail });
});

test('删除和改名包含旧路径，新分支只包含存在的公开文件', t => {
  const { cwd, commit } = repo(t);
  const rule = 'rules/proxy.list';
  const script = 'scripts/substore-inject.js';
  const target = 'flclash/profiles/full.yaml';
  const before = commit({ [profile]: 'same', [rule]: 'old', [script]: 'same' });
  const after = commit({ [profile]: null, [rule]: null, [target]: 'same', 'README.md': 'skip' });
  assert.deepEqual(changedFiles(before, after, cwd).sort(), [profile, target, rule]);
  assert.deepEqual(changedFiles('0'.repeat(40), after, cwd).sort(), [target, script]);
  assert.throws(() => changedFiles('HEAD^', after, cwd), /SHA/);
});

test('限流、部分供应商失败、缺少确认和 HTTP 错误均报错，仍处理其余文件', async t => {
  const { cwd, commit } = repo(t);
  const before = commit({ 'README.md': 'initial' });
  const after = commit({ [moduleFile]: 'new', [profile]: 'new', [override]: 'new',
    'rules/direct.list': 'new', 'scripts/substore-fingerprint.js': 'new' });
  const calls = [];
  await assert.rejects(refresh(before, after, { cwd, execute: true, request(url) {
    calls.push(url);
    if (url.endsWith(moduleFile)) return response(url, { throttled: true });
    if (url.endsWith(profile)) return response(url, { providers: { CF: true, FY: false } });
    if (url.endsWith(override)) return response(url, {});
    if (url.endsWith('.list')) return { ok: false, status: 429 };
    return response(url);
  } }), err => {
    for (const msg of [moduleFile, profile, override, '限流', 'HTTP 429']) assert.ok(err.message.includes(msg));
    assert.doesNotMatch(err.message, /fingerprint/);
    return true;
  });
  assert.equal(calls.length, 5);
});
