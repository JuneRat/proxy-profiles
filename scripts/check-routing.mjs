// 定时巡检实际下载的上游域名条目，按分流顺序检查首个匹配。
// 只覆盖域名，不模拟进程、URL、DNS 结果、IP 或客户端保存的节点选择。
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EDITIONS } from '../shared/editions.mjs';
import { EGERN_RULESETS, FLCLASH_RULE_PROVIDERS } from '../shared/rulesets.mjs';

const samples = [
  ['chatgpt.com', 'AI 服务'],
  ['auth.openai.com', 'AI 服务'],
  ['api.openai.com', 'AI 服务'],
  ['claude.ai', 'AI 服务'],
  ['v0.app', 'AI 服务'],
  ['api.githubcopilot.com', 'AI 服务'],
  ['copilot.microsoft.com', 'AI 服务'],
  ['gemini.google.com', 'AI 服务'],
  ['apple-relay.apple.com', 'AI 服务'],
  ['www.netflix.com', '国际媒体'],
  ['www.youtube.com', '国际媒体'],
  ['i.ytimg.com', '国际媒体'],
  ['rr1.googlevideo.com', '国际媒体'],
  ['api.telegram.org', '节点选择', '电报消息'],
  ['github.com', '节点选择', '开发服务'],
  ['developer.apple.com', '节点选择', '开发服务'],
  ['store.steampowered.com', '节点选择', '游戏平台'],
  ['download.epicgames.com', 'DIRECT'],
  ['cache1-hkg1.steamcontent.com', 'DIRECT'],
  ['www.paypal.com', '节点选择', '金融服务'],
  ['testflight.apple.com', 'DIRECT'],
  ['is1-ssl.mzstatic.com', 'DIRECT'],
  ['www.apple.com', 'DIRECT'],
  ['cn.bing.com', 'DIRECT'],
  ['www.baidu.com', '全球直连'],
  ['www.google.com', '节点选择'],
];

function domainMatchers(text, domainOnly) {
  const exact = new Set();
  const suffix = new Set();
  const keywords = [];
  const patterns = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) continue;
    if (domainOnly) {
      if (line.startsWith('+.')) suffix.add(line.slice(2));
      else if (line.startsWith('.')) suffix.add(line.slice(1));
      else exact.add(line);
      continue;
    }
    const comma = line.indexOf(',');
    const value = line.slice(comma + 1).trim();
    switch (line.slice(0, comma)) {
      case 'DOMAIN': exact.add(value); break;
      case 'DOMAIN-SUFFIX': suffix.add(value); break;
      case 'DOMAIN-KEYWORD': keywords.push(value); break;
      case 'DOMAIN-WILDCARD':
        patterns.push(new RegExp('^' + value.split('*').map((part) =>
          part.replace(/[^A-Za-z0-9_?-]/g, '\\$&').replace(/\?/g, '.')).join('.*') + '$', 'i'));
        break;
      case 'DOMAIN-REGEX':
        patterns.push(new RegExp(value.replace(/^\(\?i\)/, ''), 'i'));
        break;
    }
  }
  return (host) => {
    if (exact.has(host)) return true;
    for (let name = host; name; name = name.includes('.') ? name.slice(name.indexOf('.') + 1) : '') {
      if (suffix.has(name)) return true;
    }
    return keywords.some((word) => host.includes(word)) || patterns.some((re) => re.test(host));
  };
}

function match(rule, host, sets) {
  switch (rule.type) {
    case 'domain': return rule.match === host;
    case 'domain_suffix': return host === rule.match || host.endsWith('.' + rule.match);
    case 'rule_set': return sets.get(rule.key || rule.match)?.(host);
    case 'default':
    case 'match': return true;
    default: return false;
  }
}

export function checkRouting(downloads, failures, mihomo) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxy-routes-'));
  try {
    const platforms = { egern: EGERN_RULESETS };
    if (mihomo) platforms.flclash = FLCLASH_RULE_PROVIDERS;
    for (const [platform, providers] of Object.entries(platforms)) {
      const sets = new Map();
      for (const [id, provider] of Object.entries(providers)) {
        if (provider.anchor === 'mrs_ipcidr') continue;
        const buf = downloads.get(provider.url);
        if (!buf) throw new Error('缺少规则集 ' + id);
        const mrs = provider.anchor === 'mrs_domain';
        let text;
        if (mrs) {
          const input = path.join(dir, id + '.mrs');
          const output = path.join(dir, id + '.txt');
          fs.writeFileSync(input, buf);
          execFileSync(mihomo, ['convert-ruleset', 'domain', 'mrs', input, output], { timeout: 15000 });
          text = fs.readFileSync(output, 'utf8');
        } else text = buf.toString('utf8');
        sets.set(id, domainMatchers(text, mrs || provider.anchor === 'sukka_domain'));
      }
      for (const edition of EDITIONS) {
        const rules = edition[platform].ruleSections.flatMap((s) => s.rules);
        for (const [host, normal, full = normal] of samples) {
          const expected = edition.id === 'full' ? full : normal;
          const first = rules.find((rule) => match(rule, host, sets));
          if (first?.policy !== expected) {
            failures.push(`${platform}/${edition.id} ${host} 预期 ${expected}，实际 ${first?.policy} (${first?.key || first?.match || first?.type})`);
          }
        }
      }
      console.log(`  ${platform} 已检查 ${samples.length} 个域名 × ${EDITIONS.length} 个版本`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
