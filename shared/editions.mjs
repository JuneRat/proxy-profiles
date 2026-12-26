// 三版共用相同的服务分类和匹配顺序。版本只决定哪些服务可手动切换出口。
import { DNS } from './common.mjs';
import { GROUP_CATALOG } from './groups.mjs';

const REGIONS = ['hk', 'jp', 'sg', 'us'];
const EDITION_SPECS = [
  { id: 'default', label: '日常版 (Default)', regions: REGIONS },
  { id: 'full', label: '完整版 (Full)', regions: [...REGIONS, 'eu', 'other', 'residential', 'highMultiplier'],
    scenes: ['telegram', 'games', 'finance', 'dev'] },
  { id: 'lite', label: '精简版 (Lite)', regions: [] },
];

const CHOICES = {
  proxy: ['auto', 'hk', 'jp', 'sg', 'us', 'eu', 'other', 'residential', 'star', 'highMultiplier', 'all', 'DIRECT'],
  // 静态模板在加载订阅前不知道哪些池有节点。覆写脚本只在确认有匹配项时才提前精选/地区。
  ai: ['proxy', 'star', 'us', 'jp', 'sg', 'eu', 'residential', 'all'],
  streaming: ['proxy', 'sg', 'jp', 'hk', 'us', 'auto', 'residential', 'all'],
  telegram: ['proxy', 'sg', 'hk', 'jp', 'us', 'eu', 'star', 'all'],
  games: ['proxy', 'hk', 'jp', 'sg', 'us', 'eu', 'DIRECT', 'all'],
  finance: ['all', 'star', 'residential', 'sg', 'us', 'hk', 'jp', 'eu'],
  dev: ['proxy', 'auto', 'hk', 'jp', 'sg', 'us', 'star', 'all', 'DIRECT'],
  direct: ['DIRECT', 'proxy'],
};

function buildGroups({ regions, scenes = [] }) {
  const visible = ['proxy', 'auto', 'star', 'ai', 'streaming', ...scenes, ...regions, 'all'];
  const groupOrder = [...visible, 'direct', 'adblock'];
  const groupPolicies = {
    adblockFlclash: ['REJECT-DROP', 'REJECT', 'DIRECT'],
    adblockEgern: ['REJECT', 'DIRECT'],
  };
  for (const id of groupOrder) {
    if (!CHOICES[id]) continue;
    groupPolicies[id] = CHOICES[id]
      .filter((key) => key === 'DIRECT' || groupOrder.includes(key))
      .map((key) => key === 'DIRECT' ? key : GROUP_CATALOG[key].name);
  }
  return { groupOrder, groupPolicies, summary: visible.length + ' 个可见组，' +
    ['ai', 'streaming', ...scenes].map((id) => GROUP_CATALOG[id].name).join('、') + '可单独选择出口' };
}

function buildRouting(platform, groupOrder) {
  const fl = platform === 'flclash';
  const policy = (id) => groupOrder.includes(id) ? GROUP_CATALOG[id].name : GROUP_CATALOG.proxy.name;
  const set = (name, target, noResolve = false) => ({
    type: 'rule_set', ...(fl ? { match: name } : { key: name }), policy: target, noResolve,
  });
  const direct = (name) => set(name, 'DIRECT');
  const domain = (match) => ({ type: 'domain', match, policy: 'DIRECT' });
  const ip = (match, target) => ({ type: 'ip_cidr', match, policy: target, noResolve: true });
  const ruleSections = [];
  function section(comment, ...rules) {
    if (rules.length) ruleSections.push({ comment, rules });
  }

  section('DNS 上游路由',
    ...DNS.upstreamRules.directDomains.map(domain),
    ...DNS.upstreamRules.directCidrs.map((cidr) => ip(cidr, 'DIRECT')),
    ...DNS.upstreamRules.proxyCidrs.map((cidr) => ip(cidr, policy('proxy'))));
  ruleSections.push({ comment: '自定义规则占位（按需启用）', customPlaceholder: true, rules: [] });
  section('局域网与 Wi-Fi 认证页',
    ...(fl ? DNS.captiveDomains : DNS.egernCaptiveDomains).map(domain),
    ...(fl ? [direct('private_domain'), set('private_ip', 'DIRECT', true)] : [direct('lan'), direct('private')]));
  section('广告过滤',
    ...(fl ? [set('adblock', '广告拦截'), { type: 'quic_block' }]
      : [set('adblock_meta', '广告拦截'), set('adblock_sukka', '广告拦截')]));
  section('AI 优先于开发、微软、苹果和谷歌',
    ...['ai', 'ai_meta', 'apple_intelligence'].map((id) => set(id, policy('ai'))));
  section('Telegram 域名与 IP',
    set(fl ? 'telegram_domain' : 'telegram', policy('telegram')), set('telegram_ip', policy('telegram'), true));
  section('国际媒体与 YouTube', set('streaming', policy('streaming')), set('youtube', policy('streaming')));
  section('优先直连游戏下载 CDN 和国内游戏平台',
    ...(fl ? [direct('game_download')] : []), direct('game_cdn'), direct('games_cn'), set('games', policy('games')));
  if (groupOrder.includes('finance')) {
    section('金融服务', ...['paypal', 'finance', 'crypto'].map((id) => set(id, policy('finance'))));
  }
  section('开发服务优先于微软和苹果，避免 GitHub 被微软规则直连',
    set('dev', policy('dev')), direct('microsoft'));
  section('苹果国内 CDN 与通用服务', direct('apple_cdn'), direct('apple_cn'), direct('apple_services'));
  section('国内域名与 CDN',
    ...(fl ? ['domestic_cdn', 'cn_domain'] : ['domestic', 'domestic_cdn', 'direct', 'geolocation_cn'])
      .map((id) => set(id, '全球直连')),
    { type: 'domain_suffix', match: 'cn', policy: '全球直连' });
  // Egern 的 GeoIP 只匹配已有 IP，域名未命中时由 default 直接处理，无需再下载海外大表。
  if (fl) section('已知海外域名跳过 CN IP 查询', set('proxy_domain', policy('proxy')));
  section(fl ? '国内 IP 与兜底' : '国内 IP',
    fl ? set('cn_ip', '全球直连') : { type: 'geoip', match: 'CN', policy: '全球直连', noResolve: true },
    { type: fl ? 'match' : 'default', policy: policy('proxy') });

  const globalDnsRuleSets = ['ai', 'ai_meta', 'apple_intelligence', 'streaming', 'youtube', 'dev'];
  const chinaDnsRuleSets = ['apple_cdn', 'apple_cn', 'apple_services', 'microsoft_cdn',
    ...(fl ? ['game_download'] : []), 'game_cdn', 'games_cn',
    ...(fl ? ['domestic_cdn', 'cn_domain'] : ['domestic', 'domestic_cdn', 'direct', 'geolocation_cn'])];
  const ruleProviders = [...new Set([
    ...ruleSections.flatMap((s) => s.rules).filter((r) => r.type === 'rule_set').map((r) => fl ? r.match : r.key),
    ...globalDnsRuleSets, ...chinaDnsRuleSets,
  ])];
  return { ruleSections, ruleProviders, globalDnsRuleSets, chinaDnsRuleSets };
}

export const EDITIONS = EDITION_SPECS.map((spec) => {
  const groups = buildGroups(spec);
  return {
    id: spec.id, label: spec.label, ...groups,
    flclash: buildRouting('flclash', groups.groupOrder),
    egern: {
      ...buildRouting('egern', groups.groupOrder),
      module: {
        name: `代理分流 · ${spec.label}`,
        url: `https://cdn.jsdelivr.net/gh/JuneRat/proxy-profiles@main/egern/modules/${spec.id}.yaml`,
        enabled: true,
        update_interval: 86400,
      },
    },
  };
});
