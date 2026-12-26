// 同一分类只登记一次。FlClash 读取 MRS / Clash 文本，Egern 读取 classical / Surge 规则。
const META = 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo';
const SUKKA = 'https://ruleset.skk.moe';
const DAY = 86400;
const HALF_DAY = 43200;

function anchor(behavior, format) {
  return { type: 'http', behavior, format, interval: format === 'mrs' ? DAY : HALF_DAY, proxy: '节点选择' };
}

export const FLCLASH_RULE_ANCHORS = {
  mrs_domain: anchor('domain', 'mrs'),
  mrs_ipcidr: anchor('ipcidr', 'mrs'),
  sukka_classical: anchor('classical', 'text'),
  sukka_domain: anchor('domain', 'text'),
};

const mrs = (id, name, ip = false) => ({
  anchor: ip ? 'mrs_ipcidr' : 'mrs_domain',
  url: META + '/' + (ip ? 'geoip' : 'geosite') + '/' + name + '.mrs',
  path: './rulesets/' + id + '.mrs',
});
const classical = (name) => ({ url: META + '/geosite/classical/' + name + '.list', update_interval: DAY });
const clash = (id, name, domain = false) => ({
  anchor: domain ? 'sukka_domain' : 'sukka_classical',
  url: SUKKA + '/Clash/' + (domain ? 'domainset' : 'non_ip') + '/' + name + '.txt',
  path: './rulesets/' + id + '.txt',
});
const surge = (name, ip = false) => ({
  url: SUKKA + '/List/' + (ip ? 'ip' : 'non_ip') + '/' + name + '.conf',
  update_interval: HALF_DAY,
});

const META_SITES = {
  ai_meta: 'category-ai-!cn',
  youtube: 'youtube',
  game_cdn: 'category-game-platforms-download',
  games_cn: 'category-games@cn',
  games: 'category-games-!cn',
  paypal: 'paypal',
  finance: 'category-finance',
  crypto: 'category-cryptocurrency',
  dev: 'category-dev',
  microsoft: 'microsoft',
};
const SUKKA_SITES = {
  ai: 'ai',
  apple_intelligence: 'apple_intelligence',
  streaming: 'stream',
  apple_cn: 'apple_cn',
  apple_services: 'apple_services',
  microsoft_cdn: 'microsoft_cdn',
  domestic_cdn: 'domestic_cdn',
};

function mapSites(sites, convert) {
  return Object.fromEntries(Object.entries(sites).map(([id, name]) => [id, convert(id, name)]));
}

export const FLCLASH_RULE_PROVIDERS = {
  ...mapSites(META_SITES, mrs),
  ...mapSites(SUKKA_SITES, clash),
  private_domain: mrs('private_domain', 'private'),
  private_ip: mrs('private_ip', 'private', true),
  adblock: mrs('adblock', 'category-ads-all'),
  telegram_domain: mrs('telegram_domain', 'telegram'),
  telegram_ip: mrs('telegram_ip', 'telegram', true),
  game_download: clash('game_download', 'game-download', true),
  apple_cdn: clash('apple_cdn', 'apple_cdn', true),
  proxy_domain: mrs('proxy_domain', 'geolocation-!cn'),
  cn_domain: mrs('cn_domain', 'cn'),
  cn_ip: mrs('cn_ip', 'cn', true),
};

export const EGERN_RULESETS = {
  ...mapSites(META_SITES, (_, name) => classical(name)),
  ...mapSites(SUKKA_SITES, (_, name) => surge(name)),
  lan: surge('lan'),
  private: classical('private'),
  adblock_meta: classical('category-ads-all'),
  adblock_sukka: surge('reject'),
  telegram: surge('telegram'),
  telegram_ip: surge('telegram', true),
  apple_cdn: classical('apple-cn'),
  domestic: surge('domestic'),
  direct: surge('direct'),
  geolocation_cn: classical('geolocation-cn'),
};
