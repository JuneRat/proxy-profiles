/**
 * 规则集 CDN 映射（单一真源）：
 * - FlClash: MetaCubeX .mrs (jsDelivr) + Sukka 官方 CDN (ruleset.skk.moe)
 * - Egern:   Sukka 官方 CDN (ruleset.skk.moe/List) + MetaCubeX classical/*.list (jsDelivr)
 *   （已完全迁出已归档停更的 blackmatrix7/ios_rule_script，所有远程规则均验证无裸 IP 触发 DNS）
 */

const JSDELIVR_METACUBEX = 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo';
const SUKKA_CLASH = 'https://ruleset.skk.moe/Clash';
const SUKKA_LIST = 'https://ruleset.skk.moe/List';

export const FLCLASH_RULE_ANCHORS = {
  mrs_domain: {
    type: 'http',
    behavior: 'domain',
    format: 'mrs',
    interval: 86400,
    proxy: '节点选择',
  },
  mrs_ipcidr: {
    type: 'http',
    behavior: 'ipcidr',
    format: 'mrs',
    interval: 86400,
    proxy: '节点选择',
  },
  sukka_classical: {
    type: 'http',
    behavior: 'classical',
    format: 'text',
    interval: 43200,
    proxy: '节点选择',
  },
  sukka_domain: {
    type: 'http',
    behavior: 'domain',
    format: 'text',
    interval: 43200,
    proxy: '节点选择',
  },
};

export const FLCLASH_RULE_PROVIDERS = {
  private_domain: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/private.mrs`,
    path: './rulesets/private_domain.mrs',
  },
  private_ip: {
    anchor: 'mrs_ipcidr',
    url: `${JSDELIVR_METACUBEX}/geoip/private.mrs`,
    path: './rulesets/private_ip.mrs',
  },
  adblock: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/category-ads-all.mrs`,
    path: './rulesets/adblock.mrs',
  },
  ai: {
    anchor: 'sukka_classical',
    url: `${SUKKA_CLASH}/non_ip/ai.txt`,
    path: './rulesets/ai.txt',
  },
  ai_meta: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/category-ai-!cn.mrs`,
    path: './rulesets/ai_meta.mrs',
  },
  apple_intelligence: {
    anchor: 'sukka_classical',
    url: `${SUKKA_CLASH}/non_ip/apple_intelligence.txt`,
    path: './rulesets/apple_intelligence.txt',
  },
  telegram_domain: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/telegram.mrs`,
    path: './rulesets/telegram_domain.mrs',
  },
  telegram_ip: {
    anchor: 'mrs_ipcidr',
    url: `${JSDELIVR_METACUBEX}/geoip/telegram.mrs`,
    path: './rulesets/telegram_ip.mrs',
  },
  streaming: {
    anchor: 'sukka_classical',
    url: `${SUKKA_CLASH}/non_ip/stream.txt`,
    path: './rulesets/streaming.txt',
  },
  game_download: {
    anchor: 'sukka_domain',
    url: `${SUKKA_CLASH}/domainset/game-download.txt`,
    path: './rulesets/game_download.txt',
  },
  games_cn: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/category-games@cn.mrs`,
    path: './rulesets/games_cn.mrs',
  },
  games: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/category-games-!cn.mrs`,
    path: './rulesets/games.mrs',
  },
  paypal: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/paypal.mrs`,
    path: './rulesets/paypal.mrs',
  },
  finance: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/category-finance.mrs`,
    path: './rulesets/finance.mrs',
  },
  crypto: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/category-cryptocurrency.mrs`,
    path: './rulesets/crypto.mrs',
  },
  dev: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/category-dev.mrs`,
    path: './rulesets/dev.mrs',
  },
  google_domain: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/google.mrs`,
    path: './rulesets/google_domain.mrs',
  },
  google_ip: {
    anchor: 'mrs_ipcidr',
    url: `${JSDELIVR_METACUBEX}/geoip/google.mrs`,
    path: './rulesets/google_ip.mrs',
  },
  microsoft: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/microsoft.mrs`,
    path: './rulesets/microsoft.mrs',
  },
  apple_cdn: {
    anchor: 'sukka_domain',
    url: `${SUKKA_CLASH}/domainset/apple_cdn.txt`,
    path: './rulesets/apple_cdn.txt',
  },
  apple_cn: {
    anchor: 'sukka_classical',
    url: `${SUKKA_CLASH}/non_ip/apple_cn.txt`,
    path: './rulesets/apple_cn.txt',
  },
  apple_services: {
    anchor: 'sukka_classical',
    url: `${SUKKA_CLASH}/non_ip/apple_services.txt`,
    path: './rulesets/apple_services.txt',
  },
  proxy_domain: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/geolocation-!cn.mrs`,
    path: './rulesets/proxy_domain.mrs',
  },
  cn_domain: {
    anchor: 'mrs_domain',
    url: `${JSDELIVR_METACUBEX}/geosite/cn.mrs`,
    path: './rulesets/cn_domain.mrs',
  },
  cn_ip: {
    anchor: 'mrs_ipcidr',
    url: `${JSDELIVR_METACUBEX}/geoip/cn.mrs`,
    path: './rulesets/cn_ip.mrs',
  },
};

export const EGERN_RULESETS = {
  // 局域网与私有域名（纯 non-IP；内网 IP 段已由 bypass_tunnel_proxy 放行）
  lan: {
    url: `${SUKKA_LIST}/non_ip/lan.conf`,
    update_interval: 43200,
  },
  private: {
    url: `${JSDELIVR_METACUBEX}/geosite/classical/private.list`,
    update_interval: 86400,
  },

  // 广告拦截（MetaCubeX 精简根域 ~27 KB + Sukka 行为拦截 ~13 KB，所有 IP 规则均带 no-resolve）
  adblock_meta: {
    url: `${JSDELIVR_METACUBEX}/geosite/classical/category-ads-all.list`,
    update_interval: 86400,
  },
  adblock_sukka: {
    url: `${SUKKA_LIST}/non_ip/reject.conf`,
    update_interval: 43200,
  },

  // AI 与 Apple Intelligence（Sukka 精确端点 ~2.2 KB + MetaCubeX category-ai-!cn ~6.6 KB 互补）
  ai: {
    url: `${SUKKA_LIST}/non_ip/ai.conf`,
    update_interval: 43200,
  },
  ai_meta: {
    url: `${JSDELIVR_METACUBEX}/geosite/classical/category-ai-!cn.list`,
    update_interval: 86400,
  },
  apple_intelligence: {
    url: `${SUKKA_LIST}/non_ip/apple_intelligence.conf`,
    update_interval: 43200,
  },

  // Telegram（域名 + 带 no-resolve 的 IP 段）
  telegram: {
    url: `${SUKKA_LIST}/non_ip/telegram.conf`,
    update_interval: 43200,
  },
  telegram_ip: {
    url: `${SUKKA_LIST}/ip/telegram.conf`,
    update_interval: 43200,
  },

  // 国际流媒体（与 FlClash Sukka stream 同源）
  streaming: {
    url: `${SUKKA_LIST}/non_ip/stream.conf`,
    update_interval: 43200,
  },

  // 游戏下载直连与海外游戏平台（与 FlClash MetaCubeX 同源）
  games_cn: {
    url: `${JSDELIVR_METACUBEX}/geosite/classical/category-games@cn.list`,
    update_interval: 86400,
  },
  games: {
    url: `${JSDELIVR_METACUBEX}/geosite/classical/category-games-!cn.list`,
    update_interval: 86400,
  },

  // 金融 / 支付 / 加密资产（PayPal + 海外银行券商 + 主流交易所，不含大陆银行）
  paypal: {
    url: `${JSDELIVR_METACUBEX}/geosite/classical/paypal.list`,
    update_interval: 86400,
  },
  finance: {
    url: `${JSDELIVR_METACUBEX}/geosite/classical/category-finance.list`,
    update_interval: 86400,
  },
  crypto: {
    url: `${JSDELIVR_METACUBEX}/geosite/classical/category-cryptocurrency.list`,
    update_interval: 86400,
  },

  // 开发 / 谷歌 / 微软（category-dev 含 GitHub/GitLab/Docker/npm/PyPI/Homebrew/JetBrains）
  dev: {
    url: `${JSDELIVR_METACUBEX}/geosite/classical/category-dev.list`,
    update_interval: 86400,
  },
  google: {
    url: `${JSDELIVR_METACUBEX}/geosite/classical/google.list`,
    update_interval: 86400,
  },
  microsoft: {
    url: `${JSDELIVR_METACUBEX}/geosite/classical/microsoft.list`,
    update_interval: 86400,
  },
  // 仅用于 Egern DNS forward -> China，让微软直连 CDN 就近解析国内边缘节点
  microsoft_cdn: {
    url: `${SUKKA_LIST}/non_ip/microsoft_cdn.conf`,
    update_interval: 43200,
  },

  // Apple 服务（MetaCubeX apple-cn.list ~5.1 KB 覆盖国内 CDN，classical 格式 100% 兼容 Egern）
  apple_cdn: {
    url: `${JSDELIVR_METACUBEX}/geosite/classical/apple-cn.list`,
    update_interval: 86400,
  },
  apple_cn: {
    url: `${SUKKA_LIST}/non_ip/apple_cn.conf`,
    update_interval: 43200,
  },
  apple_services: {
    url: `${SUKKA_LIST}/non_ip/apple_services.conf`,
    update_interval: 43200,
  },

  // 海外通用代理（Sukka 轻量列表 ~33 KB，避免超大文本占用 iOS 内存）
  proxy: {
    url: `${SUKKA_LIST}/non_ip/global.conf`,
    update_interval: 43200,
  },

  // 国内直连（Sukka 国内主力 ~30 KB + full 版补齐 MetaCubeX geolocation-cn ~140 KB）
  domestic: {
    url: `${SUKKA_LIST}/non_ip/domestic.conf`,
    update_interval: 43200,
  },
  domestic_cdn: {
    url: `${SUKKA_LIST}/non_ip/domestic_cdn.conf`,
    update_interval: 43200,
  },
  direct: {
    url: `${SUKKA_LIST}/non_ip/direct.conf`,
    update_interval: 43200,
  },
  geolocation_cn: {
    url: `${JSDELIVR_METACUBEX}/geosite/classical/geolocation-cn.list`,
    update_interval: 86400,
  },
};
