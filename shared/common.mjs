/**
 * 公共基础配置（单一真源）：
 * - DNS 架构（双路径防环、Hosts 钉住、Fake-IP 放行）
 * - 测速与健康检查参数
 * - FlClash / Egern 全局参数与图标映射
 */

export const SUB_STORE_PLACEHOLDER = '__SUB_STORE_URL__';
export const CUSTOM_RULE_REPO_PLACEHOLDER = 'https://raw.githubusercontent.com/JuneRat/proxy-profiles/main/rules';

export const ICON_BASE = 'https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color';

export const ICONS = {
  global: `${ICON_BASE}/Global.png`,
  ai: `${ICON_BASE}/OpenAI.png`,
  telegram: `${ICON_BASE}/Telegram.png`,
  streaming: `${ICON_BASE}/Streaming.png`,
  games: `${ICON_BASE}/Steam.png`,
  finance: `${ICON_BASE}/Paypal.png`,
  dev: `${ICON_BASE}/github.png`,
  google: `${ICON_BASE}/Google.png`,
  microsoft: `${ICON_BASE}/Microsoft.png`,
  apple: `${ICON_BASE}/Apple.png`,
  final: `${ICON_BASE}/Final.png`,
  auto: `${ICON_BASE}/Auto.png`,
  fallback: `${ICON_BASE}/Available.png`,
  star: `${ICON_BASE}/Static.png`,
  hk: `${ICON_BASE}/HK.png`,
  jp: `${ICON_BASE}/JP.png`,
  sg: `${ICON_BASE}/SG.png`,
  us: `${ICON_BASE}/US.png`,
  eu: `${ICON_BASE}/UK.png`,
  other: `${ICON_BASE}/UN.png`,
  residential: `${ICON_BASE}/WIFI.png`,
  highMultiplier: `${ICON_BASE}/hot.png`,
  all: `${ICON_BASE}/airport.png`,
  direct: `${ICON_BASE}/China.png`,
  adblock: `${ICON_BASE}/Adblock.png`,
};

export const HEALTH_CHECK = {
  proxyTestUrl: 'http://www.gstatic.com/generate_204',
  directTestUrl: 'http://wifi.vivo.com.cn/generate_204',
  expectedStatus: 204,
  timeoutMs: 5000,
  timeoutSec: 5,
  tolerance: 100,
  lazy: true,
  intervals: {
    subscription: 43200,
    providerHealth: 1800,
    auto: 600,
    star: 600,
    fallback: 1200,
    region: 1800,
  },
};

export const DNS = {
  bootstrapIps: ['223.5.5.5', '119.29.29.29'],
  chinaDoH: [
    'https://dns.alidns.com/dns-query',
    'https://doh.pub/dns-query',
  ],
  globalDoH: [
    'https://1.1.1.1/dns-query',
    'https://8.8.8.8/dns-query',
  ],
  pinnedHosts: {
    'dns.alidns.com': ['223.5.5.5', '223.6.6.6'],
  },
  upstreamRules: {
    directDomains: ['dns.alidns.com', 'doh.pub'],
    directCidrs: ['223.5.5.5/32', '223.6.6.6/32', '119.29.29.29/32'],
    proxyCidrs: ['1.1.1.1/32', '8.8.8.8/32'],
  },
  captiveDomains: [
    'captive.apple.com',
    'connectivitycheck.gstatic.com',
    'www.msftconnecttest.com',
    'www.msftncsi.com',
  ],
  localSuffixes: ['local', 'lan', 'arpa'],
  localExact: ['localhost'],
  appleIntelligenceExactDomains: [
    'apple-relay.apple.com',
    'apple-relay.mask.apple-dns.net',
    'gspe1-ssl.ls.apple.com',
    'guzzoni.apple.com',
    'smoot.apple.com',
    'apple-relay.cloudflare.com',
    'apple-relay.fastly-edge.com',
    'cp4.cloudflare.com',
  ],
  appleDevDomains: [
    'testflight.apple.com',
    'developer.apple.com',
    'devimages-cdn.apple.com',
    'devstreaming-cdn.apple.com',
  ],
  flclashFakeIpFilter: [
    '*.lan',
    '*.local',
    '*.arpa',
    '*.localdomain',
    '*.localhost',
    'localhost',
    'captive.apple.com',
    'connectivitycheck.gstatic.com',
    '+.msftconnecttest.com',
    '+.msftncsi.com',
    '+.push.apple.com',
    'time.*.com',
    'time.*.apple.com',
    'ntp.*.com',
    '+.pool.ntp.org',
    '+.stun.*.*',
    '+.stun.*.*.*',
  ],
  egernRealIpDomains: [
    '*.local',
    '*.lan',
    '*.home.arpa',
    'captive.apple.com',
    '*.push.apple.com',
    'time.*.apple.com',
    '*.pool.ntp.org',
    '*.stun.*.*',
    '*.stun.*.*.*',
  ],
};

export const EXTRA_DOMAINS = {
  // 仅保留 Sukka ai + MetaCubeX category-ai-!cn 均未收录的极少数 AI 补漏域名
  ai: [
    'ai.dev',
    'lmarena.ai',
    'augmentcode.com',
    'v0.dev',
    'v0.app',
  ],
  // 仅保留 Sukka 国内列表 + MetaCubeX geolocation-cn 均未收录的极少数非 .cn 国内站点
  cnDirect: [
    'jianying.com',
    '123684.com',
    'poizon.com',
    'qunar.com',
  ],
  appleTestFlight: ['testflight.apple.com'],
  appleDeveloper: [
    'developer.apple.com',
    'devimages-cdn.apple.com',
    'devstreaming-cdn.apple.com',
  ],
  egernAppleCdn: ['mzstatic.com'],
};

export const FLCLASH_BASE = {
  templateGlobals: {
    'mixed-port': 7890,
    'allow-lan': false,
    'bind-address': '*',
    mode: 'rule',
    'log-level': 'warning',
  },
  coreGlobals: {
    ipv6: false,
    'unified-delay': true,
    'tcp-concurrent': true,
    'find-process-mode': 'strict',
    'keep-alive-idle': 120,
    'keep-alive-interval': 15,
    'geodata-mode': false,
  },
  profile: {
    'store-selected': true,
    'store-fake-ip': true,
  },
  sniffer: {
    enable: true,
    'force-dns-mapping': true,
    'parse-pure-ip': true,
    'override-destination': true,
    sniff: {
      HTTP: {
        ports: [80, '8080-8880'],
        'override-destination': true,
      },
      TLS: {
        ports: [443, 8443],
      },
      QUIC: {
        ports: [443, 8443],
      },
    },
    'skip-domain': ['Mijia Cloud', '+.push.apple.com'],
  },
  tun: {
    enable: false,
    stack: 'mixed',
    'dns-hijack': ['any:53', 'tcp://any:53'],
    'auto-route': true,
    'auto-detect-interface': true,
  },
  dnsBase: {
    enable: true,
    'cache-algorithm': 'arc',
    ipv6: false,
    listen: '0.0.0.0:1053',
    'enhanced-mode': 'fake-ip',
    'fake-ip-range': '198.18.0.1/16',
    'fake-ip-filter-mode': 'blacklist',
    'use-hosts': true,
    'use-system-hosts': true,
    'respect-rules': true,
  },
  quicBlockRule: 'AND,((NETWORK,UDP),(DST-PORT,443),(NOT,((RULE-SET,cn_domain)))),REJECT-DROP',
};

export const EGERN_BASE = {
  ipv6: false,
  vif_only: false,
  close_connections_on_policy_change: true,
  default_subscription_group: '所有节点',
  hijack_dns: ['*'],
  bypass_tunnel_proxy: [
    '*.local',
    'localhost',
    '127.0.0.0/8',
    '10.0.0.0/8',
    '172.16.0.0/12',
    '192.168.0.0/16',
    '100.64.0.0/10',
    '224.0.0.0/4',
    'fe80::/10',
  ],
  geoip_db_url: 'https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-only-cn-private.mmdb',
};
