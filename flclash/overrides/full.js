/**
 * =============================================================================
 * FlClash (Concord) 独立覆写脚本 - 完整版 (Full)
 * 版本定位：18 个可见组，AI 服务、国际媒体、电报消息、游戏平台、金融服务、开发服务可单独选择出口
 * 自动生成自 shared/（通过 node scripts/build.mjs 构建），可直接单文件复用
 *
 * FlClash 0.9.6+ 使用 Smart。标准 Mihomo 客户端请将 useSmart 改为 false。
 * 特性：
 * - 不依赖 Sub-Store，兼容普通平铺订阅与 proxy-providers 订阅（include-all: true）
 * - 自动移除已废弃顶层 global-client-fingerprint，并为缺失指纹的 TLS 节点补默认指纹
 * - 纯平铺订阅中检测到精选标识（默认 ✨）时，AI 服务优先使用手动选择的精选节点
 * - 纯平铺订阅中裁剪空地区与特性分组，远程订阅保留候选分组
 * =============================================================================
 */

const USER_OPTIONS = {
  // Concord 支持 Smart。标准 Mihomo 设为 false 使用 url-test。
  useSmart: true,
  // 精选节点匹配正则（纯 Go RE2，如 '✨'；设为 '' 可禁用精选分组）
  starPattern: '✨',
  // 精选分组开关：'auto' 检测平铺节点，含 provider 时保留 | 'always' 强制生成 | 'never' 禁用
  starGroupMode: 'auto',
  // 自动裁剪无匹配节点的空地区/特性分组（仅对纯平铺订阅生效；含 proxy-providers 时自动保留）
  pruneEmptyGroups: true,
  // 是否启用广告拦截规则集（设为 false 可跳过 adblock 规则集下载与拦截）
  enableAdblock: true,
  // 是否阻断未识别为国内域名的 UDP/443（QUIC）；默认关闭
  blockOverseasQuic: false,
  // 为缺失指纹的 TLS 节点补默认 uTLS 指纹（不覆盖已有指纹；设为 '' 关闭）
  defaultFingerprint: 'chrome',
  // 过滤机场信息/流量/到期提示节点
  excludeInfoNodes: true,
  // 是否启用 IPv6（默认关闭以防泄漏；开启时同步启用顶层 ipv6 与 dns.ipv6）
  ipv6: false,
  // 自定义高优先级规则（位于广告拦截之前），例如：'DOMAIN-SUFFIX,example.com,节点选择'
  customRules: [],
};

// 由 shared/ 编译生成的内置数据（请勿手动修改，改规则请编辑 shared/ 后重新构建）
const CONFIG_DATA = {
  "patterns": {
    "infoCore": "剩余|流量|到期|过期|重置|官网|失联|防失联|群组|频道|通知|套餐|续费|Expire|Traffic|Reset|Remain",
    "highMultiplierCore": "高倍|高倍率|(?:^|[^0-9.])(?:1\\.0*[1-9]\\d*|[2-9](?:\\.\\d+)?|[1-9]\\d+(?:\\.\\d+)?)\\s*[x×倍](?:[^A-Za-z0-9]|$)|(?:^|[^A-Za-z0-9])[x×]\\s*(?:1\\.0*[1-9]\\d*|[2-9](?:\\.\\d+)?|[1-9]\\d+(?:\\.\\d+)?)(?:[^0-9.]|$)",
    "regions": {
      "hk": "(?i)香港|深港|沪港|广港|粤港|🇭🇰|(^|[^A-Za-z])(HK|HKG|Hong\\s?Kong)([^A-Za-z]|$)",
      "jp": "(?i)日本|东京|東京|大阪|沪日|京日|广日|深日|🇯🇵|(^|[^A-Za-z])(JP|JPN|Japan|Tokyo|Osaka)([^A-Za-z]|$)",
      "sg": "(?i)新加坡|狮城|獅城|广新|深新|🇸🇬|(^|[^A-Za-z])(SG|SGP|Singapore)([^A-Za-z]|$)",
      "us": "(?i)美国|美國|洛杉矶|洛杉磯|圣何塞|聖何塞|西雅图|西雅圖|硅谷|矽谷|达拉斯|達拉斯|纽约|紐約|沪美|广美|深美|🇺🇸|(^|[^A-Za-z])(US|USA|United\\s?States|America|Los\\s?Angeles|San\\s?Jose|Seattle|Silicon|Dallas|New\\s?York)([^A-Za-z]|$)",
      "eu": "(?i)英国|英國|伦敦|倫敦|德国|德國|法兰克福|法蘭克福|法国|法國|巴黎|荷兰|荷蘭|阿姆斯特丹|瑞士|爱尔兰|愛爾蘭|欧洲|歐洲|🇬🇧|🇩🇪|🇫🇷|🇳🇱|🇨🇭|🇮🇪|(^|[^A-Za-z])(UK|DE|FR|NL|CH|IE|EU|United\\s?Kingdom|Britain|London|Germany|Frankfurt|France|Paris|Netherlands|Amsterdam|Switzerland|Ireland)([^A-Za-z]|$)"
    },
    "otherExcludeCore": "香港|深港|沪港|广港|粤港|🇭🇰|(^|[^A-Za-z])(HK|HKG|Hong\\s?Kong)([^A-Za-z]|$)|日本|东京|東京|大阪|沪日|京日|广日|深日|🇯🇵|(^|[^A-Za-z])(JP|JPN|Japan|Tokyo|Osaka)([^A-Za-z]|$)|新加坡|狮城|獅城|广新|深新|🇸🇬|(^|[^A-Za-z])(SG|SGP|Singapore)([^A-Za-z]|$)|美国|美國|洛杉矶|洛杉磯|圣何塞|聖何塞|西雅图|西雅圖|硅谷|矽谷|达拉斯|達拉斯|纽约|紐約|沪美|广美|深美|🇺🇸|(^|[^A-Za-z])(US|USA|United\\s?States|America|Los\\s?Angeles|San\\s?Jose|Seattle|Silicon|Dallas|New\\s?York)([^A-Za-z]|$)|英国|英國|伦敦|倫敦|德国|德國|法兰克福|法蘭克福|法国|法國|巴黎|荷兰|荷蘭|阿姆斯特丹|瑞士|爱尔兰|愛爾蘭|欧洲|歐洲|🇬🇧|🇩🇪|🇫🇷|🇳🇱|🇨🇭|🇮🇪|(^|[^A-Za-z])(UK|DE|FR|NL|CH|IE|EU|United\\s?Kingdom|Britain|London|Germany|Frankfurt|France|Paris|Netherlands|Amsterdam|Switzerland|Ireland)([^A-Za-z]|$)",
    "residential": "(?i)家宽|家寬|住宅|原生|商宽|商寬|独享|獨享|(^|[^A-Za-z])(ISP|Residential|Native|Hinet)([^A-Za-z]|$)",
    "highMultiplier": "(?i)高倍|高倍率|(?:^|[^0-9.])(?:1\\.0*[1-9]\\d*|[2-9](?:\\.\\d+)?|[1-9]\\d+(?:\\.\\d+)?)\\s*[x×倍](?:[^A-Za-z0-9]|$)|(?:^|[^A-Za-z0-9])[x×]\\s*(?:1\\.0*[1-9]\\d*|[2-9](?:\\.\\d+)?|[1-9]\\d+(?:\\.\\d+)?)(?:[^0-9.]|$)"
  },
  "healthCheck": {
    "url": "https://www.gstatic.com/generate_204",
    "expectedStatus": 204,
    "timeout": 5000,
    "lazy": true
  },
  "coreGlobals": {
    "ipv6": false,
    "unified-delay": true,
    "tcp-concurrent": true,
    "find-process-mode": "strict",
    "keep-alive-idle": 120,
    "keep-alive-interval": 15,
    "geodata-mode": false
  },
  "profile": {
    "store-selected": true,
    "store-fake-ip": true
  },
  "sniffer": {
    "enable": true,
    "force-dns-mapping": true,
    "parse-pure-ip": true,
    "override-destination": true,
    "sniff": {
      "HTTP": {
        "ports": [
          80,
          "8080-8880"
        ],
        "override-destination": true
      },
      "TLS": {
        "ports": [
          443,
          8443
        ]
      },
      "QUIC": {
        "ports": [
          443,
          8443
        ]
      }
    },
    "skip-domain": [
      "Mijia Cloud",
      "+.push.apple.com"
    ]
  },
  "hosts": {
    "dns.alidns.com": [
      "223.5.5.5",
      "223.6.6.6"
    ]
  },
  "dns": {
    "enable": true,
    "cache-algorithm": "arc",
    "ipv6": false,
    "listen": "127.0.0.1:1053",
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "fake-ip-filter-mode": "blacklist",
    "use-hosts": true,
    "use-system-hosts": true,
    "respect-rules": true,
    "fake-ip-filter": [
      "*.lan",
      "*.local",
      "*.arpa",
      "*.localdomain",
      "*.localhost",
      "localhost",
      "captive.apple.com",
      "connectivitycheck.gstatic.com",
      "+.msftconnecttest.com",
      "+.msftncsi.com",
      "+.push.apple.com",
      "time.*.com",
      "time.*.apple.com",
      "ntp.*.com",
      "+.pool.ntp.org",
      "+.stun.*.*",
      "+.stun.*.*.*"
    ],
    "default-nameserver": [
      "223.5.5.5",
      "119.29.29.29"
    ],
    "proxy-server-nameserver": [
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query"
    ],
    "direct-nameserver": [
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query"
    ],
    "nameserver": [
      "https://1.1.1.1/dns-query",
      "https://8.8.8.8/dns-query"
    ],
    "nameserver-policy": {
      "captive.apple.com,connectivitycheck.gstatic.com,www.msftconnecttest.com,www.msftncsi.com": [
        "system"
      ],
      "*.local,*.lan,*.arpa,localhost": [
        "system"
      ],
      "rule-set:private_domain": [
        "system"
      ],
      "rule-set:ai,ai_meta,apple_intelligence,streaming,youtube,dev": [
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query"
      ],
      "rule-set:apple_cdn,apple_cn,apple_services,microsoft_cdn,game_download,game_cdn,games_cn,domestic_cdn,cn_domain": [
        "https://dns.alidns.com/dns-query",
        "https://doh.pub/dns-query"
      ]
    }
  },
  "quicBlockRule": "AND,((NETWORK,UDP),(DST-PORT,443),(NOT,((RULE-SET,cn_domain)))),REJECT-DROP",
  "groupDefs": [
    {
      "id": "proxy",
      "name": "节点选择",
      "kind": "scenario",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/Global.png",
      "proxies": [
        "自动选择",
        "香港节点",
        "日本节点",
        "新加坡节点",
        "美国节点",
        "欧洲节点",
        "其他节点",
        "家宽节点",
        "精选节点",
        "高倍率节点",
        "所有节点",
        "DIRECT"
      ]
    },
    {
      "id": "auto",
      "name": "自动选择",
      "kind": "pool",
      "type": "smart",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/Auto.png",
      "poolRole": "auto",
      "interval": 900,
      "tolerance": 100
    },
    {
      "id": "star",
      "name": "精选节点",
      "kind": "pool",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/Static.png",
      "poolRole": "star",
      "optionalStar": true
    },
    {
      "id": "ai",
      "name": "AI 服务",
      "kind": "scenario",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/OpenAI.png",
      "proxies": [
        "节点选择",
        "精选节点",
        "美国节点",
        "日本节点",
        "新加坡节点",
        "欧洲节点",
        "家宽节点",
        "所有节点"
      ]
    },
    {
      "id": "streaming",
      "name": "国际媒体",
      "kind": "scenario",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/Streaming.png",
      "proxies": [
        "节点选择",
        "新加坡节点",
        "日本节点",
        "香港节点",
        "美国节点",
        "自动选择",
        "家宽节点",
        "所有节点"
      ]
    },
    {
      "id": "telegram",
      "name": "电报消息",
      "kind": "scenario",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/Telegram.png",
      "proxies": [
        "节点选择",
        "新加坡节点",
        "香港节点",
        "日本节点",
        "美国节点",
        "欧洲节点",
        "精选节点",
        "所有节点"
      ]
    },
    {
      "id": "games",
      "name": "游戏平台",
      "kind": "scenario",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/Steam.png",
      "proxies": [
        "节点选择",
        "香港节点",
        "日本节点",
        "新加坡节点",
        "美国节点",
        "欧洲节点",
        "DIRECT",
        "所有节点"
      ]
    },
    {
      "id": "finance",
      "name": "金融服务",
      "kind": "scenario",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/Paypal.png",
      "proxies": [
        "所有节点",
        "精选节点",
        "家宽节点",
        "新加坡节点",
        "美国节点",
        "香港节点",
        "日本节点",
        "欧洲节点"
      ]
    },
    {
      "id": "dev",
      "name": "开发服务",
      "kind": "scenario",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/github.png",
      "proxies": [
        "节点选择",
        "自动选择",
        "香港节点",
        "日本节点",
        "新加坡节点",
        "美国节点",
        "精选节点",
        "所有节点",
        "DIRECT"
      ]
    },
    {
      "id": "hk",
      "name": "香港节点",
      "kind": "pool",
      "type": "url-test",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/HK.png",
      "poolRole": "region",
      "regionKey": "hk",
      "interval": 1800,
      "tolerance": 100
    },
    {
      "id": "jp",
      "name": "日本节点",
      "kind": "pool",
      "type": "url-test",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/JP.png",
      "poolRole": "region",
      "regionKey": "jp",
      "interval": 1800,
      "tolerance": 100
    },
    {
      "id": "sg",
      "name": "新加坡节点",
      "kind": "pool",
      "type": "url-test",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/SG.png",
      "poolRole": "region",
      "regionKey": "sg",
      "interval": 1800,
      "tolerance": 100
    },
    {
      "id": "us",
      "name": "美国节点",
      "kind": "pool",
      "type": "url-test",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/US.png",
      "poolRole": "region",
      "regionKey": "us",
      "interval": 1800,
      "tolerance": 100
    },
    {
      "id": "eu",
      "name": "欧洲节点",
      "kind": "pool",
      "type": "url-test",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/UK.png",
      "poolRole": "region",
      "regionKey": "eu",
      "interval": 1800,
      "tolerance": 100
    },
    {
      "id": "other",
      "name": "其他节点",
      "kind": "pool",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/UN.png",
      "poolRole": "other"
    },
    {
      "id": "residential",
      "name": "家宽节点",
      "kind": "pool",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/WIFI.png",
      "poolRole": "residential"
    },
    {
      "id": "highMultiplier",
      "name": "高倍率节点",
      "kind": "pool",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/hot.png",
      "poolRole": "highMultiplier"
    },
    {
      "id": "all",
      "name": "所有节点",
      "kind": "pool",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/airport.png",
      "poolRole": "all"
    },
    {
      "id": "direct",
      "name": "全球直连",
      "kind": "system",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/China.png",
      "hidden": true,
      "proxies": [
        "DIRECT",
        "节点选择"
      ]
    },
    {
      "id": "adblock",
      "name": "广告拦截",
      "kind": "system",
      "type": "select",
      "icon": "https://cdn.jsdelivr.net/gh/Orz-3/mini@master/Color/Adblock.png",
      "hidden": true,
      "proxies": [
        "REJECT-DROP",
        "REJECT",
        "DIRECT"
      ]
    }
  ],
  "ruleProviders": {
    "private_domain": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.mrs",
      "path": "./rulesets/private_domain.mrs"
    },
    "private_ip": {
      "type": "http",
      "behavior": "ipcidr",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/private.mrs",
      "path": "./rulesets/private_ip.mrs"
    },
    "adblock": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.mrs",
      "path": "./rulesets/adblock.mrs"
    },
    "ai": {
      "type": "http",
      "behavior": "classical",
      "format": "text",
      "interval": 43200,
      "proxy": "节点选择",
      "url": "https://ruleset.skk.moe/Clash/non_ip/ai.txt",
      "path": "./rulesets/ai.txt"
    },
    "ai_meta": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ai-!cn.mrs",
      "path": "./rulesets/ai_meta.mrs"
    },
    "apple_intelligence": {
      "type": "http",
      "behavior": "classical",
      "format": "text",
      "interval": 43200,
      "proxy": "节点选择",
      "url": "https://ruleset.skk.moe/Clash/non_ip/apple_intelligence.txt",
      "path": "./rulesets/apple_intelligence.txt"
    },
    "telegram_domain": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/telegram.mrs",
      "path": "./rulesets/telegram_domain.mrs"
    },
    "telegram_ip": {
      "type": "http",
      "behavior": "ipcidr",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/telegram.mrs",
      "path": "./rulesets/telegram_ip.mrs"
    },
    "streaming": {
      "type": "http",
      "behavior": "classical",
      "format": "text",
      "interval": 43200,
      "proxy": "节点选择",
      "url": "https://ruleset.skk.moe/Clash/non_ip/stream.txt",
      "path": "./rulesets/streaming.txt"
    },
    "youtube": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/youtube.mrs",
      "path": "./rulesets/youtube.mrs"
    },
    "game_download": {
      "type": "http",
      "behavior": "domain",
      "format": "text",
      "interval": 43200,
      "proxy": "节点选择",
      "url": "https://ruleset.skk.moe/Clash/domainset/game-download.txt",
      "path": "./rulesets/game_download.txt"
    },
    "game_cdn": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-game-platforms-download.mrs",
      "path": "./rulesets/game_cdn.mrs"
    },
    "games_cn": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-games@cn.mrs",
      "path": "./rulesets/games_cn.mrs"
    },
    "games": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-games-!cn.mrs",
      "path": "./rulesets/games.mrs"
    },
    "paypal": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/paypal.mrs",
      "path": "./rulesets/paypal.mrs"
    },
    "finance": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-finance.mrs",
      "path": "./rulesets/finance.mrs"
    },
    "crypto": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-cryptocurrency.mrs",
      "path": "./rulesets/crypto.mrs"
    },
    "dev": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-dev.mrs",
      "path": "./rulesets/dev.mrs"
    },
    "microsoft": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/microsoft.mrs",
      "path": "./rulesets/microsoft.mrs"
    },
    "apple_cdn": {
      "type": "http",
      "behavior": "domain",
      "format": "text",
      "interval": 43200,
      "proxy": "节点选择",
      "url": "https://ruleset.skk.moe/Clash/domainset/apple_cdn.txt",
      "path": "./rulesets/apple_cdn.txt"
    },
    "apple_cn": {
      "type": "http",
      "behavior": "classical",
      "format": "text",
      "interval": 43200,
      "proxy": "节点选择",
      "url": "https://ruleset.skk.moe/Clash/non_ip/apple_cn.txt",
      "path": "./rulesets/apple_cn.txt"
    },
    "apple_services": {
      "type": "http",
      "behavior": "classical",
      "format": "text",
      "interval": 43200,
      "proxy": "节点选择",
      "url": "https://ruleset.skk.moe/Clash/non_ip/apple_services.txt",
      "path": "./rulesets/apple_services.txt"
    },
    "domestic_cdn": {
      "type": "http",
      "behavior": "classical",
      "format": "text",
      "interval": 43200,
      "proxy": "节点选择",
      "url": "https://ruleset.skk.moe/Clash/non_ip/domestic_cdn.txt",
      "path": "./rulesets/domestic_cdn.txt"
    },
    "cn_domain": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs",
      "path": "./rulesets/cn_domain.mrs"
    },
    "proxy_domain": {
      "type": "http",
      "behavior": "domain",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/geolocation-!cn.mrs",
      "path": "./rulesets/proxy_domain.mrs"
    },
    "cn_ip": {
      "type": "http",
      "behavior": "ipcidr",
      "format": "mrs",
      "interval": 86400,
      "proxy": "节点选择",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs",
      "path": "./rulesets/cn_ip.mrs"
    },
    "microsoft_cdn": {
      "type": "http",
      "behavior": "classical",
      "format": "text",
      "interval": 43200,
      "proxy": "节点选择",
      "url": "https://ruleset.skk.moe/Clash/non_ip/microsoft_cdn.txt",
      "path": "./rulesets/microsoft_cdn.txt"
    }
  },
  "preCustomRules": [
    "DOMAIN,dns.alidns.com,DIRECT",
    "DOMAIN,doh.pub,DIRECT",
    "IP-CIDR,223.5.5.5/32,DIRECT,no-resolve",
    "IP-CIDR,223.6.6.6/32,DIRECT,no-resolve",
    "IP-CIDR,119.29.29.29/32,DIRECT,no-resolve",
    "IP-CIDR,1.12.12.12/32,DIRECT,no-resolve",
    "IP-CIDR,120.53.53.53/32,DIRECT,no-resolve",
    "IP-CIDR,1.1.1.1/32,节点选择,no-resolve",
    "IP-CIDR,8.8.8.8/32,节点选择,no-resolve"
  ],
  "postCustomRules": [
    "DOMAIN,captive.apple.com,DIRECT",
    "DOMAIN,connectivitycheck.gstatic.com,DIRECT",
    "DOMAIN,www.msftconnecttest.com,DIRECT",
    "DOMAIN,www.msftncsi.com,DIRECT",
    "RULE-SET,private_domain,DIRECT",
    "RULE-SET,private_ip,DIRECT,no-resolve",
    "RULE-SET,adblock,广告拦截",
    "__QUIC_BLOCK__",
    "RULE-SET,ai,AI 服务",
    "RULE-SET,ai_meta,AI 服务",
    "RULE-SET,apple_intelligence,AI 服务",
    "RULE-SET,telegram_domain,电报消息",
    "RULE-SET,telegram_ip,电报消息,no-resolve",
    "RULE-SET,streaming,国际媒体",
    "RULE-SET,youtube,国际媒体",
    "RULE-SET,game_download,DIRECT",
    "RULE-SET,game_cdn,DIRECT",
    "RULE-SET,games_cn,DIRECT",
    "RULE-SET,games,游戏平台",
    "RULE-SET,paypal,金融服务",
    "RULE-SET,finance,金融服务",
    "RULE-SET,crypto,金融服务",
    "RULE-SET,dev,开发服务",
    "RULE-SET,microsoft,DIRECT",
    "RULE-SET,apple_cdn,DIRECT",
    "RULE-SET,apple_cn,DIRECT",
    "RULE-SET,apple_services,DIRECT",
    "RULE-SET,domestic_cdn,全球直连",
    "RULE-SET,cn_domain,全球直连",
    "DOMAIN-SUFFIX,cn,全球直连",
    "RULE-SET,proxy_domain,节点选择",
    "RULE-SET,cn_ip,全球直连",
    "MATCH,节点选择"
  ]
};

function deepClone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function stripInlineCi(pattern) {
  const s = String(pattern || '').trim();
  return s.indexOf('(?i)') === 0 ? s.slice(4) : s;
}

function compileJsRegex(pattern) {
  if (!pattern) return null;
  const raw = String(pattern).trim();
  if (!raw) return null;
  let source = raw;
  let flags = '';
  if (source.indexOf('(?i)') === 0) {
    source = source.slice(4);
    flags = 'i';
  }
  try {
    return new RegExp(source, flags);
  } catch (_err) {
    return null;
  }
}

function joinRe2Exclude(clauses) {
  const valid = [];
  for (let i = 0; i < clauses.length; i++) {
    const part = stripInlineCi(clauses[i]);
    if (part) valid.push(part);
  }
  if (valid.length === 0) return null;
  if (valid.length === 1 && valid[0] === String(USER_OPTIONS.starPattern || '').trim()) {
    return String(USER_OPTIONS.starPattern).trim();
  }
  return '(?i)' + valid.join('|');
}

function patchProxyFingerprints(config, defaultFp) {
  delete config['global-client-fingerprint'];
  const fp = String(defaultFp || '').trim();
  if (!fp || !Array.isArray(config.proxies)) return;

  for (let i = 0; i < config.proxies.length; i++) {
    const p = config.proxies[i];
    if (!p || typeof p !== 'object') continue;
    const supportsUtls =
      p.type === 'trojan' ||
      p.type === 'anytls' ||
      ((p.type === 'vless' || p.type === 'vmess') && Boolean(p.tls || p['reality-opts']));
    if (supportsUtls && !p['client-fingerprint']) {
      p['client-fingerprint'] = fp;
    }
  }
}

function detectHasStarNodes(config, starPattern, excludeInfo) {
  const mode = String(USER_OPTIONS.starGroupMode || 'auto').toLowerCase();
  const pattern = String(starPattern || '').trim();
  if (!pattern || mode === 'never') return false;
  if (mode === 'always') return true;

  if (!Array.isArray(config.proxies) || config.proxies.length === 0) {
    return false;
  }

  const starRe = compileJsRegex(pattern);
  if (!starRe) return false;

  const infoRe = excludeInfo
    ? compileJsRegex('(?i)' + CONFIG_DATA.patterns.infoCore)
    : null;

  for (let i = 0; i < config.proxies.length; i++) {
    const p = config.proxies[i];
    if (!p || typeof p.name !== 'string') continue;
    if (infoRe && infoRe.test(p.name)) continue;
    if (starRe.test(p.name)) return true;
  }
  return false;
}

function hasAnyMatchingProxy(proxies, filterPattern, excludePattern) {
  const filterRe = filterPattern ? compileJsRegex(filterPattern) : null;
  const excludeRe = excludePattern ? compileJsRegex(excludePattern) : null;
  for (let i = 0; i < proxies.length; i++) {
    const p = proxies[i];
    if (!p || typeof p.name !== 'string') continue;
    if (filterRe && !filterRe.test(p.name)) continue;
    if (excludeRe && excludeRe.test(p.name)) continue;
    return true;
  }
  return false;
}

// 仅重命名与策略组冲突的平铺节点，保留已有链式代理引用。
function disambiguateProxyNames(config) {
  if (!Array.isArray(config.proxies)) return;
  const used = Object.create(null);
  const reserved = Object.create(null);
  const renamed = Object.create(null);
  for (const def of CONFIG_DATA.groupDefs) reserved[def.name] = true;
  for (const p of config.proxies) if (p && p.name) used[p.name] = true;
  for (const p of config.proxies) {
    if (!p || !reserved[p.name]) continue;
    const old = p.name;
    let name = old + ' (订阅)';
    let n = 2;
    while (used[name] || reserved[name]) name = old + ' (订阅 ' + n++ + ')';
    used[name] = true;
    renamed[old] = name;
    p.name = name;
  }
  for (const p of config.proxies) {
    if (p && renamed[p['dialer-proxy']]) p['dialer-proxy'] = renamed[p['dialer-proxy']];
  }
}

function buildProxyGroups(config, hasStarNodes, starPattern, excludeInfo) {
  const hc = CONFIG_DATA.healthCheck;
  const pt = CONFIG_DATA.patterns;
  const infoClause = excludeInfo ? pt.infoCore : '';
  const hasProviders = Object.keys(config['proxy-providers'] || {}).length > 0;
  const flat = !hasProviders && Array.isArray(config.proxies) && config.proxies.length > 0;
  const canPrune = flat && USER_OPTIONS.pruneEmptyGroups;
  const mode = String(USER_OPTIONS.starGroupMode || 'auto').toLowerCase();
  const keepStar = hasStarNodes || (hasProviders && starPattern && mode !== 'never');
  const regular = joinRe2Exclude([infoClause, starPattern, pt.highMultiplierCore]);
  const removed = Object.create(null);
  const referenced = Object.create(null);
  const groups = [];
  // 用户显式引用的空池保留并拒绝空池流量，避免产生悬空规则或静默直连。
  if (Array.isArray(USER_OPTIONS.customRules)) {
    for (const rule of USER_OPTIONS.customRules) {
      const fields = String(rule).split(',').map((s) => s.trim());
      if (fields[fields.length - 1] === 'no-resolve') fields.pop();
      referenced[fields[fields.length - 1]] = true;
    }
  }

  for (const def of CONFIG_DATA.groupDefs) {
    const group = { name: def.name, type: def.type, icon: def.icon };
    if (def.hidden) group.hidden = true;
    if (def.kind !== 'pool') {
      group.proxies = def.proxies.slice();
      groups.push(group);
      continue;
    }
    if (def.optionalStar && !keepStar) {
      removed[def.name] = true;
      if (referenced[def.name]) groups.push({ ...group, hidden: true, proxies: ['REJECT'] });
      continue;
    }
    group['include-all'] = true;
    group['empty-fallback'] = 'REJECT';
    let exclude = joinRe2Exclude([infoClause]);
    switch (def.poolRole) {
      case 'auto':
        if (!USER_OPTIONS.useSmart) group.type = 'url-test';
        exclude = regular;
        break;
      case 'region':
        group.filter = pt.regions[def.regionKey];
        exclude = regular;
        break;
      case 'star':
        group.filter = starPattern;
        break;
      case 'other':
        exclude = joinRe2Exclude([infoClause, starPattern, pt.highMultiplierCore, pt.otherExcludeCore]);
        break;
      case 'residential':
        group.filter = pt.residential;
        break;
      case 'highMultiplier':
        group.filter = pt.highMultiplier;
        break;
    }
    if (exclude) group['exclude-filter'] = exclude;
    if (group.type === 'smart' || group.type === 'url-test') {
      group.url = hc.url;
      group['expected-status'] = hc.expectedStatus;
      group.interval = def.interval;
      group.tolerance = def.tolerance;
      group.timeout = hc.timeout;
      group.lazy = hc.lazy;
    }
    // 自动选择始终保留。若只剩高倍节点，由用户明确选择，不能自动切到所有节点。
    if (canPrune && def.poolRole !== 'all' && def.poolRole !== 'auto' &&
        !(def.optionalStar && mode === 'always') &&
        !hasAnyMatchingProxy(config.proxies, group.filter, exclude)) {
      removed[def.name] = true;
      if (!referenced[def.name]) continue;
      group.hidden = true;
    }
    groups.push(group);
  }

  for (const group of groups) {
    if (!group.proxies) continue;
    group.proxies = group.proxies.filter((name) => !removed[name]);
    if (!canPrune) continue;
    let preferred;
    if (group.name === 'AI 服务') preferred = hasStarNodes && mode !== 'always' ? '精选节点' : '美国节点';
    if (group.name === '国际媒体' || group.name === '电报消息') preferred = '新加坡节点';
    const i = group.proxies.indexOf(preferred);
    if (i > 0) group.proxies.unshift(group.proxies.splice(i, 1)[0]);
  }
  return groups;
}

function buildRuleProviders() {
  const providers = deepClone(CONFIG_DATA.ruleProviders);
  if (!USER_OPTIONS.enableAdblock) {
    delete providers.adblock;
  }
  return providers;
}

function buildRules() {
  const rules = CONFIG_DATA.preCustomRules.slice();

  if (Array.isArray(USER_OPTIONS.customRules)) {
    for (let i = 0; i < USER_OPTIONS.customRules.length; i++) {
      const r = String(USER_OPTIONS.customRules[i] || '').trim();
      if (r) rules.push(r);
    }
  }

  for (let i = 0; i < CONFIG_DATA.postCustomRules.length; i++) {
    const item = CONFIG_DATA.postCustomRules[i];
    if (item === '__QUIC_BLOCK__') {
      if (USER_OPTIONS.blockOverseasQuic) {
        rules.push(CONFIG_DATA.quicBlockRule);
      }
    } else if (item === 'RULE-SET,adblock,广告拦截') {
      if (USER_OPTIONS.enableAdblock) {
        rules.push(item);
      }
    } else {
      rules.push(item);
    }
  }

  return rules;
}

function main(config) {
  if (!config || typeof config !== 'object') {
    return config;
  }

  const starPattern = String(USER_OPTIONS.starPattern || '').trim();
  const excludeInfo = Boolean(USER_OPTIONS.excludeInfoNodes);
  const enableIpv6 = Boolean(USER_OPTIONS.ipv6);

  // 1. 删除已废弃的顶层指纹键，并为缺失指纹的 TLS 节点补默认指纹
  disambiguateProxyNames(config);
  patchProxyFingerprints(config, USER_OPTIONS.defaultFingerprint);

  // 2. 检查平铺订阅中的精选标识，远程 provider 交给内核筛选
  const hasStarNodes = detectHasStarNodes(config, starPattern, excludeInfo);

  // 3. 写入核心运行参数（不强行覆盖客户端管理的 mixed-port / allow-lan / tun）
  Object.assign(config, deepClone(CONFIG_DATA.coreGlobals));
  config.ipv6 = enableIpv6;
  config.profile = Object.assign({}, config.profile || {}, deepClone(CONFIG_DATA.profile));
  config.sniffer = deepClone(CONFIG_DATA.sniffer);
  config.hosts = Object.assign({}, config.hosts || {}, deepClone(CONFIG_DATA.hosts));
  config.dns = deepClone(CONFIG_DATA.dns);
  config.dns.ipv6 = enableIpv6;

  // 4. 写入策略组、规则提供者与分流规则
  config['proxy-groups'] = buildProxyGroups(config, hasStarNodes, starPattern, excludeInfo);
  config['rule-providers'] = buildRuleProviders();
  config.rules = buildRules();

  return config;
}
