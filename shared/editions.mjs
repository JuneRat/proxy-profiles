/**
 * 多版本清单（单一真源）：
 * - default: 日常主力版（7 个可见场景组：补齐谷歌/微软/苹果，精简核心地区池，手机/日常首选）
 * - full:    完整版（11 个可见场景组：含电报/游戏/金融/全量开发 + 完整地区与特性节点池 + 游戏下载直连）
 * - lite:    极简版（4 个可见场景组 + 核心地区池，规则层自动直连微软与 Apple 国内）
 *
 * 扩展新版本（如 blacklist）：只需在此新增一项清单并运行 `node scripts/build.mjs`。
 */

import { DNS, EXTRA_DOMAINS } from './common.mjs';

function buildDnsUpstreamRules() {
  return [
    ...DNS.upstreamRules.directDomains.map((domain) => ({
      type: 'domain',
      match: domain,
      policy: 'DIRECT',
    })),
    ...DNS.upstreamRules.directCidrs.map((cidr) => ({
      type: 'ip_cidr',
      match: cidr,
      policy: 'DIRECT',
      noResolve: true,
    })),
    ...DNS.upstreamRules.proxyCidrs.map((cidr) => ({
      type: 'ip_cidr',
      match: cidr,
      policy: '节点选择',
      noResolve: true,
    })),
  ];
}

export const EDITIONS = [
  {
    id: 'default',
    label: '日常主力版 (Default)',
    summary: '手机与日常首选：7 个可见场景组（含谷歌/微软/苹果）+ 核心地区节点池，兼顾分流控制与 iOS 内存',
    groupOrder: [
      // 主路由总开关
      'proxy',
      // 核心节点池（置顶方便直观查看当前落地线路与延迟）
      'auto',
      'star',
      'hk',
      'jp',
      'sg',
      'us',
      // 场景分流组（6 个细分 + 漏网之鱼）
      'ai',
      'streaming',
      'google',
      'microsoft',
      'apple',
      'final',
      // 全量节点源（置底）
      'all',
      // 隐藏系统组
      'direct',
      'adblock',
    ],
    groupPolicies: {
      proxy: [
        '自动选择',
        '香港节点',
        '日本节点',
        '新加坡节点',
        '美国节点',
        '精选节点',
        '所有节点',
        'DIRECT',
      ],
      ai: [
        '精选节点',
        '美国节点',
        '日本节点',
        '新加坡节点',
        '节点选择',
        '所有节点',
      ],
      streaming: [
        '新加坡节点',
        '日本节点',
        '香港节点',
        '美国节点',
        '节点选择',
        '自动选择',
      ],
      google: [
        '节点选择',
        '自动选择',
        '香港节点',
        '日本节点',
        '新加坡节点',
        '美国节点',
        '精选节点',
        '所有节点',
      ],
      microsoft: [
        'DIRECT',
        '节点选择',
        '自动选择',
        '香港节点',
        '日本节点',
        '新加坡节点',
        '美国节点',
      ],
      apple: ['DIRECT', '节点选择', '香港节点', '美国节点'],
      final: ['节点选择', '全球直连'],
      direct: ['DIRECT', '节点选择'],
      adblockFlclash: ['REJECT-DROP', 'REJECT', 'DIRECT'],
      adblockEgern: ['REJECT', 'DIRECT'],
    },
    flclash: {
      ruleProviders: [
        'private_domain',
        'private_ip',
        'adblock',
        'ai',
        'ai_meta',
        'apple_intelligence',
        'telegram_domain',
        'telegram_ip',
        'streaming',
        'google_domain',
        'google_ip',
        'microsoft',
        'apple_cdn',
        'apple_cn',
        'apple_services',
        'proxy_domain',
        'cn_domain',
        'cn_ip',
      ],
      chinaDnsRuleSets: ['apple_cdn', 'apple_cn', 'apple_services', 'cn_domain'],
      ruleSections: [
        {
          comment: 'DNS 上游路由保障（国内 DoH/UDP 直连，海外 DoH 走代理）',
          rules: buildDnsUpstreamRules(),
        },
        {
          comment: '自定义规则占位（按需取消注释）',
          customPlaceholder: true,
          rules: [],
        },
        {
          comment: '局域网与 Wi-Fi 认证页',
          rules: [
            ...DNS.captiveDomains.map((d) => ({ type: 'domain', match: d, policy: 'DIRECT' })),
            { type: 'rule_set', match: 'private_domain', policy: 'DIRECT' },
            { type: 'rule_set', match: 'private_ip', policy: 'DIRECT', noResolve: true },
          ],
        },
        {
          comment: '广告拦截与海外 QUIC (UDP 443) 静默阻断（放行国内 QUIC，避免提前触发 GEOIP DNS 解析）',
          rules: [
            { type: 'rule_set', match: 'adblock', policy: '广告拦截' },
            { type: 'quic_block' },
          ],
        },
        {
          comment: 'AI 服务（置于 Google / Microsoft / Apple / Proxy 之前）',
          rules: [
            { type: 'rule_set', match: 'ai', policy: 'AI 服务' },
            { type: 'rule_set', match: 'ai_meta', policy: 'AI 服务' },
            { type: 'rule_set', match: 'apple_intelligence', policy: 'AI 服务' },
            ...EXTRA_DOMAINS.ai.map((d) => ({ type: 'domain_suffix', match: d, policy: 'AI 服务' })),
          ],
        },
        {
          comment: 'Telegram（归入主节点组，保留 IP 段规则）',
          rules: [
            { type: 'rule_set', match: 'telegram_domain', policy: '节点选择' },
            { type: 'rule_set', match: 'telegram_ip', policy: '节点选择', noResolve: true },
          ],
        },
        {
          comment: '国际流媒体（置于 Google 之前，确保 YouTube 命中媒体组）',
          rules: [{ type: 'rule_set', match: 'streaming', policy: '国际媒体' }],
        },
        {
          comment: '谷歌 / 微软（微软默认直连，Copilot 已由上方 AI 服务优先分流）',
          rules: [
            { type: 'rule_set', match: 'google_domain', policy: '谷歌服务' },
            { type: 'rule_set', match: 'google_ip', policy: '谷歌服务', noResolve: true },
            { type: 'rule_set', match: 'microsoft', policy: '微软服务' },
          ],
        },
        {
          comment: '苹果服务（TestFlight/Developer 前置走代理，国内 CDN/大陆服务直连）',
          rules: [
            ...EXTRA_DOMAINS.appleTestFlight.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '节点选择',
            })),
            ...EXTRA_DOMAINS.appleDeveloper.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '节点选择',
            })),
            { type: 'rule_set', match: 'apple_cdn', policy: 'DIRECT' },
            { type: 'rule_set', match: 'apple_cn', policy: 'DIRECT' },
            { type: 'rule_set', match: 'apple_services', policy: '苹果服务' },
          ],
        },
        {
          comment: '海外通用代理',
          rules: [{ type: 'rule_set', match: 'proxy_domain', policy: '节点选择' }],
        },
        {
          comment: '国内直连（cn_ip 不设 no-resolve，经走代理的 nameserver 解析后兜底未收录国内站）',
          rules: [
            { type: 'rule_set', match: 'cn_domain', policy: '全球直连' },
            ...EXTRA_DOMAINS.cnDirect.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '全球直连',
            })),
            { type: 'domain_suffix', match: 'cn', policy: '全球直连' },
            { type: 'rule_set', match: 'cn_ip', policy: '全球直连' },
          ],
        },
        {
          comment: '兜底',
          rules: [{ type: 'match', policy: '漏网之鱼' }],
        },
      ],
    },
    egern: {
      chinaDnsRuleSets: [
        'apple_cdn',
        'apple_cn',
        'apple_services',
        'microsoft_cdn',
        'domestic',
        'domestic_cdn',
        'direct',
        'geolocation_cn',
      ],
      ruleSections: [
        {
          comment: 'DNS 上游路由保障（国内 DoH/UDP 直连，海外 DoH 走代理）',
          rules: buildDnsUpstreamRules(),
        },
        {
          comment: '自定义规则占位（按需取消注释）',
          customPlaceholder: true,
          rules: [],
        },
        {
          comment: '局域网与 Wi-Fi 认证页（内网 IP 段已由 bypass_tunnel_proxy 放行）',
          rules: [
            { type: 'domain', match: 'captive.apple.com', policy: 'DIRECT' },
            { type: 'rule_set', key: 'lan', policy: 'DIRECT' },
          ],
        },
        {
          comment: '广告拦截（MetaCubeX 精简根域 + Sukka 行为拦截，控内存且全量 no-resolve）',
          rules: [
            { type: 'rule_set', key: 'adblock_meta', policy: '广告拦截' },
            { type: 'rule_set', key: 'adblock_sukka', policy: '广告拦截' },
          ],
        },
        {
          comment: 'AI 服务（置于 Google / Microsoft / Apple 之前）',
          rules: [
            { type: 'rule_set', key: 'ai', policy: 'AI 服务' },
            { type: 'rule_set', key: 'ai_meta', policy: 'AI 服务' },
            { type: 'rule_set', key: 'apple_intelligence', policy: 'AI 服务' },
            ...EXTRA_DOMAINS.ai.map((d) => ({ type: 'domain_suffix', match: d, policy: 'AI 服务' })),
          ],
        },
        {
          comment: 'Telegram（归入主节点组，保留带 no-resolve 的 IP 段规则）',
          rules: [
            { type: 'rule_set', key: 'telegram', policy: '节点选择' },
            { type: 'rule_set', key: 'telegram_ip', policy: '节点选择' },
          ],
        },
        {
          comment: '国际流媒体（置于 Google 之前，确保 YouTube 命中媒体组）',
          rules: [{ type: 'rule_set', key: 'streaming', policy: '国际媒体' }],
        },
        {
          comment: '谷歌 / 微软（微软默认直连，Copilot 已由上方 AI 服务优先分流）',
          rules: [
            { type: 'rule_set', key: 'google', policy: '谷歌服务' },
            { type: 'rule_set', key: 'microsoft', policy: '微软服务' },
          ],
        },
        {
          comment: '苹果服务（TestFlight/Developer 前置走代理，国内 CDN/大陆服务直连）',
          rules: [
            ...EXTRA_DOMAINS.appleTestFlight.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '节点选择',
            })),
            ...EXTRA_DOMAINS.appleDeveloper.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '节点选择',
            })),
            { type: 'rule_set', key: 'apple_cdn', policy: 'DIRECT' },
            { type: 'rule_set', key: 'apple_cn', policy: 'DIRECT' },
            { type: 'rule_set', key: 'apple_services', policy: '苹果服务' },
            ...EXTRA_DOMAINS.egernAppleCdn.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '苹果服务',
            })),
          ],
        },
        {
          comment: '国内直连（Sukka 国内列表 + MetaCubeX geolocation-cn，省去海外大列表；GeoIP 保持 no_resolve 控 iOS 内存）',
          rules: [
            { type: 'rule_set', key: 'domestic', policy: '全球直连' },
            { type: 'rule_set', key: 'domestic_cdn', policy: '全球直连' },
            { type: 'rule_set', key: 'direct', policy: '全球直连' },
            { type: 'rule_set', key: 'geolocation_cn', policy: '全球直连' },
            ...EXTRA_DOMAINS.cnDirect.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '全球直连',
            })),
            { type: 'domain_suffix', match: 'cn', policy: '全球直连' },
            { type: 'geoip', match: 'CN', policy: '全球直连', noResolve: true },
          ],
        },
        {
          comment: '兜底',
          rules: [{ type: 'default', policy: '漏网之鱼' }],
        },
      ],
    },
  },

  {
    id: 'full',
    label: '完整版 (Full)',
    summary: '全功能精细分流：11 个可见场景组（含电报/游戏/金融/全量开发）+ 完整地区与特性节点池 + 游戏下载直连',
    groupOrder: [
      // 主路由总开关
      'proxy',
      // 完整节点池（置顶方便直观查看当前落地线路与延迟）
      'auto',
      'fallback',
      'star',
      'hk',
      'jp',
      'sg',
      'us',
      'eu',
      'other',
      'residential',
      'highMultiplier',
      // 场景分流组（10 个细分 + 漏网之鱼）
      'ai',
      'streaming',
      'dev',
      'google',
      'telegram',
      'games',
      'finance',
      'microsoft',
      'apple',
      'final',
      // 全量节点源（置底）
      'all',
      // 隐藏系统组
      'direct',
      'adblock',
    ],
    groupPolicies: {
      proxy: [
        '自动选择',
        '故障转移',
        '香港节点',
        '日本节点',
        '新加坡节点',
        '美国节点',
        '欧洲节点',
        '其他节点',
        '精选节点',
        '家宽节点',
        '高倍率节点',
        '所有节点',
        'DIRECT',
      ],
      ai: [
        '精选节点',
        '美国节点',
        '日本节点',
        '新加坡节点',
        '欧洲节点',
        '家宽节点',
        '高倍率节点',
        '节点选择',
        '所有节点',
      ],
      telegram: [
        '新加坡节点',
        '香港节点',
        '日本节点',
        '美国节点',
        '欧洲节点',
        '节点选择',
        '故障转移',
        '所有节点',
      ],
      streaming: [
        '新加坡节点',
        '日本节点',
        '香港节点',
        '美国节点',
        '家宽节点',
        '高倍率节点',
        '节点选择',
        '自动选择',
      ],
      games: [
        '节点选择',
        '香港节点',
        '日本节点',
        '新加坡节点',
        '美国节点',
        '欧洲节点',
        'DIRECT',
        '所有节点',
      ],
      finance: [
        '新加坡节点',
        '美国节点',
        '香港节点',
        '日本节点',
        '欧洲节点',
        '家宽节点',
        '精选节点',
        '故障转移',
        '节点选择',
        '所有节点',
      ],
      dev: [
        '节点选择',
        '自动选择',
        '香港节点',
        '日本节点',
        '新加坡节点',
        '美国节点',
        '精选节点',
        '家宽节点',
        '高倍率节点',
        'DIRECT',
      ],
      google: [
        '节点选择',
        '自动选择',
        '香港节点',
        '日本节点',
        '新加坡节点',
        '美国节点',
        '欧洲节点',
        '精选节点',
        '家宽节点',
        '高倍率节点',
        '所有节点',
      ],
      microsoft: [
        'DIRECT',
        '节点选择',
        '自动选择',
        '香港节点',
        '日本节点',
        '新加坡节点',
        '美国节点',
      ],
      apple: ['DIRECT', '节点选择', '香港节点', '美国节点'],
      final: ['节点选择', '全球直连'],
      fallback: ['香港节点', '日本节点', '新加坡节点', '美国节点'],
      direct: ['DIRECT', '节点选择'],
      adblockFlclash: ['REJECT-DROP', 'REJECT', 'DIRECT'],
      adblockEgern: ['REJECT', 'DIRECT'],
    },
    flclash: {
      ruleProviders: [
        'private_domain',
        'private_ip',
        'adblock',
        'ai',
        'ai_meta',
        'apple_intelligence',
        'telegram_domain',
        'telegram_ip',
        'streaming',
        'game_download',
        'games_cn',
        'games',
        'paypal',
        'finance',
        'crypto',
        'dev',
        'google_domain',
        'google_ip',
        'microsoft',
        'apple_cdn',
        'apple_cn',
        'apple_services',
        'proxy_domain',
        'cn_domain',
        'cn_ip',
      ],
      chinaDnsRuleSets: ['apple_cdn', 'apple_cn', 'apple_services', 'game_download', 'games_cn', 'cn_domain'],
      ruleSections: [
        {
          comment: 'DNS 上游路由保障（国内 DoH/UDP 直连，海外 DoH 走代理）',
          rules: buildDnsUpstreamRules(),
        },
        {
          comment: '自定义规则占位（按需取消注释）',
          customPlaceholder: true,
          rules: [],
        },
        {
          comment: '局域网与 Wi-Fi 认证页',
          rules: [
            ...DNS.captiveDomains.map((d) => ({ type: 'domain', match: d, policy: 'DIRECT' })),
            { type: 'rule_set', match: 'private_domain', policy: 'DIRECT' },
            { type: 'rule_set', match: 'private_ip', policy: 'DIRECT', noResolve: true },
          ],
        },
        {
          comment: '广告拦截与海外 QUIC (UDP 443) 静默阻断（放行国内 QUIC，避免提前触发 GEOIP DNS 解析）',
          rules: [
            { type: 'rule_set', match: 'adblock', policy: '广告拦截' },
            { type: 'quic_block' },
          ],
        },
        {
          comment: 'AI 服务（置于 Google / Apple / Dev / Proxy 之前）',
          rules: [
            { type: 'rule_set', match: 'ai', policy: 'AI 服务' },
            { type: 'rule_set', match: 'ai_meta', policy: 'AI 服务' },
            { type: 'rule_set', match: 'apple_intelligence', policy: 'AI 服务' },
            ...EXTRA_DOMAINS.ai.map((d) => ({ type: 'domain_suffix', match: d, policy: 'AI 服务' })),
          ],
        },
        {
          comment: 'Telegram（独立分组固定节点，保留 IP 段规则）',
          rules: [
            { type: 'rule_set', match: 'telegram_domain', policy: '电报消息' },
            { type: 'rule_set', match: 'telegram_ip', policy: '电报消息', noResolve: true },
          ],
        },
        {
          comment: '国际流媒体（置于 Google 之前，确保 YouTube 命中媒体组）',
          rules: [{ type: 'rule_set', match: 'streaming', policy: '国际媒体' }],
        },
        {
          comment: '游戏下载 CDN 直连与海外游戏平台（Steam/Epic/EA/Ubisoft 下载直连防烧流量，商店/登录走游戏平台）',
          rules: [
            { type: 'rule_set', match: 'game_download', policy: 'DIRECT' },
            { type: 'rule_set', match: 'games_cn', policy: 'DIRECT' },
            { type: 'rule_set', match: 'games', policy: '游戏平台' },
          ],
        },
        {
          comment: '金融服务（PayPal / 海外银行券商 / 加密交易所，独立定区防跳 IP 触发风控）',
          rules: [
            { type: 'rule_set', match: 'paypal', policy: '金融服务' },
            { type: 'rule_set', match: 'finance', policy: '金融服务' },
            { type: 'rule_set', match: 'crypto', policy: '金融服务' },
          ],
        },
        {
          comment: '开发 / 谷歌 / 微软（category-dev 涵盖 GitHub/GitLab/Docker/npm/PyPI/Homebrew/JetBrains）',
          rules: [
            { type: 'rule_set', match: 'dev', policy: '开发服务' },
            { type: 'rule_set', match: 'google_domain', policy: '谷歌服务' },
            { type: 'rule_set', match: 'google_ip', policy: '谷歌服务', noResolve: true },
            { type: 'rule_set', match: 'microsoft', policy: '微软服务' },
          ],
        },
        {
          comment: '苹果服务（TestFlight/Developer 前置走代理，国内 CDN/大陆服务直连）',
          rules: [
            ...EXTRA_DOMAINS.appleTestFlight.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '节点选择',
            })),
            ...EXTRA_DOMAINS.appleDeveloper.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '开发服务',
            })),
            { type: 'rule_set', match: 'apple_cdn', policy: 'DIRECT' },
            { type: 'rule_set', match: 'apple_cn', policy: 'DIRECT' },
            { type: 'rule_set', match: 'apple_services', policy: '苹果服务' },
          ],
        },
        {
          comment: '海外通用代理',
          rules: [{ type: 'rule_set', match: 'proxy_domain', policy: '节点选择' }],
        },
        {
          comment: '国内直连（cn_ip 不设 no-resolve，经走代理的 nameserver 解析后兜底未收录国内站）',
          rules: [
            { type: 'rule_set', match: 'cn_domain', policy: '全球直连' },
            ...EXTRA_DOMAINS.cnDirect.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '全球直连',
            })),
            { type: 'domain_suffix', match: 'cn', policy: '全球直连' },
            { type: 'rule_set', match: 'cn_ip', policy: '全球直连' },
          ],
        },
        {
          comment: '兜底',
          rules: [{ type: 'match', policy: '漏网之鱼' }],
        },
      ],
    },
    egern: {
      chinaDnsRuleSets: [
        'apple_cdn',
        'apple_cn',
        'apple_services',
        'microsoft_cdn',
        'games_cn',
        'domestic',
        'domestic_cdn',
        'direct',
        'geolocation_cn',
      ],
      ruleSections: [
        {
          comment: 'DNS 上游路由保障（国内 DoH/UDP 直连，海外 DoH 走代理）',
          rules: buildDnsUpstreamRules(),
        },
        {
          comment: '自定义规则占位（按需取消注释）',
          customPlaceholder: true,
          rules: [],
        },
        {
          comment: '局域网与 Wi-Fi 认证页（内网 IP 段已由 bypass_tunnel_proxy 放行）',
          rules: [
            { type: 'domain', match: 'captive.apple.com', policy: 'DIRECT' },
            { type: 'rule_set', key: 'lan', policy: 'DIRECT' },
            { type: 'rule_set', key: 'private', policy: 'DIRECT' },
          ],
        },
        {
          comment: '广告拦截（MetaCubeX 精简根域 + Sukka 行为拦截，控内存且全量 no-resolve）',
          rules: [
            { type: 'rule_set', key: 'adblock_meta', policy: '广告拦截' },
            { type: 'rule_set', key: 'adblock_sukka', policy: '广告拦截' },
          ],
        },
        {
          comment: 'AI 服务（置于 Google / Apple / Dev / Proxy 之前）',
          rules: [
            { type: 'rule_set', key: 'ai', policy: 'AI 服务' },
            { type: 'rule_set', key: 'ai_meta', policy: 'AI 服务' },
            { type: 'rule_set', key: 'apple_intelligence', policy: 'AI 服务' },
            ...EXTRA_DOMAINS.ai.map((d) => ({ type: 'domain_suffix', match: d, policy: 'AI 服务' })),
          ],
        },
        {
          comment: 'Telegram（独立分组固定节点，保留带 no-resolve 的 IP 段规则）',
          rules: [
            { type: 'rule_set', key: 'telegram', policy: '电报消息' },
            { type: 'rule_set', key: 'telegram_ip', policy: '电报消息' },
          ],
        },
        {
          comment: '国际流媒体（置于 Google 之前，确保 YouTube 命中媒体组）',
          rules: [{ type: 'rule_set', key: 'streaming', policy: '国际媒体' }],
        },
        {
          comment: '游戏下载 CDN 直连与海外游戏平台（Steam/Epic/Xbox 下载直连防烧流量，商店/登录走游戏平台）',
          rules: [
            { type: 'rule_set', key: 'games_cn', policy: 'DIRECT' },
            { type: 'rule_set', key: 'games', policy: '游戏平台' },
          ],
        },
        {
          comment: '金融服务（PayPal / 海外银行券商 / 加密交易所，独立定区防跳 IP 触发风控）',
          rules: [
            { type: 'rule_set', key: 'paypal', policy: '金融服务' },
            { type: 'rule_set', key: 'finance', policy: '金融服务' },
            { type: 'rule_set', key: 'crypto', policy: '金融服务' },
          ],
        },
        {
          comment: '开发 / 谷歌 / 微软（category-dev 涵盖 GitHub/GitLab/Docker/npm/PyPI/Homebrew/JetBrains）',
          rules: [
            { type: 'rule_set', key: 'dev', policy: '开发服务' },
            { type: 'rule_set', key: 'google', policy: '谷歌服务' },
            { type: 'rule_set', key: 'microsoft', policy: '微软服务' },
          ],
        },
        {
          comment: '苹果服务（TestFlight/Developer 前置走代理，国内 CDN/大陆服务直连）',
          rules: [
            ...EXTRA_DOMAINS.appleTestFlight.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '节点选择',
            })),
            ...EXTRA_DOMAINS.appleDeveloper.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '开发服务',
            })),
            { type: 'rule_set', key: 'apple_cdn', policy: 'DIRECT' },
            { type: 'rule_set', key: 'apple_cn', policy: 'DIRECT' },
            { type: 'rule_set', key: 'apple_services', policy: '苹果服务' },
            ...EXTRA_DOMAINS.egernAppleCdn.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '苹果服务',
            })),
          ],
        },
        {
          comment: '海外通用代理（Sukka 轻量列表）',
          rules: [{ type: 'rule_set', key: 'proxy', policy: '节点选择' }],
        },
        {
          comment: '国内直连（Sukka 国内列表 + MetaCubeX geolocation-cn；GeoIP 启用 no_resolve 控 iOS 内存）',
          rules: [
            { type: 'rule_set', key: 'domestic', policy: '全球直连' },
            { type: 'rule_set', key: 'domestic_cdn', policy: '全球直连' },
            { type: 'rule_set', key: 'direct', policy: '全球直连' },
            { type: 'rule_set', key: 'geolocation_cn', policy: '全球直连' },
            ...EXTRA_DOMAINS.cnDirect.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '全球直连',
            })),
            { type: 'domain_suffix', match: 'cn', policy: '全球直连' },
            { type: 'geoip', match: 'CN', policy: '全球直连', noResolve: true },
          ],
        },
        {
          comment: '兜底',
          rules: [{ type: 'default', policy: '漏网之鱼' }],
        },
      ],
    },
  },

  {
    id: 'lite',
    label: '精简版 (Lite)',
    summary: '极简低内存：4 个可见场景组 + 核心地区组，规则层自动直连微软与 Apple 国内',
    groupOrder: [
      // 主路由总开关
      'proxy',
      // 核心节点池（置顶方便直观查看当前落地线路与延迟）
      'auto',
      'star',
      'hk',
      'jp',
      'sg',
      'us',
      // 场景分流组
      'ai',
      'streaming',
      'final',
      // 全量节点源（置底）
      'all',
      // 隐藏系统组
      'direct',
      'adblock',
    ],
    groupPolicies: {
      proxy: [
        '自动选择',
        '香港节点',
        '日本节点',
        '新加坡节点',
        '美国节点',
        '精选节点',
        '所有节点',
        'DIRECT',
      ],
      ai: [
        '精选节点',
        '美国节点',
        '日本节点',
        '新加坡节点',
        '节点选择',
        '所有节点',
      ],
      streaming: [
        '新加坡节点',
        '日本节点',
        '香港节点',
        '美国节点',
        '节点选择',
        '自动选择',
      ],
      final: ['节点选择', '全球直连'],
      direct: ['DIRECT', '节点选择'],
      adblockFlclash: ['REJECT-DROP', 'REJECT', 'DIRECT'],
      adblockEgern: ['REJECT', 'DIRECT'],
    },
    flclash: {
      ruleProviders: [
        'private_domain',
        'private_ip',
        'adblock',
        'ai',
        'ai_meta',
        'apple_intelligence',
        'telegram_domain',
        'telegram_ip',
        'streaming',
        'microsoft',
        'apple_cdn',
        'apple_cn',
        'proxy_domain',
        'cn_domain',
        'cn_ip',
      ],
      chinaDnsRuleSets: ['apple_cdn', 'apple_cn', 'cn_domain'],
      ruleSections: [
        {
          comment: 'DNS 上游路由保障（国内 DoH/UDP 直连，海外 DoH 走代理）',
          rules: buildDnsUpstreamRules(),
        },
        {
          comment: '自定义规则占位（按需取消注释）',
          customPlaceholder: true,
          rules: [],
        },
        {
          comment: '局域网与 Wi-Fi 认证页',
          rules: [
            ...DNS.captiveDomains.map((d) => ({ type: 'domain', match: d, policy: 'DIRECT' })),
            { type: 'rule_set', match: 'private_domain', policy: 'DIRECT' },
            { type: 'rule_set', match: 'private_ip', policy: 'DIRECT', noResolve: true },
          ],
        },
        {
          comment: '广告拦截与海外 QUIC (UDP 443) 静默阻断（放行国内 QUIC，避免提前触发 GEOIP DNS 解析）',
          rules: [
            { type: 'rule_set', match: 'adblock', policy: '广告拦截' },
            { type: 'quic_block' },
          ],
        },
        {
          comment: 'AI 服务（置于媒体 / Proxy 之前）',
          rules: [
            { type: 'rule_set', match: 'ai', policy: 'AI 服务' },
            { type: 'rule_set', match: 'ai_meta', policy: 'AI 服务' },
            { type: 'rule_set', match: 'apple_intelligence', policy: 'AI 服务' },
            ...EXTRA_DOMAINS.ai.map((d) => ({ type: 'domain_suffix', match: d, policy: 'AI 服务' })),
          ],
        },
        {
          comment: 'Telegram（归入主节点组，保留 IP 段规则）',
          rules: [
            { type: 'rule_set', match: 'telegram_domain', policy: '节点选择' },
            { type: 'rule_set', match: 'telegram_ip', policy: '节点选择', noResolve: true },
          ],
        },
        {
          comment: '国际流媒体',
          rules: [{ type: 'rule_set', match: 'streaming', policy: '国际媒体' }],
        },
        {
          comment: '微软服务直连（规则层防代理耗流量，Copilot 已由上方 AI 服务优先分流）',
          rules: [{ type: 'rule_set', match: 'microsoft', policy: 'DIRECT' }],
        },
        {
          comment: 'Apple（TestFlight/Developer 走代理，国内 CDN/大陆服务直连）',
          rules: [
            ...EXTRA_DOMAINS.appleTestFlight.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '节点选择',
            })),
            ...EXTRA_DOMAINS.appleDeveloper.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '节点选择',
            })),
            { type: 'rule_set', match: 'apple_cdn', policy: 'DIRECT' },
            { type: 'rule_set', match: 'apple_cn', policy: 'DIRECT' },
          ],
        },
        {
          comment: '海外通用代理（轻量 .mrs，避免海外域名落入下方 cn_ip 触发额外 DNS 解析）',
          rules: [{ type: 'rule_set', match: 'proxy_domain', policy: '节点选择' }],
        },
        {
          comment: '国内直连（cn_ip 不设 no-resolve，经走代理的 nameserver 解析后兜底未收录国内站）',
          rules: [
            { type: 'rule_set', match: 'cn_domain', policy: '全球直连' },
            ...EXTRA_DOMAINS.cnDirect.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '全球直连',
            })),
            { type: 'domain_suffix', match: 'cn', policy: '全球直连' },
            { type: 'rule_set', match: 'cn_ip', policy: '全球直连' },
          ],
        },
        {
          comment: '兜底',
          rules: [{ type: 'match', policy: '漏网之鱼' }],
        },
      ],
    },
    egern: {
      chinaDnsRuleSets: ['apple_cdn', 'apple_cn', 'microsoft_cdn', 'domestic', 'domestic_cdn', 'direct', 'geolocation_cn'],
      ruleSections: [
        {
          comment: 'DNS 上游路由保障（国内 DoH/UDP 直连，海外 DoH 走代理）',
          rules: buildDnsUpstreamRules(),
        },
        {
          comment: '自定义规则占位（按需取消注释）',
          customPlaceholder: true,
          rules: [],
        },
        {
          comment: '局域网与 Wi-Fi 认证页（内网 IP 段已由 bypass_tunnel_proxy 放行）',
          rules: [
            { type: 'domain', match: 'captive.apple.com', policy: 'DIRECT' },
            { type: 'rule_set', key: 'lan', policy: 'DIRECT' },
          ],
        },
        {
          comment: '广告拦截（MetaCubeX 精简根域 + Sukka 行为拦截，合计 ~40 KB）',
          rules: [
            { type: 'rule_set', key: 'adblock_meta', policy: '广告拦截' },
            { type: 'rule_set', key: 'adblock_sukka', policy: '广告拦截' },
          ],
        },
        {
          comment: 'AI 服务',
          rules: [
            { type: 'rule_set', key: 'ai', policy: 'AI 服务' },
            { type: 'rule_set', key: 'ai_meta', policy: 'AI 服务' },
            { type: 'rule_set', key: 'apple_intelligence', policy: 'AI 服务' },
            ...EXTRA_DOMAINS.ai.map((d) => ({ type: 'domain_suffix', match: d, policy: 'AI 服务' })),
          ],
        },
        {
          comment: 'Telegram（归入主节点组，保留带 no-resolve 的 IP 段规则）',
          rules: [
            { type: 'rule_set', key: 'telegram', policy: '节点选择' },
            { type: 'rule_set', key: 'telegram_ip', policy: '节点选择' },
          ],
        },
        {
          comment: '国际流媒体（Sukka 轻量流媒体规则集）',
          rules: [{ type: 'rule_set', key: 'streaming', policy: '国际媒体' }],
        },
        {
          comment: '微软服务直连（规则层防代理耗流量，Copilot 已由上方 AI 服务优先分流）',
          rules: [{ type: 'rule_set', key: 'microsoft', policy: 'DIRECT' }],
        },
        {
          comment: 'Apple（TestFlight/Developer 走代理，大陆服务与 CDN 直连）',
          rules: [
            ...EXTRA_DOMAINS.appleTestFlight.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '节点选择',
            })),
            ...EXTRA_DOMAINS.appleDeveloper.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '节点选择',
            })),
            { type: 'rule_set', key: 'apple_cdn', policy: 'DIRECT' },
            { type: 'rule_set', key: 'apple_cn', policy: 'DIRECT' },
            ...EXTRA_DOMAINS.egernAppleCdn.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: 'DIRECT',
            })),
          ],
        },
        {
          comment: '国内直连（Sukka 国内列表 + MetaCubeX geolocation-cn，省去海外大列表与巨型 cn.list；GeoIP 保持 no_resolve 控 iOS 内存）',
          rules: [
            { type: 'rule_set', key: 'domestic', policy: '全球直连' },
            { type: 'rule_set', key: 'domestic_cdn', policy: '全球直连' },
            { type: 'rule_set', key: 'direct', policy: '全球直连' },
            { type: 'rule_set', key: 'geolocation_cn', policy: '全球直连' },
            ...EXTRA_DOMAINS.cnDirect.map((d) => ({
              type: 'domain_suffix',
              match: d,
              policy: '全球直连',
            })),
            { type: 'domain_suffix', match: 'cn', policy: '全球直连' },
            { type: 'geoip', match: 'CN', policy: '全球直连', noResolve: true },
          ],
        },
        {
          comment: '兜底',
          rules: [{ type: 'default', policy: '漏网之鱼' }],
        },
      ],
    },
  },
];
