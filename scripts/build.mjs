#!/usr/bin/env node
/**
 * proxy-profiles 一键构建与校验脚本（零第三方依赖，仅使用 Node.js 内置模块）
 *
 * 用法：
 *   node scripts/build.mjs          # 从 shared/ 生成全部版本产物并执行全量校验
 *   node scripts/build.mjs --check  # 检查磁盘产物是否与 shared/ 一致，并执行全量校验
 */

import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

import {
  CUSTOM_RULE_REPO_PLACEHOLDER,
  DNS,
  EGERN_BASE,
  EXTRA_DOMAINS,
  FLCLASH_BASE,
  HEALTH_CHECK,
  SUB_STORE_PLACEHOLDER,
} from '../shared/common.mjs';
import {
  STAR_DEFAULT_PATTERN,
  buildEgernPatterns,
  buildFlclashPatterns,
} from '../shared/patterns.mjs';
import {
  EGERN_RULESETS,
  FLCLASH_RULE_ANCHORS,
  FLCLASH_RULE_PROVIDERS,
} from '../shared/rulesets.mjs';
import { GROUP_CATALOG } from '../shared/groups.mjs';
import { EDITIONS } from '../shared/editions.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CHECK_ONLY = process.argv.includes('--check');

const BUILTIN_POLICIES = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE']);

// ============================================================================
// 1. YAML 序列化工具（输出可读、规范、带注释的 YAML）
// ============================================================================

function quoteYamlString(str) {
  return `'${String(str).replace(/'/g, "''")}'`;
}

function formatYamlScalar(value, { forceQuote = false } = {}) {
  if (typeof value === 'boolean' || typeof value === 'number') {
    return String(value);
  }
  const str = String(value);
  if (forceQuote) return quoteYamlString(str);
  if (str.length === 0) return "''";

  // 含 YAML 特殊起始字符、空白、引号、注释分隔、冒号空格、正则字符或占位符时单引号包裹
  const needsQuote =
    /^(true|false|null|yes|no|on|off|~)$/i.test(str) ||
    /^[+-]?\d+(\.\d+)?$/.test(str) ||
    /^[\s*+&!%@`'"[\]{}?\-:#|>~=]/.test(str) ||
    /[\s]$/.test(str) ||
    /:\s/.test(str) ||
    /\s#/.test(str) ||
    /['"\\[\]{}*?$|]/.test(str) ||
    str === SUB_STORE_PLACEHOLDER ||
    str.startsWith('any:') ||
    str.startsWith('tcp://any:');

  return needsQuote ? quoteYamlString(str) : str;
}

function formatYamlKey(key) {
  const str = String(key);
  const needsQuote =
    /[,*+:#\s'"]/.test(str) || str.startsWith('rule-set:');
  return needsQuote ? quoteYamlString(str) : str;
}

function formatFlowArray(arr) {
  const items = arr.map((item) => {
    if (typeof item === 'number' || typeof item === 'boolean') return String(item);
    const s = String(item);
    return /^[A-Za-z0-9._-]+$/.test(s) ? s : quoteYamlString(s);
  });
  return `[${items.join(', ')}]`;
}

function formatFlclashRule(rule) {
  switch (rule.type) {
    case 'domain':
      return `DOMAIN,${rule.match},${rule.policy}`;
    case 'domain_suffix':
      return `DOMAIN-SUFFIX,${rule.match},${rule.policy}`;
    case 'ip_cidr':
      return `IP-CIDR,${rule.match},${rule.policy}${rule.noResolve ? ',no-resolve' : ''}`;
    case 'rule_set':
      return `RULE-SET,${rule.match},${rule.policy}${rule.noResolve ? ',no-resolve' : ''}`;
    case 'quic_block':
      return FLCLASH_BASE.quicBlockRule;
    case 'match':
      return `MATCH,${rule.policy}`;
    default:
      throw new Error(`未知的 FlClash 规则类型: ${rule.type}`);
  }
}

// ============================================================================
// 2. 产物生成器 A: FlClash 完整 YAML 模板（flclash/profiles/<edition>.yaml）
// ============================================================================

function renderFlclashProfileYaml(edition) {
  const flPatterns = buildFlclashPatterns(STAR_DEFAULT_PATTERN);
  const lines = [];

  const push = (...items) => lines.push(...items);
  const blank = () => lines.push('');

  push(
    '# ==============================================================================',
    `# FlClash (Mihomo) ${edition.label} 配置模板（自动生成自 shared/，请勿手动编辑）`,
    `# 版本定位：${edition.summary}`,
    '# 订阅链接通过 `scripts/substore-inject.js` 注入（建议 #target=ClashMeta）',
    '# ==============================================================================',
  );
  blank();

  // proxy-providers
  push(
    '# ------------------------------------------------------------------------------',
    '# Sub-Store 聚合订阅源（全配置唯一替换位）',
    '# ------------------------------------------------------------------------------',
    'proxy-providers:',
    '  AllNodes:',
    '    type: http',
    `    url: ${quoteYamlString(SUB_STORE_PLACEHOLDER)}`,
    '    path: ./proxy-providers/all-nodes.yaml',
    `    interval: ${HEALTH_CHECK.intervals.subscription}`,
    `    exclude-filter: ${quoteYamlString(flPatterns.infoExclude)}`,
    '    health-check:',
    '      enable: true',
    `      url: ${HEALTH_CHECK.proxyTestUrl}`,
    `      expected-status: ${HEALTH_CHECK.expectedStatus}`,
    `      interval: ${HEALTH_CHECK.intervals.providerHealth}`,
    `      timeout: ${HEALTH_CHECK.timeoutMs}`,
    `      lazy: ${HEALTH_CHECK.lazy}`,
  );
  blank();

  // 全局设置
  push(
    '# ------------------------------------------------------------------------------',
    '# 全局设置',
    '# ------------------------------------------------------------------------------',
    `mixed-port: ${FLCLASH_BASE.templateGlobals['mixed-port']}`,
    `allow-lan: ${FLCLASH_BASE.templateGlobals['allow-lan']}`,
    `bind-address: ${quoteYamlString(FLCLASH_BASE.templateGlobals['bind-address'])}`,
    `mode: ${FLCLASH_BASE.templateGlobals.mode}`,
    `log-level: ${FLCLASH_BASE.templateGlobals['log-level']}`,
    `ipv6: ${FLCLASH_BASE.coreGlobals.ipv6}`,
    `unified-delay: ${FLCLASH_BASE.coreGlobals['unified-delay']}`,
    `tcp-concurrent: ${FLCLASH_BASE.coreGlobals['tcp-concurrent']}`,
    `find-process-mode: ${FLCLASH_BASE.coreGlobals['find-process-mode']}`,
    `keep-alive-idle: ${FLCLASH_BASE.coreGlobals['keep-alive-idle']}`,
    `keep-alive-interval: ${FLCLASH_BASE.coreGlobals['keep-alive-interval']}`,
    '# 使用轻量 .mrs 规则集，无需下载 geoip.dat / geosite.dat',
    `geodata-mode: ${FLCLASH_BASE.coreGlobals['geodata-mode']}`,
  );
  blank();

  // profile
  push(
    'profile:',
    `  store-selected: ${FLCLASH_BASE.profile['store-selected']}`,
    `  store-fake-ip: ${FLCLASH_BASE.profile['store-fake-ip']}`,
  );
  blank();

  // sniffer
  push(
    'sniffer:',
    `  enable: ${FLCLASH_BASE.sniffer.enable}`,
    `  force-dns-mapping: ${FLCLASH_BASE.sniffer['force-dns-mapping']}`,
    `  parse-pure-ip: ${FLCLASH_BASE.sniffer['parse-pure-ip']}`,
    `  override-destination: ${FLCLASH_BASE.sniffer['override-destination']}`,
    '  sniff:',
    '    HTTP:',
    `      ports: ${formatFlowArray(FLCLASH_BASE.sniffer.sniff.HTTP.ports)}`,
    `      override-destination: ${FLCLASH_BASE.sniffer.sniff.HTTP['override-destination']}`,
    '    TLS:',
    `      ports: ${formatFlowArray(FLCLASH_BASE.sniffer.sniff.TLS.ports)}`,
    '    QUIC:',
    `      ports: ${formatFlowArray(FLCLASH_BASE.sniffer.sniff.QUIC.ports)}`,
    '  skip-domain:',
    ...FLCLASH_BASE.sniffer['skip-domain'].map((d) => `    - ${formatYamlScalar(d)}`),
  );
  blank();

  // tun
  push(
    'tun:',
    `  enable: ${FLCLASH_BASE.tun.enable}`,
    `  stack: ${FLCLASH_BASE.tun.stack}`,
    '  dns-hijack:',
    ...FLCLASH_BASE.tun['dns-hijack'].map((h) => `    - ${quoteYamlString(h)}`),
    `  auto-route: ${FLCLASH_BASE.tun['auto-route']}`,
    `  auto-detect-interface: ${FLCLASH_BASE.tun['auto-detect-interface']}`,
  );
  blank();

  // hosts
  push(
    '# 钉住阿里 DoH Anycast IP；doh.pub 交由 default-nameserver 动态解析',
    'hosts:',
  );
  for (const [host, ips] of Object.entries(DNS.pinnedHosts)) {
    push(`  ${host}:`);
    for (const ip of ips) push(`    - ${ip}`);
  }
  blank();

  // dns
  const captiveKey = DNS.captiveDomains.join(',');
  const localKey = [...DNS.localSuffixes.map((s) => `*.${s}`), ...DNS.localExact].join(',');
  const appleIntKey = DNS.appleIntelligenceExactDomains.join(',');
  const appleDevKey = DNS.appleDevDomains.join(',');
  const chinaRuleSetKey = `rule-set:${edition.flclash.chinaDnsRuleSets.join(',')}`;

  push(
    '# ------------------------------------------------------------------------------',
    '# DNS（国内外分流 + 防泄漏 + 防循环依赖）',
    '# ------------------------------------------------------------------------------',
    'dns:',
    `  enable: ${FLCLASH_BASE.dnsBase.enable}`,
    `  cache-algorithm: ${FLCLASH_BASE.dnsBase['cache-algorithm']}`,
    `  ipv6: ${FLCLASH_BASE.dnsBase.ipv6}`,
    `  listen: ${FLCLASH_BASE.dnsBase.listen}`,
    `  enhanced-mode: ${FLCLASH_BASE.dnsBase['enhanced-mode']}`,
    `  fake-ip-range: ${FLCLASH_BASE.dnsBase['fake-ip-range']}`,
    `  fake-ip-filter-mode: ${FLCLASH_BASE.dnsBase['fake-ip-filter-mode']}`,
    '  fake-ip-filter:',
    ...DNS.flclashFakeIpFilter.map((f) => `    - ${formatYamlScalar(f)}`),
    `  use-hosts: ${FLCLASH_BASE.dnsBase['use-hosts']}`,
    `  use-system-hosts: ${FLCLASH_BASE.dnsBase['use-system-hosts']}`,
    `  respect-rules: ${FLCLASH_BASE.dnsBase['respect-rules']}`,
    '',
    '  default-nameserver:',
    ...DNS.bootstrapIps.map((ip) => `    - ${ip}`),
    '',
    '  proxy-server-nameserver:',
    ...DNS.chinaDoH.map((u) => `    - ${u}`),
    '',
    '  direct-nameserver:',
    ...DNS.chinaDoH.map((u) => `    - ${u}`),
    '',
    '  # 默认海外加密 DNS（配合 respect-rules 经代理查询）',
    '  nameserver:',
    ...DNS.globalDoH.map((u) => `    - ${u}`),
    '',
    '  nameserver-policy:',
    '    # Wi-Fi 认证页与内网走系统 DNS',
    `    ${formatYamlKey(captiveKey)}:`,
    '      - system',
    `    ${formatYamlKey(localKey)}:`,
    '      - system',
    `    ${formatYamlKey('rule-set:private_domain')}:`,
    '      - system',
    '    # Apple Intelligence / 开发域名用精确键置顶（优先级高于下方 rule-set）',
    `    ${formatYamlKey(appleIntKey)}:`,
    ...DNS.globalDoH.map((u) => `      - ${u}`),
    `    ${formatYamlKey(appleDevKey)}:`,
    ...DNS.globalDoH.map((u) => `      - ${u}`),
    '    # Apple 与国内域名走国内加密 DoH',
    `    ${formatYamlKey(chinaRuleSetKey)}:`,
    ...DNS.chinaDoH.map((u) => `      - ${u}`),
  );
  blank();

  // proxy-groups
  push(
    '# ------------------------------------------------------------------------------',
    '# 策略组',
    '# ------------------------------------------------------------------------------',
    'x-region-group: &region_urltest',
    '  type: url-test',
    '  use:',
    '    - AllNodes',
    `  url: ${HEALTH_CHECK.proxyTestUrl}`,
    `  expected-status: ${HEALTH_CHECK.expectedStatus}`,
    `  interval: ${HEALTH_CHECK.intervals.region}`,
    `  tolerance: ${HEALTH_CHECK.tolerance}`,
    `  timeout: ${HEALTH_CHECK.timeoutMs}`,
    `  lazy: ${HEALTH_CHECK.lazy}`,
    '',
    'proxy-groups:',
  );

  for (let i = 0; i < edition.groupOrder.length; i++) {
    const groupId = edition.groupOrder[i];
    const spec = GROUP_CATALOG[groupId];

    if (groupId === 'proxy') {
      push('  # 主路由总开关');
    } else if (groupId === 'auto') {
      push(
        edition.groupOrder.includes('fallback')
          ? '  # 自动测速与故障转移（自动选择排除 ✨ 精选节点与高倍率节点，防止日常流量烧高倍）'
          : '  # 自动测速（排除 ✨ 精选节点与高倍率节点，防止日常流量烧高倍）',
      );
    } else if (groupId === 'star') {
      push('  # 精选组（对含 ✨ 标记的候选节点自动测速选优）');
    } else if (groupId === 'hk') {
      push('  # 地区自动分组（纯 Go RE2 正则）');
    } else if (groupId === 'residential') {
      push('  # 特性节点分组（手动选择，无后台测速开销）');
    } else if (groupId === 'ai') {
      push('  # 场景分流组');
    } else if (groupId === 'all') {
      push('  # 全量节点源（置底与 Egern 对齐）');
    } else if (groupId === 'direct') {
      push('  # 隐藏系统组（分流规则照常生效，不占用代理页卡片）');
    }

    if (spec.kind === 'scenario') {
      const proxies = edition.groupPolicies[groupId];
      push(
        `  - name: ${spec.name}`,
        `    type: ${spec.flclashType}`,
        `    icon: ${spec.icon}`,
        '    proxies:',
        ...proxies.map((p) => `      - ${p}`),
      );
    } else if (spec.kind === 'system') {
      const proxies =
        groupId === 'adblock'
          ? edition.groupPolicies.adblockFlclash
          : edition.groupPolicies[groupId];
      push(
        `  - name: ${spec.name}`,
        `    type: ${spec.flclashType}`,
        `    hidden: ${spec.hidden}`,
        `    icon: ${spec.icon}`,
        '    proxies:',
        ...proxies.map((p) => `      - ${p}`),
      );
    } else if (spec.kind === 'composite-pool') {
      const proxies = edition.groupPolicies[groupId];
      push(
        `  - name: ${spec.name}`,
        `    type: ${spec.flclashType}`,
        `    icon: ${spec.icon}`,
        '    proxies:',
        ...proxies.map((p) => `      - ${p}`),
        `    url: ${HEALTH_CHECK.proxyTestUrl}`,
        `    expected-status: ${HEALTH_CHECK.expectedStatus}`,
        `    interval: ${spec.interval}`,
        `    timeout: ${HEALTH_CHECK.timeoutMs}`,
        `    lazy: ${HEALTH_CHECK.lazy}`,
      );
    } else if (spec.kind === 'pool') {
      if (spec.useRegionAnchor) {
        const reg = flPatterns.regions[spec.regionKey];
        push(
          `  - name: ${spec.name}`,
          '    <<: *region_urltest',
          `    icon: ${spec.icon}`,
          `    filter: ${quoteYamlString(reg.filter)}`,
        );
        if (reg.excludeFilter) {
          push(`    exclude-filter: ${quoteYamlString(reg.excludeFilter)}`);
        }
      } else if (spec.poolRole === 'auto') {
        push(
          `  - name: ${spec.name}`,
          `    type: ${spec.flclashType}`,
          `    icon: ${spec.icon}`,
          '    use:',
          '      - AllNodes',
          `    exclude-filter: ${quoteYamlString(flPatterns.autoExclude)}`,
          `    url: ${HEALTH_CHECK.proxyTestUrl}`,
          `    expected-status: ${HEALTH_CHECK.expectedStatus}`,
          `    interval: ${spec.interval}`,
          `    tolerance: ${spec.tolerance}`,
          `    timeout: ${HEALTH_CHECK.timeoutMs}`,
          `    lazy: ${HEALTH_CHECK.lazy}`,
        );
      } else if (spec.poolRole === 'star') {
        push(
          `  - name: ${spec.name}`,
          `    type: ${spec.flclashType}`,
          `    icon: ${spec.icon}`,
          '    use:',
          '      - AllNodes',
          `    filter: ${quoteYamlString(flPatterns.star)}`,
          `    url: ${HEALTH_CHECK.proxyTestUrl}`,
          `    expected-status: ${HEALTH_CHECK.expectedStatus}`,
          `    interval: ${spec.interval}`,
          `    tolerance: ${spec.tolerance}`,
          `    timeout: ${HEALTH_CHECK.timeoutMs}`,
          `    lazy: ${HEALTH_CHECK.lazy}`,
        );
      } else if (spec.poolRole === 'other') {
        push(
          `  - name: ${spec.name}`,
          `    type: ${spec.flclashType}`,
          `    icon: ${spec.icon}`,
          '    use:',
          '      - AllNodes',
          `    exclude-filter: ${quoteYamlString(flPatterns.otherExclude)}`,
        );
      } else if (spec.poolRole === 'residential') {
        push(
          `  - name: ${spec.name}`,
          `    type: ${spec.flclashType}`,
          `    icon: ${spec.icon}`,
          '    use:',
          '      - AllNodes',
          `    filter: ${quoteYamlString(flPatterns.residential)}`,
        );
      } else if (spec.poolRole === 'highMultiplier') {
        push(
          `  - name: ${spec.name}`,
          `    type: ${spec.flclashType}`,
          `    icon: ${spec.icon}`,
          '    use:',
          '      - AllNodes',
          `    filter: ${quoteYamlString(flPatterns.highMultiplier)}`,
        );
      } else if (spec.poolRole === 'all') {
        push(
          `  - name: ${spec.name}`,
          `    type: ${spec.flclashType}`,
          `    icon: ${spec.icon}`,
          '    use:',
          '      - AllNodes',
        );
      } else {
        throw new Error(`未知节点池类型: ${spec.poolRole}`);
      }
    }

    if (i < edition.groupOrder.length - 1) blank();
  }
  blank();

  // rule-providers（仅输出本版本用到的 anchor）
  const usedAnchors = new Set(
    edition.flclash.ruleProviders.map((id) => FLCLASH_RULE_PROVIDERS[id].anchor),
  );
  push(
    '# ------------------------------------------------------------------------------',
    '# 规则提供者（MetaCubeX .mrs jsDelivr CDN + Sukka 官方 CDN，经 节点选择 拉取）',
    '# ------------------------------------------------------------------------------',
    'x-rule-anchors:',
  );
  for (const [anchorName, cfg] of Object.entries(FLCLASH_RULE_ANCHORS)) {
    if (!usedAnchors.has(anchorName)) continue;
    push(
      `  ${anchorName}: &${anchorName}`,
      `    type: ${cfg.type}`,
      `    behavior: ${cfg.behavior}`,
      `    format: ${cfg.format}`,
      `    interval: ${cfg.interval}`,
      `    proxy: ${cfg.proxy}`,
    );
  }
  blank();

  push(
    'rule-providers:',
    '  # 自定义规则集占位（添加规则到 rules/*.list 后按需取消注释，并与下方 rules 同步启用）',
    '  # custom_reject:',
    '  #   <<: *sukka_classical',
    `  #   url: ${CUSTOM_RULE_REPO_PLACEHOLDER}/reject.list`,
    '  #   path: ./rulesets/custom_reject.list',
    '  # custom_direct:',
    '  #   <<: *sukka_classical',
    `  #   url: ${CUSTOM_RULE_REPO_PLACEHOLDER}/direct.list`,
    '  #   path: ./rulesets/custom_direct.list',
    '  # custom_proxy:',
    '  #   <<: *sukka_classical',
    `  #   url: ${CUSTOM_RULE_REPO_PLACEHOLDER}/proxy.list`,
    '  #   path: ./rulesets/custom_proxy.list',
    '',
  );

  for (const providerId of edition.flclash.ruleProviders) {
    const provider = FLCLASH_RULE_PROVIDERS[providerId];
    push(
      `  ${providerId}:`,
      `    <<: *${provider.anchor}`,
      `    url: ${provider.url}`,
      `    path: ${provider.path}`,
    );
  }
  blank();

  // rules
  push(
    '# ------------------------------------------------------------------------------',
    '# 分流规则',
    '# ------------------------------------------------------------------------------',
    'rules:',
  );

  for (let sIdx = 0; sIdx < edition.flclash.ruleSections.length; sIdx++) {
    const section = edition.flclash.ruleSections[sIdx];
    push(`  # ${section.comment}`);
    if (section.customPlaceholder) {
      push(
        '  # - DOMAIN,sub-store.yourdomain.com,DIRECT',
        '  # - RULE-SET,custom_reject,广告拦截',
        '  # - RULE-SET,custom_direct,全球直连',
        '  # - RULE-SET,custom_proxy,节点选择',
      );
    } else {
      for (const rule of section.rules) {
        // 配置模板默认不启用 QUIC 阻断；覆写脚本保留可选开关。
        if (rule.type === 'quic_block') continue;
        push(`  - ${formatFlclashRule(rule)}`);
      }
    }
    if (sIdx < edition.flclash.ruleSections.length - 1) blank();
  }

  return `${lines.join('\n')}\n`;
}

// ============================================================================
// 3. 产物生成器 B: Egern 原生 YAML（egern/profiles/<edition>.yaml）
// ============================================================================

function renderEgernProfileYaml(edition) {
  const egPatterns = buildEgernPatterns(STAR_DEFAULT_PATTERN);
  const lines = [];
  const push = (...items) => lines.push(...items);
  const blank = () => lines.push('');

  push(
    '# ==============================================================================',
    `# Egern ${edition.label} 主配置（自动生成自 shared/，请勿手动编辑）`,
    `# 版本定位：${edition.summary}`,
    '# 在 Egern「工具 -> 下载配置」导入后，到「策略组 -> 所有节点」填入订阅，或用 `scripts/substore-inject.js#target=Egern` 注入',
    '# ==============================================================================',
  );
  blank();

  // 全局设置
  push(
    '# ------------------------------------------------------------------------------',
    '# 全局设置',
    '# ------------------------------------------------------------------------------',
    `ipv6: ${EGERN_BASE.ipv6}`,
    `vif_only: ${EGERN_BASE.vif_only}`,
    `close_connections_on_policy_change: ${EGERN_BASE.close_connections_on_policy_change}`,
    `default_subscription_group: ${EGERN_BASE.default_subscription_group}`,
    '',
    'hijack_dns:',
    ...EGERN_BASE.hijack_dns.map((h) => `  - ${quoteYamlString(h)}`),
    '',
    '# Fake-IP 放行：内网、公共 Wi-Fi 认证页与 Apple 推送',
    'real_ip_domains:',
    ...DNS.egernRealIpDomains.map((d) => `  - ${formatYamlScalar(d)}`),
    '',
    'bypass_tunnel_proxy:',
    ...EGERN_BASE.bypass_tunnel_proxy.map((b) => `  - ${formatYamlScalar(b)}`),
    '',
    '# 仅含 CN + 私有网段（~228 KB），控制 iOS NE 内存；ASN 使用内置库',
    `geoip_db_url: ${EGERN_BASE.geoip_db_url}`,
    '',
    `proxy_latency_test_url: ${HEALTH_CHECK.proxyTestUrl}`,
    `direct_latency_test_url: ${HEALTH_CHECK.directTestUrl}`,
  );
  blank();

  // DNS
  push(
    '# ------------------------------------------------------------------------------',
    '# DNS（国内外分流 + 防泄漏 + 防循环依赖）',
    '# ------------------------------------------------------------------------------',
    'dns:',
    '  bootstrap:',
    ...DNS.bootstrapIps.map((ip) => `    - ${ip}`),
    '    - system',
    '',
    '  # 代理节点域名专用（强制直连，避免 DNS <-> 代理死循环）',
    '  proxy_nameservers:',
    ...DNS.chinaDoH.map((u) => `    - ${u}`),
    '',
    '  upstreams:',
    '    China:',
    ...DNS.chinaDoH.map((u) => `      - ${u}`),
    '    Global:',
    ...DNS.globalDoH.map((u) => `      - ${u}`),
    '',
    '  # 钉住阿里 DoH Anycast IP；doh.pub 交由 bootstrap 动态解析',
    '  hosts:',
  );
  for (const [host, ips] of Object.entries(DNS.pinnedHosts)) {
    push(`    ${host}:`);
    for (const ip of ips) push(`      - ${ip}`);
  }
  blank();

  push(
    '  forward:',
    '    # 内网与 Wi-Fi 认证页（登录前外网 DoH 不可达，必须走系统 DNS）',
  );
  for (const suffix of DNS.localSuffixes) {
    push(
      '    - domain_suffix:',
      `        match: ${suffix}`,
      '        value: system',
    );
  }
  push(
    '    - domain:',
    '        match: localhost',
    '        value: system',
    '    - domain:',
    '        match: captive.apple.com',
    '        value: system',
    '    - proxy_rule_set:',
    `        match: ${EGERN_RULESETS.lan.url}`,
    '        value: system',
    `        update_interval: ${EGERN_RULESETS.lan.update_interval}`,
    '',
    '    # Apple Intelligence / 开发 / TestFlight 前置走海外 DNS',
    '    - proxy_rule_set:',
    `        match: ${EGERN_RULESETS.apple_intelligence.url}`,
    '        value: Global',
    `        update_interval: ${EGERN_RULESETS.apple_intelligence.update_interval}`,
  );
  for (const domain of DNS.appleDevDomains) {
    push(
      '    - domain_suffix:',
      `        match: ${domain}`,
      '        value: Global',
    );
  }
  blank();

  push('    # Apple 与国内域名走国内加密 DNS');
  const appleDnsKeys = edition.egern.chinaDnsRuleSets.filter((k) => k.startsWith('apple_'));
  const cnDnsKeys = edition.egern.chinaDnsRuleSets.filter((k) => !k.startsWith('apple_'));

  for (const key of appleDnsKeys) {
    const rs = EGERN_RULESETS[key];
    if (!rs) throw new Error(`未定义的 Egern DNS 规则集: ${key}`);
    push(
      '    - proxy_rule_set:',
      `        match: ${rs.url}`,
      '        value: China',
      `        update_interval: ${rs.update_interval}`,
    );
  }
  for (const domain of EXTRA_DOMAINS.egernAppleCdn) {
    push(
      '    - domain_suffix:',
      `        match: ${domain}`,
      '        value: China',
    );
  }
  for (const key of cnDnsKeys) {
    const rs = EGERN_RULESETS[key];
    if (!rs) throw new Error(`未定义的 Egern DNS 规则集: ${key}`);
    push(
      '    - proxy_rule_set:',
      `        match: ${rs.url}`,
      '        value: China',
      `        update_interval: ${rs.update_interval}`,
    );
  }
  for (const domain of EXTRA_DOMAINS.cnDirect) {
    push(
      '    - domain_suffix:',
      `        match: ${domain}`,
      '        value: China',
    );
  }
  push(
    '    - domain_suffix:',
    '        match: cn',
    '        value: China',
    '',
    '    # 其余全部经代理走加密 Global DNS',
    '    - domain_wildcard:',
    "        match: '*'",
    '        value: Global',
  );
  blank();

  // policy_groups
  push(
    '# ------------------------------------------------------------------------------',
    '# 策略组',
    '# ------------------------------------------------------------------------------',
    'policy_groups:',
  );

  for (let i = 0; i < edition.groupOrder.length; i++) {
    const groupId = edition.groupOrder[i];
    const spec = GROUP_CATALOG[groupId];

    if (groupId === 'proxy') {
      push('  # 主路由总开关');
    } else if (groupId === 'auto') {
      push(
        edition.groupOrder.includes('fallback')
          ? '  # 智能选优与故障转移（自动选择排除 ✨ 精选节点与高倍率节点，防止日常流量烧高倍）'
          : '  # 智能选优（排除 ✨ 精选节点与高倍率节点，防止日常流量烧高倍）',
      );
    } else if (groupId === 'star') {
      push('  # 精选组（对含 ✨ 标记的候选节点自动测速选优）');
    } else if (groupId === 'hk') {
      push('  # 地区自动分组');
    } else if (groupId === 'residential') {
      push('  # 特性节点分组（手动选择，无后台测速开销）');
    } else if (groupId === 'ai') {
      push('  # 场景分流组');
    } else if (groupId === 'all') {
      push('  # 订阅源（在 Egern「策略组 -> 所有节点」填入订阅，或用 Sub-Store 注入，置底与 FlClash 对齐）');
    } else if (groupId === 'direct') {
      push('  # 隐藏系统组（分流规则照常生效，不占用代理页卡片）');
    }

    if (spec.kind === 'scenario') {
      const policies = edition.groupPolicies[groupId];
      push(
        `  - ${spec.egernType}:`,
        `      name: ${spec.name}`,
        '      policies:',
        ...policies.map((p) => `        - ${p}`),
        `      icon: ${spec.icon}`,
      );
    } else if (spec.kind === 'system') {
      const policies =
        groupId === 'adblock'
          ? edition.groupPolicies.adblockEgern
          : edition.groupPolicies[groupId];
      push(
        `  - ${spec.egernType}:`,
        `      name: ${spec.name}`,
        `      hidden: ${spec.hidden}`,
        '      policies:',
        ...policies.map((p) => `        - ${p}`),
        `      icon: ${spec.icon}`,
      );
    } else if (spec.kind === 'composite-pool') {
      const policies = edition.groupPolicies[groupId];
      push(
        `  - ${spec.egernType}:`,
        `      name: ${spec.name}`,
        '      policies:',
        ...policies.map((p) => `        - ${p}`),
        `      interval: ${spec.interval}`,
        `      timeout: ${HEALTH_CHECK.timeoutSec}`,
        `      icon: ${spec.icon}`,
      );
    } else if (spec.kind === 'pool') {
      if (spec.poolRole === 'all') {
        push(
          `  - ${spec.egernType}:`,
          `      name: ${spec.name}`,
          '      urls: []',
          `      filter: ${quoteYamlString(egPatterns.infoExclude)}`,
          `      update_interval: ${HEALTH_CHECK.intervals.subscription}`,
          `      icon: ${spec.icon}`,
          '      hidden: false',
        );
      } else if (spec.poolRole === 'auto') {
        push(
          `  - ${spec.egernType}:`,
          `      name: ${spec.name}`,
          '      policies:',
          '        - 所有节点',
          '      flatten: true',
          `      filter: ${quoteYamlString(egPatterns.autoFilter)}`,
          `      icon: ${spec.icon}`,
        );
      } else if (spec.poolRole === 'star') {
        push(
          `  - ${spec.egernType}:`,
          `      name: ${spec.name}`,
          '      policies:',
          '        - 所有节点',
          '      flatten: true',
          `      filter: ${quoteYamlString(egPatterns.star)}`,
          `      icon: ${spec.icon}`,
        );
      } else if (spec.poolRole === 'region') {
        push(
          `  - ${spec.egernType}:`,
          `      name: ${spec.name}`,
          '      policies:',
          '        - 所有节点',
          '      flatten: true',
          `      filter: ${quoteYamlString(egPatterns.regions[spec.regionKey])}`,
          `      interval: ${spec.interval}`,
          `      tolerance: ${spec.tolerance}`,
          `      timeout: ${HEALTH_CHECK.timeoutSec}`,
          `      icon: ${spec.icon}`,
        );
      } else if (spec.poolRole === 'other') {
        push(
          `  - ${spec.egernType}:`,
          `      name: ${spec.name}`,
          '      policies:',
          '        - 所有节点',
          '      flatten: true',
          `      filter: ${quoteYamlString(egPatterns.otherFilter)}`,
          `      icon: ${spec.icon}`,
        );
      } else if (spec.poolRole === 'residential') {
        push(
          `  - ${spec.egernType}:`,
          `      name: ${spec.name}`,
          '      policies:',
          '        - 所有节点',
          '      flatten: true',
          `      filter: ${quoteYamlString(egPatterns.residential)}`,
          `      icon: ${spec.icon}`,
        );
      } else if (spec.poolRole === 'highMultiplier') {
        push(
          `  - ${spec.egernType}:`,
          `      name: ${spec.name}`,
          '      policies:',
          '        - 所有节点',
          '      flatten: true',
          `      filter: ${quoteYamlString(egPatterns.highMultiplier)}`,
          `      icon: ${spec.icon}`,
        );
      } else {
        throw new Error(`未知 Egern 节点池类型: ${spec.poolRole}`);
      }
    }

    if (i < edition.groupOrder.length - 1) blank();
  }
  blank();

  // rules
  push(
    '# ------------------------------------------------------------------------------',
    '# 分流规则',
    '# ------------------------------------------------------------------------------',
    'rules:',
  );

  for (let sIdx = 0; sIdx < edition.egern.ruleSections.length; sIdx++) {
    const section = edition.egern.ruleSections[sIdx];
    push(`  # ${section.comment}`);
    if (section.customPlaceholder) {
      push(
        '  # - domain:',
        '  #     match: sub-store.yourdomain.com',
        '  #     policy: DIRECT',
        '  # - rule_set:',
        `  #     match: ${CUSTOM_RULE_REPO_PLACEHOLDER}/reject.list`,
        '  #     policy: 广告拦截',
        '  #     update_interval: 86400',
        '  # - rule_set:',
        `  #     match: ${CUSTOM_RULE_REPO_PLACEHOLDER}/direct.list`,
        '  #     policy: 全球直连',
        '  #     update_interval: 86400',
        '  # - rule_set:',
        `  #     match: ${CUSTOM_RULE_REPO_PLACEHOLDER}/proxy.list`,
        '  #     policy: 节点选择',
        '  #     update_interval: 86400',
      );
    } else {
      for (const rule of section.rules) {
        if (rule.type === 'domain') {
          push(
            '  - domain:',
            `      match: ${rule.match}`,
            `      policy: ${rule.policy}`,
          );
        } else if (rule.type === 'domain_suffix') {
          push(
            '  - domain_suffix:',
            `      match: ${rule.match}`,
            `      policy: ${rule.policy}`,
          );
        } else if (rule.type === 'ip_cidr') {
          push(
            '  - ip_cidr:',
            `      match: ${rule.match}`,
            `      policy: ${rule.policy}`,
          );
          if (rule.noResolve) push('      no_resolve: true');
        } else if (rule.type === 'rule_set') {
          const rs = EGERN_RULESETS[rule.key];
          if (!rs) throw new Error(`未定义的 Egern 规则集: ${rule.key}`);
          push(
            '  - rule_set:',
            `      match: ${rs.url}`,
            `      policy: ${rule.policy}`,
            `      update_interval: ${rs.update_interval}`,
          );
        } else if (rule.type === 'geoip') {
          push(
            '  - geoip:',
            `      match: ${rule.match}`,
            `      policy: ${rule.policy}`,
          );
          if (rule.noResolve) push('      no_resolve: true');
        } else if (rule.type === 'default') {
          push(
            '  - default:',
            `      policy: ${rule.policy}`,
          );
        } else {
          throw new Error(`未知的 Egern 规则类型: ${rule.type}`);
        }
      }
    }
    if (sIdx < edition.egern.ruleSections.length - 1) blank();
  }

  return `${lines.join('\n')}\n`;
}

// ============================================================================
// 4. 产物生成器 C: FlClash 独立覆写脚本（flclash/overrides/<edition>.js）
// ============================================================================

function buildOverrideEmbeddedData(edition) {
  const flPatterns = buildFlclashPatterns(STAR_DEFAULT_PATTERN);

  const ruleProviders = {};
  for (const id of edition.flclash.ruleProviders) {
    const provider = FLCLASH_RULE_PROVIDERS[id];
    const anchor = FLCLASH_RULE_ANCHORS[provider.anchor];
    ruleProviders[id] = {
      ...anchor,
      url: provider.url,
      path: provider.path,
    };
  }

  const captiveKey = DNS.captiveDomains.join(',');
  const localKey = [...DNS.localSuffixes.map((s) => `*.${s}`), ...DNS.localExact].join(',');
  const appleIntKey = DNS.appleIntelligenceExactDomains.join(',');
  const appleDevKey = DNS.appleDevDomains.join(',');
  const chinaRuleSetKey = `rule-set:${edition.flclash.chinaDnsRuleSets.join(',')}`;

  const dnsConfig = {
    ...FLCLASH_BASE.dnsBase,
    'fake-ip-filter': [...DNS.flclashFakeIpFilter],
    'default-nameserver': [...DNS.bootstrapIps],
    'proxy-server-nameserver': [...DNS.chinaDoH],
    'direct-nameserver': [...DNS.chinaDoH],
    nameserver: [...DNS.globalDoH],
    'nameserver-policy': {
      [captiveKey]: ['system'],
      [localKey]: ['system'],
      'rule-set:private_domain': ['system'],
      [appleIntKey]: [...DNS.globalDoH],
      [appleDevKey]: [...DNS.globalDoH],
      [chinaRuleSetKey]: [...DNS.chinaDoH],
    },
  };

  const groupDefs = edition.groupOrder.map((groupId) => {
    const spec = GROUP_CATALOG[groupId];
    const entry = {
      id: groupId,
      name: spec.name,
      kind: spec.kind,
      type: spec.flclashType,
      icon: spec.icon,
    };
    if (spec.hidden) entry.hidden = true;
    if (spec.poolRole) entry.poolRole = spec.poolRole;
    if (spec.regionKey) entry.regionKey = spec.regionKey;
    if (spec.interval) entry.interval = spec.interval;
    if (spec.tolerance) entry.tolerance = spec.tolerance;
    if (spec.optionalStar) entry.optionalStar = true;

    if (spec.kind === 'scenario' || spec.kind === 'composite-pool') {
      entry.proxies = [...edition.groupPolicies[groupId]];
    } else if (spec.kind === 'system') {
      entry.proxies =
        groupId === 'adblock'
          ? [...edition.groupPolicies.adblockFlclash]
          : [...edition.groupPolicies[groupId]];
    }
    return entry;
  });

  // 将规则拆为 DNS 上游前置规则 + 主体规则（便于在占位处注入 USER_OPTIONS.customRules，并按需开关 QUIC 阻断）
  const preCustomRules = [];
  const postCustomRules = [];
  let seenCustomSlot = false;

  for (const section of edition.flclash.ruleSections) {
    if (section.customPlaceholder) {
      seenCustomSlot = true;
      continue;
    }
    const target = seenCustomSlot ? postCustomRules : preCustomRules;
    for (const rule of section.rules) {
      if (rule.type === 'quic_block') {
        target.push('__QUIC_BLOCK__');
      } else {
        target.push(formatFlclashRule(rule));
      }
    }
  }

  return {
    patterns: {
      infoCore: flPatterns.infoCore,
      highMultiplierCore: flPatterns.highMultiplierCore,
      regions: {
        hk: flPatterns.regions.hk.filter,
        jp: flPatterns.regions.jp.filter,
        sg: flPatterns.regions.sg.filter,
        us: flPatterns.regions.us.filter,
        ...(edition.groupOrder.includes('eu') ? { eu: flPatterns.regions.eu.filter } : {}),
      },
      ...(edition.groupOrder.includes('other')
        ? { otherExcludeCore: flPatterns.otherExcludeCore }
        : {}),
      ...(edition.groupOrder.includes('residential')
        ? { residential: flPatterns.residential }
        : {}),
      ...(edition.groupOrder.includes('highMultiplier')
        ? { highMultiplier: flPatterns.highMultiplier }
        : {}),
    },
    healthCheck: {
      url: HEALTH_CHECK.proxyTestUrl,
      expectedStatus: HEALTH_CHECK.expectedStatus,
      timeout: HEALTH_CHECK.timeoutMs,
      lazy: HEALTH_CHECK.lazy,
    },
    coreGlobals: { ...FLCLASH_BASE.coreGlobals },
    profile: { ...FLCLASH_BASE.profile },
    sniffer: FLCLASH_BASE.sniffer,
    hosts: DNS.pinnedHosts,
    dns: dnsConfig,
    quicBlockRule: FLCLASH_BASE.quicBlockRule,
    groupDefs,
    ruleProviders,
    preCustomRules,
    postCustomRules,
  };
}

function renderFlclashOverrideJs(edition) {
  const embedded = buildOverrideEmbeddedData(edition);

  return `/**
 * =============================================================================
 * FlClash (Mihomo) 独立覆写脚本 - ${edition.label}
 * 版本定位：${edition.summary}
 * 自动生成自 shared/（通过 node scripts/build.mjs 构建），可直接单文件复用
 *
 * 兼容客户端：FlClash / Clash Verge Rev / Mihomo Party（标准 function main(config)）
 * 特性：
 * - 不依赖 Sub-Store，兼容普通平铺订阅与 proxy-providers 订阅（include-all: true）
 * - 自动移除已废弃顶层 global-client-fingerprint，并为缺失指纹的 TLS 节点补默认指纹
 * - 自动检测订阅是否包含精选标识节点（默认 ✨），有则生成「精选节点」并置顶 AI 服务，无则自动跳过
 * - 支持自动裁剪无匹配节点的空地区/特性分组（纯平铺订阅生效，彻底消除 COMPATIBLE 空卡片）
 * =============================================================================
 */

const USER_OPTIONS = {
  // 精选节点匹配正则（纯 Go RE2，如 '✨'；设为 '' 可禁用精选分组）
  starPattern: '${STAR_DEFAULT_PATTERN}',
  // 精选分组开关：'auto' 自动检测平铺节点 | 'always' 强制生成（纯 proxy-providers 场景） | 'never' 禁用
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
const CONFIG_DATA = ${JSON.stringify(embedded, null, 2)};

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

function buildProxyGroups(config, hasStarNodes, starPattern, excludeInfo) {
  const hc = CONFIG_DATA.healthCheck;
  const pt = CONFIG_DATA.patterns;
  const infoClause = excludeInfo ? pt.infoCore : '';
  const starClause = hasStarNodes ? starPattern : '';
  const hasProviders =
    config['proxy-providers'] &&
    typeof config['proxy-providers'] === 'object' &&
    Object.keys(config['proxy-providers']).length > 0;
  const canPruneEmpty =
    Boolean(USER_OPTIONS.pruneEmptyGroups) &&
    !hasProviders &&
    Array.isArray(config.proxies) &&
    config.proxies.length > 0;
  const forceStar = String(USER_OPTIONS.starGroupMode || 'auto').toLowerCase() === 'always';

  const candidates = [];
  const removedNames = Object.create(null);
  if (!hasStarNodes) {
    removedNames['精选节点'] = true;
  }

  // 第一阶段：构造候选分组，并识别纯平铺订阅下的空节点池
  for (let i = 0; i < CONFIG_DATA.groupDefs.length; i++) {
    const def = CONFIG_DATA.groupDefs[i];
    if (def.optionalStar && !hasStarNodes) continue;

    const group = {
      name: def.name,
      type: def.type,
      icon: def.icon,
    };

    if (def.hidden) {
      group.hidden = true;
    }

    if (def.kind === 'scenario' || def.kind === 'system') {
      group.proxies = def.proxies.slice();
    } else if (def.kind === 'composite-pool') {
      group.proxies = def.proxies.slice();
      group.url = hc.url;
      group['expected-status'] = hc.expectedStatus;
      group.interval = def.interval;
      group.timeout = hc.timeout;
      group.lazy = hc.lazy;
    } else if (def.kind === 'pool') {
      group['include-all'] = true;

      if (def.poolRole === 'auto') {
        const ex = joinRe2Exclude([infoClause, starClause, pt.highMultiplierCore]);
        if (ex) group['exclude-filter'] = ex;
        group.url = hc.url;
        group['expected-status'] = hc.expectedStatus;
        group.interval = def.interval;
        group.tolerance = def.tolerance;
        group.timeout = hc.timeout;
        group.lazy = hc.lazy;
      } else if (def.poolRole === 'star') {
        group.filter = starPattern;
        const ex = joinRe2Exclude([infoClause]);
        if (ex) group['exclude-filter'] = ex;
        group.url = hc.url;
        group['expected-status'] = hc.expectedStatus;
        group.interval = def.interval;
        group.tolerance = def.tolerance;
        group.timeout = hc.timeout;
        group.lazy = hc.lazy;
      } else if (def.poolRole === 'region') {
        group.filter = pt.regions[def.regionKey];
        const ex = joinRe2Exclude([infoClause, starClause]);
        if (ex) group['exclude-filter'] = ex;
        group.url = hc.url;
        group['expected-status'] = hc.expectedStatus;
        group.interval = def.interval;
        group.tolerance = def.tolerance;
        group.timeout = hc.timeout;
        group.lazy = hc.lazy;
      } else if (def.poolRole === 'other') {
        const ex = joinRe2Exclude([infoClause, starClause, pt.otherExcludeCore]);
        if (ex) group['exclude-filter'] = ex;
      } else if (def.poolRole === 'residential') {
        group.filter = pt.residential;
        const ex = joinRe2Exclude([infoClause]);
        if (ex) group['exclude-filter'] = ex;
      } else if (def.poolRole === 'highMultiplier') {
        group.filter = pt.highMultiplier;
        const ex = joinRe2Exclude([infoClause]);
        if (ex) group['exclude-filter'] = ex;
      } else if (def.poolRole === 'all') {
        const ex = joinRe2Exclude([infoClause]);
        if (ex) group['exclude-filter'] = ex;
      }

      const prunable =
        canPruneEmpty &&
        def.poolRole !== 'all' &&
        !(def.poolRole === 'star' && forceStar);
      if (prunable && !hasAnyMatchingProxy(config.proxies, group.filter, group['exclude-filter'])) {
        removedNames[def.name] = true;
        continue;
      }
    }

    candidates.push({ def, group });
  }

  // 第二阶段：检查复合节点池（如「故障转移」），若所引用的地区组全部被裁剪则一并移除
  for (let i = 0; i < candidates.length; i++) {
    const item = candidates[i];
    if (item.def.kind === 'composite-pool') {
      item.group.proxies = item.group.proxies.filter((name) => !removedNames[name]);
      if (item.group.proxies.length === 0) {
        removedNames[item.def.name] = true;
      }
    }
  }

  // 第三阶段：输出最终策略组并同步清理所有引用
  const result = [];
  for (let i = 0; i < candidates.length; i++) {
    const item = candidates[i];
    if (removedNames[item.def.name]) continue;

    if (item.def.kind === 'scenario' || item.def.kind === 'system') {
      item.group.proxies = item.group.proxies.filter((name) => !removedNames[name]);
      if (item.group.proxies.length === 0) {
        item.group.proxies = item.def.name === '节点选择' ? ['所有节点', 'DIRECT'] : ['节点选择', '所有节点'];
      }
    }
    result.push(item.group);
  }

  return result;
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
  patchProxyFingerprints(config, USER_OPTIONS.defaultFingerprint);

  // 2. 自动检测是否包含精选标识节点（无则跳过精选节点分组，避免 COMPATIBLE）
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
`;
}

// ============================================================================
// 5. 零依赖严格 YAML 解析器（用于构建后反解析并校验生成的 YAML 文件）
// ============================================================================

function stripYamlComment(text) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inSingle) {
      if (ch === "'") {
        if (text[i + 1] === "'") {
          i++;
        } else {
          inSingle = false;
        }
      }
    } else if (inDouble) {
      if (ch === '\\') {
        i++;
      } else if (ch === '"') {
        inDouble = false;
      }
    } else {
      if (ch === "'") inSingle = true;
      else if (ch === '"') inDouble = true;
      else if (ch === '#' && (i === 0 || text[i - 1] === ' ' || text[i - 1] === '\t')) {
        return text.slice(0, i).trimEnd();
      }
    }
  }
  if (inSingle) throw new Error(`未闭合的单引号: ${text}`);
  if (inDouble) throw new Error(`未闭合的双引号: ${text}`);
  return text.trimEnd();
}

function splitKeyValue(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inSingle) {
      if (ch === "'") {
        if (line[i + 1] === "'") i++;
        else inSingle = false;
      }
    } else if (inDouble) {
      if (ch === '\\') i++;
      else if (ch === '"') inDouble = false;
    } else {
      if (ch === "'") inSingle = true;
      else if (ch === '"') inDouble = true;
      else if (ch === ':' && (i === line.length - 1 || line[i + 1] === ' ')) {
        return [line.slice(0, i).trim(), line.slice(i + 1).trim()];
      }
    }
  }
  return null;
}

function parseYamlScalar(raw, anchors) {
  const s = raw.trim();
  if (s === '') return '';
  if (s.startsWith('*')) {
    const alias = s.slice(1);
    if (!(alias in anchors)) {
      throw new Error(`未定义的 YAML 别名: *${alias}`);
    }
    return structuredClone(anchors[alias]);
  }
  if (s.startsWith("'")) {
    if (!s.endsWith("'") || s.length < 2) {
      throw new Error(`单引号标量格式非法: ${s}`);
    }
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith('"')) {
    if (!s.endsWith('"') || s.length < 2) {
      throw new Error(`双引号标量格式非法: ${s}`);
    }
    return JSON.parse(s);
  }
  if (s.startsWith('[')) {
    if (!s.endsWith(']')) {
      throw new Error(`未闭合的流式数组: ${s}`);
    }
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    const items = [];
    let cur = '';
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i];
      if (inSingle) {
        cur += ch;
        if (ch === "'") {
          if (inner[i + 1] === "'") {
            cur += "'";
            i++;
          } else {
            inSingle = false;
          }
        }
      } else if (inDouble) {
        cur += ch;
        if (ch === '\\' && i + 1 < inner.length) {
          cur += inner[++i];
        } else if (ch === '"') {
          inDouble = false;
        }
      } else if (ch === "'") {
        inSingle = true;
        cur += ch;
      } else if (ch === '"') {
        inDouble = true;
        cur += ch;
      } else if (ch === ',') {
        items.push(parseYamlScalar(cur, anchors));
        cur = '';
      } else {
        cur += ch;
      }
    }
    if (cur.trim() !== '') items.push(parseYamlScalar(cur, anchors));
    return items;
  }
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (s === 'null' || s === '~') return null;
  if (/^-?\d+$/.test(s)) return Number(s);
  if (/^-?\d+\.\d+$/.test(s)) return Number(s);
  return s;
}

function parseYamlStrict(content, filename) {
  const rawLines = content.split(/\r?\n/);
  const tokens = [];

  for (let i = 0; i < rawLines.length; i++) {
    const lineNo = i + 1;
    const raw = rawLines[i];
    if (/^\t/.test(raw) || /^ +\t/.test(raw)) {
      throw new Error(`${filename}:${lineNo} 禁止使用 Tab 缩进`);
    }
    const indent = raw.match(/^ */)[0].length;
    let body;
    try {
      body = stripYamlComment(raw.slice(indent));
    } catch (err) {
      throw new Error(`${filename}:${lineNo} ${err.message}`);
    }
    if (!body) continue;
    tokens.push({ lineNo, indent, body });
  }

  const anchors = Object.create(null);
  let pos = 0;

  function parseBlock(minIndent) {
    if (pos >= tokens.length) return null;
    const first = tokens[pos];
    if (first.indent < minIndent) return null;
    if (first.body === '-' || first.body.startsWith('- ')) {
      return parseSequence(first.indent);
    }
    return parseMapping(first.indent);
  }

  function parseSequence(seqIndent) {
    const arr = [];
    while (pos < tokens.length) {
      const tok = tokens[pos];
      if (tok.indent < seqIndent) break;
      if (tok.indent > seqIndent) {
        throw new Error(`${filename}:${tok.lineNo} 意外的序列缩进 (${tok.indent} > ${seqIndent})`);
      }
      if (!(tok.body === '-' || tok.body.startsWith('- '))) break;

      const rest = tok.body.slice(1).trim();
      pos++;

      if (!rest) {
        arr.push(parseBlock(seqIndent + 1));
        continue;
      }

      const kv = splitKeyValue(rest);
      if (kv) {
        // 紧凑块映射（如 `- name: xxx` 或 `- select:`）
        const obj = {};
        const itemIndent = seqIndent + 2;
        applyMappingEntry(obj, kv[0], kv[1], itemIndent, tok.lineNo);
        if (pos < tokens.length && tokens[pos].indent === itemIndent && !tokens[pos].body.startsWith('- ')) {
          parseMappingInto(obj, itemIndent);
        }
        arr.push(obj);
      } else {
        arr.push(parseYamlScalar(rest, anchors));
      }
    }
    return arr;
  }

  function applyMappingEntry(obj, rawKey, rawVal, mapIndent, lineNo) {
    const key = parseYamlScalar(rawKey, anchors);
    if (key === '<<') {
      const merged = parseYamlScalar(rawVal, anchors);
      if (!merged || typeof merged !== 'object' || Array.isArray(merged)) {
        throw new Error(`${filename}:${lineNo} 合并键 <<: 目标必须是映射`);
      }
      for (const [mk, mv] of Object.entries(merged)) {
        if (!(mk in obj)) obj[mk] = mv;
      }
      return;
    }

    if (Object.prototype.hasOwnProperty.call(obj, key)) {
      throw new Error(`${filename}:${lineNo} 检测到重复键: ${key}`);
    }

    let anchorName = null;
    let valPart = rawVal;
    const anchorMatch = valPart.match(/^&([A-Za-z0-9_-]+)(?:\s+(.*))?$/);
    if (anchorMatch) {
      anchorName = anchorMatch[1];
      valPart = (anchorMatch[2] || '').trim();
    }

    let val;
    if (valPart === '') {
      if (pos < tokens.length && tokens[pos].indent > mapIndent) {
        val = parseBlock(tokens[pos].indent);
      } else if (
        pos < tokens.length &&
        tokens[pos].indent === mapIndent &&
        (tokens[pos].body === '-' || tokens[pos].body.startsWith('- '))
      ) {
        val = parseSequence(mapIndent);
      } else {
        val = null;
      }
    } else {
      val = parseYamlScalar(valPart, anchors);
    }

    if (anchorName) {
      anchors[anchorName] = structuredClone(val);
    }
    obj[key] = val;
  }

  function parseMappingInto(obj, mapIndent) {
    while (pos < tokens.length) {
      const tok = tokens[pos];
      if (tok.indent < mapIndent) break;
      if (tok.indent > mapIndent) {
        throw new Error(`${filename}:${tok.lineNo} 意外的映射缩进 (${tok.indent} > ${mapIndent})`);
      }
      if (tok.body === '-' || tok.body.startsWith('- ')) break;

      const kv = splitKeyValue(tok.body);
      if (!kv) {
        throw new Error(`${filename}:${tok.lineNo} 无法解析键值对: ${tok.body}`);
      }
      pos++;
      applyMappingEntry(obj, kv[0], kv[1], mapIndent, tok.lineNo);
    }
    return obj;
  }

  function parseMapping(mapIndent) {
    return parseMappingInto({}, mapIndent);
  }

  const root = parseBlock(0);
  if (pos < tokens.length) {
    throw new Error(`${filename}:${tokens[pos].lineNo} 存在未消费的尾部内容: ${tokens[pos].body}`);
  }
  return root;
}

// ============================================================================
// 6. 自动校验套件
// ============================================================================

function assert(condition, message) {
  if (!condition) {
    throw new Error(`校验失败: ${message}`);
  }
}

function validateGoRe2Regex(pattern, context) {
  assert(typeof pattern === 'string' && pattern.length > 0, `${context}: 正则为空`);

  // 禁止 Go RE2 不支持的前后瞻、原子组、占有量词、反向引用、条件分支
  const forbidden = [
    { re: /\(\?[=!<]/, label: '前后瞻断言 (?= / (?! / (?<= / (?<!' },
    { re: /\(\?>/, label: '原子组 (?>' },
    { re: /\(\?\(/, label: '条件分支 (?(' },
    { re: /\(\?R\)|\(\?0\)/, label: '递归子程序' },
    { re: /\\k</, label: '命名反向引用 \\k<...>' },
    { re: /(^|[^\\])(?:\\\\)*\\[1-9]/, label: '数字反向引用 \\1..\\9' },
    { re: /(?:^|[^\\])(?:\\\\)*[*+?}]\+/, label: '占有量词' },
  ];
  for (const item of forbidden) {
    assert(!item.re.test(pattern), `${context}: 检测到 Go RE2 不支持的语法 [${item.label}] -> ${pattern}`);
  }

  // 同时验证为合法正则（去掉前导 (?i) 后编译）
  const body = pattern.startsWith('(?i)') ? pattern.slice(4) : pattern;
  try {
    new RegExp(body, pattern.startsWith('(?i)') ? 'i' : '');
  } catch (err) {
    throw new Error(`${context}: 正则语法错误 (${err.message}) -> ${pattern}`);
  }
}

function compilePatternForTest(pattern) {
  const isCi = pattern.startsWith('(?i)');
  const body = isCi ? pattern.slice(4) : pattern;
  return new RegExp(body, isCi ? 'i' : '');
}

function checkNoGroupCycles(groupMap, context) {
  const state = new Map(); // 0=unvisited, 1=visiting, 2=done
  function dfs(name, chain) {
    state.set(name, 1);
    const deps = groupMap.get(name) || [];
    for (const dep of deps) {
      if (!groupMap.has(dep)) continue;
      assert(dep !== name, `${context}: 策略组自引用 ${name}`);
      if (state.get(dep) === 1) {
        throw new Error(`${context}: 策略组存在循环引用 ${[...chain, dep].join(' -> ')}`);
      }
      if (!state.has(dep)) {
        dfs(dep, [...chain, dep]);
      }
    }
    state.set(name, 2);
  }
  for (const name of groupMap.keys()) {
    if (!state.has(name)) dfs(name, [name]);
  }
}

function validateFlclashConfig(cfg, context, { isOverride = false } = {}) {
  assert(cfg && typeof cfg === 'object', `${context}: 配置对象无效`);
  assert(!('global-client-fingerprint' in cfg), `${context}: 不得包含已废弃的顶层 global-client-fingerprint`);
  assert(cfg['geodata-mode'] === false, `${context}: geodata-mode 必须为 false`);

  if (!isOverride) {
    assert(
      !cfg.rules.includes(FLCLASH_BASE.quicBlockRule),
      `${context}: FlClash 配置模板默认不得启用 QUIC 阻断`,
    );
  }

  // DNS 与 Hosts 校验
  assert(cfg.hosts && Array.isArray(cfg.hosts['dns.alidns.com']), `${context}: 缺少 hosts.dns.alidns.com 钉住 IP`);
  assert(cfg.hosts['dns.alidns.com'].includes('223.5.5.5'), `${context}: hosts.dns.alidns.com 缺少 223.5.5.5`);
  assert(cfg.dns && cfg.dns.enable === true, `${context}: dns.enable 必须为 true`);
  assert(cfg.dns['respect-rules'] === true, `${context}: dns.respect-rules 必须为 true`);
  assert(cfg.dns['cache-algorithm'] === 'arc', `${context}: dns.cache-algorithm 必须为 arc`);
  assert(
    Array.isArray(cfg.dns.nameserver) &&
      cfg.dns.nameserver.includes('https://1.1.1.1/dns-query') &&
      cfg.dns.nameserver.includes('https://8.8.8.8/dns-query'),
    `${context}: dns.nameserver 必须使用纯 IP 海外 DoH (1.1.1.1 / 8.8.8.8)`,
  );

  // proxy-providers 校验（仅 YAML 模板必须含 AllNodes）
  const providerNames = new Set(Object.keys(cfg['proxy-providers'] || {}));
  if (!isOverride) {
    assert(providerNames.has('AllNodes'), `${context}: 缺少 proxy-providers.AllNodes`);
    const allNodes = cfg['proxy-providers'].AllNodes;
    validateGoRe2Regex(allNodes['exclude-filter'], `${context} AllNodes.exclude-filter`);
    assert(
      allNodes['health-check']?.['expected-status'] === 204,
      `${context}: AllNodes.health-check 必须配置 expected-status: 204`,
    );
  }

  // proxy-groups 校验
  const groups = cfg['proxy-groups'];
  assert(Array.isArray(groups) && groups.length > 0, `${context}: proxy-groups 为空`);
  const groupNames = new Set();
  const depGraph = new Map();

  for (const g of groups) {
    assert(g.name && !groupNames.has(g.name), `${context}: 策略组名称为空或重复 (${g.name})`);
    groupNames.add(g.name);

    if (g.filter) validateGoRe2Regex(g.filter, `${context} 策略组[${g.name}].filter`);
    if (g['exclude-filter']) {
      validateGoRe2Regex(g['exclude-filter'], `${context} 策略组[${g.name}].exclude-filter`);
    }

    if (g.type === 'url-test' || g.type === 'fallback') {
      assert(g['expected-status'] === 204, `${context}: 策略组[${g.name}] 缺少 expected-status: 204`);
    }

    if (Array.isArray(g.use)) {
      for (const u of g.use) {
        assert(providerNames.has(u), `${context}: 策略组[${g.name}] 引用了不存在的 proxy-provider: ${u}`);
      }
    }
  }

  for (const g of groups) {
    const deps = [];
    if (Array.isArray(g.proxies)) {
      assert(g.proxies.length > 0, `${context}: 策略组[${g.name}].proxies 为空`);
      for (const p of g.proxies) {
        assert(
          BUILTIN_POLICIES.has(p) || groupNames.has(p),
          `${context}: 策略组[${g.name}] 引用了未定义的策略: ${p}`,
        );
        if (groupNames.has(p)) deps.push(p);
      }
    }
    depGraph.set(g.name, deps);
  }
  checkNoGroupCycles(depGraph, context);

  // rule-providers 校验
  const rp = cfg['rule-providers'] || {};
  const rpNames = new Set(Object.keys(rp));
  assert(rpNames.size > 0, `${context}: rule-providers 为空`);
  for (const [name, def] of Object.entries(rp)) {
    assert(def.proxy === '节点选择', `${context}: rule-provider[${name}] 必须经 节点选择 拉取`);
    assert(
      def.url.startsWith('https://cdn.jsdelivr.net/') || def.url.startsWith('https://ruleset.skk.moe/'),
      `${context}: rule-provider[${name}] URL 必须走 jsDelivr 或 Sukka CDN: ${def.url}`,
    );
    assert(
      !def.url.includes('blackmatrix7/ios_rule_script'),
      `${context}: rule-provider[${name}] 禁止引用已归档停更的 blackmatrix7/ios_rule_script`,
    );
  }

  // nameserver-policy 中的 rule-set 引用校验
  const usedRuleProviders = new Set();
  for (const key of Object.keys(cfg.dns['nameserver-policy'] || {})) {
    if (key.startsWith('rule-set:')) {
      const refs = key.slice('rule-set:'.length).split(',').map((s) => s.trim());
      for (const ref of refs) {
        assert(
          rpNames.has(ref),
          `${context}: dns.nameserver-policy 引用了未定义的 rule-provider: ${ref}`,
        );
        usedRuleProviders.add(ref);
      }
    }
  }

  // rules 校验
  assert(Array.isArray(cfg.rules) && cfg.rules.length > 0, `${context}: rules 为空`);
  for (const rule of cfg.rules) {
    assert(typeof rule === 'string', `${context}: 存在非字符串规则`);
    assert(!/^GEOSITE,/i.test(rule), `${context}: 禁止使用 GEOSITE 规则 -> ${rule}`);

    // 提取嵌套与顶层 RULE-SET 引用
    const rsMatches = rule.matchAll(/RULE-SET,([^,)]+)/g);
    for (const m of rsMatches) {
      const ref = m[1].trim();
      assert(rpNames.has(ref), `${context}: rules 引用了未定义的 rule-provider: ${ref} (${rule})`);
      usedRuleProviders.add(ref);
    }

    // 提取策略名并校验存在性
    let targetPolicy;
    if (rule.startsWith('AND,')) {
      targetPolicy = rule.slice(rule.lastIndexOf(',') + 1).trim();
    } else {
      const parts = rule.split(',');
      if (parts[0] === 'MATCH') {
        targetPolicy = parts[1];
      } else {
        const last = parts[parts.length - 1];
        targetPolicy = last === 'no-resolve' ? parts[parts.length - 2] : last;
      }
    }
    assert(
      BUILTIN_POLICIES.has(targetPolicy) || groupNames.has(targetPolicy),
      `${context}: 规则目标策略未定义: ${targetPolicy} (${rule})`,
    );
  }

  // 检查无孤立未引用的 rule-provider
  for (const name of rpNames) {
    assert(usedRuleProviders.has(name), `${context}: 存在未被引用的冗余 rule-provider: ${name}`);
  }
}

function validateEgernConfig(cfg, context) {
  assert(cfg && typeof cfg === 'object', `${context}: 配置对象无效`);
  assert(
    cfg.geoip_db_url === EGERN_BASE.geoip_db_url,
    `${context}: geoip_db_url 必须使用 Loyalsoldier 精简 Country-only-cn-private.mmdb`,
  );
  assert(cfg.dns?.hosts?.['dns.alidns.com']?.includes('223.5.5.5'), `${context}: 缺少阿里 DoH hosts 钉住`);

  const upstreams = new Set(['system', ...Object.keys(cfg.dns?.upstreams || {})]);
  for (const entry of cfg.dns?.forward || []) {
    const [kind, body] = Object.entries(entry)[0];
    assert(upstreams.has(body.value), `${context}: dns.forward (${kind}) 引用了未定义的上游: ${body.value}`);
    if (kind === 'proxy_rule_set') {
      assert(
        body.match.startsWith('https://cdn.jsdelivr.net/') || body.match.startsWith('https://ruleset.skk.moe/'),
        `${context}: dns.forward proxy_rule_set URL 非法: ${body.match}`,
      );
      assert(
        !body.match.includes('blackmatrix7/ios_rule_script'),
        `${context}: dns.forward 禁止引用已归档停更的 blackmatrix7/ios_rule_script`,
      );
    }
  }

  const groups = cfg.policy_groups;
  assert(Array.isArray(groups) && groups.length > 0, `${context}: policy_groups 为空`);

  const parsedGroups = groups.map((item) => {
    const entries = Object.entries(item);
    assert(entries.length === 1, `${context}: policy_groups 项格式错误`);
    return { type: entries[0][0], ...entries[0][1] };
  });

  const groupNames = new Set();
  const depGraph = new Map();

  for (const g of parsedGroups) {
    assert(g.name && !groupNames.has(g.name), `${context}: 策略组名称为空或重复 (${g.name})`);
    groupNames.add(g.name);
    if (g.filter) {
      try {
        compilePatternForTest(g.filter);
      } catch (err) {
        throw new Error(`${context} 策略组[${g.name}].filter 正则无效: ${err.message}`);
      }
    }
  }

  assert(
    groupNames.has(cfg.default_subscription_group),
    `${context}: default_subscription_group 不存在: ${cfg.default_subscription_group}`,
  );

  // 确认「所有节点」位于全部可见组末尾（紧邻隐藏系统组之前）且 urls 为合法空数组（支持直接 URL 导入与 Sub-Store 注入）
  const visibleGroups = parsedGroups.filter((g) => !g.hidden);
  const lastVisible = visibleGroups[visibleGroups.length - 1];
  assert(
    lastVisible.name === '所有节点',
    `${context}: Egern 可见策略组末尾必须为「所有节点」`,
  );
  assert(
    Array.isArray(lastVisible.urls) && lastVisible.urls.length === 0,
    `${context}: Egern「所有节点」的 urls 应为空数组 [] 以支持客户端直接 URL 导入`,
  );

  for (const g of parsedGroups) {
    const deps = [];
    if (Array.isArray(g.policies)) {
      assert(g.policies.length > 0, `${context}: 策略组[${g.name}].policies 为空`);
      for (const p of g.policies) {
        assert(
          BUILTIN_POLICIES.has(p) || groupNames.has(p),
          `${context}: 策略组[${g.name}] 引用了未定义的策略: ${p}`,
        );
        if (groupNames.has(p)) deps.push(p);
      }
    }
    depGraph.set(g.name, deps);
  }
  checkNoGroupCycles(depGraph, context);

  // 规则校验
  let foundGeoipCn = false;
  for (const ruleItem of cfg.rules || []) {
    const [kind, body] = Object.entries(ruleItem)[0];
    assert(
      BUILTIN_POLICIES.has(body.policy) || groupNames.has(body.policy),
      `${context}: 规则 (${kind}) 引用了未定义的策略: ${body.policy}`,
    );
    if (kind === 'rule_set') {
      assert(
        body.match.startsWith('https://cdn.jsdelivr.net/') || body.match.startsWith('https://ruleset.skk.moe/'),
        `${context}: rule_set URL 必须走 jsDelivr 或 Sukka CDN: ${body.match}`,
      );
      assert(
        !body.match.includes('blackmatrix7/ios_rule_script'),
        `${context}: rules 禁止引用已归档停更的 blackmatrix7/ios_rule_script`,
      );
    }
    if (kind === 'geoip' && body.match === 'CN') {
      foundGeoipCn = true;
      assert(body.no_resolve === true, `${context}: Egern geoip: CN 必须设置 no_resolve: true`);
    }
  }
  assert(foundGeoipCn, `${context}: 缺少 geoip: CN 规则`);

  return parsedGroups;
}

const NODE_FIXTURES = [
  // 机场信息节点（必须被双端同时过滤）
  '剩余流量：120 GB',
  '套餐到期：2026-12-31',
  '官网：example.com',
  'Expire: 2027-01-01',
  '🇭🇰 香港剩余流量 50GB',
  '✨ 套餐到期提醒',
  // 精选节点
  '🇺🇸 ✨ 美国原生 AI 01',
  '✨ US Los Angeles 专线',
  '🇭🇰 ✨ 香港专线 01',
  '🇯🇵 ✨ 日本原生 02',
  '✨ 顶级家宽 2x',
  // 香港
  '🇭🇰 香港 IPLC 01',
  '广港 02',
  'HKG-03 1x',
  'Hong Kong 0.5x',
  '香港 1.0x 标速',
  '香港 2x 高速',
  // 日本
  '🇯🇵 日本 Tokyo 01',
  'Osaka 0.5x',
  '東京 01',
  '大阪 IEPL 02',
  '沪日 1.5x',
  'JP x3 专线',
  // 新加坡
  '🇸🇬 新加坡 狮城 01',
  'SGP 02',
  '新加坡 10倍 高倍率',
  // 美国（不含 ✨）
  '🇺🇸 美国 Los Angeles 01',
  'US-San Jose 1.25×',
  'New York 原生 01',
  '美国 Silicon Valley',
  '洛杉矶 01',
  '西雅图 02',
  '硅谷 03',
  '纽约 04',
  // 欧洲
  '🇬🇧 英国 London 01',
  '🇩🇪 德国 Frankfurt 02',
  '法兰克福 01',
  '阿姆斯特丹 02',
  '🇳🇱 Amsterdam',
  '🇮🇪 Ireland 01',
  '🇨🇭 Switzerland',
  '🇫🇷 Paris 01',
  // 其他地区 & 英文边界误匹配陷阱（Russia 含 us、Ukraine 含 uk、台湾 Hinet 家宽）
  '🇷🇺 俄罗斯 Russia 01',
  '🇺🇦 乌克兰 Ukraine 01',
  '🇹🇼 台湾 Taipei Hinet 家宽',
  '🇰🇷 韩国 Korea 01',
  '🇦🇺 澳大利亚 Sydney',
  '🇮🇳 印度 India 01',
  '🇨🇦 加拿大 Canada 01',
  '🇸🇬 新加坡 住宅 ISP 01',
  '🇯🇵 日本 高倍 01',
];

function validateCrossPlatformParity(edition, flCfg, egCfg, egGroups) {
  const ctx = `双端一致性[${edition.id}]`;
  const flGroups = flCfg['proxy-groups'];

  // 1. 策略组数量、名称与顺序 1:1 完全一致
  assert(
    flGroups.length === egGroups.length,
    `${ctx}: 策略组数量不一致 (FlClash=${flGroups.length}, Egern=${egGroups.length})`,
  );

  for (let i = 0; i < flGroups.length; i++) {
    const fg = flGroups[i];
    const eg = egGroups[i];
    assert(
      fg.name === eg.name,
      `${ctx}: 第 ${i + 1} 个策略组不一致 (FlClash=${fg.name}, Egern=${eg.name})`,
    );
    assert(
      Boolean(fg.hidden) === Boolean(eg.hidden),
      `${ctx}: 策略组[${fg.name}] hidden 属性不一致`,
    );

    // 场景组与复合组子策略列表一致（除广告拦截外）
    if (Array.isArray(fg.proxies) && fg.name !== '广告拦截') {
      assert(
        JSON.stringify(fg.proxies) === JSON.stringify(eg.policies),
        `${ctx}: 策略组[${fg.name}] 子策略不一致`,
      );
    }
  }

  // 2. 校验精选节点自动选优类型、参数与置顶策略
  const starFlGroup = flGroups.find((g) => g.name === '精选节点');
  const starEgGroup = egGroups.find((g) => g.name === '精选节点');
  assert(
    starFlGroup?.type === 'url-test' && starEgGroup?.type === 'smart',
    `${ctx}: 精选节点必须在 FlClash 使用 url-test、在 Egern 使用 smart`,
  );
  assert(
    starFlGroup.interval === HEALTH_CHECK.intervals.region &&
      starFlGroup.url === HEALTH_CHECK.proxyTestUrl &&
      starFlGroup['expected-status'] === HEALTH_CHECK.expectedStatus &&
      !('interval' in starEgGroup) &&
      !('tolerance' in starEgGroup) &&
      !('timeout' in starEgGroup),
    `${ctx}: 精选节点测速配置与 Egern smart 选优配置不符合预期`,
  );
  const aiGroup = flGroups.find((g) => g.name === 'AI 服务');
  assert(aiGroup.proxies[0] === '精选节点', `${ctx}: AI 服务首项必须为 精选节点`);
  for (const g of flGroups) {
    if (g.name !== 'AI 服务' && Array.isArray(g.proxies) && g.proxies.includes('精选节点')) {
      const starIdx = g.proxies.indexOf('精选节点');
      const usIdx = g.proxies.indexOf('美国节点');
      assert(
        starIdx > usIdx,
        `${ctx}: 非 AI 组[${g.name}] 中 精选节点 应排在常规地区组之后防误触`,
      );
    }
  }
  const mediaGroup = flGroups.find((g) => g.name === '国际媒体');
  assert(
    mediaGroup.proxies.indexOf('美国节点') > mediaGroup.proxies.indexOf('新加坡节点') &&
      mediaGroup.proxies.indexOf('美国节点') > mediaGroup.proxies.indexOf('日本节点') &&
      mediaGroup.proxies.indexOf('美国节点') > mediaGroup.proxies.indexOf('香港节点'),
    `${ctx}: 国际媒体 中 美国节点 必须排在 新加坡/日本/香港 之后`,
  );

  // 金融服务防风控：不得包含 自动选择，避免高频切 IP 锁号
  const financeGroup = flGroups.find((g) => g.name === '金融服务');
  if (financeGroup) {
    assert(
      !financeGroup.proxies.includes('自动选择'),
      `${ctx}: 金融服务 不得包含 自动选择，避免频繁切换 IP 触发风控`,
    );
  }

  // 游戏下载直连必须排在游戏平台之前
  const flGamesCnIdx = flCfg.rules.indexOf('RULE-SET,games_cn,DIRECT');
  const flGamesIdx = flCfg.rules.indexOf('RULE-SET,games,游戏平台');
  if (flGamesIdx !== -1) {
    assert(
      flGamesCnIdx !== -1 && flGamesCnIdx < flGamesIdx,
      `${ctx}: FlClash 中 games_cn 直连规则必须位于 游戏平台 之前`,
    );
  }

  // 3. 节点筛选结果 100% 等价校验
  const flProviderExRe = compilePatternForTest(flCfg['proxy-providers'].AllNodes['exclude-filter']);
  const flBaseNodes = NODE_FIXTURES.filter((n) => !flProviderExRe.test(n));

  const egAllGroup = egGroups.find((g) => g.name === '所有节点');
  const egAllRe = compilePatternForTest(egAllGroup.filter);
  const egBaseNodes = NODE_FIXTURES.filter((n) => egAllRe.test(n));

  assert(
    JSON.stringify(flBaseNodes) === JSON.stringify(egBaseNodes),
    `${ctx}: 基础信息节点过滤结果不一致`,
  );

  // 确认关键边界陷阱行为正确
  assert(!flBaseNodes.some((n) => n.includes('剩余流量') || n.includes('套餐到期')), `${ctx}: 信息节点未被过滤`);

  for (let i = 0; i < flGroups.length; i++) {
    const fg = flGroups[i];
    const eg = egGroups[i];
    if (!Array.isArray(fg.use)) continue;

    const flFilter = fg.filter ? compilePatternForTest(fg.filter) : null;
    const flEx = fg['exclude-filter'] ? compilePatternForTest(fg['exclude-filter']) : null;
    const flMatched = flBaseNodes.filter(
      (n) => (!flFilter || flFilter.test(n)) && (!flEx || !flEx.test(n)),
    );

    const egMatched =
      eg.name === '所有节点'
        ? egBaseNodes
        : egBaseNodes.filter((n) => compilePatternForTest(eg.filter).test(n));

    assert(
      JSON.stringify(flMatched) === JSON.stringify(egMatched),
      `${ctx}: 节点池[${fg.name}] 筛选结果不一致!\n  FlClash: ${JSON.stringify(flMatched)}\n  Egern:   ${JSON.stringify(egMatched)}`,
    );

    // 针对关键分组断言边界正确性
    if (['香港节点', '日本节点', '新加坡节点', '美国节点', '欧洲节点'].includes(fg.name)) {
      assert(!flMatched.some((n) => n.includes('✨')), `${ctx}: 地区组[${fg.name}]必须排除 ✨ 节点`);
    }
    if (fg.name === '日本节点') {
      assert(flMatched.includes('東京 01'), `${ctx}: 日本节点应匹配繁体中文城市名 東京`);
      assert(flMatched.includes('大阪 IEPL 02'), `${ctx}: 日本节点应匹配中文城市名 大阪`);
    }
    if (fg.name === '美国节点') {
      assert(!flMatched.includes('🇷🇺 俄罗斯 Russia 01'), `${ctx}: Russia 不应误匹配美国节点`);
      assert(flMatched.includes('洛杉矶 01'), `${ctx}: 美国节点应匹配中文城市名 洛杉矶`);
      assert(flMatched.includes('西雅图 02'), `${ctx}: 美国节点应匹配中文城市名 西雅图`);
      assert(flMatched.includes('硅谷 03'), `${ctx}: 美国节点应匹配中文城市名 硅谷`);
      assert(flMatched.includes('纽约 04'), `${ctx}: 美国节点应匹配中文城市名 纽约`);
    }
    if (fg.name === '欧洲节点') {
      assert(!flMatched.includes('🇺🇦 乌克兰 Ukraine 01'), `${ctx}: Ukraine 不应误匹配欧洲节点`);
      assert(flMatched.includes('法兰克福 01'), `${ctx}: 欧洲节点应匹配中文城市名 法兰克福`);
      assert(flMatched.includes('阿姆斯特丹 02'), `${ctx}: 欧洲节点应匹配中文城市名 阿姆斯特丹`);
    }
    if (fg.name === '自动选择') {
      assert(flMatched.includes('HKG-03 1x'), `${ctx}: 自动选择应保留 1x 节点`);
      assert(flMatched.includes('Hong Kong 0.5x'), `${ctx}: 自动选择应保留 0.5x 节点`);
      assert(flMatched.includes('香港 1.0x 标速'), `${ctx}: 自动选择应保留 1.0x 节点`);
      assert(!flMatched.includes('沪日 1.5x'), `${ctx}: 自动选择必须排除 1.5x 高倍节点`);
      assert(!flMatched.includes('香港 2x 高速'), `${ctx}: 自动选择必须排除 2x 高倍节点`);
      assert(!flMatched.includes('JP x3 专线'), `${ctx}: 自动选择必须排除 x3 高倍节点`);
      assert(!flMatched.some((n) => n.includes('✨')), `${ctx}: 自动选择必须排除 ✨ 节点`);
    }
    if (fg.name === '精选节点') {
      assert(flMatched.length === 5, `${ctx}: 精选节点预期命中 5 个节点，实际 ${flMatched.length}`);
    }
  }
}

function runOverrideScriptInSandbox(jsSource, filename, optionOverrides = {}) {
  const patchedSource = Object.entries(optionOverrides).length
    ? `${jsSource}\nObject.assign(USER_OPTIONS, ${JSON.stringify(optionOverrides)});`
    : jsSource;
  const sandbox = { console };
  vm.createContext(sandbox);
  const script = new vm.Script(patchedSource, { filename });
  script.runInContext(sandbox);
  assert(typeof sandbox.main === 'function', `${filename}: 必须导出全局 function main(config)`);
  return sandbox.main;
}

function validateOverrideScript(edition, jsSource, filename) {
  const ctx = `覆写脚本[${edition.id}]`;

  // 1. 语法编译校验
  new vm.Script(jsSource, { filename });

  // 2. 场景 A：含 ✨ 节点的平铺订阅（同时测试指纹补全与去废弃键）
  const mainDefault = runOverrideScriptInSandbox(jsSource, filename);
  const flatWithStar = {
    'global-client-fingerprint': 'random',
    'mixed-port': 7899,
    tun: { enable: true },
    hosts: { 'my.internal.lan': '192.168.1.10' },
    proxies: [
      { name: '✨ 套餐到期：2026-12-31', type: 'ss', server: '1.1.1.1', port: 443 },
      { name: '🇺🇸 ✨ 美国原生 01', type: 'vless', server: 'a.example', port: 443, tls: true },
      { name: '🇭🇰 香港 01', type: 'vless', server: 'b.example', port: 443, 'reality-opts': { 'public-key': 'x' } },
      { name: '🇯🇵 日本 01', type: 'vmess', server: 'c.example', port: 443, tls: true },
      { name: '🇸🇬 新加坡 01', type: 'vmess', server: 'd.example', port: 80, tls: false },
      { name: '🇺🇸 美国 01', type: 'trojan', server: 'e.example', port: 443 },
      { name: '🇬🇧 英国 01', type: 'anytls', server: 'f.example', port: 443 },
      { name: '🇩🇪 德国 01', type: 'trojan', server: 'g.example', port: 443, 'client-fingerprint': 'firefox' },
      { name: '🇰🇷 韩国 01', type: 'ss', server: 'h.example', port: 443 },
      { name: '🇭🇰 香港 2x', type: 'trojan', server: 'i.example', port: 443 },
    ],
  };

  const outStar = mainDefault(structuredClone(flatWithStar));
  validateFlclashConfig(outStar, `${ctx}/with-star`, { isOverride: true });
  assert(
    outStar['proxy-groups'].length === edition.groupOrder.length,
    `${ctx}: 全品类节点齐全时应完整保留全部 ${edition.groupOrder.length} 个策略组`,
  );

  // 验证保留用户端口/TUN/自定义 hosts
  assert(outStar['mixed-port'] === 7899, `${ctx}: 不应强行覆盖用户 mixed-port`);
  assert(outStar.tun?.enable === true, `${ctx}: 不应强行覆盖用户 tun 设置`);
  assert(outStar.hosts['my.internal.lan'] === '192.168.1.10', `${ctx}: 应保留用户原有 hosts`);

  // 验证指纹修补规则
  const byName = Object.fromEntries(outStar.proxies.map((p) => [p.name, p]));
  assert(byName['🇺🇸 ✨ 美国原生 01']['client-fingerprint'] === 'chrome', `${ctx}: vless+tls 应补 chrome`);
  assert(byName['🇭🇰 香港 01']['client-fingerprint'] === 'chrome', `${ctx}: vless+reality 应补 chrome`);
  assert(byName['🇯🇵 日本 01']['client-fingerprint'] === 'chrome', `${ctx}: vmess+tls 应补 chrome`);
  assert(!byName['🇸🇬 新加坡 01']['client-fingerprint'], `${ctx}: 非 TLS vmess 不应补指纹`);
  assert(byName['🇺🇸 美国 01']['client-fingerprint'] === 'chrome', `${ctx}: trojan 应补 chrome`);
  assert(byName['🇬🇧 英国 01']['client-fingerprint'] === 'chrome', `${ctx}: anytls 应补 chrome`);
  assert(byName['🇩🇪 德国 01']['client-fingerprint'] === 'firefox', `${ctx}: 已有指纹不可被覆盖`);
  assert(!byName['🇰🇷 韩国 01']['client-fingerprint'], `${ctx}: ss 不应补指纹`);

  // 验证含 ✨ 时生成「精选节点」并置顶 AI 服务，且所有节点池使用 include-all: true
  const starGroup = outStar['proxy-groups'].find((g) => g.name === '精选节点');
  assert(Boolean(starGroup), `${ctx}: 含 ✨ 节点时必须生成 精选节点`);
  assert(
    starGroup.type === 'url-test' &&
      starGroup.url === HEALTH_CHECK.proxyTestUrl &&
      starGroup['expected-status'] === HEALTH_CHECK.expectedStatus &&
      starGroup.interval === HEALTH_CHECK.intervals.region &&
      starGroup.tolerance === HEALTH_CHECK.tolerance,
    `${ctx}: 精选节点必须按延迟自动测速选优`,
  );
  const aiGroupStar = outStar['proxy-groups'].find((g) => g.name === 'AI 服务');
  assert(aiGroupStar.proxies[0] === '精选节点', `${ctx}: 含 ✨ 节点时 AI 服务首项必须为 精选节点`);
  for (const g of outStar['proxy-groups']) {
    if (['自动选择', '精选节点', '香港节点', '日本节点', '新加坡节点', '美国节点', '欧洲节点', '其他节点', '家宽节点', '高倍率节点', '所有节点'].includes(g.name)) {
      assert(g['include-all'] === true, `${ctx}: 节点池[${g.name}] 必须启用 include-all: true`);
    }
  }
  assert(
    !outStar.rules.includes(FLCLASH_BASE.quicBlockRule),
    `${ctx}: 覆写脚本默认应关闭海外 QUIC 阻断`,
  );
  const mainQuicEnabled = runOverrideScriptInSandbox(jsSource, filename, {
    blockOverseasQuic: true,
  });
  const outQuicEnabled = mainQuicEnabled(structuredClone(flatWithStar));
  assert(
    outQuicEnabled.rules.includes(FLCLASH_BASE.quicBlockRule),
    `${ctx}: blockOverseasQuic=true 应可选开启 QUIC 阻断`,
  );

  // 验证节点池筛选结果与 NODE_FIXTURES 完全一致
  const allPoolNames = outStar['proxy-groups'].filter((g) => g['include-all'] === true);
  for (const g of allPoolNames) {
    const f = g.filter ? compilePatternForTest(g.filter) : null;
    const ex = g['exclude-filter'] ? compilePatternForTest(g['exclude-filter']) : null;
    const matched = NODE_FIXTURES.filter((n) => (!f || f.test(n)) && (!ex || !ex.test(n)));
    assert(!matched.some((n) => n.includes('剩余流量') || n.includes('套餐到期')), `${ctx}: 节点池[${g.name}] 泄漏信息节点`);
  }

  // 3. 场景 B：无有效 ✨ 节点的普通机场订阅（仅 HK/JP/US，验证空分组裁剪与 ✨ 跳过）
  const flatNoStar = {
    proxies: [
      { name: '✨ 套餐到期：2026-12-31', type: 'ss', server: '1.1.1.1', port: 443 },
      { name: '🇭🇰 香港 01', type: 'trojan', server: 'a.example', port: 443 },
      { name: '🇯🇵 日本 01', type: 'trojan', server: 'b.example', port: 443 },
      { name: '🇺🇸 美国 01', type: 'trojan', server: 'd.example', port: 443 },
    ],
  };
  const outNoStar = mainDefault(structuredClone(flatNoStar));
  validateFlclashConfig(outNoStar, `${ctx}/without-star`, { isOverride: true });
  const noStarNames = new Set(outNoStar['proxy-groups'].map((g) => g.name));
  assert(!noStarNames.has('精选节点'), `${ctx}: 无有效 ✨ 节点时必须跳过 精选节点 分组`);
  assert(!noStarNames.has('新加坡节点'), `${ctx}: pruneEmptyGroups 应裁剪无匹配节点的 新加坡节点`);
  if (edition.id === 'full') {
    assert(!noStarNames.has('欧洲节点'), `${ctx}: pruneEmptyGroups 应裁剪空 欧洲节点`);
    assert(!noStarNames.has('其他节点'), `${ctx}: pruneEmptyGroups 应裁剪空 其他节点`);
    assert(!noStarNames.has('家宽节点'), `${ctx}: pruneEmptyGroups 应裁剪空 家宽节点`);
    assert(!noStarNames.has('高倍率节点'), `${ctx}: pruneEmptyGroups 应裁剪空 高倍率节点`);
    const fb = outNoStar['proxy-groups'].find((g) => g.name === '故障转移');
    assert(
      fb && JSON.stringify(fb.proxies) === JSON.stringify(['香港节点', '日本节点', '美国节点']),
      `${ctx}: 故障转移应仅保留非空地区分组`,
    );
  }
  for (const g of outNoStar['proxy-groups']) {
    if (Array.isArray(g.proxies)) {
      assert(!g.proxies.includes('精选节点'), `${ctx}: 无 ✨ 时策略组[${g.name}] 不得残留 精选节点 引用`);
      assert(!g.proxies.includes('新加坡节点'), `${ctx}: 裁剪后策略组[${g.name}] 不得残留 新加坡节点 引用`);
    }
  }
  const aiGroupNoStar = outNoStar['proxy-groups'].find((g) => g.name === 'AI 服务');
  assert(aiGroupNoStar.proxies[0] === '美国节点', `${ctx}: 无 ✨ 时 AI 服务首项应回退为 美国节点`);

  // 4. 场景 C：极端小众平铺订阅（仅韩国 2x 节点，所有地区组与自动选择均空）
  const nicheAirport = {
    proxies: [{ name: '🇰🇷 韩国 2x', type: 'trojan', server: 'kr.example', port: 443 }],
  };
  const outNiche = mainDefault(structuredClone(nicheAirport));
  validateFlclashConfig(outNiche, `${ctx}/niche-airport`, { isOverride: true });
  const nicheNames = new Set(outNiche['proxy-groups'].map((g) => g.name));
  assert(!nicheNames.has('自动选择'), `${ctx}: 全高倍机场应裁剪空 自动选择`);
  assert(!nicheNames.has('故障转移'), `${ctx}: 无常规地区时应裁剪空 故障转移`);
  assert(nicheNames.has('所有节点'), `${ctx}: 任何情况均必须保留 所有节点`);

  // 5. 场景 D：含 proxy-providers 订阅（不得误裁剪远程分组）
  const providerHybrid = {
    proxies: [{ name: '🇭🇰 香港 01', type: 'trojan', server: 'a.example', port: 443 }],
    'proxy-providers': {
      AirportA: { type: 'http', url: 'https://example.com/sub', interval: 3600 },
    },
  };
  const outProviderHybrid = mainDefault(structuredClone(providerHybrid));
  validateFlclashConfig(outProviderHybrid, `${ctx}/provider-hybrid`, { isOverride: true });
  assert(
    outProviderHybrid['proxy-groups'].some((g) => g.name === '新加坡节点'),
    `${ctx}: 含 proxy-providers 时不得提前裁剪地区分组`,
  );
  assert(
    !outProviderHybrid['proxy-groups'].some((g) => g.name === '精选节点'),
    `${ctx}: 无 ✨ 平铺节点且 auto 模式应跳过 精选节点`,
  );

  // 6. 场景 E：USER_OPTIONS 全开关测试（starGroupMode / pruneEmptyGroups / enableAdblock / blockOverseasQuic / defaultFingerprint / ipv6 / customRules）
  const mainCustom = runOverrideScriptInSandbox(jsSource, filename, {
    starGroupMode: 'always',
    pruneEmptyGroups: false,
    enableAdblock: false,
    blockOverseasQuic: false,
    defaultFingerprint: '',
    ipv6: true,
    customRules: ['DOMAIN-SUFFIX,corp.example,全球直连'],
  });
  const outCustom = mainCustom({
    proxies: [{ name: '🇺🇸 美国 01', type: 'trojan', server: 'e.example', port: 443 }],
  });
  validateFlclashConfig(outCustom, `${ctx}/custom-options`, { isOverride: true });
  assert(outCustom['proxy-groups'].some((g) => g.name === '精选节点'), `${ctx}: starGroupMode=always 应强制生成 精选节点`);
  assert(outCustom['proxy-groups'].some((g) => g.name === '香港节点'), `${ctx}: pruneEmptyGroups=false 应保留空地区组`);
  assert(!('adblock' in outCustom['rule-providers']), `${ctx}: enableAdblock=false 应移除 adblock rule-provider`);
  assert(!outCustom.rules.includes('RULE-SET,adblock,广告拦截'), `${ctx}: enableAdblock=false 应移除 adblock 规则`);
  assert(!outCustom.rules.includes(FLCLASH_BASE.quicBlockRule), `${ctx}: blockOverseasQuic=false 应关闭 QUIC 阻断`);
  assert(!outCustom.proxies[0]['client-fingerprint'], `${ctx}: defaultFingerprint='' 不应补指纹`);
  assert(outCustom.ipv6 === true && outCustom.dns.ipv6 === true, `${ctx}: ipv6=true 应同步开启顶层与 DNS IPv6`);
  assert(
    outCustom.rules.includes('DOMAIN-SUFFIX,corp.example,全球直连') &&
      outCustom.rules.indexOf('DOMAIN-SUFFIX,corp.example,全球直连') <
        outCustom.rules.indexOf('RULE-SET,ai,AI 服务'),
    `${ctx}: customRules 应注入到高优先级位置`,
  );
}

function validateSubstoreScripts() {
  // 1a. substore-inject.js（FlClash 占位符替换）
  const injectPath = path.join(ROOT_DIR, 'scripts', 'substore-inject.js');
  const injectSrc = fs.readFileSync(injectPath, 'utf8');
  new vm.Script(injectSrc, { filename: 'scripts/substore-inject.js' });

  const injectCtx = {
    $content: `url: '${SUB_STORE_PLACEHOLDER}'\nbackup: '${SUB_STORE_PLACEHOLDER}'`,
    $arguments: { url: 'https://sub.example.com/download/collection/All', target: 'ClashMeta' },
  };
  vm.createContext(injectCtx);
  new vm.Script(injectSrc, { filename: 'scripts/substore-inject.js' }).runInContext(injectCtx);
  assert(
    injectCtx.$content ===
      "url: 'https://sub.example.com/download/collection/All?target=ClashMeta'\nbackup: 'https://sub.example.com/download/collection/All?target=ClashMeta'",
    'substore-inject.js 替换占位符或拼接 target 行为异常',
  );

  // 1b. substore-inject.js（Egern 空 urls: [] 注入并验证生成合法 YAML）
  const egernDefaultYaml = fs.readFileSync(path.join(ROOT_DIR, 'egern', 'profiles', 'default.yaml'), 'utf8');
  const injectEgernCtx = {
    $content: egernDefaultYaml,
    $arguments: { url: 'https://sub.example.com/download/collection/All', target: 'Egern' },
  };
  vm.createContext(injectEgernCtx);
  new vm.Script(injectSrc, { filename: 'scripts/substore-inject.js' }).runInContext(injectEgernCtx);
  const injectedEgern = parseYamlStrict(injectEgernCtx.$content, 'egern/profiles/default.yaml (substore-injected)');
  const injectedAllGroup = injectedEgern.policy_groups
    .map((item) => Object.values(item)[0])
    .find((g) => g.name === '所有节点');
  assert(
    injectedAllGroup &&
      Array.isArray(injectedAllGroup.urls) &&
      injectedAllGroup.urls.length === 1 &&
      injectedAllGroup.urls[0] === 'https://sub.example.com/download/collection/All?target=Egern',
    'substore-inject.js 注入 Egern urls: [] 行为异常',
  );

  // 2. substore-fingerprint.js
  const fpPath = path.join(ROOT_DIR, 'scripts', 'substore-fingerprint.js');
  const fpSrc = fs.readFileSync(fpPath, 'utf8');
  const fpCtx = { $arguments: { fp: 'chrome', target: 'ClashMeta' } };
  vm.createContext(fpCtx);
  new vm.Script(fpSrc, { filename: 'scripts/substore-fingerprint.js' }).runInContext(fpCtx);
  const patched = fpCtx.operator(
    [
      { name: 'vless-tls', type: 'vless', tls: true },
      { name: 'trojan-custom', type: 'trojan', 'client-fingerprint': 'safari' },
      { name: 'ss-plain', type: 'ss' },
    ],
    'ClashMeta',
  );
  assert(patched[0]['client-fingerprint'] === 'chrome', 'substore-fingerprint.js 未补默认指纹');
  assert(patched[1]['client-fingerprint'] === 'safari', 'substore-fingerprint.js 覆盖了原有指纹');
  assert(!patched[2]['client-fingerprint'], 'substore-fingerprint.js 不应为 ss 补指纹');
}

// ============================================================================
// 7. 主流程：生成（或 --check 比对）+ 全量校验
// ============================================================================

function writeOrCheckFile(relPath, content) {
  const fullPath = path.join(ROOT_DIR, relPath);
  if (CHECK_ONLY) {
    assert(fs.existsSync(fullPath), `--check 失败: 缺少产物文件 ${relPath}`);
    const existing = fs.readFileSync(fullPath, 'utf8');
    assert(
      existing === content,
      `--check 失败: ${relPath} 与 shared/ 不一致，请运行 \`node scripts/build.mjs\` 重新生成`,
    );
    return;
  }
  fs.mkdirSync(path.dirname(fullPath), { recursive: true });
  fs.writeFileSync(fullPath, content, 'utf8');
}

function main() {
  const outputs = [];

  for (const edition of EDITIONS) {
    const flProfilePath = `flclash/profiles/${edition.id}.yaml`;
    const egProfilePath = `egern/profiles/${edition.id}.yaml`;
    const flOverridePath = `flclash/overrides/${edition.id}.js`;

    const flProfileYaml = renderFlclashProfileYaml(edition);
    const egProfileYaml = renderEgernProfileYaml(edition);
    const flOverrideJs = renderFlclashOverrideJs(edition);

    writeOrCheckFile(flProfilePath, flProfileYaml);
    writeOrCheckFile(egProfilePath, egProfileYaml);
    writeOrCheckFile(flOverridePath, flOverrideJs);

    // 校验已落盘（或内存生成）的 YAML 语法与语义
    const flParsed = parseYamlStrict(
      fs.readFileSync(path.join(ROOT_DIR, flProfilePath), 'utf8'),
      flProfilePath,
    );
    const egParsed = parseYamlStrict(
      fs.readFileSync(path.join(ROOT_DIR, egProfilePath), 'utf8'),
      egProfilePath,
    );

    validateFlclashConfig(flParsed, flProfilePath, { isOverride: false });
    const egGroups = validateEgernConfig(egParsed, egProfilePath);
    validateCrossPlatformParity(edition, flParsed, egParsed, egGroups);
    validateOverrideScript(
      edition,
      fs.readFileSync(path.join(ROOT_DIR, flOverridePath), 'utf8'),
      flOverridePath,
    );

    outputs.push({
      edition: edition.id,
      files: [flOverridePath, flProfilePath, egProfilePath],
      flGroups: flParsed['proxy-groups'].length,
      flProviders: Object.keys(flParsed['rule-providers']).length,
      flRules: flParsed.rules.length,
      egGroups: egGroups.length,
      egRules: egParsed.rules.length,
    });
  }

  validateSubstoreScripts();

  const modeLabel = CHECK_ONLY ? '校验通过（产物与 shared/ 完全一致）' : '构建与全量校验全部通过';
  console.log(`\n✅ ${modeLabel}\n`);
  for (const item of outputs) {
    console.log(
      `  [${item.edition}] 策略组=${item.flGroups} (双端 1:1) | FlClash 规则集=${item.flProviders}, 规则=${item.flRules} | Egern 规则=${item.egRules}`,
    );
    for (const f of item.files) {
      console.log(`    - ${f}`);
    }
  }
  console.log('\n  已通过校验项：');
  console.log('    1. YAML 严格语法解析（无 Tab、无重复键、锚点/别名完整）');
  console.log('    2. FlClash 纯 Go RE2 正则校验（无前后瞻/反向引用/占有量词）');
  console.log('    3. 策略组 / 规则集 / DNS policy 引用完整性与无环检测');
  console.log(`    4. FlClash ↔ Egern 策略组顺序、隐藏组、${NODE_FIXTURES.length} 条节点样本筛选 100% 一致性`);
  console.log('    5. FlClash 覆写脚本（含 ✨ / 空组裁剪 / 极端小众机场 / provider / USER_OPTIONS）与 Sub-Store 脚本行为测试\n');
}

main();
