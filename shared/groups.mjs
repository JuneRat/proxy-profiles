/**
 * 策略组目录定义（单一真源）：
 * - 统一描述每个策略组的名称、图标、类型、测速参数与筛选器语义
 * - 具体版本的启用集合与排序由 `shared/editions.mjs` 控制
 */

import { HEALTH_CHECK, ICONS } from './common.mjs';

export const GROUP_CATALOG = {
  // ---------------- 场景组 ----------------
  proxy: {
    name: '节点选择',
    kind: 'scenario',
    flclashType: 'select',
    egernType: 'select',
    icon: ICONS.global,
  },
  ai: {
    name: 'AI 服务',
    kind: 'scenario',
    flclashType: 'select',
    egernType: 'select',
    icon: ICONS.ai,
  },
  telegram: {
    name: '电报消息',
    kind: 'scenario',
    flclashType: 'select',
    egernType: 'select',
    icon: ICONS.telegram,
  },
  streaming: {
    name: '国际媒体',
    kind: 'scenario',
    flclashType: 'select',
    egernType: 'select',
    icon: ICONS.streaming,
  },
  games: {
    name: '游戏平台',
    kind: 'scenario',
    flclashType: 'select',
    egernType: 'select',
    icon: ICONS.games,
  },
  finance: {
    name: '金融服务',
    kind: 'scenario',
    flclashType: 'select',
    egernType: 'select',
    icon: ICONS.finance,
  },
  dev: {
    name: '开发服务',
    kind: 'scenario',
    flclashType: 'select',
    egernType: 'select',
    icon: ICONS.dev,
  },
  // 自动选择与手动精选
  auto: {
    name: '自动选择',
    kind: 'pool',
    poolRole: 'auto',
    flclashType: 'smart',
    egernType: 'smart',
    interval: HEALTH_CHECK.intervals.auto,
    tolerance: HEALTH_CHECK.tolerance,
    icon: ICONS.auto,
  },
  star: {
    name: '精选节点',
    kind: 'pool',
    poolRole: 'star',
    flclashType: 'select',
    egernType: 'select',
    icon: ICONS.star,
    optionalStar: true,
  },

  // ---------------- 地区节点池 ----------------
  hk: {
    name: '香港节点',
    kind: 'pool',
    poolRole: 'region',
    regionKey: 'hk',
    flclashType: 'url-test',
    egernType: 'auto_test',
    useRegionAnchor: true,
    interval: HEALTH_CHECK.intervals.region,
    tolerance: HEALTH_CHECK.tolerance,
    icon: ICONS.hk,
  },
  jp: {
    name: '日本节点',
    kind: 'pool',
    poolRole: 'region',
    regionKey: 'jp',
    flclashType: 'url-test',
    egernType: 'auto_test',
    useRegionAnchor: true,
    interval: HEALTH_CHECK.intervals.region,
    tolerance: HEALTH_CHECK.tolerance,
    icon: ICONS.jp,
  },
  sg: {
    name: '新加坡节点',
    kind: 'pool',
    poolRole: 'region',
    regionKey: 'sg',
    flclashType: 'url-test',
    egernType: 'auto_test',
    useRegionAnchor: true,
    interval: HEALTH_CHECK.intervals.region,
    tolerance: HEALTH_CHECK.tolerance,
    icon: ICONS.sg,
  },
  us: {
    name: '美国节点',
    kind: 'pool',
    poolRole: 'region',
    regionKey: 'us',
    flclashType: 'url-test',
    egernType: 'auto_test',
    useRegionAnchor: true,
    interval: HEALTH_CHECK.intervals.region,
    tolerance: HEALTH_CHECK.tolerance,
    icon: ICONS.us,
  },
  eu: {
    name: '欧洲节点',
    kind: 'pool',
    poolRole: 'region',
    regionKey: 'eu',
    flclashType: 'url-test',
    egernType: 'auto_test',
    useRegionAnchor: true,
    interval: HEALTH_CHECK.intervals.region,
    tolerance: HEALTH_CHECK.tolerance,
    icon: ICONS.eu,
  },
  other: {
    name: '其他节点',
    kind: 'pool',
    poolRole: 'other',
    flclashType: 'select',
    egernType: 'select',
    icon: ICONS.other,
  },

  // ---------------- 特性节点池与全量源 ----------------
  residential: {
    name: '家宽节点',
    kind: 'pool',
    poolRole: 'residential',
    flclashType: 'select',
    egernType: 'select',
    icon: ICONS.residential,
  },
  highMultiplier: {
    name: '高倍率节点',
    kind: 'pool',
    poolRole: 'highMultiplier',
    flclashType: 'select',
    egernType: 'select',
    icon: ICONS.highMultiplier,
  },
  all: {
    name: '所有节点',
    kind: 'pool',
    poolRole: 'all',
    flclashType: 'select',
    egernType: 'select',
    icon: ICONS.all,
  },

  // ---------------- 隐藏系统组 ----------------
  direct: {
    name: '全球直连',
    kind: 'system',
    flclashType: 'select',
    egernType: 'select',
    hidden: true,
    icon: ICONS.direct,
  },
  adblock: {
    name: '广告拦截',
    kind: 'system',
    flclashType: 'select',
    egernType: 'select',
    hidden: true,
    icon: ICONS.adblock,
  },
};
