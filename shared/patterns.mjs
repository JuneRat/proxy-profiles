/**
 * 地区与特性正则单一真源：
 * - FlClash (Mihomo) 严格生成纯 Go RE2 语法（无前后瞻）
 * - Egern 生成等价的 PCRE/Oniguruma 语法（使用负向前瞻实现排除）
 * - 构建脚本会自动验证双端正则对同一节点样本集的筛选结果 100% 一致
 */

export const STAR_DEFAULT_PATTERN = '✨';

export const INFO_KEYWORDS = [
  '剩余',
  '流量',
  '到期',
  '过期',
  '重置',
  '官网',
  '失联',
  '防失联',
  '群组',
  '频道',
  '通知',
  '套餐',
  '续费',
  'Expire',
  'Traffic',
  'Reset',
  'Remain',
];

// 纯 Go RE2 与 PCRE 通用的高倍率匹配内核（> 1.0 倍，放行 0.5x / 1x / 1.0x）
export const HIGH_MULTIPLIER_CORE =
  '高倍|高倍率|(?:^|[^0-9.])(?:1\\.0*[1-9]\\d*|[2-9](?:\\.\\d+)?|[1-9]\\d+(?:\\.\\d+)?)\\s*[x×倍](?:[^A-Za-z0-9]|$)|(?:^|[^A-Za-z0-9])[x×]\\s*(?:1\\.0*[1-9]\\d*|[2-9](?:\\.\\d+)?|[1-9]\\d+(?:\\.\\d+)?)(?:[^0-9.]|$)';

export const REGION_SPECS = {
  hk: {
    cnTerms: ['香港', '深港', '沪港', '广港', '粤港', '🇭🇰'],
    enTerms: ['HK', 'HKG', 'Hong\\s?Kong'],
  },
  jp: {
    cnTerms: ['日本', '东京', '東京', '大阪', '沪日', '京日', '广日', '深日', '🇯🇵'],
    enTerms: ['JP', 'JPN', 'Japan', 'Tokyo', 'Osaka'],
  },
  sg: {
    cnTerms: ['新加坡', '狮城', '獅城', '广新', '深新', '🇸🇬'],
    enTerms: ['SG', 'SGP', 'Singapore'],
  },
  us: {
    cnTerms: [
      '美国',
      '美國',
      '洛杉矶',
      '洛杉磯',
      '圣何塞',
      '聖何塞',
      '西雅图',
      '西雅圖',
      '硅谷',
      '矽谷',
      '达拉斯',
      '達拉斯',
      '纽约',
      '紐約',
      '沪美',
      '广美',
      '深美',
      '🇺🇸',
    ],
    enTerms: [
      'US',
      'USA',
      'United\\s?States',
      'America',
      'Los\\s?Angeles',
      'San\\s?Jose',
      'Seattle',
      'Silicon',
      'Dallas',
      'New\\s?York',
    ],
  },
  eu: {
    cnTerms: [
      '英国',
      '英國',
      '伦敦',
      '倫敦',
      '德国',
      '德國',
      '法兰克福',
      '法蘭克福',
      '法国',
      '法國',
      '巴黎',
      '荷兰',
      '荷蘭',
      '阿姆斯特丹',
      '瑞士',
      '爱尔兰',
      '愛爾蘭',
      '欧洲',
      '歐洲',
      '🇬🇧',
      '🇩🇪',
      '🇫🇷',
      '🇳🇱',
      '🇨🇭',
      '🇮🇪',
    ],
    enTerms: [
      'UK',
      'DE',
      'FR',
      'NL',
      'CH',
      'IE',
      'EU',
      'United\\s?Kingdom',
      'Britain',
      'London',
      'Germany',
      'Frankfurt',
      'France',
      'Paris',
      'Netherlands',
      'Amsterdam',
      'Switzerland',
      'Ireland',
    ],
  },
};

export const RESIDENTIAL_SPEC = {
  cnTerms: ['家宽', '家寬', '住宅', '原生', '商宽', '商寬', '独享', '獨享'],
  enTerms: ['ISP', 'Residential', 'Native', 'Hinet'],
};

function buildSpecCore(spec, dialect) {
  const cnPart = spec.cnTerms.join('|');
  const enUnion = spec.enTerms.join('|');
  const enPart =
    dialect === 're2'
      ? `(^|[^A-Za-z])(${enUnion})([^A-Za-z]|$)`
      : `(?<![A-Za-z])(${enUnion})(?![A-Za-z])`;
  return `${cnPart}|${enPart}`;
}

export function buildInfoCore() {
  return INFO_KEYWORDS.join('|');
}

export function buildFlclashPatterns(starPattern = STAR_DEFAULT_PATTERN) {
  const infoCore = buildInfoCore();
  const regularExclude = `(?i)${starPattern}|${HIGH_MULTIPLIER_CORE}`;
  const hkCore = buildSpecCore(REGION_SPECS.hk, 're2');
  const jpCore = buildSpecCore(REGION_SPECS.jp, 're2');
  const sgCore = buildSpecCore(REGION_SPECS.sg, 're2');
  const usCore = buildSpecCore(REGION_SPECS.us, 're2');
  const euCore = buildSpecCore(REGION_SPECS.eu, 're2');
  const residentialCore = buildSpecCore(RESIDENTIAL_SPEC, 're2');

  return {
    infoCore,
    infoExclude: `(?i)${infoCore}`,
    star: starPattern,
    highMultiplierCore: HIGH_MULTIPLIER_CORE,
    highMultiplier: `(?i)${HIGH_MULTIPLIER_CORE}`,
    autoExclude: regularExclude,
    regions: {
      hk: { filter: `(?i)${hkCore}`, excludeFilter: regularExclude, core: hkCore },
      jp: { filter: `(?i)${jpCore}`, excludeFilter: regularExclude, core: jpCore },
      sg: { filter: `(?i)${sgCore}`, excludeFilter: regularExclude, core: sgCore },
      us: { filter: `(?i)${usCore}`, excludeFilter: regularExclude, core: usCore },
      eu: { filter: `(?i)${euCore}`, excludeFilter: regularExclude, core: euCore },
    },
    otherExcludeCore: `${hkCore}|${jpCore}|${sgCore}|${usCore}|${euCore}`,
    otherExclude: `(?i)${starPattern}|${HIGH_MULTIPLIER_CORE}|${hkCore}|${jpCore}|${sgCore}|${usCore}|${euCore}`,
    residential: `(?i)${residentialCore}`,
  };
}

export function buildEgernPatterns(starPattern = STAR_DEFAULT_PATTERN) {
  const infoCore = buildInfoCore();
  const regularPrefix = `(?i)^(?!.*(${starPattern}|${HIGH_MULTIPLIER_CORE})).*`;
  const hkCore = buildSpecCore(REGION_SPECS.hk, 'pcre');
  const jpCore = buildSpecCore(REGION_SPECS.jp, 'pcre');
  const sgCore = buildSpecCore(REGION_SPECS.sg, 'pcre');
  const usCore = buildSpecCore(REGION_SPECS.us, 'pcre');
  const euCore = buildSpecCore(REGION_SPECS.eu, 'pcre');
  const residentialCore = buildSpecCore(RESIDENTIAL_SPEC, 'pcre');

  return {
    infoExclude: `(?i)^(?!.*(${infoCore})).*$`,
    star: starPattern,
    autoFilter: `${regularPrefix}$`,
    regions: {
      hk: `${regularPrefix}(${hkCore})`,
      jp: `${regularPrefix}(${jpCore})`,
      sg: `${regularPrefix}(${sgCore})`,
      us: `${regularPrefix}(${usCore})`,
      eu: `${regularPrefix}(${euCore})`,
    },
    otherFilter: `(?i)^(?!.*(${starPattern}|${HIGH_MULTIPLIER_CORE}|${hkCore}|${jpCore}|${sgCore}|${usCore}|${euCore})).*$`,
    residential: `(?i)${residentialCore}`,
    highMultiplier: `(?i)${HIGH_MULTIPLIER_CORE}`,
  };
}
