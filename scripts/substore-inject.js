/**
 * Sub-Store 文件脚本：向 FlClash / Egern 配置模板注入真实订阅链接。
 *
 * 适用模板：
 * - flclash/profiles/{default,full,lite}.yaml （替换 `__SUB_STORE_URL__`，建议 #target=ClashMeta）
 * - egern/profiles/{default,full,lite}.yaml   （注入 `urls: []` 或替换 `__SUB_STORE_URL__`，建议 #target=Egern）
 *
 * 使用方式（Sub-Store -> 文件 -> 新建「文件」-> 添加「脚本操作」）：
 * 1. 远程脚本（推荐，仓库完全脱敏，且传 `#target=` 时无需手动 URL 编码 `?` 和 `=`）：
 *    https://raw.githubusercontent.com/JuneRat/proxy-profiles/main/scripts/substore-inject.js#url=<组合订阅链接>&target=ClashMeta
 * 2. 本地内联脚本：
 *    粘贴本文件到 Sub-Store 本地脚本，并填写下方 DEFAULT_SUB_URL / DEFAULT_TARGET。
 */

const PLACEHOLDER = '__SUB_STORE_URL__';
const EMPTY_URLS_RE = /^([ \t]*)urls:\s*\[\s*\]/m;
const DEFAULT_SUB_URL = '';
const DEFAULT_TARGET = '';

const raw = typeof $content === 'string' && $content.length > 0 ? $content : ($files && $files[0]) || '';
if (!raw) {
  throw new Error('[substore-inject] 模板内容为空，请检查 Sub-Store「文件」的来源配置');
}

const args = typeof $arguments === 'object' && $arguments !== null ? $arguments : {};
let subUrl = String(args.url || DEFAULT_SUB_URL).trim();
const target = String(args.target || DEFAULT_TARGET).trim();

if (!subUrl || subUrl === PLACEHOLDER) {
  throw new Error('[substore-inject] 缺少订阅链接：请通过脚本参数 `#url=...` 传入，或在本地脚本中填写 DEFAULT_SUB_URL');
}

if (target) {
  const escapedTarget = target.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const hasQueryTarget = /[?&]target=/i.test(subUrl);
  const hasPathTarget = new RegExp(`/${escapedTarget}(?:\\?.*)?$`, 'i').test(subUrl);
  if (!hasQueryTarget && !hasPathTarget) {
    subUrl += `${subUrl.includes('?') ? '&' : '?'}target=${encodeURIComponent(target)}`;
  }
}

if (raw.includes(PLACEHOLDER)) {
  $content = raw.replaceAll(PLACEHOLDER, subUrl);
} else if (EMPTY_URLS_RE.test(raw)) {
  const escapedYaml = subUrl.replace(/'/g, "''");
  $content = raw.replace(EMPTY_URLS_RE, (_, indent) => `${indent}urls:\n${indent}  - '${escapedYaml}'`);
} else {
  throw new Error(`[substore-inject] 未在模板中找到 ${PLACEHOLDER} 或空 urls: []`);
}
