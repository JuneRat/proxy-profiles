/**
 * Sub-Store 节点脚本：为未指定 `client-fingerprint` 的 TLS 节点补充默认 uTLS 指纹。
 *
 * 替代新版 Mihomo 已移除的顶层 `global-client-fingerprint`，保留节点原有指纹不被覆盖，
 * 且仅对支持 uTLS 的协议生效（vless / vmess / trojan / anytls）。
 *
 * 使用方式（Sub-Store -> 组合订阅 / 单条订阅 -> 节点操作 -> 脚本操作）：
 * 1. 远程脚本（推荐）：
 *    https://raw.githubusercontent.com/JuneRat/proxy-profiles/main/scripts/substore-fingerprint.js
 *    可选参数：#fp=chrome&target=ClashMeta（默认 fp=chrome，仅对 ClashMeta 生效；传 target=all 则全平台生效）
 * 2. 本地内联脚本：
 *    直接粘贴本文件内容到 Sub-Store 脚本操作。
 */

function operator(proxies = [], targetPlatform) {
  const args = typeof $arguments === 'object' && $arguments !== null ? $arguments : {};
  const fp = String(args.fp || 'chrome').trim();
  const target = String(args.target || 'ClashMeta').trim();

  if (!fp) return proxies;
  if (target.toLowerCase() !== 'all' && targetPlatform && targetPlatform !== target) {
    return proxies;
  }

  return proxies.map((p) => {
    const supportsUtls =
      p.type === 'trojan' ||
      p.type === 'anytls' ||
      ((p.type === 'vless' || p.type === 'vmess') && Boolean(p.tls || p['reality-opts']));

    if (supportsUtls && !p['client-fingerprint']) {
      p['client-fingerprint'] = fp;
    }
    return p;
  });
}
