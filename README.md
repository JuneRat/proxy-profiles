# proxy-profiles

FlClash（Concord）与 Egern 共用一套分流顺序。日常使用推荐 `default`，只需单独设置 AI 和媒体出口时选 `lite`。

## 版本

| 版本 | 说明 | FlClash 覆写 | FlClash 模板 | Egern |
| :--- | :--- | :--- | :--- | :--- |
| `default` | 10 组 · 精简版加香港、日本、新加坡、美国 | [`default.js`](flclash/overrides/default.js) | [`default.yaml`](flclash/profiles/default.yaml) | [`default.yaml`](egern/profiles/default.yaml) |
| `full` | 18 组 · 日常版加电报、游戏、金融、开发、欧洲、其他、家宽、高倍率 | [`full.js`](flclash/overrides/full.js) | [`full.yaml`](flclash/profiles/full.yaml) | [`full.yaml`](egern/profiles/full.yaml) |
| `lite` | 6 组 · 节点选择、自动选择、精选节点、AI 服务、国际媒体、所有节点 | [`lite.js`](flclash/overrides/lite.js) | [`lite.yaml`](flclash/profiles/lite.yaml) | [`lite.yaml`](egern/profiles/lite.yaml) |

表中统计模板的可见组。「全球直连」与「广告拦截」默认隐藏。FlClash 覆写脚本会根据平铺订阅裁剪空组，实际看到的分组可能更少。

## 分流方式

- 业务域名由 [MetaCubeX](https://github.com/MetaCubeX/meta-rules-dat) 与 [Sukka](https://ruleset.skk.moe/) 识别。两端只保留 DNS 上游、内网、Wi-Fi 认证和 `.cn` 等基础规则。Egern 使用 [Loyalsoldier](https://github.com/Loyalsoldier/geoip) 的中国与私有网段数据库。
- AI、国际媒体优先于通用厂商规则。Apple Intelligence、Copilot 进入「AI 服务」，YouTube 进入「国际媒体」。开发规则优先于微软和苹果，GitHub 与 Apple Developer 随开发服务分流。
- 精简版和日常版的电报、海外游戏平台和开发服务跟随「节点选择」。完整版可单独调整这三类服务和金融服务。命中游戏下载 CDN 和国内游戏平台的流量直连。两端使用的上游格式和覆盖范围有差异。FlClash 额外使用 Sukka 的游戏下载域名集，Egern 使用 MetaCubeX 的平台下载规则。
- 微软和苹果通用服务默认直连，TestFlight 也随苹果规则直连。普通 Google 搜索和未命中的流量走「节点选择」。如果个人规则仍引用旧版谷歌、微软、苹果、故障转移或漏网之鱼分组，请改用当前分组或 `DIRECT`。
- FlClash 的 DNS 默认只监听 `127.0.0.1:1053`。两端的节点域名使用国内 DNS 解析，内网与认证页使用系统 DNS。AI、媒体和开发规则优先使用海外 DNS。

## 使用

### FlClash

导入订阅后绑定对应覆写脚本。可在脚本顶部 `USER_OPTIONS` 调整开关，个人规则写入 `customRules`。使用 YAML 模板时，将 `__SUB_STORE_URL__` 替换为订阅地址或用 Sub-Store 注入。

「自动选择」默认使用 [Concord Smart](https://github.com/concord-net/concord/blob/main/docs/usage.md#smart-groups)。**标准 Mihomo** 客户端使用覆写脚本时，请把 `useSmart` 设为 `false`。使用 YAML 时，请将「自动选择」的 `type: smart` 改为 `type: url-test`。

`default`

```text
https://cdn.jsdelivr.net/gh/JuneRat/proxy-profiles@main/flclash/overrides/default.js
```

`full`

```text
https://cdn.jsdelivr.net/gh/JuneRat/proxy-profiles@main/flclash/overrides/full.js
```

`lite`

```text
https://cdn.jsdelivr.net/gh/JuneRat/proxy-profiles@main/flclash/overrides/lite.js
```

### Egern

在「工具 → 下载配置」导入对应链接，再到「策略组 → 所有节点」填入订阅地址。可在 [Egern 策略组文档](https://egernapp.com/zh-CN/docs/configuration/policy_groups/) 查看 Smart 和节点筛选的设置。

`default`

```text
https://cdn.jsdelivr.net/gh/JuneRat/proxy-profiles@main/egern/profiles/default.yaml
```

`full`

```text
https://cdn.jsdelivr.net/gh/JuneRat/proxy-profiles@main/egern/profiles/full.yaml
```

`lite`

```text
https://cdn.jsdelivr.net/gh/JuneRat/proxy-profiles@main/egern/profiles/lite.yaml
```

### 节点选择

- 「自动选择」使用 Smart，地区组按延迟选路。两者都排除名称包含 `✨` 或能识别为高倍率（如 `1.05x`、`2 倍`）的节点。只有这些节点时，请手动选择「精选节点」或「所有节点」中的具体节点。
- 「精选节点」按 `✨` 筛选并手动选择。需要固定出口时，先选定具体节点，再将 AI 或金融服务指向该组。FlClash 覆写可通过 `starPattern` 修改筛选条件。
- 两端 YAML 和含 `proxy-providers` 的覆写默认让 AI、媒体跟随「节点选择」。FlClash 默认覆写在平铺订阅中优先为 AI 选择有节点的精选组，其次是美国组。媒体和电报优先选有节点的新加坡组。没有对应节点时跟随「节点选择」。

### Sub-Store（可选）

使用下列脚本可分别更新配置和订阅。

- 用此脚本注入订阅地址 `https://raw.githubusercontent.com/JuneRat/proxy-profiles/main/scripts/substore-inject.js#url=<订阅地址>&target=ClashMeta`（Egern 改 `target=Egern`）
- 用此脚本补全 uTLS 指纹 `https://raw.githubusercontent.com/JuneRat/proxy-profiles/main/scripts/substore-fingerprint.js#fp=chrome&target=ClashMeta`

## 维护与验证

修改 `shared/` 后执行 `npm run build` 生成 9 份文件。`npm run check` 离线校验产物、两端分组、节点筛选和覆写行为。仅使用 Node.js 内置模块。

```sh
CONCORD_BIN=/path/to/concord npm run test:concord
MIHOMO_BIN=/path/to/mihomo npm run test:mihomo
MIHOMO_BIN=/path/to/mihomo npm run upstream
```

内核检查用模拟订阅加载模板及覆写结果。每周巡检会下载公开规则、GeoIP 和图标，检查 Egern 规则文本体积及常用域名的首个匹配策略。未设置 `MIHOMO_BIN` 时，域名匹配检查仅覆盖 Egern。结果不包含设备上的 DNS、IP 路由和网络连通性。

[MIT](LICENSE)
