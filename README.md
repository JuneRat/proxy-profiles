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

**首次使用只导入下面的一份主配置。** 已经添加过订阅或节点的用户，请先看[旧版迁移](#旧版迁移)。

1. 在「工具 → … → 下载配置」粘贴对应版本的链接。主配置会自动引用同版本模块。
2. 到「工具 → 策略组 → 所有节点」添加订阅 URL 并保存。使用 Sub-Store 时，选择 Egern 格式的组合订阅（`target=Egern`）。独立订阅可继续添加到 `urls`，本地自建节点可通过 `policies` 按名称加入。详见 [Egern 策略组文档](https://egernapp.com/zh-CN/docs/configuration/policy_groups/)。
3. 在「工具 → 模块」确认同版本的「代理分流」已启用并加载成功。模块首次下载失败时，主配置仅有「节点选择」兜底，分类分流、广告过滤和模块中的 DNS 设置尚未生效。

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

#### 更新范围

| 内容 | 位置 | 更新方式 |
| :--- | :--- | :--- |
| 自建节点、订阅地址、策略组、筛选条件、基础设置与最终兜底 | 本地主配置 | 由用户维护，模板没有配置 `auto_update` |
| 订阅返回的节点 | 「所有节点」 | 每 12 小时检查 |
| DNS 解析与分流、广告过滤、规则顺序 | [Lite 模块](egern/modules/lite.yaml) / [Default 模块](egern/modules/default.yaml) / [Full 模块](egern/modules/full.yaml) | 每 24 小时检查 |
| 第三方规则集 | MetaCubeX、Sukka | 每 12 或 24 小时检查 |

日常更新由 [Egern 远程模块](https://egernapp.com/zh-CN/docs/configuration/modules/) 完成。不要将 `egern/modules/` 下的文件作为主配置导入，也不要开启整份主配置的自动替换。保留模板中的策略组名称，包括隐藏组，以便远程规则能找到出口。将来若要更换版本或更新策略组结构，请单独迁移本地设置。

#### 旧版迁移

旧版单文件不会自动切换到模块。**先导出本地备份，保留原配置，避免直接用空模板覆盖自己的订阅。** 备份含有私人信息，请勿上传仓库。

从上版 6 / 10 / 18 组的同名模板迁移时，可在本地副本中完成以下操作。

1. 保留自己的 `proxies`、`policy_groups`（含「所有节点」的 `urls` 和 `policies`）和其他个人设置。对照同版本的新主配置，将其 `modules` 中的「代理分流」条目加入本地配置。已有 `modules` 时追加到列表即可。
2. 移除旧模板内置的 `dns` 和内置分流规则，保留自己的定制项与唯一的末条 `default → 节点选择`。不要同时保留两套内置规则。若曾为整份模板设置 `auto_update`，请一并移除该设置。
3. 启用副本，确认模块、订阅节点、自建节点和分流结果均正常后再停用旧配置。更早版本或跨版本迁移时，建议在新模板副本中恢复自己的订阅、节点和自定义项，保留新模板的策略组结构。

### 节点选择

- 「自动选择」使用 Smart，地区组按延迟选路。两者都排除名称包含 `✨` 或能识别为高倍率（如 `1.05x`、`2 倍`）的节点。只有这些节点时，请手动选择「精选节点」或「所有节点」中的具体节点。
- 「精选节点」按 `✨` 筛选并手动选择。需要固定出口时，先选定具体节点，再将 AI 或金融服务指向该组。FlClash 覆写可通过 `starPattern` 修改筛选条件。
- 两端 YAML 和含 `proxy-providers` 的覆写默认让 AI、媒体跟随「节点选择」。FlClash 默认覆写在平铺订阅中优先为 AI 选择有节点的精选组，其次是美国组。媒体和电报优先选有节点的新加坡组。没有对应节点时跟随「节点选择」。

### Sub-Store（可选）

下列脚本可在生成文件时注入订阅或补全指纹。直接在 Egern 的「所有节点」添加订阅时，无需运行注入脚本。

- 用此脚本注入订阅地址 `https://raw.githubusercontent.com/JuneRat/proxy-profiles/main/scripts/substore-inject.js#url=<订阅地址>&target=ClashMeta`（Egern 改 `target=Egern`）
- 用此脚本补全 uTLS 指纹 `https://raw.githubusercontent.com/JuneRat/proxy-profiles/main/scripts/substore-fingerprint.js#fp=chrome&target=ClashMeta`

## 维护与验证

修改 `shared/` 后执行 `npm run build` 生成 12 份文件。`npm run check` 离线校验产物、两端分组、节点筛选和覆写行为，并检查每对 Egern 主配置与模块的更新范围、规则顺序及出口引用。仅使用 Node.js 内置模块。

```sh
CONCORD_BIN=/path/to/concord npm run test:concord
MIHOMO_BIN=/path/to/mihomo npm run test:mihomo
MIHOMO_BIN=/path/to/mihomo npm run upstream
```

内核检查用模拟订阅加载模板及覆写结果。每周巡检会下载公开规则、GeoIP 和图标，检查 Egern 规则文本体积及常用域名的首个匹配策略。发布后可用 `npm run upstream -- --published` 复现每周巡检中的线上模块比对。未设置 `MIHOMO_BIN` 时，域名匹配检查仅覆盖 Egern。结果不包含设备上的 DNS、IP 路由和网络连通性。

### 自动刷新 jsDelivr

推送到 `JuneRat/proxy-profiles` 的 `main` 分支并通过配置和内核检查后，GitHub Actions 会比较整次推送前后的文件内容，只刷新有变化的 `@main` 地址。范围包括两端的 12 份产物、`rules/` 下的三份列表和两个 Sub-Store 脚本。新增和删除都会刷新，改名会检查新旧路径。只改文档或在同次推送中撤销改动时，刷新请求数为零。

在 Actions 的 **Refresh changed jsDelivr files** 中可查看刷新列表。遇到限流可稍后重跑失败的任务。刷新仅影响 jsDelivr 缓存，GitHub Raw 和客户端本地缓存不受影响，Egern 仍按模块的更新周期拉取。

本地运行 `npm run test:cdn` 可离线测试。用下面的命令预览最近一次提交的刷新范围，不会发送请求。

```sh
node scripts/purge-cdn.mjs "$(git rev-parse HEAD^)" "$(git rev-parse HEAD)"
```

[MIT](LICENSE)
