# proxy-profiles

FlClash（Mihomo）和 Egern 的代理配置。

## 版本

| 版本 | 说明 | FlClash 覆写 | FlClash 模板 | Egern |
| :--- | :--- | :--- | :--- | :--- |
| `default` | 日常 / 手机（谷歌、微软、苹果 + 港日新美） | [`default.js`](flclash/overrides/default.js) | [`default.yaml`](flclash/profiles/default.yaml) | [`default.yaml`](egern/profiles/default.yaml) |
| `full` | 完整版（+电报、游戏、金融、开发 + 全地区/家宽/高倍） | [`full.js`](flclash/overrides/full.js) | [`full.yaml`](flclash/profiles/full.yaml) | [`full.yaml`](egern/profiles/full.yaml) |
| `lite` | 极简版（节点、AI、媒体、兜底） | [`lite.js`](flclash/overrides/lite.js) | [`lite.yaml`](flclash/profiles/lite.yaml) | [`lite.yaml`](egern/profiles/lite.yaml) |

## 使用

**FlClash / Clash Verge Rev / Mihomo Party**

导入订阅后，绑定对应覆写脚本（顶部 `USER_OPTIONS` 可调开关和自定义规则）：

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

**Egern**

工具 → 下载配置，导入对应链接，再进策略组 `所有节点` 填入订阅地址即可：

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

**精选节点**

默认归类名称含 `✨` 的节点（如自建、AI 专用或高价线路），精选组只在这些候选节点中自动选优，不加入「自动选择」或地区池。FlClash 使用 30 分钟间隔的 URL-Test；Egern 使用 Smart，根据延迟与运行稳定性自适应选路。两者都可能更换出口 IP；AI/金融等需要固定 IP 的场景请留意。使用 FlClash 覆写脚本时，若订阅中无匹配节点会自动隐藏该分组，也可通过脚本顶部 `starPattern` 自定义匹配关键字。

**Sub-Store（可选）**

需要配置与订阅解耦自动更新时，搭配模板使用：

- 注入订阅地址：`https://raw.githubusercontent.com/JuneRat/proxy-profiles/main/scripts/substore-inject.js#url=<订阅地址>&target=ClashMeta`（Egern 改 `target=Egern`）
- 补全 uTLS 指纹：`https://raw.githubusercontent.com/JuneRat/proxy-profiles/main/scripts/substore-fingerprint.js#fp=chrome&target=ClashMeta`

规则源来自 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)、[Sukka](https://ruleset.skk.moe/) 和 [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip)。[MIT](LICENSE)
