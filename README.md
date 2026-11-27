# iPhone Shadowrocket 个人远程托管分流配置

一份为 iPhone Shadowrocket（小火箭）设计的纯净、防断联、白名单远程托管配置。

## 核心特点

- **远程一键更新**：托管在公开 GitHub 仓库并通过 `fastly.jsdelivr.net` CDN 加速，仓库内自托管精简 `rules/` 规则镜像（< 1MB，每周通过 GitHub Actions 自动同步上游并校验），避免上游大仓库触发 CDN 50MB 限流 403。
- **首页 `PROXY` 直控日常流量**：常见国外服务、`Global` 与 `FINAL` 全部默认走 `PROXY`（即小火箭首页选中的节点），在首页点哪个节点，日常流量就立刻切换过去，不与自定义策略组抢控制权。
- **AI 独立防断联（`fallback`）**：`AI兜底` 以 `AI手动` 优先，节点失效时仅在美/日/新/台/欧/其他 AI 可用区之间自动切换，**绝不跌回香港**（同时也支持在 `AI` 组里手动切到 `PROXY`）；`谷歌服务` 与 `Meta` 默认跟随 `AI`，避免出口分裂触发风控。
- **全倍率保留与快捷组**：完整保留 `1x`、`3x`、`6x` 及家宽节点；额外提供 `省流节点`（仅 `1x`）与 `家宽节点` 快捷组，方便给高流量 App 一键省流或解锁流媒体。
- **纯净安全基线**：白名单模式（国内常见服务与 `GEOIP,CN` 直连，漏网走 `PROXY`）、无去广告、无 MITM / HTTPS 证书、关闭 IPv6、国内 DoH + 明文 DNS 劫持、代理链路屏蔽 QUIC、STUN 防 WebRTC 泄漏。

## 订阅链接

- **主用（jsDelivr CDN，推荐）**：
  `https://fastly.jsdelivr.net/gh/kataantinao597-png/iphone-shadowrocket@main/iphone-shadowrocket.conf`
- **备用（GitHub Raw）**：
  `https://raw.githubusercontent.com/kataantinao597-png/iphone-shadowrocket/main/iphone-shadowrocket.conf`

## iPhone 导入与使用步骤

1. 打开 iPhone 上的 **Shadowrocket（小火箭）** → 底部 **配置** Tab → 点击右上角 **`+`**。
2. 粘贴上面的 **主用 CDN 订阅链接** → 点击 **下载**。
3. 下载完成后点击该配置 → 选择 **使用配置**。
4. 选点方式：
   - **日常流量**：直接在小火箭 **首页** 点选你喜欢的节点（即 `PROXY`），所有日常国外 App 会立即走你选的节点。
   - **AI 专用（只需选一次）**：进入策略组 **`AI手动`**，挑选一个干净的美国/日本/新加坡/台湾等 AI 可用节点（用于 ChatGPT / Claude / Gemini / Meta AI 等），平时即使首页切到香港节点也不会影响 AI 正常使用。
5. 之后如需更新配置：在 **配置** Tab 点击配置文件右侧 **`ⓘ`** → **更新**（也可在 GitHub Actions 页面手动触发 `Sync Shadowrocket Rules` 立即同步最新上游规则）。

## 日常微调技巧

- **看 4K 视频想省流**：在策略组里将 `YouTube` 或 `Netflix` 从默认的 `PROXY` 切到 **`省流节点`**（仅 `1x` 倍率）。
- **流媒体解锁 / 原生 IP**：将对应服务切到 **`家宽节点`** 或特定地区组（如 `台湾节点`、`日本节点`、`美国节点`）。
- **看哔哩哔哩港澳台番剧**：将 `哔哩哔哩` 从默认 `DIRECT` 切到 `香港节点` 或 `台湾节点`。

## 本地校验

```bash
# 离线校验结构、策略组 DAG、正则分类、规则优先级与隐私红线
python validate.py iphone-shadowrocket.conf

# 在线校验 update-url 与全部 37 个远程规则集（需返回 HTTP 200）
python validate.py iphone-shadowrocket.conf --net

# 手动同步上游规则至 rules/
python scripts/sync_rules.py
```
