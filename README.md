# iPhone Shadowrocket 个人远程托管分流配置

一份为 iPhone Shadowrocket（小火箭）设计的纯净、防断联、白名单远程托管配置。

## 核心特点

- **远程一键更新**：托管在公开 GitHub 仓库并通过 `fastly.jsdelivr.net` CDN 加速，仓库内自托管精简 `rules/` 规则镜像（< 1MB，每周通过 GitHub Actions 自动同步上游并校验），避免上游大仓库触发 CDN 50MB 限流 403。
- **双层防断联（`fallback`）**：
  - `主力代理`：`主力手动` 优先，节点超时/失效时自动切换至 `自动选择` 与各地区测速组，恢复后自动切回，平时死锁手选节点不乱跳 IP。
  - `AI兜底`：`AI手动` 优先，失效时仅在美/日/新/台/欧/其他 AI 可用区之间切换，**绝不跌回香港**；`谷歌服务` 与 `Meta` 默认跟随 `AI`，避免出口分裂触发风控。
- **全倍率保留与快捷组**：完整保留 `1x`、`3x`、`6x` 及家宽节点；`主力手动` 完整保留订阅内所有节点与公告说明；额外提供 `省流节点`（仅 `1x`）与 `家宽节点` 快捷组，方便给高流量 App 一键省流或解锁流媒体。
- **纯净安全基线**：白名单模式（国内常见服务与 `GEOIP,CN` 直连，漏网走 `主力代理`）、无去广告、无 MITM / HTTPS 证书、关闭 IPv6、国内 DoH + 明文 DNS 劫持、代理链路屏蔽 QUIC、STUN 防 WebRTC 泄漏。

## 订阅链接

- **主用（jsDelivr CDN，推荐）**：
  `https://fastly.jsdelivr.net/gh/kataantinao597-png/iphone-shadowrocket@main/iphone-shadowrocket.conf`
- **备用（GitHub Raw）**：
  `https://raw.githubusercontent.com/kataantinao597-png/iphone-shadowrocket/main/iphone-shadowrocket.conf`

## iPhone 导入与使用步骤

1. 打开 iPhone 上的 **Shadowrocket（小火箭）** → 底部 **配置** Tab → 点击右上角 **`+`**。
2. 粘贴上面的 **主用 CDN 订阅链接** → 点击 **下载**。
3. 下载完成后点击该配置 → 选择 **使用配置**。
4. 在策略组页面只需完成一次首次选点：
   - 进入 **`主力手动`**：挑选你日常最顺手的节点（用于普通国外流量）。
   - 进入 **`AI手动`**：挑选一个干净的美国/日本/新加坡/台湾等 AI 可用节点（用于 ChatGPT / Claude / Gemini / Meta AI 等）。
5. 之后如需更新配置：在 **配置** Tab 点击配置文件右侧 **`ⓘ`** → **更新**（也可在 GitHub Actions 页面手动触发 `Sync Shadowrocket Rules` 立即同步最新上游规则）。

## 日常微调技巧

- **看 4K 视频想省流**：在策略组里将 `YouTube` 或 `Netflix` 从默认的 `主力代理` 切到 **`省流节点`**（仅 `1x` 倍率）。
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
