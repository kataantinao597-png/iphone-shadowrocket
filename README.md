# iPhone Shadowrocket 个人远程托管极简分流配置

一份基于小火箭原生默认配置底座、专为 iPhone 打造的极轻、高丝滑远程托管配置——**仅额外分离出单一 `AI` 手动策略组**，其余全部保持默认配置般的原生速度与手感。

## 核心特点

- **原版极速底座**：100% 沿用小火箭默认配置的 `[General]` 参数（`bypass-system = true`、`dns-server = system`、`ipv6 = false`、不拦截 QUIC/HTTP3）与约 700 行纯本地规则——**零远程 `RULE-SET`、零后台 `url-test` 测速**，X / YouTube / 国内 App 响应极快。
- **首页 `PROXY` 直控日常流量**：X（Twitter）、YouTube、Telegram、Instagram、Netflix、Cloudflare 等日常服务以及 `FINAL` 全部走 `PROXY`（即你在小火箭首页点选的节点）。
- **单一 `AI` 手动策略组**：
  - 全部 AI 域名（Gemini、ChatGPT、Claude、Meta AI / Muse、Grok、Perplexity、Copilot、Cursor 等）、Google 核心域名（账号/登录等，排除 YouTube）以及 Meta / Facebook 核心域名（`meta.com` / `facebook` / `fbcdn.net`）统一走 **`AI`**，避免 Gemini 锁区或 Muse WebSocket 出口分裂断连。
  - **YouTube** 规则独立前置到 `PROXY`，看视频不会被拖去 AI 节点。
  - `AI` 组自动排除香港节点与公告说明项，**完整保留你的非香港节点与链式静态家宽**（如 `美国AT&T静态十一【小白勿选无法直连】`），纯手动选择、不乱跳 IP。
- **纯净安全**：无去广告、无 `[MITM]`、不装 HTTPS 证书，GitHub Actions 在每次推送时自动校验推送质量。

## 订阅链接

- **主用（jsDelivr CDN，推荐）**：
  `https://fastly.jsdelivr.net/gh/kataantinao597-png/iphone-shadowrocket@main/iphone-shadowrocket.conf`
- **备用（GitHub Raw，立即可拉最新提交）**：
  `https://raw.githubusercontent.com/kataantinao597-png/iphone-shadowrocket/main/iphone-shadowrocket.conf`

## iPhone 导入与使用步骤

1. 打开 iPhone 上的 **Shadowrocket（小火箭）** → 底部 **配置** Tab → 点击右上角 **`+`**。
2. 粘贴上面的 **订阅链接** → 点击 **下载** → 点击该配置 → 选择 **使用配置**。
3. 选点方式（只需要做这一步）：
   - **日常流量**：直接在小火箭 **首页** 点选你顺手的节点（即 `PROXY`），刷 X / 看 YouTube 全部直接走这里。
   - **AI 专用**：进入 **策略组 → `AI`**，选一个干净的非香港节点（如链式静态家宽节点或美/日/新/台节点；如使用不可直连的静态家宽，请先在首页该节点右侧 `ⓘ` → **代理通过** 中选好前置中转节点）。
4. 之后如需更新配置：在 **配置** Tab 点配置文件右侧 **`ⓘ` → 更新**。

## 本地校验

```bash
# 离线校验配置结构、AI 策略组正则、规则唯一性与优先级、隐私红线
python validate.py iphone-shadowrocket.conf

# 在线校验 update-url 可达性
python validate.py iphone-shadowrocket.conf --net
```
