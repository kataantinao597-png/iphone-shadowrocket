# Shadowrocket v2

[下载主配置](https://raw.githubusercontent.com/kataantinao597-png/iphone-shadowrocket/main/v2/XiaoHao-5G-DoH-v2.conf) · [查看自动检查](https://github.com/kataantinao597-png/iphone-shadowrocket/actions/workflows/shadowrocket-v2.yml)

建议使用 Shadowrocket 2.2.92 或更新版本。版本记录见 [App Store](https://apps.apple.com/us/app/shadowrocket/id932747118)，参数使用方式参考 [LOWERTOP 社区手册](https://github.com/LOWERTOP/Shadowrocket)。本目录独立于根目录的旧版配置。

## 使用

1. 保留旧配置，在首页选择一个可用节点，确认订阅已更新。配置页用“从云导入”选本地文件，或用右上角加号下载上方链接。点“使用配置”，把全局路由设为“配置”。
2. 在“配置 → 规则集 URL”确认 15 份资源都成功，必要时重新编译。请先关闭会接管 DNS、覆写策略或改变出口的模块再检查。
3. 在代理分组内分别为主要服务固定节点。PROXY 跟随首页。分组按备注过滤本地和订阅节点，无定时测速。若客户端只显示筛选结果，请直接点选节点。建议关闭简单模式、启用回退和测试后自动选最快节点。订阅改名、重名、移除节点或重编译后，请检查已选出口。节点名称固定也不能保证服务商分配的公网 IP 固定。
4. 订阅和配置资源分开更新。希望保留本地修改时，请导入本地文件或复制为本地副本，确认没有主配置更新地址。打开系统后台 App 刷新，再到应用自动更新中开启配置和订阅，分别设置周期。远程配置更新可能覆盖本地修改。遇到异常可立即切回旧配置。

## 规则和边界

- 高频域名与必要例外写在主文件。ChatGPT 包括 OpenAI 核心、文件和指定验证主机。X 包括 Grok。Muse 包括 Meta 家族。若分组选择不同节点，共用登录、Apple 设备认证、内嵌网页和其他第三方资源可能走各自的策略。Apple 直连，海外影音共用一个选择，海外支付、电商与未分类域名跟随首页。
- 直连域名使用两条国内 DoH。代理目标优先由节点解析。额外 DNS 查询与备用 DoH 请求使用首页节点。为避免递归，入口域名由国内 DoH 解析。传统 53 端口配置了常见目标劫持和剩余连接拒绝。局域网发现保留系统通道。阻止非 A/AAAA 查询可能影响个别 TXT、SRV 或服务发现。IP 规则均带 `no-resolve`。本方案不保证第三方应用自带解析、系统例外、裸 IP、节点上游或运营商侧的行为。
- 代理路径限制 QUIC。不支持 UDP 时拒绝转发。语音需要支持 UDP 的节点，参考 [OpenAI 网络建议](https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps)。语音清单按 IP 匹配，其他协议访问同一 IP 也可能使用同一组。选用自带 DNS 或隧道的协议时请实测。配置不需要证书、解密、脚本或访问订阅凭据。

## 数据和生成方式

| 文件 | 来源与处理 |
|---|---|
| 主要服务、China | [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) 的指定分类。保留精确域名和后缀，处理分类引用与地区标签，忽略上游正则，按本地规则和优先级去重。保留 [MIT 许可](LICENSE-DLC.txt)。 |
| LongTail | [dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list) 和 [国内增补原始表](https://raw.githubusercontent.com/1017737237/-/main/anywhere-direct.arrs) 同时列出的域名，仅扩展 com、net、org、edu、tech、xin，去掉已覆盖、冲突和高风险模式。按以点开头的后缀域名集输出。保留 [上游许可](LICENSE-Felix.txt)。两个来源可能共享底层数据。 |
| AnywhereDirect | 读取仓库原有的 [精确增补](../generated/AnywhereDirect.list)，再次核对原始域名条目、已知海外服务和本地覆盖。仅精确匹配，不扩展子域名。 |
| Muse | 在 [现有同步结果](../rules/Muse.list) 上叠加 Meta 分类和本地保护。[原始源](https://node.shu888.top:9443/rules/Meta-Apps.arrs) 由原工作流维护。 |
| OpenAI、Telegram、X | 分别使用 [OpenAI 语音网段](https://openai.com/chatgpt-voice.json)、[Telegram 网段](https://core.telegram.org/resources/cidr.txt) 与主文件内的 X 地址段。X 地址段为 [SynlenceRule Twitter](https://github.com/SynlenceLab/SynlenceRule/tree/main/Rules/Shadowrocket/Twitter) 的静态参考，域名独立更新。 |

工作流按 UTC 每天 02:17、08:17、14:17、20:17 计划运行。原来的两个同步任务各自运行，上游变化传到手机可能需要多个周期。GitHub 可能延迟或跳过定时任务，公开仓库长期无活动时需留意[定时失效条件](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)。源不可用、格式突变、规则大幅变化、匹配失败或分支竞争时不强推，留用上次成功结果。在 Actions 页面查看失败步骤，确认后可手动运行。更新任务只提交 `v2/rules/*.list`。

## 验证

在仓库根目录使用 Python 3.12，无第三方依赖。

```sh
python3 v2/check.py
python3 v2/test_rules.py
python3 v2/build.py
python3 v2/check.py
python3 validate.py iphone-shadowrocket.conf
```

前两条使用仓库快照。build 联网获取公共数据，在验证通过后重新生成本地规则，不执行远端代码。测试按样本模拟域名、显式网段、端口和策略优先级，仅对给定国家标签模拟 GeoIP。请在真机使用测试规则、代理日志及 DNS 日志验证编译、节点和实际请求。不要向仓库提交订阅地址、设备信息或真实日志。
