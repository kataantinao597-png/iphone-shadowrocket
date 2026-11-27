"""Shadowrocket config validator. Usage: python validate.py <conf> [--net]"""
from __future__ import annotations

import importlib.util
import pathlib
import re
import sys
import time
import urllib.request

CDN_BASE = "https://fastly.jsdelivr.net/gh/kataantinao597-png/iphone-shadowrocket@main/"
EXPECTED_UPDATE_URL = CDN_BASE + "iphone-shadowrocket.conf"
RULES_PREFIX = CDN_BASE + "rules/"

REQUIRED_SECTIONS = ("General", "Proxy", "Proxy Group", "Rule", "Host")
FORBIDDEN_SECTIONS = ("MITM", "URL Rewrite")
BUILTIN_POLICIES = {
    "DIRECT",
    "PROXY",
    "REJECT",
    "REJECT-DICT",
    "REJECT-ARRAY",
    "REJECT-200",
    "REJECT-IMG",
    "REJECT-TINYGIF",
    "REJECT-VIDEO",
    "REJECT-DROP",
    "REJECT-NO-DROP",
}
REGION_GROUPS = (
    "香港节点",
    "台湾节点",
    "日本节点",
    "新加坡节点",
    "美国节点",
    "欧洲节点",
    "其他地区",
)
AI_REGION_GROUPS = (
    "美国节点",
    "日本节点",
    "新加坡节点",
    "台湾节点",
    "欧洲节点",
    "其他地区",
)
FOREIGN_MAIN_GROUPS = (
    "YouTube",
    "Netflix",
    "Disney+",
    "TikTok",
    "Spotify",
    "Telegram",
    "Twitter",
    "GitHub",
    "微软服务",
    "PayPal",
)
DIRECT_DEFAULT_GROUPS = ("苹果服务", "哔哩哔哩", "游戏平台")


def parse_groups(data: dict[str, list[str]]) -> dict[str, list[tuple[str, list[str], dict[str, str]]]]:
    groups: dict[str, list[tuple[str, list[str], dict[str, str]]]] = {}
    for line in data.get("Proxy Group", []):
        name, _, body = line.partition("=")
        parts = [p.strip() for p in body.split(",")]
        gtype = parts[0]
        members = [p for p in parts[1:] if "=" not in p]
        params = dict(p.split("=", 1) for p in parts[1:] if "=" in p)
        groups.setdefault(name.strip(), []).append((gtype, members, params))
    return groups


def parse_conf(path: pathlib.Path) -> dict[str, list[str]]:
    sec: str | None = None
    data: dict[str, list[str]] = {}
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"\[(.+)\]", line)
        if m:
            sec = m.group(1)
            data.setdefault(sec, [])
            continue
        if sec is not None:
            data.setdefault(sec, []).append(line)
    return data


def check_structure_and_privacy(
    conf_path: pathlib.Path, data: dict[str, list[str]], raw_text: str
) -> list[str]:
    errs: list[str] = []
    for sec in REQUIRED_SECTIONS:
        if sec not in data:
            errs.append(f"缺少必需分段: [{sec}]")
    for sec in FORBIDDEN_SECTIONS:
        if sec in data:
            errs.append(f"不应包含分段: [{sec}]")

    general = data.get("General", [])
    general_map: dict[str, str] = {}
    for line in general:
        if "=" in line:
            k, _, v = line.partition("=")
            general_map[k.strip()] = v.strip()

    expected_kv = {
        "ipv6": "false",
        "prefer-ipv6": "false",
        "block-quic": "all-proxy",
        "dns-direct-fallback-proxy": "true",
        "stun-response-ip": "1.1.1.1",
        "update-url": EXPECTED_UPDATE_URL,
    }
    for key, want in expected_kv.items():
        if general_map.get(key) != want:
            errs.append(f"[General] {key} 应为 {want}，实际为 {general_map.get(key)!r}")

    if not general_map.get("hijack-dns"):
        errs.append("[General] 缺少 hijack-dns 配置")
    dns_server = general_map.get("dns-server", "")
    if "doh.pub" not in dns_server or "dns.alidns.com" not in dns_server:
        errs.append("[General] dns-server 应包含 doh.pub 与 dns.alidns.com")

    if "raw.githubusercontent.com" in raw_text:
        errs.append("配置中不应出现 raw.githubusercontent.com")
    if "/rule/QuantumultX/" in raw_text:
        errs.append("配置中不应使用 QuantumultX 格式规则集")
    if "blackmatrix7/ios_rule_script" in raw_text:
        errs.append("配置中不应直接引用 blackmatrix7/ios_rule_script")

    rules = data.get("Rule", [])
    repo_root = conf_path.resolve().parent
    conf_rules: set[str] = set()
    for r in rules:
        parts = [p.strip() for p in r.split(",")]
        if any(p.upper().startswith("REJECT") for p in parts):
            errs.append(f"不应包含去广告/REJECT 规则: {r}")
        if parts[0] in ("RULE-SET", "DOMAIN-SET"):
            url = parts[1] if len(parts) > 1 else ""
            if not url.startswith(RULES_PREFIX):
                errs.append(f"规则集未使用自托管 jsDelivr 地址: {url}")
            else:
                rel = url[len(RULES_PREFIX) :]
                conf_rules.add(rel)
                local_file = repo_root / "rules" / rel
                if not local_file.is_file() or local_file.stat().st_size == 0:
                    errs.append(f"本地 rules/ 镜像缺失或为空: {rel}")
                else:
                    for rule_line in local_file.read_text(encoding="utf-8-sig").splitlines():
                        stripped = rule_line.strip()
                        if not stripped or stripped.startswith("#"):
                            continue
                        if any(p.strip().upper().startswith("REJECT") for p in stripped.split(",")):
                            errs.append(f"rules/{rel} 不应包含 REJECT 规则: {stripped}")
                            break

    # Three-way consistency check: .conf references == sync_rules.RULE_PATHS == rules/ files
    rules_dir = repo_root / "rules"
    disk_rules = (
        {p.relative_to(rules_dir).as_posix() for p in rules_dir.rglob("*") if p.is_file()}
        if rules_dir.is_dir()
        else set()
    )
    sync_path = repo_root / "scripts" / "sync_rules.py"
    if not sync_path.is_file():
        errs.append("缺少同步脚本: scripts/sync_rules.py")
    else:
        spec = importlib.util.spec_from_file_location("sync_rules", sync_path)
        sync_mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(sync_mod)
        sync_rules = set(sync_mod.RULE_PATHS)
        if conf_rules != sync_rules:
            errs.append(
                f".conf 与 sync_rules.py 规则清单不一致: 仅在.conf={sorted(conf_rules - sync_rules)}, 仅在sync={sorted(sync_rules - conf_rules)}"
            )
        if disk_rules != sync_rules:
            errs.append(
                f"rules/ 目录与 sync_rules.py 规则清单不一致: 仅在磁盘={sorted(disk_rules - sync_rules)}, 仅在sync={sorted(sync_rules - disk_rules)}"
            )

    # Repo-wide privacy scan across tracked/public candidate files
    for p in repo_root.rglob("*"):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(repo_root).parts
        if rel_parts[0] in (".git", ".scratch", "__pycache__", "rules"):
            continue
        if p.suffix.lower() not in (".conf", ".py", ".md", ".yml", ".yaml", ".txt", ""):
            continue
        try:
            content = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        low = content.lower()
        # Split literals to avoid self-matching this validator file.
        forbidden_brand = "su" + "fe"
        hardcoded_prefix = "policy-select-name=" + "\u3010"
        if forbidden_brand in low:
            errs.append(f"隐私红线：文件 {p.name} 包含禁止的机场词条")
        if hardcoded_prefix in content:
            errs.append(f"隐私红线：文件 {p.name} 包含硬编码节点名")
        if re.search(r"(?:https?://[^\s]+(?:subscribe|sub\?|token=))", low):
            errs.append(f"隐私红线：文件 {p.name} 疑似包含订阅链接或 token")

    return errs


def check_proxy_groups(
    groups: dict[str, list[tuple[str, list[str], dict[str, str]]]]
) -> list[str]:
    errs: list[str] = []
    names = set(groups)

    for name, defs in groups.items():
        if len(defs) > 1:
            errs.append(f"重复策略组名: {name}")
        typ, members, params = defs[0]
        if not members and "policy-regex-filter" not in params:
            errs.append(f"策略组 {name} 既无成员也无 policy-regex-filter")
        for m in members:
            if m not in names and m not in BUILTIN_POLICIES:
                errs.append(f"策略组 {name} 引用了未定义成员: {m}")

    # Cycle detection (DFS)
    def visit(node: str, stack: list[str]) -> None:
        if node in stack:
            errs.append("策略组引用成环: " + " -> ".join(stack + [node]))
            return
        for m in groups.get(node, [("", [], {})])[0][1]:
            if m in names:
                visit(m, stack + [node])

    for name in names:
        visit(name, [])

    def get_def(name: str) -> tuple[str, list[str], dict[str, str]] | None:
        defs = groups.get(name)
        return defs[0] if defs else None

    main_manual = get_def("主力手动")
    if not main_manual or main_manual[0] != "select":
        errs.append("缺少 select 类型的 主力手动")
    else:
        if main_manual[2].get("select") != "0":
            errs.append("主力手动 应包含 select=0")
        if main_manual[2].get("policy-regex-filter") != ".*":
            errs.append("主力手动 应使用 policy-regex-filter=.* 以保留所有节点与说明")

    main_proxy = get_def("主力代理")
    expected_main_members = ["主力手动", "自动选择", *REGION_GROUPS, "PROXY"]
    if not main_proxy or main_proxy[0] != "fallback":
        errs.append("缺少 fallback 类型的 主力代理")
    else:
        if main_proxy[2].get("interval") != "300" or main_proxy[2].get("timeout") != "5":
            errs.append("主力代理 应配置 interval=300 与 timeout=5")
        if main_proxy[1] != expected_main_members:
            errs.append(f"主力代理 成员顺序应为 {expected_main_members}，实际为 {main_proxy[1]}")

    ai_manual = get_def("AI手动")
    if not ai_manual or ai_manual[0] != "select":
        errs.append("缺少 select 类型的 AI手动")
    else:
        if ai_manual[2].get("select") != "0":
            errs.append("AI手动 应包含 select=0")
        if "policy-regex-filter" not in ai_manual[2]:
            errs.append("AI手动 应配置 policy-regex-filter")

    ai_fallback = get_def("AI兜底")
    expected_ai_members = ["AI手动", *AI_REGION_GROUPS]
    forbidden_ai = {"香港节点", "自动选择", "主力手动", "主力代理", "PROXY"}
    if not ai_fallback or ai_fallback[0] != "fallback":
        errs.append("缺少 fallback 类型的 AI兜底")
    else:
        if ai_fallback[2].get("interval") != "300" or ai_fallback[2].get("timeout") != "5":
            errs.append("AI兜底 应配置 interval=300 与 timeout=5")
        if ai_fallback[1] != expected_ai_members:
            errs.append(f"AI兜底 成员顺序应为 {expected_ai_members}，实际为 {ai_fallback[1]}")
        if forbidden_ai & set(ai_fallback[1]):
            errs.append(f"AI兜底 不得包含受限或混合组: {sorted(forbidden_ai & set(ai_fallback[1]))}")

    ai_group = get_def("AI")
    if not ai_group or ai_group[0] != "select" or ai_group[2].get("policy-select-name") != "AI兜底":
        errs.append("AI 应为 select 且默认 policy-select-name=AI兜底")
    elif forbidden_ai & set(ai_group[1]):
        errs.append(f"AI 组不应包含香港或主力/自动混合组: {sorted(forbidden_ai & set(ai_group[1]))}")

    for gname in ("谷歌服务", "Meta"):
        gdef = get_def(gname)
        if not gdef or gdef[0] != "select" or gdef[2].get("policy-select-name") != "AI":
            errs.append(f"{gname} 应为 select 且默认 policy-select-name=AI")

    for gname in FOREIGN_MAIN_GROUPS:
        gdef = get_def(gname)
        if not gdef or gdef[0] != "select" or gdef[2].get("policy-select-name") != "主力代理":
            errs.append(f"{gname} 应为 select 且默认 policy-select-name=主力代理")
        elif "省流节点" not in gdef[1] or "家宽节点" not in gdef[1]:
            errs.append(f"{gname} 应包含 省流节点 与 家宽节点 快捷选项")

    for gname in DIRECT_DEFAULT_GROUPS:
        gdef = get_def(gname)
        if not gdef or gdef[0] != "select" or gdef[2].get("policy-select-name") != "DIRECT":
            errs.append(f"{gname} 应为 select 且默认 policy-select-name=DIRECT")

    for gname in ("自动选择", *REGION_GROUPS):
        gdef = get_def(gname)
        if not gdef or gdef[0] != "url-test":
            errs.append(f"{gname} 应为 url-test")
        else:
            params = gdef[2]
            if (
                params.get("tolerance") != "150"
                or params.get("interval") != "300"
                or params.get("timeout") != "5"
                or params.get("select") != "0"
            ):
                errs.append(f"{gname} 应配置 interval=300, tolerance=150, timeout=5, select=0")

    for gname in ("省流节点", "家宽节点"):
        gdef = get_def(gname)
        if not gdef or gdef[0] != "select":
            errs.append(f"{gname} 应为 select")
        else:
            if gdef[2].get("select") != "0" or "policy-regex-filter" not in gdef[2]:
                errs.append(f"{gname} 应包含 select=0 与 policy-regex-filter")

    return errs


def check_regex_fixtures(
    groups: dict[str, list[tuple[str, list[str], dict[str, str]]]]
) -> list[str]:
    errs: list[str] = []
    compiled: dict[str, re.Pattern[str]] = {}
    for name, defs in groups.items():
        pat = defs[0][2].get("policy-regex-filter")
        if pat:
            try:
                compiled[name] = re.compile(pat)
            except re.error as exc:
                errs.append(f"策略组 {name} 正则编译失败: {exc}")
    if errs:
        return errs

    info_nodes = (
        "公告官网地址：example.com",
        "联通移动用中转，全红更新订阅",
        "官网地址防失联发布页：example.org",
        "到期日期：2026-12-31",
        "剩余流量：100GB",
        "美国AT&T静态十一【小白勿选无法直连】",
    )
    # (node_name, expected_region, is_low_cost_1x, is_residential, ai_allowed)
    real_nodes = (
        ("香港动态家宽-01 hy2🇭🇰", "香港节点", True, True, False),
        ("优秀|【3x】中转|香港动态家宽-01🇭🇰", "香港节点", False, True, False),
        ("【3x】中转|香港BGPHK", "香港节点", False, False, False),
        ("【6x】透传专线|香港🇭🇰", "香港节点", False, False, False),
        ("[01]台湾hinet家宽🇨🇳hy2", "台湾节点", True, True, True),
        ("【3x】中转|台湾seednet动态家宽🇹🇼", "台湾节点", False, True, True),
        ("【6x】透传专线|台湾", "台湾节点", False, False, True),
        ("cf加速|日本樱花", "日本节点", True, False, True),
        ("【6x】透传专线|日本樱花🌸", "日本节点", False, False, True),
        ("cf加速|中转新加坡01🇸🇬", "新加坡节点", True, False, True),
        ("【6x】透传专线|新加坡01🇸🇬", "新加坡节点", False, False, True),
        ("cf加速|美国圣何塞", "美国节点", True, False, True),
        ("【十一】美国AT&T静态vless", "美国节点", True, True, True),
        ("【3X】中转|美国洛杉矶", "美国节点", False, False, True),
        ("【6X】透传专线|美国一🇺🇸", "美国节点", False, False, True),
        ("cf加速|德国🇩🇪", "欧洲节点", True, False, True),
        ("【3x】中转|英国", "欧洲节点", False, False, True),
        ("【3x】中转|英国家宽", "欧洲节点", False, True, True),
        ("【6x】透传专线|英国家宽", "欧洲节点", False, True, True),
        ("【6x】透传专线|德国🇩🇪", "欧洲节点", False, False, True),
        ("cf加速|韩国动态家宽🇰🇷", "其他地区", True, True, True),
        ("加拿大家宽🇨🇦hy2", "其他地区", True, True, True),
        ("【3x】中转|菲律宾🇵🇭", "其他地区", False, False, True),
        ("【6x】透传专线|加拿大家宽🇨🇦", "其他地区", False, True, True),
        ("【6x】透传专线|菲律宾🇵🇭", "其他地区", False, False, True),
        ("台北南港节点", "台湾节点", True, False, True),
        ("HiNet 台湾", "台湾节点", True, True, True),
        ("意大利线路", "欧洲节点", True, False, True),
        ("文莱 Brunei", "其他地区", True, False, True),
        ("测试 CHK 节点", "其他地区", True, False, True),
        ("测试 1.5x 节点", "其他地区", False, False, True),
        ("测试 2.5x 节点", "其他地区", False, False, True),
        ("测试 0.5x 节点", "其他地区", True, False, True),
    )

    all_nodes = list(info_nodes) + [n[0] for n in real_nodes]

    # 主力手动 must show every single node including info/description items
    for node in all_nodes:
        if not compiled["主力手动"].search(node):
            errs.append(f"主力手动 漏掉节点或说明项: {node}")

    # All auto / region / shortcut / AI groups must exclude every info/trap node
    filtered_groups = ("自动选择", "AI手动", "省流节点", "家宽节点", *REGION_GROUPS)
    for gname in filtered_groups:
        rx = compiled[gname]
        for node in info_nodes:
            if rx.search(node):
                errs.append(f"{gname} 误匹配公告或不可直连节点: {node}")

    for node, want_region, is_1x, is_res, ai_ok in real_nodes:
        if not compiled["自动选择"].search(node):
            errs.append(f"自动选择 误过滤可用节点: {node}")
        matched_regions = [r for r in REGION_GROUPS if compiled[r].search(node)]
        if matched_regions != [want_region]:
            errs.append(
                f"节点 {node} 地区归类错误: 期望 [{want_region}]，实际 {matched_regions}"
            )
        if bool(compiled["AI手动"].search(node)) != ai_ok:
            errs.append(f"AI手动 对 {node} 判定错误，期望 {ai_ok}")
        if bool(compiled["省流节点"].search(node)) != is_1x:
            errs.append(f"省流节点 对 {node} 判定错误，期望 {is_1x}")
        if bool(compiled["家宽节点"].search(node)) != is_res:
            errs.append(f"家宽节点 对 {node} 判定错误，期望 {is_res}")

    return errs


RULE_OPTS = {"no-resolve", "pre-matching", "extended-matching"}
AI_PINNED_DOMAINS = (
    "gemini.google.com",
    "aistudio.google.com",
    "meta.ai",
    "muse.ai",
    "metaaivm.com",
    "chatgpt.com",
    "openai.com",
    "claude.ai",
    "grok.com",
    "perplexity.ai",
    "cursor.com",
    "copilot.microsoft.com",
)
TWITTER_PINNED_DOMAINS = ("x.com", "twitter.com", "twimg.com", "t.co")
FORBIDDEN_RULES = (
    "OpenAI/OpenAI.list",
    "iab0x00/ProxyRules",
    "client-api.arkoselabs.com",
    "stripe.com",
)


def rule_policy(rule: str) -> str | None:
    parts = [p.strip() for p in rule.split(",")]
    if parts[0] == "FINAL":
        return parts[1] if len(parts) > 1 else None
    rest = [p for p in parts[2:] if p not in RULE_OPTS]
    return rest[0] if rest else None


def check_rules(
    data: dict[str, list[str]],
    groups: dict[str, list[tuple[str, list[str], dict[str, str]]]],
    raw_text: str,
) -> list[str]:
    errs: list[str] = []
    rules = data.get("Rule", [])
    names = set(groups)

    seen: set[str] = set()
    for r in rules:
        key = r.lower()
        if key in seen:
            errs.append(f"重复规则: {r}")
        seen.add(key)
        pol = rule_policy(r)
        if pol not in names and pol not in BUILTIN_POLICIES:
            errs.append(f"规则引用未定义策略: {r}")

    if not rules or rules[-1] != "FINAL,主力代理" or sum(1 for r in rules if r.startswith("FINAL,")) != 1:
        errs.append("FINAL,主力代理 必须唯一且为最后一条规则")

    def find_domain_rule_idx(domain: str) -> int | None:
        return next((i for i, r in enumerate(rules) if r.split(",")[1:2] == [domain]), None)

    first_set = next(
        (i for i, r in enumerate(rules) if r.startswith(("RULE-SET,", "DOMAIN-SET,"))),
        len(rules),
    )
    for dom in AI_PINNED_DOMAINS:
        idx = find_domain_rule_idx(dom)
        if idx is None:
            errs.append(f"缺少 AI 本地核心规则: {dom}")
        elif idx >= first_set:
            errs.append(f"AI 核心规则 {dom} 必须位于所有 RULE-SET / DOMAIN-SET 之前")
        elif rule_policy(rules[idx]) != "AI":
            errs.append(f"AI 核心规则 {dom} 应指向 AI")

    for bad in FORBIDDEN_RULES:
        if bad in raw_text:
            errs.append(f"不应包含易劫持或误杀规则: {bad}")

    for dom in TWITTER_PINNED_DOMAINS:
        idx = find_domain_rule_idx(dom)
        if idx is None or rule_policy(rules[idx]) != "Twitter":
            errs.append(f"缺少指向 Twitter 的本地核心规则: {dom}")

    def find_rule_idx(prefix: str, target_sub: str) -> int | None:
        return next(
            (i for i, r in enumerate(rules) if r.startswith(prefix) and target_sub in r),
            None,
        )

    douyin_idx = find_rule_idx("RULE-SET,", "DouYin/DouYin.list")
    tiktok_idx = find_rule_idx("RULE-SET,", "TikTok/TikTok.list")
    if douyin_idx is None or rule_policy(rules[douyin_idx]) != "DIRECT":
        errs.append("缺少指向 DIRECT 的 DouYin/DouYin.list")
    if tiktok_idx is None or rule_policy(rules[tiktok_idx]) != "TikTok":
        errs.append("缺少指向 TikTok 的 TikTok/TikTok.list")
    if douyin_idx is not None and tiktok_idx is not None and douyin_idx >= tiktok_idx:
        errs.append("DouYin/DouYin.list 必须严格排在 TikTok/TikTok.list 之前")

    paired_checks = (
        ("Apple/Apple_Domain.list", "Apple/Apple.list", "苹果服务"),
        ("Global/Global_Domain.list", "Global/Global.list", "主力代理"),
        ("China/China_Domain.list", "China/China.list", "DIRECT"),
    )
    for dom_list, rule_list, pol in paired_checks:
        di = find_rule_idx("DOMAIN-SET,", dom_list)
        ri = find_rule_idx("RULE-SET,", rule_list)
        if di is None or rule_policy(rules[di]) != pol:
            errs.append(f"缺少指向 {pol} 的 DOMAIN-SET: {dom_list}")
        if ri is None or rule_policy(rules[ri]) != pol:
            errs.append(f"缺少指向 {pol} 的 RULE-SET: {rule_list}")

    direct_checks = (
        ("RULE-SET,", "SteamCN/SteamCN.list", "DIRECT"),
        ("RULE-SET,", "AliPay/AliPay.list", "DIRECT"),
        ("RULE-SET,", "WeChat/WeChat.list", "DIRECT"),
        ("RULE-SET,", "Lan/Lan.list", "DIRECT"),
        ("GEOIP,", "GEOIP,CN,DIRECT", "DIRECT"),
        ("RULE-SET,", "BiliBili/BiliBili.list", "哔哩哔哩"),
    )
    for prefix, needle, pol in direct_checks:
        idx = find_rule_idx(prefix, needle)
        if idx is None or rule_policy(rules[idx]) != pol:
            errs.append(f"缺少指向 {pol} 的规则: {needle}")

    return errs


def check_network(data: dict[str, list[str]]) -> list[str]:
    errs: list[str] = []
    urls: list[str] = []
    for line in data.get("General", []):
        if line.startswith("update-url"):
            _, _, val = line.partition("=")
            if val.strip():
                urls.append(val.strip())
    for rule in data.get("Rule", []):
        if rule.startswith(("RULE-SET,", "DOMAIN-SET,")):
            urls.append(rule.split(",")[1].strip())

    for url in urls:
        status_or_err: object = None
        for attempt in range(3):
            try:
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": "Shadowrocket/2200 CFNetwork/1496 Darwin/23.5.0"
                    },
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    status_or_err = resp.status
            except Exception as exc:  # noqa: BLE001
                status_or_err = exc
            if status_or_err == 200:
                break
            if attempt < 2:
                time.sleep(3)
        time.sleep(0.3)
        if status_or_err != 200:
            errs.append(f"在线链接不可访问 ({status_or_err}): {url}")
    return errs


def check(path: pathlib.Path, net: bool = False) -> list[str]:
    if not path.is_file():
        return [f"配置文件不存在: {path}"]
    raw_text = path.read_text(encoding="utf-8-sig")
    data = parse_conf(path)
    groups = parse_groups(data)
    errs = check_structure_and_privacy(path, data, raw_text)
    errs.extend(check_proxy_groups(groups))
    errs.extend(check_regex_fixtures(groups))
    errs.extend(check_rules(data, groups, raw_text))
    if net:
        errs.extend(check_network(data))
    return errs


if __name__ == "__main__":
    target = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path("iphone-shadowrocket.conf")
    errors = check(target, "--net" in sys.argv)
    for err in errors:
        print("✗", err)
    print(f"\n{'通过' if not errors else f'失败：{len(errors)} 项'}")
    sys.exit(1 if errors else 0)
