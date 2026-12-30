"""Shadowrocket config validator. Usage: python validate.py <conf> [--net]"""
from __future__ import annotations

import pathlib
import re
import sys
import time
import urllib.request

EXPECTED_UPDATE_URL = (
    "https://fastly.jsdelivr.net/gh/kataantinao597-png/"
    "iphone-shadowrocket@main/iphone-shadowrocket.conf"
)

REQUIRED_SECTIONS = ("General", "Proxy", "Proxy Group", "Rule", "Host", "URL Rewrite")
FORBIDDEN_SECTIONS = ("MITM",)
BUILTIN_POLICIES = {"DIRECT", "PROXY"}
RULE_OPTS = {"no-resolve", "pre-matching", "extended-matching"}

AI_PINNED_DOMAINS = (
    "gemini.google.com",
    "aistudio.google.com",
    "meta.ai",
    "muse.ai",
    "metaaivm.com",
    "meta.com",
    "facebook",
    "fbcdn.net",
    "fbsbx.com",
    "chatgpt.com",
    "openai.com",
    "claude.ai",
    "grok.com",
    "perplexity.ai",
    "cursor.com",
    "copilot.microsoft.com",
    "copilot.bing.com",
)
YOUTUBE_PROXY_DOMAINS = (
    "googlevideo.com",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "youtubei.googleapis.com",
)
SOCIAL_PROXY_MATCHERS = (
    "x.com",
    "twitter.com",
    "twimg.com",
    "t.co",
    "instagram.com",
)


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


def parse_groups(
    data: dict[str, list[str]]
) -> dict[str, list[tuple[str, list[str], dict[str, str]]]]:
    groups: dict[str, list[tuple[str, list[str], dict[str, str]]]] = {}
    for line in data.get("Proxy Group", []):
        name, _, body = line.partition("=")
        parts = [p.strip() for p in body.split(",")]
        gtype = parts[0]
        members = [p for p in parts[1:] if "=" not in p]
        params = dict(p.split("=", 1) for p in parts[1:] if "=" in p)
        groups.setdefault(name.strip(), []).append((gtype, members, params))
    return groups


def rule_policy(rule: str) -> str | None:
    parts = [p.strip() for p in rule.split(",")]
    if parts[0] == "FINAL":
        return parts[1] if len(parts) > 1 else None
    rest = [p for p in parts[2:] if p not in RULE_OPTS]
    return rest[0] if rest else None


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

    general_map: dict[str, str] = {}
    for line in data.get("General", []):
        if "=" in line:
            k, _, v = line.partition("=")
            general_map[k.strip()] = v.strip()

    expected_kv = {
        "bypass-system": "true",
        "dns-server": "system",
        "fallback-dns-server": "system",
        "ipv6": "false",
        "prefer-ipv6": "false",
        "dns-direct-fallback-proxy": "false",
        "update-url": EXPECTED_UPDATE_URL,
    }
    for key, want in expected_kv.items():
        if general_map.get(key) != want:
            errs.append(f"[General] {key} 应为 {want}，实际为 {general_map.get(key)!r}")
    if "block-quic" in general_map:
        errs.append("[General] 不应设置 block-quic（会拖慢 X 等 HTTP/3 应用）")

    for r in data.get("Rule", []):
        parts = [p.strip() for p in r.split(",")]
        if parts[0] in ("RULE-SET", "DOMAIN-SET"):
            errs.append(f"极简底座不应包含远程规则集: {r}")
        if any(p.upper().startswith("REJECT") for p in parts):
            errs.append(f"不应包含去广告/REJECT 规则: {r}")

    repo_root = conf_path.resolve().parent
    # Only the generated Muse list may live in the legacy rules directory.
    rules_dir = repo_root / "rules"
    muse_list = rules_dir / "Muse.list"
    if rules_dir.is_symlink() or (rules_dir.exists() and not rules_dir.is_dir()):
        errs.append("rules/ 必须是普通目录")
    elif rules_dir.is_dir() and (
        set(rules_dir.iterdir()) != {muse_list}
        or muse_list.is_symlink()
        or not muse_list.is_file()
    ):
        errs.append("rules/ 仅允许保留普通文件 Muse.list")
    if (repo_root / "scripts" / "sync_rules.py").exists():
        errs.append("不应残留旧 scripts/sync_rules.py")

    if "raw.githubusercontent.com" in raw_text:
        errs.append("配置中不应出现 raw.githubusercontent.com")

    for p in repo_root.rglob("*"):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(repo_root).parts
        if rel_parts[0] in (".git", ".scratch", "__pycache__"):
            continue
        if p != muse_list and p.suffix.lower() not in (".conf", ".py", ".md", ".yml", ".yaml", ".txt", ""):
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
    if set(groups) != {"AI"}:
        errs.append(f"[Proxy Group] 应仅包含单一 AI 组，实际为 {sorted(groups)}")
        return errs

    defs = groups["AI"]
    if len(defs) > 1:
        errs.append("重复策略组名: AI")
    gtype, members, params = defs[0]
    if gtype != "select":
        errs.append(f"AI 应为 select，实际为 {gtype}")
    if "PROXY" not in members:
        errs.append("AI 组应包含 PROXY 备用成员")
    if params.get("select") != "0":
        errs.append("AI 组应包含 select=0")
    if "policy-regex-filter" not in params:
        errs.append("AI 组应配置 policy-regex-filter")

    return errs


def check_regex_fixtures(
    groups: dict[str, list[tuple[str, list[str], dict[str, str]]]]
) -> list[str]:
    errs: list[str] = []
    ai_defs = groups.get("AI")
    if not ai_defs:
        return errs
    pat = ai_defs[0][2].get("policy-regex-filter", "")
    try:
        rx = re.compile(pat)
    except re.error as exc:
        return [f"AI 策略组正则编译失败: {exc}"]

    excluded_nodes = (
        "公告官网地址：example.com",
        "联通移动用中转，全红更新订阅",
        "官网地址防失联发布页：example.org",
        "到期日期：2026-12-31",
        "剩余流量：100GB",
        "香港动态家宽-01 hy2🇭🇰",
        "优秀|【3x】中转|香港动态家宽-01🇭🇰",
        "【3x】中转|香港BGPHK",
        "【6x】透传专线|香港🇭🇰",
        "HK 01",
        "HongKong BGP",
        "深港专线 01",
    )
    included_nodes = (
        "美国AT&T静态十一【小白勿选无法直连】",
        "[01]台湾hinet家宽🇨🇳hy2",
        "【3x】中转|台湾seednet动态家宽🇹🇼",
        "【6x】透传专线|台湾",
        "cf加速|日本樱花",
        "【6x】透传专线|日本樱花🌸",
        "cf加速|中转新加坡01🇸🇬",
        "【6x】透传专线|新加坡01🇸🇬",
        "cf加速|美国圣何塞",
        "【十一】美国AT&T静态vless",
        "【3X】中转|美国洛杉矶",
        "【6X】透传专线|美国一🇺🇸",
        "cf加速|德国🇩🇪",
        "【3x】中转|英国",
        "【3x】中转|英国家宽",
        "【6x】透传专线|英国家宽",
        "【6x】透传专线|德国🇩🇪",
        "cf加速|韩国动态家宽🇰🇷",
        "加拿大家宽🇨🇦hy2",
        "【3x】中转|菲律宾🇵🇭",
        "【6x】透传专线|加拿大家宽🇨🇦",
        "【6x】透传专线|菲律宾🇵🇭",
        "台北南港节点",
        "HiNet 台湾",
        "意大利线路",
        "文莱 Brunei",
        "测试 CHK 节点",
        "测试 1.5x 节点",
        "测试 2.5x 节点",
        "测试 0.5x 节点",
    )

    for node in excluded_nodes:
        if rx.search(node):
            errs.append(f"AI 组误匹配应排除节点: {node}")
    for node in included_nodes:
        if not rx.search(node):
            errs.append(f"AI 组漏掉可用节点: {node}")

    return errs


def check_rules(
    data: dict[str, list[str]],
    groups: dict[str, list[tuple[str, list[str], dict[str, str]]]],
) -> list[str]:
    errs: list[str] = []
    rules = data.get("Rule", [])
    names = set(groups)

    seen_lines: set[str] = set()
    seen_matchers: set[str] = set()
    for r in rules:
        low = r.lower()
        if low in seen_lines:
            errs.append(f"重复规则行: {r}")
        seen_lines.add(low)
        parts = [p.strip() for p in r.split(",")]
        matcher_key = ",".join(parts[:2]).lower()
        if matcher_key in seen_matchers:
            errs.append(f"重复匹配规则: {r}")
        seen_matchers.add(matcher_key)
        pol = rule_policy(r)
        if pol not in names and pol not in BUILTIN_POLICIES:
            errs.append(f"规则引用未定义策略: {r}")

    if not rules or rules[-1] != "FINAL,PROXY" or sum(1 for r in rules if r.startswith("FINAL,")) != 1:
        errs.append("FINAL,PROXY 必须唯一且为最后一条规则")

    def find_matcher_idx(matcher: str) -> int | None:
        return next((i for i, r in enumerate(rules) if r.split(",")[1:2] == [matcher]), None)

    geoip_idx = find_matcher_idx("CN")
    if geoip_idx is None or rules[geoip_idx] != "GEOIP,CN,DIRECT" or geoip_idx >= len(rules) - 1:
        errs.append("GEOIP,CN,DIRECT 必须位于 FINAL,PROXY 之前")

    for dom in AI_PINNED_DOMAINS:
        idx = find_matcher_idx(dom)
        if idx is None or rule_policy(rules[idx]) != "AI":
            errs.append(f"AI 核心规则缺失或未指向 AI: {dom}")

    google_kw_idx = find_matcher_idx("google")
    if google_kw_idx is None or rule_policy(rules[google_kw_idx]) != "AI":
        errs.append("DOMAIN-KEYWORD,google 应指向 AI")

    for dom in YOUTUBE_PROXY_DOMAINS:
        idx = find_matcher_idx(dom)
        if idx is None or rule_policy(rules[idx]) != "PROXY":
            errs.append(f"YouTube 规则缺失或未指向 PROXY: {dom}")
        elif google_kw_idx is not None and idx >= google_kw_idx:
            errs.append(f"YouTube 规则 {dom} 必须严格位于 DOMAIN-KEYWORD,google,AI 之前")

    for matcher in SOCIAL_PROXY_MATCHERS:
        idx = find_matcher_idx(matcher)
        if idx is None or rule_policy(rules[idx]) != "PROXY":
            errs.append(f"社交规则应指向 PROXY: {matcher}")

    return errs


def check_network(data: dict[str, list[str]]) -> list[str]:
    errs: list[str] = []
    urls: list[str] = []
    for line in data.get("General", []):
        if line.startswith("update-url"):
            _, _, val = line.partition("=")
            if val.strip():
                urls.append(val.strip())

    for url in urls:
        status_or_err: object = None
        for attempt in range(3):
            try:
                req = urllib.request.Request(
                    url,
                    headers={"User-Agent": "Shadowrocket/2200 CFNetwork/1496 Darwin/23.5.0"},
                )
                with urllib.request.urlopen(req, timeout=15) as resp:
                    status_or_err = resp.status
            except Exception as exc:  # noqa: BLE001
                status_or_err = exc
            if status_or_err == 200:
                break
            if attempt < 2:
                time.sleep(3)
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
    errs.extend(check_rules(data, groups))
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
