"""Sync the 37 Shadowrocket rule files from blackmatrix7/ios_rule_script into rules/."""
from __future__ import annotations

import pathlib
import sys
import time
import urllib.error
import urllib.request

UPSTREAM_BASE = (
    "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/"
    "master/rule/Shadowrocket/"
)

RULE_PATHS: tuple[str, ...] = (
    # Meta
    "Facebook/Facebook.list",
    "Instagram/Instagram.list",
    "Whatsapp/Whatsapp.list",
    # Foreign services
    "YouTube/YouTube.list",
    "Netflix/Netflix.list",
    "Disney/Disney.list",
    "Spotify/Spotify.list",
    "Telegram/Telegram.list",
    "PayPal/PayPal.list",
    "Twitter/Twitter.list",
    # Gaming
    "Sony/Sony.list",
    "Nintendo/Nintendo.list",
    "Epic/Epic.list",
    "SteamCN/SteamCN.list",
    "Steam/Steam.list",
    "Game/Game.list",
    # Dev / System
    "GitHub/GitHub.list",
    "Microsoft/Microsoft.list",
    "Google/Google.list",
    "Apple/Apple_Domain.list",
    "Apple/Apple.list",
    # CN Direct
    "BiliBili/BiliBili.list",
    "AliPay/AliPay.list",
    "WeChat/WeChat.list",
    "NetEaseMusic/NetEaseMusic.list",
    "Baidu/Baidu.list",
    "DouBan/DouBan.list",
    "Sina/Sina.list",
    "Zhihu/Zhihu.list",
    "XiaoHongShu/XiaoHongShu.list",
    "DouYin/DouYin.list",
    # TikTok
    "TikTok/TikTok.list",
    # Whitelist Fallback
    "Global/Global_Domain.list",
    "Global/Global.list",
    "China/China_Domain.list",
    "China/China.list",
    "Lan/Lan.list",
)


def fetch_rule(rel_path: str, retries: int = 3) -> str:
    """Download and validate a single upstream Shadowrocket rule file."""
    url = UPSTREAM_BASE + rel_path
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "iphone-shadowrocket-sync/1.0"}
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"HTTP {resp.status} for {url}")
                raw = resp.read()
            text = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
            validate_rule_content(rel_path, text)
            return text if text.endswith("\n") else text + "\n"
        except (urllib.error.URLError, TimeoutError, RuntimeError, UnicodeDecodeError) as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(2 * attempt)
    raise RuntimeError(f"Failed to sync {rel_path}: {last_err}")


def validate_rule_content(rel_path: str, text: str) -> None:
    """Ensure the downloaded payload is a non-empty rule/domain list, not HTML."""
    stripped = text.strip()
    if not stripped:
        raise RuntimeError(f"Empty content for {rel_path}")
    head = stripped[:200].lower()
    if head.startswith("<!doctype") or head.startswith("<html"):
        raise RuntimeError(f"Unexpected HTML payload for {rel_path}")
    effective_lines = [
        line.strip()
        for line in stripped.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not effective_lines:
        raise RuntimeError(f"No effective rule lines in {rel_path}")
    for line in effective_lines:
        if any(p.strip().upper().startswith("REJECT") for p in line.split(",")):
            raise RuntimeError(f"Unexpected REJECT rule in {rel_path}: {line}")


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    rules_dir = repo_root / "rules"
    total_bytes = 0
    for rel_path in RULE_PATHS:
        content = fetch_rule(rel_path)
        dest = rules_dir / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        total_bytes += dest.stat().st_size
        print(f"Synced {rel_path} ({dest.stat().st_size} bytes)")
    print(f"Done: {len(RULE_PATHS)} files, {total_bytes / 1024:.1f} KB total")
    return 0


if __name__ == "__main__":
    sys.exit(main())
