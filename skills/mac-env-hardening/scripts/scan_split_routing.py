#!/usr/bin/env python3
"""Read-only scanner that inspects installed macOS apps and developer mirror configs,
and produces tailored split-routing recommendations for mac-env-hardening.

Safety invariants:
- Strictly read-only (unless --export-rules writes a plain rule list to the requested path).
- NEVER prints API keys, tokens, passwords, or auth credentials from config files.
- NEVER suggests adding overseas/AI services or global GEOIP,CN,DIRECT rules.

Usage:
  scan_split_routing.py [--json] [--apps-dir DIR]
  scan_split_routing.py --export-rules /tmp/extra-direct.txt [--include recommended|id1,id2,...]
"""

import argparse
import json
import os
import plistlib
import re
import subprocess
import sys
from pathlib import Path

# Built-in apps ALREADY covered by resources/clash-tun-cn-whitelist.yaml
BUILTIN_DIRECT_APPS = [
    {"id": "wechat", "label": "微信 (WeChat)", "names": ["WeChat.app"]},
    {"id": "qq", "label": "QQ", "names": ["QQ.app"]},
    {"id": "dingtalk", "label": "釘釘 (DingTalk)", "names": ["DingTalk.app", "钉钉.app"]},
    {"id": "tencent_meeting", "label": "騰訊會議 / VooV Meeting", "names": ["TencentMeeting.app", "VooV Meeting.app"]},
    {"id": "baidu_netdisk", "label": "百度網盤", "names": ["百度网盘.app", "BaiduNetdisk_mac.app"]},
    {"id": "quark_drive", "label": "夸克網盤", "names": ["QuarkCloudDrive.app"]},
    {"id": "jianying", "label": "剪映專業版", "names": ["VideoFusion-macOS.app", "JianyingPro.app"]},
    {"id": "i4tools", "label": "愛思助手 (i4Tools)", "names": ["i4Tools.app"]},
    {"id": "uuremote", "label": "網易 UU 遠端", "names": ["UURemote.app"], "optional_flag": "REMOTE"},
    {"id": "todesk", "label": "ToDesk 遠端", "names": ["ToDesk.app"], "optional_flag": "REMOTE"},
    {"id": "awesun", "label": "向日葵 (AweSun)", "names": ["AweSun.app"], "optional_flag": "REMOTE"},
]

# Common Chinese / domestic / remote-control desktop apps NOT in the base template
# Strongly recommended for DIRECT so domestic traffic & telemetry never touch the US residential IP
RECOMMENDED_DIRECT_APPS = [
    {
        "id": "wecom",
        "label": "企業微信 (WeCom / WXWork)",
        "category": "國內辦公通訊",
        "reason": "純國內辦公軟體，直連可避免延遲與定位／設備指紋污染家寬 IP",
        "names": ["企业微信.app", "WeCom.app", "WXWork.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(企业微信|WeCom|WXWork)\.app/Contents/.+$,DIRECT",
            "DOMAIN-SUFFIX,work.weixin.qq.com,DIRECT",
            "DOMAIN-SUFFIX,wwcdn.weixin.qq.com,DIRECT",
        ],
    },
    {
        "id": "feishu",
        "label": "飛書 (Feishu)",
        "category": "國內辦公通訊",
        "reason": "國內協作軟體（音視訊含大量 UDP），直連更穩且不污染家寬",
        "names": ["Feishu.app", "飞书.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(Feishu|飞书)\.app/Contents/.+$,DIRECT",
        ],
    },
    {
        "id": "wps",
        "label": "WPS Office",
        "category": "國內辦公軟體",
        "reason": "國內辦公套件與雲端同步，直連不浪費家寬流量",
        "names": ["wpsoffice.app", "WPS Office.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(wpsoffice|WPS Office)\.app/Contents/.+$,DIRECT",
            "DOMAIN-SUFFIX,wps.cn,DIRECT",
            "DOMAIN-SUFFIX,wpscdn.cn,DIRECT",
            "DOMAIN-SUFFIX,kdocs.cn,DIRECT",
            "DOMAIN-SUFFIX,ksord.com,DIRECT",
        ],
    },
    {
        "id": "netease_music",
        "label": "網易雲音樂 (NeteaseMusic)",
        "category": "國內影音串流",
        "reason": "走美國 IP 會觸發版權地區鎖定無法播放，且浪費家寬頻寬",
        "names": ["NeteaseMusic.app", "网易云音乐.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(NeteaseMusic|网易云音乐)\.app/Contents/.+$,DIRECT",
            "DOMAIN-SUFFIX,music.163.com,DIRECT",
            "DOMAIN-SUFFIX,music.126.net,DIRECT",
        ],
    },
    {
        "id": "qq_music",
        "label": "QQ 音樂 (QQMusic)",
        "category": "國內影音串流",
        "reason": "走海外 IP 會觸發版權限制無法播放，且屬大流量影音",
        "names": ["QQMusic.app", "QQ音乐.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(QQMusic|QQ音乐)\.app/Contents/.+$,DIRECT",
            "DOMAIN-SUFFIX,y.qq.com,DIRECT",
            "DOMAIN-SUFFIX,qqmusic.qq.com,DIRECT",
        ],
    },
    {
        "id": "kugou_kuwo",
        "label": "酷狗 / 酷我音樂",
        "category": "國內影音串流",
        "reason": "走海外 IP 受版權限制且耗費家寬頻寬",
        "names": ["KugouMusic.app", "酷狗音乐.app", "KuwoMusic.app", "酷我音乐.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(KugouMusic|酷狗音乐|KuwoMusic|酷我音乐)\.app/Contents/.+$,DIRECT",
            "DOMAIN-SUFFIX,kugou.com,DIRECT",
            "DOMAIN-SUFFIX,kuwo.cn,DIRECT",
        ],
    },
    {
        "id": "bilibili_app",
        "label": "嗶哩嗶哩桌面版 (Bilibili)",
        "category": "國內影音串流",
        "reason": "高頻寬國內影音串流，進程直連可避免番劇鎖區與消耗家寬流量",
        "names": ["Bilibili.app", "哔哩哔哩.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(Bilibili|哔哩哔哩)\.app/Contents/.+$,DIRECT",
        ],
    },
    {
        "id": "iqiyi_app",
        "label": "愛奇藝桌面版 (iQIYI)",
        "category": "國內影音串流",
        "reason": "國內高頻寬影音與版權地區限制，建議進程直連",
        "names": ["iQIYI.app", "爱奇艺.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(iQIYI|爱奇艺)\.app/Contents/.+$,DIRECT",
        ],
    },
    {
        "id": "tencent_video",
        "label": "騰訊視頻桌面版 (TencentVideo)",
        "category": "國內影音串流",
        "reason": "國內高頻寬影音與版權地區限制，建議進程直連",
        "names": ["TencentVideo.app", "腾讯视频.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(TencentVideo|腾讯视频)\.app/Contents/.+$,DIRECT",
        ],
    },
    {
        "id": "youku_app",
        "label": "優酷桌面版 (Youku)",
        "category": "國內影音串流",
        "reason": "國內高頻寬影音，建議進程直連",
        "names": ["Youku.app", "优酷.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(Youku|优酷)\.app/Contents/.+$,DIRECT",
        ],
    },
    {
        "id": "thunder",
        "label": "迅雷 (Thunder)",
        "category": "國內下載與網盤",
        "reason": "P2P／大流量下載切勿走美國家寬，以免拖垮線路或觸發營運商風控",
        "names": ["Thunder.app", "迅雷.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(Thunder|迅雷)\.app/Contents/.+$,DIRECT",
        ],
    },
    {
        "id": "aliyundrive",
        "label": "阿里雲盤 (aDrive)",
        "category": "國內下載與網盤",
        "reason": "國內大流量雲盤同步，進程直連速度最快且不浪費家寬",
        "names": ["aDrive.app", "阿里云盘.app", "AliyunDrive.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(aDrive|阿里云盘|AliyunDrive)\.app/Contents/.+$,DIRECT",
            "DOMAIN-SUFFIX,aliyundrive.com,DIRECT",
            "DOMAIN-SUFFIX,alipan.com,DIRECT",
        ],
    },
    {
        "id": "quark_browser",
        "label": "夸克桌面版 (Quark)",
        "category": "國內下載與網盤",
        "reason": "夸克瀏覽器／網盤國內版進程直連（模板僅內建 QuarkCloudDrive.app，若安裝 Quark.app 建議補上）",
        "names": ["Quark.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/Quark\.app/Contents/.+$,DIRECT",
        ],
    },
    {
        "id": "pan115",
        "label": "115 網盤 / 115 瀏覽器",
        "category": "國內下載與網盤",
        "reason": "國內大流量網盤下載，建議進程直連",
        "names": ["115.app", "115Browser.app", "115网盘.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(115|115Browser|115网盘)\.app/Contents/.+$,DIRECT",
            "DOMAIN-SUFFIX,115cdn.net,DIRECT",
        ],
    },
    {
        "id": "nutstore",
        "label": "堅果雲 (Nutstore)",
        "category": "國內下載與網盤",
        "reason": "國內同步網盤，直連穩定且不佔用代理",
        "names": ["Nutstore.app", "坚果云.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(Nutstore|坚果云)\.app/Contents/.+$,DIRECT",
            "DOMAIN-SUFFIX,nutstore.net,DIRECT",
        ],
    },
    {
        "id": "sunlogin",
        "label": "向日葵遠端控制 (SunloginClient)",
        "category": "遠端桌面",
        "reason": "遠端控管軟體（含 UDP 穿透），進程直連可避免斷線與卡頓",
        "names": ["SunloginClient.app", "向日葵远程控制.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(SunloginClient|向日葵远程控制)\.app/Contents/.+$,DIRECT",
            "DOMAIN-SUFFIX,oray.com,DIRECT",
            "DOMAIN-SUFFIX,oray.net,DIRECT",
        ],
    },
    {
        "id": "rustdesk_anydesk",
        "label": "RustDesk / AnyDesk / TeamViewer",
        "category": "遠端桌面",
        "reason": "遠端桌面需低延遲直連與 UDP 打洞，建議進程直連",
        "names": ["RustDesk.app", "AnyDesk.app", "TeamViewer.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(RustDesk|AnyDesk|TeamViewer)\.app/Contents/.+$,DIRECT",
        ],
    },
    {
        "id": "doubao_app",
        "label": "豆包桌面版 (Doubao)",
        "category": "國內 AI 與工具",
        "reason": "字節跳動國內 AI 應用，直連可避免走美國 IP 觸發地區受限或污染家寬",
        "names": ["Doubao.app", "豆包.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(Doubao|豆包)\.app/Contents/.+$,DIRECT",
        ],
    },
    {
        "id": "yuanbao_tongyi",
        "label": "騰訊元寶 / 通義桌面版",
        "category": "國內 AI 與工具",
        "reason": "純國內 AI 客戶端，建議進程直連",
        "names": ["Yuanbao.app", "腾讯元宝.app", "Tongyi.app", "通义.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(Yuanbao|腾讯元宝|Tongyi|通义)\.app/Contents/.+$,DIRECT",
            "DOMAIN-SUFFIX,yuanbao.tencent.com,DIRECT",
            "DOMAIN-SUFFIX,tongyi.aliyun.com,DIRECT",
        ],
    },
    {
        "id": "douyin_xhs",
        "label": "抖音 / 小紅書桌面版",
        "category": "國內社群與影音",
        "reason": "國內社群／短影音高流量且頻繁上報位置訊號，建議進程直連防送中",
        "names": ["Douyin.app", "抖音.app", "Xiaohongshu.app", "小红书.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(Douyin|抖音|Xiaohongshu|小红书)\.app/Contents/.+$,DIRECT",
        ],
    },
    {
        "id": "eudic_youdao",
        "label": "歐路詞典 / 網易有道詞典",
        "category": "國內工具",
        "reason": "國內詞典與詞庫同步，建議進程直連",
        "names": ["Eudic.app", "Eudb_en_free.app", "YoudaoDict.app", "网易有道词典.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(Eudic|Eudb_en_free|YoudaoDict|网易有道词典)\.app/Contents/.+$,DIRECT",
            "DOMAIN-SUFFIX,eudic.net,DIRECT",
            "DOMAIN-SUFFIX,youdao.com,DIRECT",
        ],
    },
    {
        "id": "tencent_lemon",
        "label": "騰訊檸檬清理 (Tencent Lemon)",
        "category": "國內工具",
        "reason": "國內工具更新與遙測，建議進程直連",
        "names": ["Tencent Lemon.app", "Tencent Lemon Lite.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/Tencent Lemon( Lite)?\.app/Contents/.+$,DIRECT",
        ],
    },
    {
        "id": "sogou_wetype",
        "label": "搜狗 / 微信輸入法",
        "category": "國內輸入法",
        "reason": "國內輸入法詞庫同步與雲候選不應走美國家寬",
        "names": ["SogouInput.app", "WeType.app"],
        "rules": [
            "DOMAIN-SUFFIX,sogou.com,DIRECT",
            "DOMAIN-SUFFIX,wetype.weixin.qq.com,DIRECT",
        ],
    },
]

# Optional / Trade-off apps — ask user before adding to DIRECT
OPTIONAL_ASK_APPS = [
    {
        "id": "steam",
        "label": "Steam",
        "category": "遊戲平台（需確認）",
        "reason": "遊戲下載體積龐大、單組下預設會走美國家寬消耗大量流量；但若你的 Steam 帳號是美區或需開社群商店，直連下載 CDN 即可或保持走代理。",
        "names": ["Steam.app"],
        "rules": [
            "DOMAIN-SUFFIX,steamcontent.com,DIRECT",
            "DOMAIN-SUFFIX,steamserver.net,DIRECT",
            "DOMAIN-SUFFIX,dl.steam.clngaa.com,DIRECT",
            "DOMAIN-SUFFIX,st.dl.bscstorage.net,DIRECT",
            "DOMAIN-SUFFIX,st.dl.eccdnx.com,DIRECT",
        ],
    },
    {
        "id": "epic_battlenet",
        "label": "Epic Games / Battle.net",
        "category": "遊戲平台（需確認）",
        "reason": "大型遊戲更新會消耗家寬流量；依你的帳號地區決定是否將更新進程直連。",
        "names": ["Epic Games Launcher.app", "Battle.net.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/(Epic Games Launcher|Battle\.net)\.app/Contents/.+$,DIRECT",
        ],
    },
    {
        "id": "crossover",
        "label": "CrossOver",
        "category": "相容層／遊戲（需確認）",
        "reason": "若用於執行國內／單機遊戲可設為直連，避免大量遊戲流量走家寬。",
        "names": ["CrossOver.app", "CrossOver Preview.app"],
        "rules": [
            r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/CrossOver( Preview)?\.app/Contents/.+$,DIRECT",
        ],
    },
]

# VPN / Container tools that need coexistence configuration (NOT plain DIRECT)
VPN_CONTAINER_APPS = [
    {
        "id": "tailscale",
        "label": "Tailscale",
        "names": ["Tailscale.app"],
        "advice": "模板已內建 route-exclude-address: 100.64.0.0/10 放行內網；請務必關閉「Use Tailscale DNS」（tailscale set --accept-dns=false）與 Exit Node，避免搶奪系統 DNS 觸發 RouteGuard 攔截。",
    },
    {
        "id": "docker_orbstack",
        "label": "Docker Desktop / OrbStack",
        "names": ["Docker.app", "OrbStack.app"],
        "advice": "偵測到容器工具，建議保留模板內建的 Docker 國內鏡像直連規則（不加 --no-docker-direct）。",
    },
    {
        "id": "other_vpn",
        "label": "第三方 VPN（WARP / WireGuard / ZeroTier / OpenVPN）",
        "names": ["Cloudflare WARP.app", "WireGuard.app", "ZeroTier.app", "OpenVPN Connect.app"],
        "advice": "可共存但切勿開啟其系統 DNS 接管或全域接管；啟用 RouteGuard 時建議先中斷第三方 VPN。",
    },
]

# Overseas / AI / Social apps that MUST stay on PROXY (never add to DIRECT)
MUST_PROXY_APPS = [
    {"id": "claude", "label": "Claude Desktop", "names": ["Claude.app"], "routeguard_candidate": True},
    {"id": "chatgpt", "label": "ChatGPT", "names": ["ChatGPT.app"], "routeguard_candidate": True},
    {"id": "codex", "label": "Codex", "names": ["Codex.app"], "routeguard_candidate": True},
    {"id": "cursor", "label": "Cursor", "names": ["Cursor.app"], "routeguard_candidate": True},
    {"id": "antigravity", "label": "Antigravity", "names": ["Antigravity.app"], "routeguard_candidate": False},
    {"id": "windsurf", "label": "Windsurf", "names": ["Windsurf.app"], "routeguard_candidate": True},
    {"id": "telegram", "label": "Telegram", "names": ["Telegram.app", "Telegram Lite.app"], "routeguard_candidate": False},
    {"id": "discord", "label": "Discord", "names": ["Discord.app"], "routeguard_candidate": False},
    {"id": "slack", "label": "Slack", "names": ["Slack.app"], "routeguard_candidate": False},
    {"id": "whatsapp", "label": "WhatsApp", "names": ["WhatsApp.app"], "routeguard_candidate": False},
    {"id": "spotify", "label": "Spotify", "names": ["Spotify.app"], "routeguard_candidate": False},
    {"id": "notion", "label": "Notion", "names": ["Notion.app"], "routeguard_candidate": False},
    {"id": "figma", "label": "Figma", "names": ["Figma.app"], "routeguard_candidate": False},
]

# Well-known neutral/system/local apps to omit from the "unclassified" list to keep noise low
NEUTRAL_IGNORE_APPS = {
    "Safari.app", "Google Chrome.app", "Firefox.app", "Microsoft Edge.app", "Arc.app", "Brave Browser.app",
    "Clash Verge.app", "Santa.app", "线路保护.app", "Claude Switch.app",
    "Visual Studio Code.app", "Xcode.app", "iTerm.app", "Ghostty.app", "Warp.app", "Alacritty.app",
    "Raycast.app", "Alfred 5.app", "Obsidian.app", "Blender.app", "VLC.app", "IINA.app",
    "The Unarchiver.app", "Keka.app", "AppCleaner.app", "Stats.app", "MonitorControl.app",
    "Rectangle.app", "Magnet.app", "CleanShot X.app", "Shottr.app", "Karabiner-Elements.app",
    "1Password.app", "Bitwarden.app", "KeePassXC.app", "Postman.app", "TablePlus.app",
    "DBeaver.app", "GitHub Desktop.app", "Sublime Text.app", "Zed.app", "Numbers.app",
    "Pages.app", "Keynote.app", "GarageBand.app", "iMovie.app", "TestFlight.app",
    "FlClash.app", "Clash Party.app", "Mihomo Party.app", "Clash Nyanpasu.app",
    "ClashX.app", "ClashX Pro.app", "Surge.app", "Shadowrocket.app", "V2RayU.app", "v2rayN.app",
}

# Known Chinese developer mirror domains
CN_MIRROR_DOMAINS = {
    "registry.npmmirror.com": ("npm/pnpm 淘寶鏡像", "DOMAIN-SUFFIX,npmmirror.com,DIRECT"),
    "npmmirror.com": ("npm/pnpm 淘寶鏡像", "DOMAIN-SUFFIX,npmmirror.com,DIRECT"),
    "mirrors.tuna.tsinghua.edu.cn": ("清華大學開源鏡像", "DOMAIN-SUFFIX,tuna.tsinghua.edu.cn,DIRECT"),
    "pypi.tuna.tsinghua.edu.cn": ("清華大學 PyPI 鏡像", "DOMAIN-SUFFIX,tuna.tsinghua.edu.cn,DIRECT"),
    "mirrors.ustc.edu.cn": ("中科大開源鏡像", "DOMAIN-SUFFIX,mirrors.ustc.edu.cn,DIRECT"),
    "mirrors.aliyun.com": ("阿里雲開源鏡像", "DOMAIN-SUFFIX,mirrors.aliyun.com,DIRECT"),
    "mirrors.cloud.tencent.com": ("騰訊雲開源鏡像", "DOMAIN-SUFFIX,mirrors.cloud.tencent.com,DIRECT"),
    "mirrors.huaweicloud.com": ("華為雲開源鏡像", "DOMAIN-SUFFIX,mirrors.huaweicloud.com,DIRECT"),
    "goproxy.cn": ("Go 國內代理鏡像", "DOMAIN-SUFFIX,goproxy.cn,DIRECT"),
    "goproxy.io": ("Go 國內代理鏡像", "DOMAIN-SUFFIX,goproxy.io,DIRECT"),
    "mirrors.bfsu.edu.cn": ("北外開源鏡像", "DOMAIN-SUFFIX,mirrors.bfsu.edu.cn,DIRECT"),
    "mirrors.sjtug.sjtu.edu.cn": ("上海交大開源鏡像", "DOMAIN-SUFFIX,sjtug.sjtu.edu.cn,DIRECT"),
}


def discover_installed_apps(extra_dirs=None):
    """Return dict mapping app bundle filename (e.g. 'Feishu.app') -> full path."""
    dirs = [Path("/Applications"), Path.home() / "Applications"]
    if extra_dirs:
        dirs = [Path(d).expanduser() for d in extra_dirs]
    found = {}
    for d in dirs:
        if not d.is_dir():
            continue
        try:
            entries = sorted(d.iterdir())
        except PermissionError:
            continue
        for entry in entries:
            if entry.name.endswith(".app") and entry.is_dir():
                found.setdefault(entry.name, str(entry))
            elif entry.is_dir() and not entry.name.startswith(".") and not entry.name.endswith(".app"):
                # One level deep (e.g. /Applications/Utilities or vendor subfolders)
                try:
                    for sub in sorted(entry.iterdir()):
                        if sub.name.endswith(".app") and sub.is_dir():
                            found.setdefault(sub.name, str(sub))
                except PermissionError:
                    pass
    return found


def is_apple_first_party(app_path: str) -> bool:
    info_plist = Path(app_path) / "Contents" / "Info.plist"
    if not info_plist.is_file():
        return False
    try:
        data = plistlib.loads(info_plist.read_bytes())
        bid = str(data.get("CFBundleIdentifier") or "")
        return bid.startswith("com.apple.")
    except Exception:
        return False


def detect_dev_mirrors():
    """Read-only scan of common package manager configs for CN mirror domains (never exposes tokens)."""
    config_files = [
        Path.home() / ".npmrc",
        Path.home() / ".yarnrc",
        Path.home() / ".yarnrc.yml",
        Path.home() / ".pip" / "pip.conf",
        Path.home() / ".config" / "pip" / "pip.conf",
        Path.home() / ".config" / "uv" / "uv.toml",
        Path.home() / ".cargo" / "config.toml",
        Path.home() / ".cargo" / "config",
        Path.home() / ".zshrc",
        Path.home() / ".zprofile",
    ]
    hits = {}
    for cf in config_files:
        if not cf.is_file():
            continue
        try:
            text = cf.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for dom, (label, rule) in CN_MIRROR_DOMAINS.items():
            if dom in text:
                hits.setdefault(rule, {"id": f"mirror_{dom.split('.')[0]}", "label": label, "domain": dom, "source": str(cf), "rule": rule})
    # Also check GOPROXY env var safely
    goproxy = os.environ.get("GOPROXY", "")
    for dom, (label, rule) in CN_MIRROR_DOMAINS.items():
        if dom in goproxy:
            hits.setdefault(rule, {"id": f"mirror_{dom.split('.')[0]}", "label": label, "domain": dom, "source": "env:GOPROXY", "rule": rule})
    return list(hits.values())


def scan_environment(apps_dirs=None, template_path=None):
    installed = discover_installed_apps(apps_dirs)
    installed_lower = {k.lower(): (k, v) for k, v in installed.items()}

    existing_template_rules = set()
    if template_path and Path(template_path).is_file():
        for ln in Path(template_path).read_text(encoding="utf-8", errors="ignore").splitlines():
            s = ln.strip()
            if s.startswith("- "):
                existing_template_rules.add(s[2:].strip().strip("'\""))

    matched_app_keys = set()

    def match_group(specs):
        results = []
        for spec in specs:
            matched_paths = []
            for name in spec["names"]:
                hit = installed_lower.get(name.lower())
                if hit:
                    orig_name, full_path = hit
                    matched_app_keys.add(orig_name)
                    matched_paths.append(full_path)
            if matched_paths:
                item = {k: v for k, v in spec.items() if k != "names"}
                item["installedPaths"] = matched_paths
                if "rules" in item:
                    item["newRules"] = [r for r in item["rules"] if r not in existing_template_rules]
                results.append(item)
        return results

    builtin_direct = match_group(BUILTIN_DIRECT_APPS)
    recommended_direct = match_group(RECOMMENDED_DIRECT_APPS)
    optional_ask = match_group(OPTIONAL_ASK_APPS)
    vpn_coexist = match_group(VPN_CONTAINER_APPS)
    must_proxy = match_group(MUST_PROXY_APPS)

    # Check if Docker or OrbStack is installed (helps recommend --no-docker-direct when absent)
    has_container = any(x["id"] == "docker_orbstack" for x in vpn_coexist)
    has_remote = any(x.get("optional_flag") == "REMOTE" for x in builtin_direct)

    # Collect remaining non-Apple, non-neutral third-party apps for AI semantic review
    unclassified = []
    for name, full_path in sorted(installed.items()):
        if name in matched_app_keys or name in NEUTRAL_IGNORE_APPS:
            continue
        if is_apple_first_party(full_path):
            continue
        unclassified.append({"name": name, "path": full_path})

    # Detect developer CN mirrors
    dev_mirrors = []
    for m in detect_dev_mirrors():
        m["alreadyInTemplate"] = m["rule"] in existing_template_rules
        dev_mirrors.append(m)

    suggested_flags = []
    if not has_container:
        suggested_flags.append("--no-docker-direct（本機未安裝 Docker / OrbStack，可精簡 Docker 規則）")
    if not has_remote:
        suggested_flags.append("若無使用 UU / ToDesk / 向日葵，可加 --no-remote-direct")

    return {
        "totalAppsScanned": len(installed),
        "builtinDirectCovered": builtin_direct,
        "recommendedDirect": recommended_direct,
        "optionalAsk": optional_ask,
        "devMirrors": dev_mirrors,
        "vpnCoexist": vpn_coexist,
        "mustProxy": must_proxy,
        "unclassifiedThirdParty": unclassified,
        "suggestedBuilderFlags": suggested_flags,
    }


def collect_export_rules(report, include_spec: str):
    tokens = {t.strip().lower() for t in include_spec.split(",") if t.strip()}
    include_all_rec = "recommended" in tokens or "all" in tokens
    include_all_opt = "all" in tokens
    rules = []
    seen = set()

    def add_rule(r):
        if r not in seen:
            seen.add(r)
            rules.append(r)

    for item in report["recommendedDirect"]:
        if include_all_rec or item["id"].lower() in tokens:
            for r in item.get("newRules", item.get("rules", [])):
                add_rule(r)

    for item in report["optionalAsk"]:
        if include_all_opt or item["id"].lower() in tokens:
            for r in item.get("newRules", item.get("rules", [])):
                add_rule(r)

    for m in report["devMirrors"]:
        if include_all_rec or "mirrors" in tokens or m["id"].lower() in tokens:
            if not m.get("alreadyInTemplate"):
                add_rule(m["rule"])

    return rules


def print_human_report(report):
    print("================================================================")
    print(f" 本機軟體與服務分流掃描建議（共掃描 {report['totalAppsScanned']} 款已安裝應用）")
    print("================================================================")

    print("\n[1] ✅ 模板已內建直連（無需額外新增）")
    if report["builtinDirectCovered"]:
        for item in report["builtinDirectCovered"]:
            print(f"  - {item['label']}")
    else:
        print("  （未偵測到內建清單中的國內桌面 App）")

    print("\n[2] 💡 強烈建議新增至 DIRECT 直連白名單（本機有裝、模板未內建）")
    if report["recommendedDirect"]:
        for item in report["recommendedDirect"]:
            print(f"  - [{item['id']}] {item['label']}（{item['category']}）")
            print(f"      原因: {item['reason']}")
            for r in item.get("newRules", []):
                print(f"      規則: {r}")
    else:
        print("  （無額外必補國內桌面 App，標準白名單已足夠）")

    new_mirrors = [m for m in report["devMirrors"] if not m.get("alreadyInTemplate")]
    if new_mirrors:
        print("\n[2.5] 💡 偵測到開發工具使用國內鏡像源（建議補進 DIRECT）")
        for m in new_mirrors:
            print(f"  - [{m['id']}] {m['label']} ({m['domain']}) ← {m['source']}")
            print(f"      規則: {m['rule']}")

    print("\n[3] ⚖️ 視需求確認是否直連（大流量／帳號地區權衡）")
    if report["optionalAsk"]:
        for item in report["optionalAsk"]:
            print(f"  - [{item['id']}] {item['label']}：{item['reason']}")
    else:
        print("  （無）")

    print("\n[4] 🛡️ 必須維持走 PROXY（美區家寬，嚴禁加入直連）")
    if report["mustProxy"]:
        for item in report["mustProxy"]:
            rg = " → Stage 7 建議勾選進 RouteGuard 保護" if item.get("routeguard_candidate") else ""
            print(f"  - {item['label']}{rg}")
    else:
        print("  （尚未安裝常見海外／AI 桌面客戶端）")

    print("\n[5] 🔗 VPN / 容器共存提醒")
    if report["vpnCoexist"]:
        for item in report["vpnCoexist"]:
            print(f"  - {item['label']}：{item['advice']}")
    else:
        print("  （未偵測到第三方 VPN 或容器工具）")

    if report["suggestedBuilderFlags"]:
        print("\n[6] ⚙️ build_clash_profile.py 參數建議")
        for f in report["suggestedBuilderFlags"]:
            print(f"  - {f}")

    if report["unclassifiedThirdParty"]:
        print(f"\n[7] 🔍 其他第三方軟體（共 {len(report['unclassifiedThirdParty'])} 款，供 AI 協助判別有無小眾國內軟體需直連）")
        names = [u["name"].removesuffix(".app") for u in report["unclassifiedThirdParty"]]
        print("  " + ", ".join(names))

    print("\n================================================================")
    if report["recommendedDirect"] or new_mirrors:
        print(" 匯出建議直連規則範例：")
        print("   python3 ./scripts/scan_split_routing.py --export-rules /tmp/extra-direct.txt --include recommended")
        print("   python3 ./scripts/build_clash_profile.py --front ... --landing ... --extra-direct-file /tmp/extra-direct.txt -o ~/Downloads/us-tun-profile.yaml")
    else:
        print(" 本機無額外必補直連規則，可直接使用標準模板生成配置。")
    print("================================================================")


def main() -> int:
    default_tmpl = Path(__file__).resolve().parent.parent / "resources" / "clash-tun-cn-whitelist.yaml"
    parser = argparse.ArgumentParser(description="Scan installed macOS apps & dev mirrors for Clash split-routing recommendations.")
    parser.add_argument("--json", action="store_true", help="Output structured JSON report")
    parser.add_argument("--apps-dir", action="append", help="Override Applications directory to scan (repeatable, for testing)")
    parser.add_argument("--template", type=Path, default=default_tmpl, help="Clash template YAML to check already-covered rules")
    parser.add_argument("--export-rules", type=Path, help="Write selected extra DIRECT rules to this file (for build_clash_profile.py --extra-direct-file)")
    parser.add_argument("--include", default="recommended", help="Which rule IDs to export: 'recommended' (default), 'all', or comma-separated IDs (e.g. wecom,feishu,steam)")
    args = parser.parse_args()

    report = scan_environment(apps_dirs=args.apps_dir, template_path=args.template)

    if args.export_rules:
        rules = collect_export_rules(report, args.include)
        out = args.export_rules.expanduser().resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("\n".join(rules) + ("\n" if rules else ""), encoding="utf-8")
        if args.json:
            print(json.dumps({"exportedCount": len(rules), "outputPath": str(out), "rules": rules}, ensure_ascii=False, indent=2))
        else:
            print(f"[OK] 已匯出 {len(rules)} 條自訂 DIRECT 規則至 {out}")
            for r in rules:
                print(f"  + {r}")
        return 0

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print_human_report(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
