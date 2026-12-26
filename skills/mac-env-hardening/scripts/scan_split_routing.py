#!/usr/bin/env python3
"""Read-only 3-dimension split-routing scanner for mac-env-hardening:
  1. Static configs: /Applications, LaunchAgents/Daemons, CloudStorage, Cloud CLIs, Docker/dev mirrors
  2. Historical footprints: ~/Library/HTTPStorages Bundle IDs, installed network CLIs, legacy proxy DIRECT rules, optional browser History/Bookmarks
  3. Live network telemetry: active outbound processes (lsof) + Clash Mihomo UNIX socket (/connections)

Safety & Privacy invariants:
- Strictly read-only (unless --export-rules writes a plain rule list to the requested path).
- NEVER prints API keys, tokens, passwords, cookies, subscription URLs, or proxy credentials.
- Browser history & Clash live connections ONLY aggregate registrable domains (eTLD+1), process names,
  and counts/bytes — NEVER reads or outputs URL paths, query strings, or page titles.
- Zero sudo required; gracefully handles missing tools, inactive Clash, or macOS TCC PermissionError.

Usage:
  scan_split_routing.py [--scan-browser-history] [--days 60] [--json]
  scan_split_routing.py [--scan-browser-history] --export-rules /tmp/extra-direct.txt [--include recommended,browser_cn,live_leaks|id1,id2,...]
"""

import argparse
import http.client
import ipaddress
import json
import os
import plistlib
import re
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.parse
import sys
from collections import defaultdict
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
        "advice": "v2.4 模板已內建 Tailscale 進程（含 io.tailscale.ipn.macsys.network-extension）與網域直連（排在 UDP 攔截前）及 fake-ip-filter／DoH 分流，保留 P2P 打洞且不偷跑家寬；另請務必關閉「Use Tailscale DNS」（tailscale set --accept-dns=false）與 Exit Node，並於 Tailscale 後台設 ACL 隔離測試機。",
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
    "mirrors.zju.edu.cn": ("浙江大學開源鏡像", "DOMAIN-SUFFIX,mirrors.zju.edu.cn,DIRECT"),
    "mirrors.163.com": ("網易開源鏡像", "DOMAIN-SUFFIX,mirrors.163.com,DIRECT"),
    "rsproxy.cn": ("字節 Rust / Cargo 國內鏡像", "DOMAIN-SUFFIX,rsproxy.cn,DIRECT"),
    "pub.flutter-io.cn": ("Flutter 國內鏡像", "DOMAIN-SUFFIX,flutter-io.cn,DIRECT"),
    "storage.flutter-io.cn": ("Flutter 國內鏡像", "DOMAIN-SUFFIX,flutter-io.cn,DIRECT"),
    "mirror.ccs.tencentyun.com": ("騰訊雲 Docker 鏡像", "DOMAIN-SUFFIX,tencentyun.com,DIRECT"),
    "docker.m.daocloud.io": ("DaoCloud Docker 鏡像", "DOMAIN-SUFFIX,daocloud.io,DIRECT"),
    "hub-mirror.c.163.com": ("網易 Docker 鏡像", "DOMAIN-SUFFIX,163.com,DIRECT"),
    "codeup.aliyun.com": ("阿里雲效 Codeup", "DOMAIN-SUFFIX,aliyun.com,DIRECT"),
    "gitcode.com": ("CSDN GitCode", "DOMAIN-SUFFIX,gitcode.com,DIRECT"),
    "e.coding.net": ("騰訊 CODING Git", "DOMAIN-SUFFIX,coding.net,DIRECT"),
    "gitee.com": ("Gitee 碼雲", "DOMAIN-SUFFIX,gitee.com,DIRECT"),
    "cnb.cool": ("騰訊 CNB", "DOMAIN-SUFFIX,cnb.cool,DIRECT"),
}

# Known local background LaunchAgent/LaunchDaemon prefixes -> service advice & optional rules
LOCAL_SERVICE_SIGNATURES = [
    {
        "id": "svc_sunlogin",
        "patterns": ("com.oray.sunlogin", "oray.sunlogin"),
        "label": "向日葵遠端後台服務 (Oray Sunlogin)",
        "kind": "recommended_direct",
        "advice": "偵測到向日葵系統後台常駐服務，建議保留/加入直連避免遠端中斷。",
        "rules": ["DOMAIN-SUFFIX,oray.com,DIRECT", "DOMAIN-SUFFIX,oray.net,DIRECT"],
    },
    {
        "id": "svc_todesk",
        "patterns": ("com.youqu.todesk", "todesk"),
        "label": "ToDesk 遠端後台服務",
        "kind": "builtin_info",
        "advice": "已由模板 REMOTE 區塊支援直連（請勿加 --no-remote-direct）。",
        "rules": [],
    },
    {
        "id": "svc_uuremote",
        "patterns": ("uuremote", "com.netease.uu"),
        "label": "網易 UU 遠端後台服務",
        "kind": "builtin_info",
        "advice": "已由模板 REMOTE 區塊支援直連（請勿加 --no-remote-direct）。",
        "rules": [],
    },
    {
        "id": "svc_cloudflared",
        "patterns": ("cloudflared", "com.cloudflare.cloudflared"),
        "label": "Cloudflare Tunnel (cloudflared)",
        "kind": "coexist_info",
        "advice": "偵測到 cloudflared 隧道服務；模板已於 TLS sniffer 支援 7844 端口，若隧道直連不穩可視需求將 argotunnel.com / cftunnel.com 加入 fake-ip-filter。",
        "rules": [],
    },
    {
        "id": "svc_tailscale",
        "patterns": ("tailscale",),
        "label": "Tailscale 系統常駐服務",
        "kind": "coexist_info",
        "advice": "模板已放行 100.64.0.0/10，務必確認關閉 Use Tailscale DNS 與 Exit Node。",
        "rules": [],
    },
    {
        "id": "svc_frpc",
        "patterns": ("frpc", "frps"),
        "label": "FRP 內網穿透服務 (frpc/frps)",
        "kind": "coexist_info",
        "advice": "偵測到 FRP 內網穿透；若連線目標是國內伺服器，建議將該 FRP 伺服器網域／IP 手動加入 --extra-direct 走直連。",
        "rules": [],
    },
    {
        "id": "svc_wps_daemon",
        "patterns": ("com.kingsoft.wps",),
        "label": "WPS Office 背景同步服務",
        "kind": "recommended_direct",
        "advice": "WPS 雲端同步後台，建議直連。",
        "rules": ["DOMAIN-SUFFIX,wps.cn,DIRECT", "DOMAIN-SUFFIX,kdocs.cn,DIRECT"],
    },
    {
        "id": "svc_sogou",
        "patterns": ("com.sogou.",),
        "label": "搜狗輸入法後台同步服務",
        "kind": "recommended_direct",
        "advice": "國內輸入法詞庫同步不應走美國家寬。",
        "rules": ["DOMAIN-SUFFIX,sogou.com,DIRECT"],
    },
    {
        "id": "svc_feishu",
        "patterns": ("com.electron.lark", "com.bytedance.feishu"),
        "label": "飛書背景服務",
        "kind": "recommended_direct",
        "advice": "飛書國內協作後台，建議直連。",
        "rules": [],
    },
    {
        "id": "svc_ollama",
        "patterns": ("ollama",),
        "label": "Ollama 本機模型服務",
        "kind": "local_info",
        "advice": "監聽本機 127.0.0.1（已自動直連），拉取海外模型走 PROXY 正常。",
        "rules": [],
    },
]

# CloudStorage folder keywords (folder names only; never inspects contents)
CLOUDSTORAGE_SIGNATURES = [
    ("googledrive", "Google Drive 雲端同步", "must_proxy", "維持走 PROXY（美區家寬），勿加直連。", []),
    ("dropbox", "Dropbox 雲端同步", "must_proxy", "維持走 PROXY，勿加直連。", []),
    ("onedrive", "OneDrive 雲端同步", "coexist_info", "預設走 PROXY；若使用世紀互聯國內版可自行加直連。", []),
    ("nutstore", "堅果雲同步盤", "recommended_direct", "國內同步盤，建議補進 DIRECT。", ["DOMAIN-SUFFIX,nutstore.net,DIRECT"]),
    ("aliyundrive", "阿里雲盤掛載", "recommended_direct", "國內雲盤大流量，建議補進 DIRECT。", ["DOMAIN-SUFFIX,aliyundrive.com,DIRECT", "DOMAIN-SUFFIX,alipan.com,DIRECT"]),
    ("alipan", "阿里雲盤掛載", "recommended_direct", "國內雲盤大流量，建議補進 DIRECT。", ["DOMAIN-SUFFIX,alipan.com,DIRECT"]),
    ("baidu", "百度網盤掛載", "builtin_info", "模板已內建百度網盤直連規則。", []),
    ("quark", "夸克網盤掛載", "builtin_info", "模板已內建夸克網盤直連規則。", []),
]

# Cloud & Dev CLI directories (existence check ONLY — NEVER reads credentials or keys!)
CLOUD_CLI_PROBES = [
    (".aliyun", "阿里雲 CLI (aliyun)", "cn_cloud", "模板已涵蓋 aliyun.com / aliyuncs.com 直連。", []),
    (".tccli", "騰訊雲 CLI (tccli)", "cn_cloud", "模板已涵蓋 tencentcloudapi.com / qcloud.com 直連。", []),
    (".volc", "火山引擎 CLI (volc)", "cn_cloud", "模板已涵蓋 volces.com / volcengine* 直連。", []),
    (".huaweicloud", "華為雲 CLI (hcloud)", "cn_cloud", "建議確保華為雲 API 走直連。", ["DOMAIN-SUFFIX,huaweicloud.com,DIRECT", "DOMAIN-SUFFIX,myhuaweicloud.com,DIRECT"]),
    (".aws", "AWS CLI", "overseas_cloud", "維持走 PROXY（海外雲端），切勿加入直連。", []),
    (".config/gcloud", "Google Cloud CLI (gcloud)", "overseas_cloud", "維持走 PROXY（美區出口），切勿加入直連。", []),
    (".config/gh", "GitHub CLI (gh)", "overseas_cloud", "維持走 PROXY。", []),
    (".wrangler", "Cloudflare Wrangler CLI", "overseas_cloud", "維持走 PROXY。", []),
    (".vercel", "Vercel CLI", "overseas_cloud", "維持走 PROXY。", []),
]

# Historical ~/Library/HTTPStorages vendor prefixes (directory/bundle names ONLY; NEVER reads cookie data)
CN_BUNDLE_PREFIXES = [
    ("com.tencent.", "騰訊系應用", None),
    ("com.alibaba.", "阿里系應用", None),
    ("com.bytedance.", "字節跳動系應用", None),
    ("com.baidu.", "百度系應用", None),
    ("com.netease.", "網易系應用", None),
    ("com.kingsoft.", "金山 / WPS 系應用", ["DOMAIN-SUFFIX,wps.cn,DIRECT", "DOMAIN-SUFFIX,kdocs.cn,DIRECT"]),
    ("com.quark.", "夸克系應用", [r"PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/Quark\.app/Contents/.+$,DIRECT"]),
    ("com.lemon.", "剪映系應用", None),
    ("com.oray.", "貝銳 / 向日葵系應用", ["DOMAIN-SUFFIX,oray.com,DIRECT", "DOMAIN-SUFFIX,oray.net,DIRECT"]),
    ("com.youqu.", "ToDesk 系應用", None),
    ("com.sogou.", "搜狗系應用", ["DOMAIN-SUFFIX,sogou.com,DIRECT"]),
    ("com.xunlei.", "迅雷系應用", None),
    ("com.bilibili.", "嗶哩嗶哩系應用", None),
    ("com.iqiyi.", "愛奇藝系應用", None),
    ("com.youku.", "優酷系應用", None),
    ("com.meituan.", "美團系應用", None),
    ("com.jd.", "京東系應用", None),
    ("com.xiaomi.", "小米系應用", None),
    ("com.huawei.", "華為系應用", ["DOMAIN-SUFFIX,huaweicloud.com,DIRECT"]),
    ("com.kuaishou.", "快手系應用", ["DOMAIN-SUFFIX,kuaishou.com,DIRECT"]),
    ("com.xiaohongshu.", "小紅書系應用", None),
    ("com.xingin.", "小紅書系應用", None),
    ("com.feishu.", "飛書系應用", None),
    ("com.electron.lark", "飛書 / Lark", None),
    ("cn.", "中國大陸 cn.* 套件", None),
]

# Known network-active CLI tools to detect across ~/.local/bin, /opt/homebrew/bin, /usr/local/bin, etc.
NETWORK_CLI_SIGNATURES = {
    "cloudflared": ("Cloudflare Tunnel CLI", "coexist", "模板 TLS sniffer 已涵蓋 7844；若隧道不穩可按需將 argotunnel.com 加入 fake-ip-filter。", []),
    "frpc": ("FRP 內網穿透客戶端 (frpc)", "coexist", "若連線目標為國內伺服器，建議手動將該伺服器網域／IP 以 --extra-direct 設為直連。", []),
    "frps": ("FRP 服務端 (frps)", "coexist", "請確認服務端口僅走預期網路。", []),
    "tailscale": ("Tailscale CLI", "coexist", "模板已放行 100.64.0.0/10；務必關閉 Use Tailscale DNS (tailscale set --accept-dns=false)。", []),
    "ollama": ("Ollama 本地模型 CLI", "local", "本機 127.0.0.1 已自動直連，下載海外模型走 PROXY。", []),
    "aria2c": ("aria2 多執行緒下載工具", "bandwidth_warn", "大流量下載／BT 切勿誤走美國家寬，以免拖垮線路或觸發營運商風控。", []),
    "rclone": ("rclone 雲端同步 CLI", "bandwidth_warn", "大量備份同步時請依目標雲盤地區確認分流，避免家寬超額流量。", []),
    "syncthing": ("Syncthing P2P 同步", "coexist", "區網直連已放行；跨網同步注意流量走勢。", []),
    "aliyun": ("阿里雲 CLI", "cn_cli", "模板已內建 aliyun.com / aliyuncs.com 直連。", []),
    "ossutil": ("阿里雲 OSS CLI (ossutil)", "cn_cli", "模板已內建 aliyuncs.com 直連。", []),
    "tccli": ("騰訊雲 CLI", "cn_cli", "模板已內建 tencentcloudapi.com / qcloud.com 直連。", []),
    "coscli": ("騰訊雲 COS CLI (coscli)", "cn_cli", "模板已內建 myqcloud.com 直連。", []),
    "obsutil": ("華為雲 OBS CLI (obsutil)", "cn_cli", "建議確保華為雲 API 走直連。", ["DOMAIN-SUFFIX,huaweicloud.com,DIRECT", "DOMAIN-SUFFIX,myhuaweicloud.com,DIRECT"]),
    "baidupcs-go": ("百度網盤 CLI", "cn_cli", "模板已內建百度網盤直連。", []),
    "claude": ("Claude Code CLI", "must_proxy_rg", "必須維持走 PROXY（美區家寬）；Stage 7 建議勾選進 RouteGuard 保護！", []),
    "codex": ("OpenAI Codex CLI", "must_proxy_rg", "必須維持走 PROXY（美區家寬）；Stage 7 建議勾選進 RouteGuard 保護！", []),
    "gh": ("GitHub CLI", "must_proxy", "維持走 PROXY。", []),
    "wrangler": ("Cloudflare Wrangler CLI", "must_proxy", "維持走 PROXY。", []),
    "vercel": ("Vercel CLI", "must_proxy", "維持走 PROXY。", []),
}

# Standard macOS background system daemons to suppress from lsof active outbound noise
SYSTEM_LSOF_IGNORE = {
    "mDNSRespo", "rapportd", "sharingd", "identitys", "apsd", "trustd", "nsurlses",
    "replicato", "cloudd", "symptomsd", "netbiosd", "WiFiAgent", "airportd", "timed",
    "configd", "nesession", "WeatherWi", "ControlCe", "UserEvent", "launchd",
    "verge-mih", "Clash", "santad", "com.north", "loginwind", "SystemUIS",
}

# Multi-part public suffixes for accurate eTLD+1 extraction (stdlib, zero deps)
MULTI_PART_TLDS = {
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
    "com.hk", "org.hk", "edu.hk", "gov.hk", "net.hk",
    "com.tw", "org.tw", "edu.tw", "gov.tw", "net.tw",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
    "com.au", "net.au", "org.au", "com.sg", "co.kr", "com.br", "com.mx",
}

# Known Chinese non-.cn web services frequently visited in browsers
KNOWN_CN_WEB_SERVICES = {
    "cmbchina.com": "招商銀行",
    "ccb.com": "中國建設銀行",
    "boc.cn": "中國銀行",
    "bankcomm.com": "交通銀行",
    "pingan.com": "中國平安",
    "cgbchina.com.cn": "廣發銀行",
    "yuque.com": "語雀文件",
    "flomoapp.com": "flomo 浮墨筆記",
    "wolai.com": "我來 wolai",
    "processon.com": "ProcessOn",
    "lanhuapp.com": "藍湖",
    "mastergo.com": "MasterGo",
    "js.design": "即時設計",
    "modao.cc": "墨刀",
    "kdocs.cn": "金山文檔",
    "alipan.com": "阿里雲盤",
    "aliyundrive.com": "阿里雲盤",
    "123pan.com": "123 雲盤",
    "cowtransfer.com": "奶牛快傳",
    "wenshushu.cn": "文叔叔",
    "gaoding.com": "稿定設計",
    "chuangkit.com": "創客貼",
    "deepseek.com": "DeepSeek",
    "moonshot.cn": "Kimi / Moonshot",
    "minimaxi.com": "MiniMax",
    "baichuan-ai.com": "百川智能",
    "modelscope.cn": "魔搭社區 ModelScope",
    "gitee.com": "Gitee 碼雲",
    "coding.net": "CODING",
    "cnb.cool": "CNB",
    "apifox.com": "Apifox",
    "apipost.cn": "ApiPost",
    "ximalaya.com": "喜馬拉雅",
    "hupu.com": "虎撲",
    "kuaishou.com": "快手",
    "huya.com": "虎牙直播",
    "douyu.com": "鬥魚直播",
    "mgtv.com": "芒果 TV",
    "dewu.com": "得物",
    "poizon.com": "得物",
    "goofish.com": "閒魚",
    "cainiao.com": "菜鳥裹裹",
    "zto.com": "中通快遞",
    "sto.cn": "申通快遞",
    "jdwl.com": "京東物流",
    "hellobike.com": "哈囉出行",
    "fliggy.com": "飛豬旅行",
    "huazhu.com": "華住會",
    "dji.com": "大疆 DJI",
    "oppo.com": "OPPO",
    "vivo.com": "vivo",
    "meizu.com": "魅族",
    "oneplus.com": "一加",
    "dedao.cn": "得到",
    "mafengwo.cn": "馬蜂窩",
    "tapd.cn": "TAPD",
    "ones.cn": "ONES",
}

# Overseas / AI / global services that MUST NEVER be recommended for DIRECT
OVERSEAS_MUST_PROXY_DOMAINS = {
    "google.com", "googleapis.com", "googleusercontent.com", "gstatic.com", "youtube.com", "youtu.be", "gmail.com",
    "claude.ai", "anthropic.com", "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
    "github.com", "githubusercontent.com", "github.io", "gitlab.com",
    "facebook.com", "instagram.com", "threads.net", "threads.com", "whatsapp.com", "meta.com", "fbcdn.net",
    "x.com", "twitter.com", "twimg.com", "t.co",
    "reddit.com", "redd.it", "discord.com", "discordapp.com", "telegram.org", "t.me", "slack.com",
    "notion.so", "notion.site", "figma.com", "canva.com", "linear.app", "vercel.com", "vercel.app",
    "cloudflare.com", "workers.dev", "pages.dev", "netlify.app", "supabase.com", "supabase.co",
    "cursor.com", "cursor.sh", "windsurf.com", "codeium.com", "huggingface.co", "replicate.com",
    "midjourney.com", "perplexity.ai", "poe.com", "grok.com", "x.ai", "deepseek-overseas.invalid",
    "netflix.com", "spotify.com", "twitch.tv", "vimeo.com", "pinterest.com", "tiktok.com",
    "amazon.com", "aws.amazon.com", "apple.com", "icloud.com", "microsoft.com", "live.com", "office.com",
    "linkedin.com", "medium.com", "substack.com", "wikipedia.org", "wikimedia.org", "archive.org",
    "stackoverflow.com", "stackexchange.com", "npmjs.com", "npmjs.org", "pypi.org", "brew.sh", "docker.com",
    "tailscale.com", "stripe.com", "paypal.com", "wise.com", "zoom.us", "dropbox.com", "box.com",
    "ipinfo.io", "iplark.com", "whoer.net", "browserleaks.com", "ipleak.net", "test-ipv6.com",
    "steamcommunity.com", "steampowered.com", "epicgames.com", "blizzard.com", "roblox.com",
    "higgsfield.ai", "runwayml.com", "elevenlabs.io", "suno.com", "klingai.com",
}


def extract_etld1(host: str):
    """Extract lowercase registrable domain (eTLD+1), filtering out IPs/localhost/internal names."""
    if not host:
        return None
    h = host.strip().lower().rstrip(".")
    if not h or "." not in h or h.endswith(".local") or h.endswith(".lan") or h.endswith(".internal"):
        return None
    try:
        ipaddress.ip_address(h.strip("[]"))
        return None
    except ValueError:
        pass
    parts = [p for p in h.split(".") if p]
    if len(parts) < 2:
        return None
    last2 = ".".join(parts[-2:])
    if last2 in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def parse_template_domain_coverage(template_path):
    """Return sets of exact DOMAINs and DOMAIN-SUFFIXes already routed to DIRECT in template."""
    direct_domains = set()
    direct_suffixes = set()
    if not template_path or not Path(template_path).is_file():
        return direct_domains, direct_suffixes
    for ln in Path(template_path).read_text(encoding="utf-8", errors="ignore").splitlines():
        s = ln.strip()
        if not s.startswith("- "):
            continue
        rule = s[2:].strip().strip("'\"")
        parts = [p.strip() for p in rule.split(",")]
        if len(parts) < 3:
            continue
        rtype, val, target = parts[0].upper(), parts[1].lower(), parts[2].upper()
        if target != "DIRECT":
            continue
        if rtype == "DOMAIN":
            direct_domains.add(val)
        elif rtype == "DOMAIN-SUFFIX":
            direct_suffixes.add(val)
    return direct_domains, direct_suffixes


def is_domain_covered(domain: str, direct_domains: set, direct_suffixes: set) -> bool:
    if domain in direct_domains or domain in direct_suffixes:
        return True
    parts = domain.split(".")
    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        if parent in direct_suffixes:
            return True
    return False


def discover_browser_sources(override_history_paths=None):
    """Return list of (browser_name, kind ['chromium_history'|'chromium_bookmarks'|'safari_history'], Path)."""
    if override_history_paths:
        out = []
        for raw in override_history_paths:
            p = Path(raw).expanduser()
            kind = "chromium_bookmarks" if p.name.lower() == "bookmarks" else ("safari_history" if p.suffix == ".db" else "chromium_history")
            out.append(("Custom", kind, p))
        return out

    home = Path.home()
    sources = []
    chromium_roots = [
        ("Google Chrome", home / "Library/Application Support/Google/Chrome"),
        ("Arc", home / "Library/Application Support/Arc/User Data"),
        ("Brave", home / "Library/Application Support/BraveSoftware/Brave-Browser"),
        ("Microsoft Edge", home / "Library/Application Support/Microsoft Edge"),
        ("Vivaldi", home / "Library/Application Support/Vivaldi"),
    ]
    for bname, root in chromium_roots:
        try:
            if not root.is_dir():
                continue
            entries = list(root.iterdir())
        except PermissionError:
            sources.append((bname, "tcc_blocked_dir", root))
            continue
        for prof in entries:
            if not prof.is_dir():
                continue
            if prof.name == "Default" or prof.name.startswith("Profile "):
                hist = prof / "History"
                bm = prof / "Bookmarks"
                try:
                    if hist.is_file():
                        sources.append((f"{bname} ({prof.name})", "chromium_history", hist))
                    if bm.is_file():
                        sources.append((f"{bname} ({prof.name})", "chromium_bookmarks", bm))
                except PermissionError:
                    sources.append((f"{bname} ({prof.name})", "tcc_blocked_dir", prof))

    safari_hist = home / "Library/Safari/History.db"
    try:
        if safari_hist.is_file():
            sources.append(("Safari", "safari_history", safari_hist))
    except PermissionError:
        sources.append(("Safari", "tcc_blocked_dir", safari_hist))

    return sources


def scan_browser_history(days: int = 60, template_path=None, override_history_paths=None):
    """Privacy-safe local browser history & bookmarks domain aggregator (eTLD+1 + counts only)."""
    direct_domains, direct_suffixes = parse_template_domain_coverage(template_path)
    sources = discover_browser_sources(override_history_paths)

    domain_visits = defaultdict(int)
    domain_bookmarks = defaultdict(int)
    scanned_sources = []
    tcc_blocked = []

    now_unix = time.time()
    # Chromium epoch: microseconds since 1601-01-01
    chrome_cutoff_us = int((now_unix - days * 86400 + 11644473600) * 1_000_000)
    # Safari CoreData epoch: seconds since 2001-01-01
    safari_cutoff_sec = (now_unix - days * 86400) - 978307200

    with tempfile.TemporaryDirectory(prefix="mac-hardening-hist-") as tmpdir:
        os.chmod(tmpdir, 0o700)
        for idx, (label, kind, path) in enumerate(sources):
            if kind == "tcc_blocked_dir":
                tcc_blocked.append({"browser": label, "path": str(path)})
                continue
            try:
                if kind == "chromium_bookmarks":
                    data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
                    def walk_bm(node):
                        if isinstance(node, dict):
                            if node.get("type") == "url" and node.get("url"):
                                host = urllib.parse.urlparse(node["url"]).hostname
                                dom = extract_etld1(host)
                                if dom:
                                    domain_bookmarks[dom] += 1
                            for child in node.get("children") or []:
                                walk_bm(child)
                    for root_val in (data.get("roots") or {}).values():
                        walk_bm(root_val)
                    scanned_sources.append(f"{label} [Bookmarks]")
                elif kind in ("chromium_history", "safari_history"):
                    tmp_db = Path(tmpdir) / f"hist_{idx}.sqlite"
                    shutil.copy2(path, tmp_db)
                    # Also copy WAL/SHM if present so recent writes are visible
                    for ext in ("-wal", "-shm"):
                        side = Path(str(path) + ext)
                        if side.is_file():
                            try:
                                shutil.copy2(side, Path(str(tmp_db) + ext))
                            except Exception:
                                pass
                    conn = sqlite3.connect(f"file:{tmp_db}?mode=ro", uri=True)
                    try:
                        cur = conn.cursor()
                        if kind == "chromium_history":
                            rows = cur.execute(
                                "SELECT url, visit_count FROM urls WHERE last_visit_time >= ? AND visit_count > 0",
                                (chrome_cutoff_us,),
                            ).fetchall()
                        else:
                            rows = cur.execute(
                                "SELECT hi.url, COUNT(hv.id) FROM history_items hi "
                                "JOIN history_visits hv ON hi.id = hv.history_item "
                                "WHERE hv.visit_time >= ? GROUP BY hi.id",
                                (safari_cutoff_sec,),
                            ).fetchall()
                        for url, cnt in rows:
                            host = urllib.parse.urlparse(url or "").hostname
                            dom = extract_etld1(host)
                            if dom:
                                domain_visits[dom] += int(cnt or 1)
                    finally:
                        conn.close()
                    scanned_sources.append(f"{label} [History]")
            except PermissionError:
                tcc_blocked.append({"browser": label, "path": str(path)})
            except Exception:
                # Ignore malformed/locked non-permission read failures cleanly
                continue

    all_doms = set(domain_visits.keys()) | set(domain_bookmarks.keys())
    already_covered_count = 0
    recommended_cn = []
    unclassified_frequent = []

    for dom in all_doms:
        visits = domain_visits[dom]
        bms = domain_bookmarks[dom]
        score = visits + bms * 3
        if score < 2:
            continue
        if is_domain_covered(dom, direct_domains, direct_suffixes):
            already_covered_count += 1
            continue
        if dom in OVERSEAS_MUST_PROXY_DOMAINS:
            continue

        is_cn_tld = dom.endswith(".cn")
        cn_label = KNOWN_CN_WEB_SERVICES.get(dom)
        if is_cn_tld or cn_label:
            recommended_cn.append({
                "id": f"web_{dom.replace('.', '_')}",
                "domain": dom,
                "label": cn_label or f"中國大陸 .cn 常用網站 ({dom})",
                "visits": visits,
                "bookmarks": bms,
                "score": score,
                "rule": f"DOMAIN-SUFFIX,{dom},DIRECT",
            })
        elif visits >= 5 or bms >= 2:
            unclassified_frequent.append({
                "domain": dom,
                "visits": visits,
                "bookmarks": bms,
                "score": score,
                "candidateRule": f"DOMAIN-SUFFIX,{dom},DIRECT",
            })

    recommended_cn.sort(key=lambda x: (-x["score"], x["domain"]))
    unclassified_frequent.sort(key=lambda x: (-x["score"], x["domain"]))

    return {
        "enabled": True,
        "daysWindow": days,
        "scannedSources": scanned_sources,
        "tccBlocked": tcc_blocked,
        "alreadyCoveredByTemplateCount": already_covered_count,
        "recommendedCnDomains": recommended_cn[:30],
        "unclassifiedFrequentDomains": unclassified_frequent[:15],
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
    """Read-only scan of package manager, Docker/OrbStack, Maven/Gradle/Conda, and SSH configs for CN mirror/host domains (NEVER exposes tokens)."""
    home = Path.home()
    config_files = [
        home / ".npmrc",
        home / ".yarnrc",
        home / ".yarnrc.yml",
        home / ".pip" / "pip.conf",
        home / ".config" / "pip" / "pip.conf",
        home / ".config" / "uv" / "uv.toml",
        home / ".condarc",
        home / ".cargo" / "config.toml",
        home / ".cargo" / "config",
        home / ".gemrc",
        home / ".m2" / "settings.xml",
        home / ".gradle" / "init.gradle",
        home / ".docker" / "daemon.json",
        home / ".orbstack" / "config" / "docker.json",
        home / ".ssh" / "config",
        home / ".zshrc",
        home / ".zprofile",
    ]
    hits = {}
    for cf in config_files:
        try:
            if not cf.is_file():
                continue
            text = cf.read_text(encoding="utf-8", errors="ignore")
        except (PermissionError, OSError):
            continue
        for dom, (label, rule) in CN_MIRROR_DOMAINS.items():
            if dom in text:
                hits.setdefault(rule, {"id": f"mirror_{dom.replace('.', '_')}", "label": label, "domain": dom, "source": str(cf), "rule": rule})
        # Also parse custom registry-mirrors URLs in Docker/OrbStack daemon.json
        if cf.name == "docker.json" or cf.name == "daemon.json":
            try:
                dj = json.loads(text)
                for murl in dj.get("registry-mirrors") or []:
                    host = urllib.parse.urlparse(str(murl)).hostname
                    etld = extract_etld1(host)
                    if etld and etld not in OVERSEAS_MUST_PROXY_DOMAINS:
                        rule = f"DOMAIN-SUFFIX,{etld},DIRECT"
                        hits.setdefault(rule, {"id": f"docker_mirror_{etld.replace('.', '_')}", "label": f"Docker 國內鏡像源 ({etld})", "domain": etld, "source": str(cf), "rule": rule})
            except Exception:
                pass
    # Also check common mirror env vars safely (never print env values, only matched mirror domain)
    for env_key in ("GOPROXY", "PUB_HOSTED_URL", "FLUTTER_STORAGE_BASE_URL", "HOMEBREW_API_DOMAIN", "HOMEBREW_BOTTLE_DOMAIN", "RUSTUP_DIST_SERVER"):
        val = os.environ.get(env_key, "")
        if not val:
            continue
        for dom, (label, rule) in CN_MIRROR_DOMAINS.items():
            if dom in val:
                hits.setdefault(rule, {"id": f"mirror_{dom.replace('.', '_')}", "label": label, "domain": dom, "source": f"env:{env_key}", "rule": rule})
    return list(hits.values())


def detect_local_services(existing_template_rules: set, launch_dirs=None, cloudstorage_dir=None):
    """Read-only inspection of macOS LaunchAgents/Daemons, CloudStorage mounts, and Cloud CLI presence (metadata only; zero credentials read)."""
    home = Path.home()
    l_dirs = [Path(d) for d in launch_dirs] if launch_dirs else [
        home / "Library/LaunchAgents",
        Path("/Library/LaunchAgents"),
        Path("/Library/LaunchDaemons"),
    ]
    cs_dir = Path(cloudstorage_dir) if cloudstorage_dir else (home / "Library/CloudStorage")

    detected_services = []
    seen_ids = set()

    # 1. Scan LaunchAgents / LaunchDaemons plist filenames & labels (exclude com.apple.*)
    plist_names = []
    for ld in l_dirs:
        try:
            if not ld.is_dir():
                continue
            for f in sorted(ld.iterdir()):
                if f.suffix == ".plist" and not f.name.startswith("com.apple."):
                    plist_names.append((f.name.lower(), str(f)))
        except PermissionError:
            continue

    for sig in LOCAL_SERVICE_SIGNATURES:
        matched_files = [fp for fname, fp in plist_names if any(p in fname for p in sig["patterns"])]
        if matched_files and sig["id"] not in seen_ids:
            seen_ids.add(sig["id"])
            detected_services.append({
                "id": sig["id"],
                "label": sig["label"],
                "source": "LaunchAgents/Daemons",
                "kind": sig["kind"],
                "advice": sig["advice"],
                "newRules": [r for r in sig["rules"] if r not in existing_template_rules],
            })

    # 2. Scan ~/Library/CloudStorage mount names
    try:
        if cs_dir.is_dir():
            for entry in sorted(cs_dir.iterdir()):
                low = entry.name.lower()
                for token, label, kind, advice, rules in CLOUDSTORAGE_SIGNATURES:
                    sid = f"cloud_{token}"
                    if token in low and sid not in seen_ids:
                        seen_ids.add(sid)
                        detected_services.append({
                            "id": sid,
                            "label": f"{label} ({entry.name})",
                            "source": "CloudStorage",
                            "kind": kind,
                            "advice": advice,
                            "newRules": [r for r in rules if r not in existing_template_rules],
                        })
    except PermissionError:
        pass

    # 3. Scan Cloud & Dev CLI config directory presence (never reads file contents)
    for rel, label, kind, advice, rules in CLOUD_CLI_PROBES:
        target = home / rel
        try:
            if target.exists():
                sid = f"cli_{rel.strip('.').replace('/', '_')}"
                if sid not in seen_ids:
                    seen_ids.add(sid)
                    detected_services.append({
                        "id": sid,
                        "label": label,
                        "source": "LocalCLI",
                        "kind": kind,
                        "advice": advice,
                        "newRules": [r for r in rules if r not in existing_template_rules],
                    })
        except PermissionError:
            continue

    return detected_services


def detect_http_storages(existing_template_rules: set, matched_app_names: set, http_storage_dir=None):
    """Historical footprint #1: read ~/Library/HTTPStorages directory names ONLY (never opens cookie files)."""
    hs_dir = Path(http_storage_dir) if http_storage_dir else (Path.home() / "Library/HTTPStorages")
    cn_hits = []
    seen = set()
    try:
        if not hs_dir.is_dir():
            return {"accessible": False, "cnBundles": [], "otherThirdPartyCount": 0}
        entries = sorted(hs_dir.iterdir())
    except (PermissionError, OSError):
        return {"accessible": False, "cnBundles": [], "otherThirdPartyCount": 0}

    other_count = 0
    for entry in entries:
        name = entry.name
        if name.startswith("com.apple.") or name.endswith(".binarycookies"):
            continue
        low = name.lower()
        matched_vendor = None
        for prefix, vlabel, vrules in CN_BUNDLE_PREFIXES:
            if low.startswith(prefix):
                matched_vendor = (prefix, vlabel, vrules or [])
                break
        if matched_vendor:
            prefix, vlabel, vrules = matched_vendor
            if name not in seen:
                seen.add(name)
                cn_hits.append({
                    "id": f"hs_{re.sub(r'[^a-z0-9]+', '_', low).strip('_')}",
                    "bundleId": name,
                    "vendor": vlabel,
                    "newRules": [r for r in vrules if r not in existing_template_rules],
                })
        else:
            other_count += 1

    return {"accessible": True, "cnBundles": cn_hits, "otherThirdPartyCount": other_count}


def detect_network_clis(existing_template_rules: set, bin_dirs=None):
    """Historical footprint #2: detect installed network-active CLI binaries (filename check only)."""
    home = Path.home()
    dirs = [Path(d) for d in bin_dirs] if bin_dirs else [
        home / ".local/bin",
        Path("/opt/homebrew/bin"),
        Path("/usr/local/bin"),
        home / "go/bin",
        home / ".cargo/bin",
    ]
    found = []
    seen = set()
    for d in dirs:
        try:
            if not d.is_dir():
                continue
            entries = sorted(d.iterdir())
        except (PermissionError, OSError):
            continue
        for entry in entries:
            name = entry.name
            if name in NETWORK_CLI_SIGNATURES and name not in seen:
                seen.add(name)
                label, kind, advice, rules = NETWORK_CLI_SIGNATURES[name]
                found.append({
                    "id": f"netcli_{name.replace('-', '_')}",
                    "binary": name,
                    "path": str(entry),
                    "label": label,
                    "kind": kind,
                    "advice": advice,
                    "newRules": [r for r in rules if r not in existing_template_rules],
                })
    return found


def detect_legacy_proxy_direct_rules(template_path=None, override_configs=None):
    """Historical footprint #3: extract custom DIRECT rules from existing Clash/FlClash/ClashX configs
    (ONLY parses rules: ending in DIRECT; NEVER reads proxies:, passwords, or subscription URLs)."""
    direct_domains, direct_suffixes = parse_template_domain_coverage(template_path)
    existing_exact = set()
    if template_path and Path(template_path).is_file():
        for ln in Path(template_path).read_text(encoding="utf-8", errors="ignore").splitlines():
            s = ln.strip()
            if s.startswith("- "):
                existing_exact.add(s[2:].strip().strip("'\""))

    home = Path.home()
    candidates_files = []
    if override_configs:
        for p in override_configs:
            candidates_files.append(("Custom", Path(p).expanduser()))
    else:
        known = [
            ("Clash Verge", home / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml"),
            ("FlClash", home / "Library/Application Support/com.follow.clash/config.yaml"),
            ("Mihomo Party", home / "Library/Application Support/mihomo-party/work/config.yaml"),
            ("Clash Party", home / "Library/Application Support/clash-party/work/config.yaml"),
            ("Clash CLI", home / ".config/clash/config.yaml"),
            ("Mihomo CLI", home / ".config/mihomo/config.yaml"),
        ]
        for label, p in known:
            candidates_files.append((label, p))

    scanned = []
    tcc_blocked = []
    custom_rules = []
    seen_rules = set()
    skipped_private_ips = 0

    for label, path in candidates_files:
        try:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except PermissionError:
            tcc_blocked.append(label)
            continue
        except OSError:
            continue

        m = re.search(r"(?m)^rules:\s*\n(.*)", text, re.S)
        if not m:
            continue
        scanned.append(label)
        for line in m.group(1).splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if not s.startswith("- "):
                # Reached next top-level YAML key
                if not line.startswith((" ", "\t")):
                    break
                continue
            rule = s[2:].strip().strip("'\"")
            if rule in existing_exact or rule in seen_rules:
                continue
            parts = [p.strip() for p in rule.split(",")]
            if len(parts) < 3:
                continue
            rtype = parts[0].upper()
            val = parts[1]
            target = parts[2].upper()
            if target != "DIRECT":
                continue
            if rtype in ("GEOIP", "MATCH"):
                continue
            if rtype in ("IP-CIDR", "IP-CIDR6"):
                # Never auto-suggest private/personal IPs into shared templates; just count them
                if any(val.startswith(pfx) for pfx in ("127.", "10.", "172.16.", "192.168.", "100.64.")):
                    continue
                skipped_private_ips += 1
                continue
            if rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
                dom = val.lower()
                etld = extract_etld1(dom)
                if not etld or etld in OVERSEAS_MUST_PROXY_DOMAINS:
                    continue
                if is_domain_covered(dom, direct_domains, direct_suffixes):
                    continue
            seen_rules.add(rule)
            custom_rules.append({"source": label, "rule": rule})

    return {
        "scannedSources": scanned,
        "tccBlocked": tcc_blocked,
        "skippedSingleIpCount": skipped_private_ips,
        "customDirectCandidates": custom_rules[:30],
        "totalCustomDirectFound": len(custom_rules),
    }


def detect_active_outbound_processes():
    """Live telemetry #1: fast 0.1s snapshot of currently active outbound processes via lsof (zero sudo)."""
    try:
        r = subprocess.run(["lsof", "-i", "-n", "-P"], capture_output=True, text=True, timeout=6)
        if r.returncode not in (0, 1) or not r.stdout:
            return {"available": False, "processes": []}
    except Exception:
        return {"available": False, "processes": []}

    counts = defaultdict(int)
    for ln in r.stdout.splitlines()[1:]:
        parts = ln.split()
        if len(parts) < 9:
            continue
        cmd = parts[0].replace("\\x20", " ")
        proto = parts[7]
        name_field = parts[8]
        if "->" not in name_field and proto != "UDP":
            continue
        # Ignore loopback-only connections
        if "127.0.0.1" in name_field or "[::1]" in name_field:
            continue
        if any(cmd.startswith(ign) for ign in SYSTEM_LSOF_IGNORE):
            continue
        counts[cmd] += 1

    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:20]
    return {
        "available": True,
        "processes": [{"process": p, "outboundSockets": c} for p, c in ranked],
    }


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, unix_path: str, timeout: float = 3.0):
        super().__init__("localhost", timeout=timeout)
        self._unix_path = unix_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._unix_path)
        self.sock = sock


def detect_clash_live_connections(template_path=None, sock_override=None):
    """Live telemetry #2: query local Clash Verge Mihomo UNIX socket GET /connections (zero HTTP controller needed).
    Aggregates ONLY eTLD+1 domain, process name, rule, chain, and bytes — never URL paths/queries."""
    uid = os.getuid()
    tmpdir = Path(os.environ.get("TMPDIR", "/tmp"))
    sock_candidates = [Path(sock_override)] if sock_override else [
        Path(f"/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock"),
        tmpdir / "verge-mihomo.sock",
        Path("/tmp/verge-mihomo.sock"),
    ]
    sock_path = None
    for sp in sock_candidates:
        try:
            if sp.is_socket():
                sock_path = sp
                break
        except (PermissionError, OSError):
            continue

    if not sock_path:
        return {"available": False, "reason": "clash_socket_not_found"}

    try:
        conn = _UnixHTTPConnection(str(sock_path), timeout=3.0)
        conn.request("GET", "/connections", headers={"Host": "localhost"})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        if resp.status != 200:
            return {"available": False, "reason": f"http_status_{resp.status}"}
        payload = json.loads(body.decode("utf-8", errors="ignore"))
    except PermissionError:
        return {"available": False, "reason": "sandbox_or_permission_denied"}
    except Exception as e:
        return {"available": False, "reason": f"socket_error:{type(e).__name__}"}

    direct_domains, direct_suffixes = parse_template_domain_coverage(template_path)
    conns = payload.get("connections") or []
    cn_hitting_proxy = {}
    overseas_hitting_direct = {}
    match_proxy_agg = defaultdict(lambda: {"count": 0, "bytes": 0, "processes": set()})

    for c in conns:
        meta = c.get("metadata") or {}
        host = (meta.get("host") or meta.get("sniffHost") or "").strip().lower()
        dom = extract_etld1(host)
        if not dom:
            continue
        proc = meta.get("process") or Path(meta.get("processPath") or "").name or "unknown"
        rule = str(c.get("rule") or "")
        chains = c.get("chains") or []
        final_chain = str(chains[0]) if chains else ""
        total_bytes = int(c.get("upload") or 0) + int(c.get("download") or 0)

        is_direct = final_chain.upper() == "DIRECT"
        is_reject = final_chain.upper() == "REJECT"
        if is_reject:
            continue

        if is_direct:
            if dom in OVERSEAS_MUST_PROXY_DOMAINS and not is_domain_covered(dom, direct_domains, direct_suffixes):
                entry = overseas_hitting_direct.setdefault(dom, {"domain": dom, "count": 0, "rule": rule, "processes": set()})
                entry["count"] += 1
                entry["processes"].add(proc)
        else:
            # Went through proxy
            is_cn = dom.endswith(".cn") or dom in KNOWN_CN_WEB_SERVICES
            if is_cn and not is_domain_covered(dom, direct_domains, direct_suffixes):
                entry = cn_hitting_proxy.setdefault(dom, {
                    "id": f"live_{dom.replace('.', '_')}",
                    "domain": dom,
                    "label": KNOWN_CN_WEB_SERVICES.get(dom, f"正誤走代理的 .cn 網域 ({dom})"),
                    "count": 0,
                    "bytes": 0,
                    "rule": rule,
                    "processes": set(),
                    "suggestedRule": f"DOMAIN-SUFFIX,{dom},DIRECT",
                })
                entry["count"] += 1
                entry["bytes"] += total_bytes
                entry["processes"].add(proc)
            elif rule.upper() == "MATCH" and dom not in OVERSEAS_MUST_PROXY_DOMAINS:
                match_proxy_agg[dom]["count"] += 1
                match_proxy_agg[dom]["bytes"] += total_bytes
                match_proxy_agg[dom]["processes"].add(proc)

    cn_list = []
    for item in sorted(cn_hitting_proxy.values(), key=lambda x: (-x["bytes"], -x["count"], x["domain"])):
        item["processes"] = sorted(item["processes"])
        cn_list.append(item)

    overseas_direct_list = []
    for item in sorted(overseas_hitting_direct.values(), key=lambda x: (-x["count"], x["domain"])):
        item["processes"] = sorted(item["processes"])
        overseas_direct_list.append(item)

    top_match = []
    for dom, info in sorted(match_proxy_agg.items(), key=lambda kv: (-kv[1]["bytes"], -kv[1]["count"], kv[0]))[:10]:
        top_match.append({
            "domain": dom,
            "count": info["count"],
            "bytes": info["bytes"],
            "processes": sorted(info["processes"]),
        })

    return {
        "available": True,
        "socketPath": str(sock_path),
        "totalActiveConnections": len(conns),
        "cnTrafficHittingProxy": cn_list,
        "overseasHittingDirect": overseas_direct_list,
        "topMatchProxyDomains": top_match,
    }


# High-bandwidth overseas services ideal for optional secondary airport group (日常高流量)
# Note: NEVER includes Claude, OpenAI/ChatGPT, Google Account, Cursor, or financial sites!
AIRPORT_OFFLOAD_HINTS = {
    "media": {
        "label": "海外影音串流 (YouTube / Netflix / Spotify / Twitch / TikTok)",
        "apps": {"Spotify.app"},
        "domains": {"youtube.com", "youtu.be", "googlevideo.com", "netflix.com", "spotify.com", "twitch.tv", "vimeo.com", "tiktok.com"},
        "note": "影音串流極耗家寬流量（註：若重視 YouTube 美區 Premium/演算法可移除 youtube.com，僅分流其餘串流）。",
    },
    "dev_downloads": {
        "label": "開發大檔與鏡像下載 (GitHub Releases / Docker Hub / HuggingFace / Homebrew)",
        "apps": {"Docker.app", "OrbStack.app"},
        "clis": {"gh", "ollama"},
        "domains": {"github.com", "githubusercontent.com", "docker.com", "huggingface.co", "brew.sh", "npmjs.com", "pypi.org"},
        "note": "容器鏡像、AI 模型權重與 Release 壓縮包動輒數 GB，走普通機場既快又省家寬配額。",
    },
    "gaming": {
        "label": "海外遊戲平台與更新 (Steam / Epic / Battle.net)",
        "apps": {"Steam.app", "Epic Games Launcher.app", "Battle.net.app"},
        "domains": {"steampowered.com", "steamcommunity.com", "epicgames.com", "blizzard.com", "roblox.com"},
        "note": "遊戲下載體積龐大，走普通機場可完全省下美區家寬流量且免除國內直連限速。",
    },
    "social_media": {
        "label": "海外社群媒體影音 (Instagram / Telegram / Discord / Reddit / Pinterest)",
        "apps": {"Telegram.app", "Telegram Lite.app", "Discord.app"},
        "domains": {"instagram.com", "telegram.org", "t.me", "discord.com", "reddit.com", "pinterest.com", "twimg.com"},
        "note": "高頻圖片／短影音下載分流至普通機場可大幅降低家寬消耗。",
    },
}


def compute_airport_offload_recommendations(installed_apps: dict, network_clis: list, browser_report, clash_live):
    """Recommend which high-bandwidth overseas categories should go to an optional airport subscription group."""
    app_names_lower = {k.lower() for k in installed_apps.keys()}
    cli_names = {c["binary"] for c in (network_clis or [])}
    seen_domains = set()
    if browser_report and browser_report.get("enabled"):
        # Note: browser_report filters overseas domains out of recommendedCnDomains, so we rely on apps/CLIs/live traffic + explicit hints
        pass
    if clash_live and clash_live.get("available"):
        for t in clash_live.get("topMatchProxyDomains", []):
            seen_domains.add(t["domain"])

    recs = []
    for cat_id, spec in AIRPORT_OFFLOAD_HINTS.items():
        triggers = []
        for a in spec.get("apps", set()):
            if a.lower() in app_names_lower:
                triggers.append(f"App:{a.removesuffix('.app')}")
        for c in spec.get("clis", set()):
            if c in cli_names:
                triggers.append(f"CLI:{c}")
        for d in spec.get("domains", set()):
            if d in seen_domains:
                triggers.append(f"實況:{d}")
        recs.append({
            "category": cat_id,
            "label": spec["label"],
            "detectedSignals": triggers,
            "recommended": len(triggers) > 0 or cat_id == "dev_downloads",
            "note": spec["note"],
        })
    return recs


def scan_environment(
    apps_dirs=None,
    template_path=None,
    include_browser_history=False,
    history_days=60,
    override_history_paths=None,
    http_storage_dir=None,
    bin_dirs=None,
    legacy_configs=None,
    mihomo_sock=None,
    skip_live_net=False,
):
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

    # Detect developer CN mirrors & local background/cloud services
    dev_mirrors = []
    for m in detect_dev_mirrors():
        m["alreadyInTemplate"] = m["rule"] in existing_template_rules
        dev_mirrors.append(m)

    local_services = detect_local_services(existing_template_rules)
    http_storages = detect_http_storages(existing_template_rules, matched_app_keys, http_storage_dir=http_storage_dir)
    network_clis = detect_network_clis(existing_template_rules, bin_dirs=bin_dirs)
    legacy_proxy = detect_legacy_proxy_direct_rules(template_path=template_path, override_configs=legacy_configs)
    active_outbound = {"available": False, "processes": []} if skip_live_net else detect_active_outbound_processes()
    clash_live = {"available": False, "reason": "skipped"} if skip_live_net else detect_clash_live_connections(template_path=template_path, sock_override=mihomo_sock)

    suggested_flags = []
    if not has_container:
        suggested_flags.append("--no-docker-direct（本機未安裝 Docker / OrbStack，可精簡 Docker 規則）")
    if not has_remote:
        suggested_flags.append("若無使用 UU / ToDesk / 向日葵，可加 --no-remote-direct")

    # 3.4 Running Docker proxy containers (anti-double-tunneling / 防二次套娃)
    docker_bin = shutil.which("docker")
    if docker_bin:
        try:
            d_out = subprocess.run(
                [docker_bin, "ps", "--format", "{{.Names}}\t{{.Image}}"],
                capture_output=True, text=True, timeout=3,
            ).stdout
            proxy_ctns = []
            for ln in d_out.splitlines():
                parts = ln.split("\t", 1)
                if len(parts) == 2 and re.search(r"(mihomo|clash|sing-box|xray|v2ray|hysteria|tuic)", ln, re.I):
                    proxy_ctns.append(f"{parts[0]} ({parts[1]})")
            if proxy_ctns:
                local_services.append({
                    "id": "docker_proxy_containers",
                    "source": "Docker",
                    "label": f"容器內獨立代理 ({', '.join(proxy_ctns[:4])})",
                    "advice": "偵測到 Docker 內運行獨立代理核心！容器走 REALITY（偽裝 SNI）或 Hysteria2（UDP）出站時，宿主機只看得到純 IP，光靠域名規則無法防二次套娃；請對該容器連出的海外節點入口 IP 補上 AND,((PROCESS-NAME,com.docker.backend),(IP-CIDR,<入口IP>/32,no-resolve)),DIRECT。",
                    "newRules": [],
                })
        except Exception:
            pass

    browser_report = None
    if include_browser_history:
        browser_report = scan_browser_history(
            days=history_days,
            template_path=template_path,
            override_history_paths=override_history_paths,
        )

    airport_offload = compute_airport_offload_recommendations(installed, network_clis, browser_report, clash_live)

    return {
        "totalAppsScanned": len(installed),
        "builtinDirectCovered": builtin_direct,
        "recommendedDirect": recommended_direct,
        "optionalAsk": optional_ask,
        "devMirrors": dev_mirrors,
        "localServices": local_services,
        "historicalHttpStorages": http_storages,
        "installedNetworkClis": network_clis,
        "legacyProxyDirect": legacy_proxy,
        "activeOutboundProcesses": active_outbound,
        "clashLiveAudit": clash_live,
        "browserHistory": browser_report,
        "airportOffloadRecommendations": airport_offload,
        "vpnCoexist": vpn_coexist,
        "mustProxy": must_proxy,
        "unclassifiedThirdParty": unclassified,
        "suggestedBuilderFlags": suggested_flags,
    }


def collect_export_rules(report, include_spec: str):
    tokens = {t.strip().lower() for t in include_spec.split(",") if t.strip()}
    include_all_rec = "recommended" in tokens or "all" in tokens
    include_all_opt = "all" in tokens
    include_browser_cn = "browser_cn" in tokens or "all" in tokens
    include_live_leaks = "live_leaks" in tokens or include_all_rec
    include_legacy = "legacy_direct" in tokens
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

    for svc in report.get("localServices", []):
        if svc.get("newRules") and (include_all_rec or "services" in tokens or svc["id"].lower() in tokens):
            for r in svc["newRules"]:
                add_rule(r)

    for hs in (report.get("historicalHttpStorages") or {}).get("cnBundles", []):
        if hs.get("newRules") and (include_all_rec or "http_storages" in tokens or hs["id"].lower() in tokens):
            for r in hs["newRules"]:
                add_rule(r)

    for cli in report.get("installedNetworkClis", []):
        if cli.get("newRules") and (include_all_rec or "clis" in tokens or cli["id"].lower() in tokens):
            for r in cli["newRules"]:
                add_rule(r)

    for item in (report.get("clashLiveAudit") or {}).get("cnTrafficHittingProxy", []):
        if include_live_leaks or item["id"].lower() in tokens or item["domain"].lower() in tokens:
            add_rule(item["suggestedRule"])

    if include_legacy:
        for item in (report.get("legacyProxyDirect") or {}).get("customDirectCandidates", []):
            add_rule(item["rule"])

    bh = report.get("browserHistory")
    if bh:
        for item in bh.get("recommendedCnDomains", []):
            if include_browser_cn or item["id"].lower() in tokens or item["domain"].lower() in tokens:
                add_rule(item["rule"])
        for item in bh.get("unclassifiedFrequentDomains", []):
            if item["domain"].lower() in tokens:
                add_rule(item["candidateRule"])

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

    print("\n[5] 🔗 VPN / 容器與本機常駐服務／雲端同步／雲端 CLI 偵測")
    if report["vpnCoexist"]:
        for item in report["vpnCoexist"]:
            print(f"  - {item['label']}：{item['advice']}")
    if report.get("localServices"):
        for svc in report["localServices"]:
            extra = f" → 建議補規則: {', '.join(svc['newRules'])}" if svc.get("newRules") else ""
            print(f"  - [{svc['source']}] {svc['label']}：{svc['advice']}{extra}")
    if not report["vpnCoexist"] and not report.get("localServices"):
        print("  （未偵測到需特別處理的第三方 VPN、背景服務、雲端掛載或雲端 CLI）")

    if report["suggestedBuilderFlags"]:
        print("\n[6] ⚙️ build_clash_profile.py 參數建議")
        for f in report["suggestedBuilderFlags"]:
            print(f"  - {f}")

    if report["unclassifiedThirdParty"]:
        print(f"\n[7] 🔍 其他第三方軟體（共 {len(report['unclassifiedThirdParty'])} 款，供 AI 協助判別有無小眾國內軟體需直連）")
        names = [u["name"].removesuffix(".app") for u in report["unclassifiedThirdParty"]]
        print("  " + ", ".join(names))

    # Historical footprints section: HTTPStorages + Network CLIs + Legacy Proxy DIRECT rules
    hs = report.get("historicalHttpStorages") or {}
    clis = report.get("installedNetworkClis") or []
    leg = report.get("legacyProxyDirect") or {}
    print("\n[8] 🕰️ 歷史使用足跡（HTTPStorages 連網套件 / 網路型 CLI / 舊代理自訂直連）")
    if hs.get("cnBundles"):
        print("  • 曾連網的國內軟體／背景助手（HTTPStorages，不讀 Cookie）：")
        for b in hs["cnBundles"]:
            extra = f" → 建議補規則: {', '.join(b['newRules'])}" if b.get("newRules") else ""
            print(f"    - {b['bundleId']}（{b['vendor']}）{extra}")
    if clis:
        print("  • 已安裝的網路型 CLI 工具：")
        for c in clis:
            extra = f" → 建議補規則: {', '.join(c['newRules'])}" if c.get("newRules") else ""
            print(f"    - {c['binary']}（{c['label']}）：{c['advice']}{extra}")
    if leg.get("customDirectCandidates"):
        print(f"  • 既有舊代理配置（{', '.join(leg['scannedSources'])}）偵測到 {leg['totalCustomDirectFound']} 條額外自訂 DIRECT 規則（已過濾模板重複、海外網域與 {leg['skippedSingleIpCount']} 條私人 IP；加 --include legacy_direct 可一併匯出）：")
        for item in leg["customDirectCandidates"][:15]:
            print(f"    - [{item['source']}] {item['rule']}")
    elif not hs.get("cnBundles") and not clis:
        print("  （未偵測到額外歷史連網足跡）")

    # Live network telemetry section: lsof + Clash Mihomo UNIX socket
    ao = report.get("activeOutboundProcesses") or {}
    cl = report.get("clashLiveAudit") or {}
    print("\n[9] 📡 即時網路實況（活躍外連進程 ＋ Clash Mihomo 本機連線審計）")
    if ao.get("available") and ao.get("processes"):
        summary = ", ".join(f"{p['process']}({p['outboundSockets']})" for p in ao["processes"][:12])
        print(f"  • 此刻活躍外連進程 (lsof): {summary}")
    if cl.get("available"):
        print(f"  • Clash Mihomo UNIX Socket 實況（活躍連線 {cl['totalActiveConnections']} 條）：")
        if cl.get("overseasHittingDirect"):
            print("    🚨 [告警] 偵測到海外／AI 網域意外命中 DIRECT（請立即檢查規則！）：")
            for o in cl["overseasHittingDirect"]:
                print(f"       - {o['domain']} (規則: {o['rule']}, 進程: {', '.join(o['processes'])})")
        if cl.get("cnTrafficHittingProxy"):
            print("    💡 偵測到國內網域正誤走 PROXY（建議補進 DIRECT 省家寬防送中）：")
            for x in cl["cnTrafficHittingProxy"]:
                print(f"       - [{x['id']}] {x['domain']} ({x['count']} 連線 / {x['bytes']} B, 進程: {', '.join(x['processes'])}) → {x['suggestedRule']}")
        else:
            print("    ✅ 目前活躍連線未見國內 .cn / 已知國內服務誤走 PROXY")
        if cl.get("topMatchProxyDomains"):
            top_s = ", ".join(f"{t['domain']}({t['count']})" for t in cl["topMatchProxyDomains"][:8])
            print(f"    • 命中 MATCH 走代理的前幾大其他網域（供檢視）: {top_s}")
    else:
        print(f"  • Clash 即時連線審計: 略過（{cl.get('reason', '尚未啟動 Clash')}）")

    bh = report.get("browserHistory")
    if bh:
        print(f"\n[10] 🌐 瀏覽器高頻常用站點分流掃描（近 {bh['daysWindow']} 天 · 僅統計一級網域與次數，不讀路徑／標題）")
        if bh["scannedSources"]:
            print(f"  已掃描來源: {', '.join(bh['scannedSources'])}（已有 {bh['alreadyCoveredByTemplateCount']} 個高頻國內網域在模板白名單內）")
        if bh["tccBlocked"]:
            blocked_names = ", ".join(sorted({b["browser"] for b in bh["tccBlocked"]}))
            print(f"  [WARN] 受 macOS 隱私授權 (TCC) 限制無法讀取: {blocked_names}")
            print("         （如需掃描，請在「系統設定 → 隱私權與安全性 → 完全磁碟取用權限」授權目前終端後重跑）")
        if bh["recommendedCnDomains"]:
            print("  💡 建議補進 DIRECT 的高頻國內網域（.cn 或常見國內服務，模板尚未收錄）：")
            for item in bh["recommendedCnDomains"]:
                print(f"    - [{item['id']}] {item['domain']} — {item['label']}（訪問 {item['visits']} 次 / 書籤 {item['bookmarks']} 個）")
        elif bh["scannedSources"]:
            print("  （未發現漏網的高頻國內 .cn / 常見國內服務網域，標準 864 條白名單已完整涵蓋）")
        if bh["unclassifiedFrequentDomains"]:
            print("  🔍 其他高頻未分類網域（僅供人工／AI 確認，切勿將海外站點加入 DIRECT）：")
            for item in bh["unclassifiedFrequentDomains"]:
                print(f"    - {item['domain']}（訪問 {item['visits']} 次 / 書籤 {item['bookmarks']} 個）")

    print("\n[11] ✈️ 必配「普通機場高流量分流軌」建議（標準三軌必傳 --sub-url）")
    print("  （核心 AI 如 Claude/ChatGPT/Codex/Cursor 與 Google 帳號一律硬鎖定在美區家寬 PROXY，絕不分流至機場）")
    rec_cats = []
    for item in report.get("airportOffloadRecommendations", []):
        sig = f" [本機偵測: {', '.join(item['detectedSignals'])}]" if item["detectedSignals"] else ""
        mark = "⭐ 推薦開啟" if item["recommended"] else "○ 預設開啟"
        print(f"  - [{item['category']}] {mark} — {item['label']}{sig}")
        print(f"      說明: {item['note']}")
        if item["recommended"]:
            rec_cats.append(item["category"])
    print(f"  預設全開 --sub-categories: dev_downloads,gaming,media,social_media（本機強訊號: {','.join(rec_cats) or 'dev_downloads'}）")

    print("\n================================================================")
    has_svc_rec = any(bool(s.get("newRules")) for s in report.get("localServices", []))
    has_hs_rec = any(bool(b.get("newRules")) for b in hs.get("cnBundles", []))
    has_cli_rec = any(bool(c.get("newRules")) for c in clis)
    has_live_rec = bool(cl.get("cnTrafficHittingProxy"))
    has_bh_rec = bool(bh and bh.get("recommendedCnDomains"))
    if report["recommendedDirect"] or new_mirrors or has_svc_rec or has_hs_rec or has_cli_rec or has_live_rec or has_bh_rec:
        inc = "recommended,browser_cn" if has_bh_rec else "recommended"
        bh_flag = " --scan-browser-history" if bh else ""
        print(" 匯出建議直連規則範例：")
        print(f"   python3 ./scripts/scan_split_routing.py{bh_flag} --export-rules /tmp/extra-direct.txt --include {inc}")
        print("   python3 ./scripts/build_clash_profile.py --front ... --landing ... --sub-url <普通機場訂閱> --extra-direct-file /tmp/extra-direct.txt -o ~/Downloads/us-tun-profile.yaml")
    else:
        print(" 本機無額外必補直連規則，可直接帶 --sub-url <普通機場訂閱> 生成標準三軌配置。")
    print("================================================================")


def main() -> int:
    default_tmpl = Path(__file__).resolve().parent.parent / "resources" / "clash-tun-cn-whitelist.yaml"
    parser = argparse.ArgumentParser(description="3-dimension macOS split-routing scanner (static configs + historical footprints + live network telemetry).")
    parser.add_argument("--json", action="store_true", help="Output structured JSON report")
    parser.add_argument("--apps-dir", action="append", help="Override Applications directory to scan (repeatable, for testing)")
    parser.add_argument("--http-storage-dir", help="Override ~/Library/HTTPStorages dir (for testing)")
    parser.add_argument("--bin-dir", action="append", help="Override CLI bin directories (repeatable, for testing)")
    parser.add_argument("--legacy-config", action="append", help="Override legacy proxy config path(s) to inspect for DIRECT rules (for testing)")
    parser.add_argument("--mihomo-sock", help="Override Clash Mihomo UNIX socket path (for testing)")
    parser.add_argument("--skip-live-net", action="store_true", help="Skip lsof and Clash live socket checks")
    parser.add_argument("--scan-browser-history", action="store_true", help="Also scan Chrome/Arc/Brave/Edge/Safari History & Bookmarks (eTLD+1 domains & counts only; NEVER reads paths/titles)")
    parser.add_argument("--days", type=int, default=60, help="Lookback window in days for browser history scan (default: 60)")
    parser.add_argument("--history-file", action="append", help="Override browser History/Bookmarks file path (repeatable, for testing)")
    parser.add_argument("--template", type=Path, default=default_tmpl, help="Clash template YAML to check already-covered rules")
    parser.add_argument("--export-rules", type=Path, help="Write selected extra DIRECT rules to this file (for build_clash_profile.py --extra-direct-file)")
    parser.add_argument("--include", default="recommended", help="Which rule sets/IDs to export: 'recommended' (incl. apps/mirrors/services/live_leaks), 'browser_cn', 'legacy_direct', 'all', or comma-separated IDs/domains")
    args = parser.parse_args()

    report = scan_environment(
        apps_dirs=args.apps_dir,
        template_path=args.template,
        include_browser_history=args.scan_browser_history,
        history_days=args.days,
        override_history_paths=args.history_file,
        http_storage_dir=args.http_storage_dir,
        bin_dirs=args.bin_dir,
        legacy_configs=args.legacy_config,
        mihomo_sock=args.mihomo_sock,
        skip_live_net=args.skip_live_net,
    )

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
