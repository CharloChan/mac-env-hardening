#!/usr/bin/env python3
"""Generate lightweight, leak-proof iOS proxy configs for temporary Claude App Store
subscription (sing-box MT 1.12-1.14+, Stash, Shadowrocket) — zero external dependencies.

Design guarantees:
  - 100% offline local generation (NEVER sends residential node credentials to cloud converters)
  - Apple App Store / iTunes / Apple ID / IAP + Claude traffic routed through the SAME
    US residential two-hop proxy as the Mac (no apple.com DIRECT split that triggers Apple locks)
  - Zero 20MB geosite/geoip databases and zero airport offload (stays <20MB RAM on iOS)
  - Hard IPv4-only / ::/0 REJECT, mask.icloud.com REJECT, outer UDP/QUIC REJECT
  - Optional ephemeral LAN one-shot HTTP server + ISO/IEC 18004 terminal QR code (--serve-qr)
"""
import argparse
import base64
import html
import http.server
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import build_clash_profile as bcp  # noqa: E402

# Optional minimal Chinese background-sync bypass domains (ONLY when --keep-cn-bg-direct is set;
# Apple / App Store / iCloud / Claude / Google are NEVER placed here!)
MINIMAL_CN_BG_DOMAINS = [
    "weixin.qq.com",
    "wechat.com",
    "wx.qq.com",
    "qpic.cn",
    "qlogo.cn",
    "alipay.com",
    "alipayobjects.com",
    "alicdn.com",
    "taobao.com",
    "tmall.com",
    "baidupcs.com",
    "pan.baidu.com",
    "quark.cn",
    "amap.com",
    "autonavi.com",
    "meituan.com",
    "meituan.net",
    "dianping.com",
]


# =============================================================================
# 1. sing-box MT (1.12 - 1.14+ official schema, zero deprecated fields)
# =============================================================================

def clash_node_to_singbox_outbound(node: dict, tag: str, detour: str = "", force_tcp_only: bool = False) -> dict:
    ptype = str(node.get("type") or "").lower()
    server = str(node["server"])
    port = int(node["port"])

    def build_tls(default_enabled: bool = False) -> dict:
        enabled = bool(node.get("tls", default_enabled)) or bool(node.get("reality-opts"))
        if not enabled:
            return {}
        tls_obj = {"enabled": True}
        sni = node.get("servername") or node.get("sni")
        if sni:
            tls_obj["server_name"] = str(sni)
        if node.get("skip-cert-verify"):
            tls_obj["insecure"] = True
        if node.get("alpn"):
            alpn = node["alpn"]
            tls_obj["alpn"] = alpn if isinstance(alpn, list) else [str(alpn)]
        ropts = node.get("reality-opts")
        fp = node.get("client-fingerprint")
        if ropts and not fp:
            fp = "chrome"  # sing-box requires uTLS enabled when REALITY is enabled
        if fp:
            tls_obj["utls"] = {"enabled": True, "fingerprint": str(fp)}
        if isinstance(ropts, dict):
            tls_obj["reality"] = {
                "enabled": True,
                "public_key": str(ropts.get("public-key", "")),
                "short_id": str(ropts.get("short-id", "")),
            }
        return tls_obj

    if ptype == "vless":
        out = {
            "type": "vless",
            "tag": tag,
            "server": server,
            "server_port": port,
            "uuid": str(node["uuid"]),
        }
        if node.get("flow"):
            out["flow"] = str(node["flow"])
        tls_obj = build_tls(default_enabled=False)
        if tls_obj:
            out["tls"] = tls_obj
    elif ptype == "ss":
        out = {
            "type": "shadowsocks",
            "tag": tag,
            "server": server,
            "server_port": port,
            "method": str(node["cipher"]),
            "password": str(node["password"]),
        }
    elif ptype == "trojan":
        out = {
            "type": "trojan",
            "tag": tag,
            "server": server,
            "server_port": port,
            "password": str(node["password"]),
            "tls": build_tls(default_enabled=True),
        }
    elif ptype == "vmess":
        out = {
            "type": "vmess",
            "tag": tag,
            "server": server,
            "server_port": port,
            "uuid": str(node["uuid"]),
            "security": str(node.get("cipher") or "auto"),
            "alter_id": int(node.get("alterId") or 0),
        }
        tls_obj = build_tls(default_enabled=False)
        if tls_obj:
            out["tls"] = tls_obj
    elif ptype == "hysteria2":
        out = {
            "type": "hysteria2",
            "tag": tag,
            "server": server,
            "server_port": port,
            "password": str(node["password"]),
            "tls": build_tls(default_enabled=True),
        }
        if node.get("obfs"):
            out["obfs"] = {
                "type": str(node["obfs"]),
                "password": str(node.get("obfs-password") or ""),
            }
    elif ptype == "socks5":
        out = {
            "type": "socks",
            "tag": tag,
            "server": server,
            "server_port": port,
            "version": "5",
        }
        if node.get("username"):
            out["username"] = str(node["username"])
        if node.get("password"):
            out["password"] = str(node["password"])
    elif ptype == "http":
        out = {
            "type": "http",
            "tag": tag,
            "server": server,
            "server_port": port,
        }
        if node.get("username"):
            out["username"] = str(node["username"])
        if node.get("password"):
            out["password"] = str(node["password"])
        tls_obj = build_tls(default_enabled=False)
        if tls_obj:
            out["tls"] = tls_obj
    else:
        raise ValueError(f"sing-box 轉換器暫不支援協議：{ptype}")

    if detour:
        out["detour"] = detour
    if force_tcp_only or node.get("udp") is False:
        out["network"] = "tcp"
    return out


def render_singbox_json(front: dict, landing: dict, single: dict, keep_cn_bg: bool) -> str:
    dns_rules = [
        {
            "domain": ["mask.icloud.com", "mask-h2.icloud.com"],
            "action": "predefined",
            "rcode": "name_error",
        }
    ]
    route_rules = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"port": 53, "action": "hijack-dns"},
        {"ip_cidr": ["::/0"], "action": "reject"},
        {"domain": ["mask.icloud.com", "mask-h2.icloud.com"], "action": "reject"},
        {"ip_is_private": True, "outbound": "direct"},
        {"ip_cidr": ["100.64.0.0/10"], "outbound": "direct"},
    ]
    if keep_cn_bg:
        dns_rules.append({"domain_suffix": MINIMAL_CN_BG_DOMAINS, "server": "dns-local"})
        route_rules.append({"domain_suffix": MINIMAL_CN_BG_DOMAINS, "outbound": "direct"})
    route_rules.append({"network": "udp", "action": "reject"})

    if single is not None:
        s_tag = single["name"]
        outbounds = [
            {"type": "selector", "tag": "PROXY", "outbounds": [s_tag], "default": s_tag},
            clash_node_to_singbox_outbound(single, s_tag, force_tcp_only=True),
            {"type": "direct", "tag": "direct"},
        ]
    else:
        f_tag = front["name"]
        l_tag = landing["name"]
        outbounds = [
            {"type": "selector", "tag": "PROXY", "outbounds": [l_tag, f_tag], "default": l_tag},
            clash_node_to_singbox_outbound(front, f_tag),
            clash_node_to_singbox_outbound(landing, l_tag, detour=f_tag, force_tcp_only=True),
            {"type": "direct", "tag": "direct"},
        ]

    cfg = {
        "log": {"disabled": False, "level": "info", "timestamp": True},
        "dns": {
            "servers": [
                {"tag": "dns-remote", "type": "https", "server": "1.1.1.1", "detour": "PROXY"},
                {"tag": "dns-local", "type": "https", "server": "223.5.5.5"},
            ],
            "rules": dns_rules,
            "final": "dns-remote",
            "strategy": "ipv4_only",
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30"],
                "mtu": 1400,
                "auto_route": True,
                "strict_route": True,
                "stack": "gvisor",
            }
        ],
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": "dns-local",
            "rules": route_rules,
            "final": "PROXY",
        },
    }
    return json.dumps(cfg, ensure_ascii=False, indent=2) + "\n"


# =============================================================================
# 2. Stash (iOS YAML — zero manual chaining, Stash-native DNS & QUIC block)
# =============================================================================

def render_stash_yaml(front: dict, landing: dict, single: dict, keep_cn_bg: bool) -> str:
    nodes = []
    if single is not None:
        n = dict(single)
        n["udp"] = False
        n["block-quic"] = "on"
        nodes.append(n)
        group_members = [n["name"]]
    else:
        f = dict(front)
        l = dict(landing)
        l["dialer-proxy"] = f["name"]
        l["udp"] = False
        l["block-quic"] = "on"
        nodes.extend([f, l])
        group_members = [l["name"], f["name"]]

    proxies_yaml = "\n".join(bcp.render_node_yaml(n) for n in nodes)
    members_yaml = "\n".join(f"      - {bcp.yaml_quote(m)}" for m in group_members)

    ns_policy_lines = [
        "    'mask.icloud.com': 'rcode://name_error'",
        "    'mask-h2.icloud.com': 'rcode://name_error'",
    ]
    cn_rule_lines = []
    if keep_cn_bg:
        for d in MINIMAL_CN_BG_DOMAINS:
            ns_policy_lines.append(f"    '+.{d}': https://dns.alidns.com/dns-query")
            cn_rule_lines.append(f"  - DOMAIN-SUFFIX,{d},DIRECT")

    cn_section = ""
    if cn_rule_lines:
        cn_section = (
            "  # 可選：極簡國內背景 App 直連（絕不含 Apple / Claude / Google）\n"
            + "\n".join(cn_rule_lines)
            + "\n"
        )

    return (
        "# Generated by mac-env-hardening v2.5 (iOS Stash — Temporary Claude Subscription Only)\n"
        "# Apple App Store / iTunes / IAP + Claude 100% routed via US residential PROXY\n"
        "mode: rule\n"
        "log-level: info\n"
        "ipv6: false\n\n"
        "dns:\n"
        "  enable: true\n"
        "  ipv6: false\n"
        "  enhanced-mode: fake-ip\n"
        "  fake-ip-range: 198.18.0.1/16\n"
        "  follow-rule: true\n"
        "  default-nameserver:\n"
        "    - 223.5.5.5\n"
        "    - 223.6.6.6\n"
        "  proxy-server-nameserver:\n"
        "    - 223.5.5.5\n"
        "    - https://dns.alidns.com/dns-query\n"
        "  nameserver:\n"
        "    - https://1.1.1.1/dns-query\n"
        "  nameserver-policy:\n"
        + "\n".join(ns_policy_lines)
        + "\n"
        "  fake-ip-filter:\n"
        "    - '*.lan'\n"
        "    - '*.local'\n"
        "    - '*.arpa'\n\n"
        "script:\n"
        "  shortcuts:\n"
        "    quic: network == 'udp' and dst_port == 443\n\n"
        "proxies:\n"
        + proxies_yaml
        + "\n\n"
        "proxy-groups:\n"
        "  - name: PROXY\n"
        "    type: select\n"
        "    proxies:\n"
        + members_yaml
        + "\n\n"
        "rules:\n"
        "  - IP-CIDR6,::/0,REJECT,no-resolve\n"
        "  - DOMAIN,mask.icloud.com,REJECT\n"
        "  - DOMAIN,mask-h2.icloud.com,REJECT\n"
        "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n"
        "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n"
        "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n"
        "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n"
        "  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve\n"
        + cn_section
        + "  - SCRIPT,quic,REJECT,no-track\n"
        "  - MATCH,PROXY\n"
    )


# =============================================================================
# 3. Shadowrocket (native .conf + standard share URIs for 3-tap chain setup)
# =============================================================================

def _fmt_host(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def node_to_share_uri(node: dict) -> str:
    ptype = str(node.get("type") or "").lower()
    host = _fmt_host(str(node["server"]))
    port = int(node["port"])
    frag = urllib.parse.quote(str(node.get("name") or ptype), safe="")

    if ptype == "vless":
        uuid = urllib.parse.quote(str(node["uuid"]), safe="")
        params = [("encryption", "none"), ("type", str(node.get("network") or "tcp"))]
        ropts = node.get("reality-opts")
        if isinstance(ropts, dict):
            params.append(("security", "reality"))
            if ropts.get("public-key"):
                params.append(("pbk", str(ropts["public-key"])))
            if ropts.get("short-id"):
                params.append(("sid", str(ropts["short-id"])))
        elif node.get("tls"):
            params.append(("security", "tls"))
        sni = node.get("servername") or node.get("sni")
        if sni:
            params.append(("sni", str(sni)))
        if node.get("flow"):
            params.append(("flow", str(node["flow"])))
        if node.get("client-fingerprint"):
            params.append(("fp", str(node["client-fingerprint"])))
        if node.get("alpn"):
            params.append(("alpn", ",".join(node["alpn"])))
        if node.get("skip-cert-verify"):
            params.append(("allowInsecure", "1"))
        return f"vless://{uuid}@{host}:{port}?{urllib.parse.urlencode(params)}#{frag}"

    if ptype == "ss":
        cred = base64.urlsafe_b64encode(f"{node['cipher']}:{node['password']}".encode("utf-8")).decode("ascii").rstrip("=")
        return f"ss://{cred}@{host}:{port}#{frag}"

    if ptype == "trojan":
        pw = urllib.parse.quote(str(node["password"]), safe="")
        params = [("type", str(node.get("network") or "tcp"))]
        if node.get("sni"):
            params.append(("sni", str(node["sni"])))
        if node.get("client-fingerprint"):
            params.append(("fp", str(node["client-fingerprint"])))
        if node.get("alpn"):
            params.append(("alpn", ",".join(node["alpn"])))
        if node.get("skip-cert-verify"):
            params.append(("allowInsecure", "1"))
        return f"trojan://{pw}@{host}:{port}?{urllib.parse.urlencode(params)}#{frag}"

    if ptype == "vmess":
        payload = {
            "v": "2",
            "ps": str(node.get("name") or "vmess"),
            "add": str(node["server"]),
            "port": str(port),
            "id": str(node["uuid"]),
            "aid": str(int(node.get("alterId") or 0)),
            "scy": str(node.get("cipher") or "auto"),
            "net": str(node.get("network") or "tcp"),
            "type": "none",
            "tls": "tls" if node.get("tls") else "",
            "sni": str(node.get("servername") or ""),
        }
        b64 = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"

    if ptype == "hysteria2":
        pw = urllib.parse.quote(str(node["password"]), safe="")
        params = []
        if node.get("sni"):
            params.append(("sni", str(node["sni"])))
        if node.get("obfs"):
            params.append(("obfs", str(node["obfs"])))
        if node.get("obfs-password"):
            params.append(("obfs-password", str(node["obfs-password"])))
        if node.get("skip-cert-verify"):
            params.append(("insecure", "1"))
        qs = ("?" + urllib.parse.urlencode(params)) if params else ""
        return f"hysteria2://{pw}@{host}:{port}{qs}#{frag}"

    if ptype in ("socks5", "http"):
        scheme = "socks" if ptype == "socks5" else ("https" if node.get("tls") else "http")
        if ptype == "socks5":
            # Shadowrocket standard socks://base64(user:pass@host:port)#name format
            if node.get("username") or node.get("password"):
                raw = f"{node.get('username', '')}:{node.get('password', '')}@{host}:{port}"
            else:
                raw = f"{host}:{port}"
            b64 = base64.b64encode(raw.encode("utf-8")).decode("ascii")
            return f"socks://{b64}#{frag}"
        auth = ""
        if node.get("username") or node.get("password"):
            u = urllib.parse.quote(str(node.get("username") or ""), safe="")
            p = urllib.parse.quote(str(node.get("password") or ""), safe="")
            auth = f"{u}:{p}@"
        return f"{scheme}://{auth}{host}:{port}#{frag}"

    raise ValueError(f"無法將協議 {ptype} 轉回分享連結")


def render_shadowrocket_conf(keep_cn_bg: bool) -> str:
    cn_lines = ""
    if keep_cn_bg:
        cn_lines = (
            "# 可選：極簡國內背景 App 直連（絕不含 Apple / Claude / Google）\n"
            + "\n".join(f"DOMAIN-SUFFIX,{d},DIRECT" for d in MINIMAL_CN_BG_DOMAINS)
            + "\n"
        )
    return (
        "# Generated by mac-env-hardening v2.5 (iOS Shadowrocket — Temporary Claude Subscription Only)\n"
        "# Apple App Store / iTunes / IAP + Claude 100% routed via US residential PROXY\n"
        "[General]\n"
        "bypass-system = true\n"
        "skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, localhost, *.local\n"
        "bypass-tun = 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16\n"
        "dns-server = https://1.1.1.1/dns-query\n"
        "hijack-dns = *:53\n"
        "ipv6 = false\n"
        "prefer-ipv6 = false\n"
        "block-quic = all-proxy\n"
        "udp-policy-not-supported-behaviour = REJECT\n"
        "close-if-proxy-chain-missing = true\n\n"
        "[Rule]\n"
        "IP-CIDR6,::/0,REJECT,no-resolve\n"
        "DOMAIN,mask.icloud.com,REJECT\n"
        "DOMAIN,mask-h2.icloud.com,REJECT\n"
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n"
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n"
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n"
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n"
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve\n"
        + cn_lines
        + "AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP\n"
        "FINAL,PROXY\n"
    )


# =============================================================================
# 4. Zero-Dependency ISO/IEC 18004 QR Code Encoder (Byte Mode, Level M, V1-V8)
# =============================================================================

_QR_VER_SPECS = [
    # (ver, ecc_per_blk, g1_blocks, g1_data, g2_blocks, g2_data, align_coords)
    (1, 10, 1, 16, 0, 0, []),
    (2, 16, 1, 28, 0, 0, [6, 18]),
    (3, 26, 1, 44, 0, 0, [6, 22]),
    (4, 18, 2, 32, 0, 0, [6, 26]),
    (5, 24, 2, 43, 0, 0, [6, 30]),
    (6, 16, 4, 27, 0, 0, [6, 34]),
    (7, 18, 4, 31, 0, 0, [6, 22, 38]),
    (8, 22, 2, 38, 2, 39, [6, 24, 42]),
]


def _gf_tables():
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_GF_EXP, _GF_LOG = _gf_tables()


def _gf_mul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_encode(data: list, ecc_len: int) -> list:
    gen = [1]
    for i in range(ecc_len):
        nxt = [0] * (len(gen) + 1)
        f = _GF_EXP[i]
        for j, c in enumerate(gen):
            nxt[j] ^= c
            nxt[j + 1] ^= _gf_mul(c, f)
        gen = nxt
    rem = [0] * ecc_len
    for b in data:
        factor = b ^ rem.pop(0)
        rem.append(0)
        if factor:
            for i in range(ecc_len):
                rem[i] ^= _gf_mul(gen[i + 1], factor)
    return rem


def _qr_bch(val: int, poly: int, shift: int) -> int:
    d = val << shift
    poly_deg = poly.bit_length() - 1
    while d.bit_length() - 1 >= poly_deg:
        d ^= poly << ((d.bit_length() - 1) - poly_deg)
    return (val << shift) | d


def encode_qr_matrix(text: str) -> list:
    """Return a 2D list of bools (True = dark module) for ISO/IEC 18004 QR (Level M)."""
    raw = text.encode("utf-8")
    spec = None
    for s in _QR_VER_SPECS:
        cap = s[2] * s[3] + s[4] * s[5]
        if len(raw) + 2 <= cap:  # 4-bit mode + 8-bit count fits in 1.5 bytes (+4-bit terminator)
            spec = s
            break
    if spec is None:
        raise ValueError(f"QR 內容過長 ({len(raw)} bytes > 152 bytes)")

    ver, ecc_len, g1_n, g1_k, g2_n, g2_k, aligns = spec
    total_data_bytes = g1_n * g1_k + g2_n * g2_k

    bits = []

    def push(val: int, nbits: int):
        for i in range(nbits - 1, -1, -1):
            bits.append((val >> i) & 1)

    push(0b0100, 4)  # Byte mode
    push(len(raw), 8)  # Character count (8 bits for V1-V9)
    for b in raw:
        push(b, 8)
    rem_bits = total_data_bytes * 8 - len(bits)
    push(0, min(4, rem_bits))
    while len(bits) % 8 != 0:
        bits.append(0)

    data_cw = []
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        data_cw.append(byte)

    pad_bytes = (0xEC, 0x11)
    pi = 0
    while len(data_cw) < total_data_bytes:
        data_cw.append(pad_bytes[pi & 1])
        pi += 1

    # Split blocks & compute Reed-Solomon ECC
    data_blocks = []
    ecc_blocks = []
    pos = 0
    for count, blk_len in ((g1_n, g1_k), (g2_n, g2_k)):
        for _ in range(count):
            blk = data_cw[pos:pos + blk_len]
            pos += blk_len
            data_blocks.append(blk)
            ecc_blocks.append(_rs_encode(blk, ecc_len))

    # Interleave data & ECC codewords
    interleaved = []
    max_data = max(len(b) for b in data_blocks)
    for i in range(max_data):
        for blk in data_blocks:
            if i < len(blk):
                interleaved.append(blk[i])
    for i in range(ecc_len):
        for eblk in ecc_blocks:
            interleaved.append(eblk[i])

    bitstream = []
    for cw in interleaved:
        for i in range(7, -1, -1):
            bitstream.append((cw >> i) & 1)

    size = ver * 4 + 17
    mat = [[False] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, dark: bool):
        mat[r][c] = dark
        func[r][c] = True

    # Finder patterns + separators
    for fr, fc in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                rr, cc = fr + dr, fc + dc
                if 0 <= rr < size and 0 <= cc < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_center = 2 <= dr <= 4 and 2 <= dc <= 4
                    set_func(rr, cc, in_outer and (on_border or in_center))

    # Alignment patterns
    for ar in aligns:
        for ac in aligns:
            if func[ar][ac]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    set_func(ar + dr, ac + dc, dark)

    # Timing patterns
    for i in range(8, size - 8):
        if not func[6][i]:
            set_func(6, i, (i % 2) == 0)
        if not func[i][6]:
            set_func(i, 6, (i % 2) == 0)

    # Dark module + reserve format info areas
    set_func(size - 8, 8, True)
    for i in range(9):
        if i != 6:
            func[8][i] = True
            func[i][8] = True
    for i in range(8):
        func[8][size - 1 - i] = True
        func[size - 1 - i][8] = True

    # Version info (V >= 7)
    if ver >= 7:
        vbits = _qr_bch(ver, 0x1F25, 12)
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            r = i // 3
            c = size - 11 + (i % 3)
            set_func(r, c, bit)
            set_func(c, r, bit)

    # Place data bits in zigzag columns
    bi = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not func[r][c]:
                    mat[r][c] = bool(bitstream[bi]) if bi < len(bitstream) else False
                    bi += 1
        upward = not upward
        col -= 2

    def mask_cond(m: int, r: int, c: int) -> bool:
        if m == 0:
            return (r + c) % 2 == 0
        if m == 1:
            return r % 2 == 0
        if m == 2:
            return c % 3 == 0
        if m == 3:
            return (r + c) % 3 == 0
        if m == 4:
            return ((r // 2) + (c // 3)) % 2 == 0
        if m == 5:
            return ((r * c) % 2) + ((r * c) % 3) == 0
        if m == 6:
            return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0

    def apply_mask_and_format(m: int) -> list:
        grid = [row[:] for row in mat]
        for r in range(size):
            for c in range(size):
                if not func[r][c] and mask_cond(m, r, c):
                    grid[r][c] = not grid[r][c]
        # Format info: Level M = 0b00, mask m (3 bits)
        fmt = _qr_bch((0b00 << 3) | m, 0x537, 10) ^ 0x5412
        # Bit 0..14 placement (bit 14 is MSB)
        fcoords_tl = [
            (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
            (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
        ]
        fcoords_split = [
            (size - 1, 8), (size - 2, 8), (size - 3, 8), (size - 4, 8),
            (size - 5, 8), (size - 6, 8), (size - 7, 8),
            (8, size - 8), (8, size - 7), (8, size - 6), (8, size - 5),
            (8, size - 4), (8, size - 3), (8, size - 2), (8, size - 1),
        ]
        for idx in range(15):
            bit = bool((fmt >> (14 - idx)) & 1)
            r1, c1 = fcoords_tl[idx]
            r2, c2 = fcoords_split[idx]
            grid[r1][c1] = bit
            grid[r2][c2] = bit
        return grid

    def penalty(grid: list) -> int:
        score = 0
        # Rule 1: runs of 5+
        for r in range(size):
            run_c = 1
            for c in range(1, size):
                if grid[r][c] == grid[r][c - 1]:
                    run_c += 1
                else:
                    if run_c >= 5:
                        score += 3 + (run_c - 5)
                    run_c = 1
            if run_c >= 5:
                score += 3 + (run_c - 5)
        for c in range(size):
            run_r = 1
            for r in range(1, size):
                if grid[r][c] == grid[r - 1][c]:
                    run_r += 1
                else:
                    if run_r >= 5:
                        score += 3 + (run_r - 5)
                    run_r = 1
            if run_r >= 5:
                score += 3 + (run_r - 5)
        # Rule 2: 2x2 blocks
        for r in range(size - 1):
            for c in range(size - 1):
                v = grid[r][c]
                if grid[r][c + 1] == v and grid[r + 1][c] == v and grid[r + 1][c + 1] == v:
                    score += 3
        # Rule 4: balance
        dark = sum(1 for row in grid for x in row if x)
        pct = (dark * 100) // (size * size)
        score += (abs(pct - 50) // 5) * 10
        return score

    best_grid = None
    best_score = 10**9
    for m in range(8):
        g = apply_mask_and_format(m)
        sc = penalty(g)
        if sc < best_score:
            best_score = sc
            best_grid = g
    return best_grid


def render_qr_terminal(matrix: list, quiet: int = 2) -> str:
    """Render QR code using Unicode half-blocks with explicit black-on-white ANSI colors."""
    n = len(matrix)
    padded = [[False] * (n + 2 * quiet) for _ in range(quiet)]
    for row in matrix:
        padded.append(([False] * quiet) + row + ([False] * quiet))
    for _ in range(quiet):
        padded.append([False] * (n + 2 * quiet))

    lines = []
    # Foreground = black (30), Background = bright white (107)
    fg_bg = "\x1b[30;107m"
    reset = "\x1b[0m"
    h = len(padded)
    for r in range(0, h, 2):
        top = padded[r]
        bot = padded[r + 1] if (r + 1) < h else [False] * len(top)
        chars = []
        for t, b in zip(top, bot):
            if t and b:
                chars.append("█")
            elif t and not b:
                chars.append("▀")
            elif not t and b:
                chars.append("▄")
            else:
                chars.append(" ")
        lines.append(f"{fg_bg}{''.join(chars)}{reset}")
    return "\n".join(lines)


# =============================================================================
# 5. Ephemeral LAN One-Shot HTTP Server (--serve-qr)
# =============================================================================

def detect_lan_ip() -> str:
    for iface in ("en0", "en1", "en5", "en6"):
        try:
            out = subprocess.run(
                ["ipconfig", "getifaddr", iface],
                capture_output=True, text=True, timeout=2,
            ).stdout.strip()
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", out) and not out.startswith("127."):
                return out
        except Exception:
            pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.168.1.1", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    return "127.0.0.1"


def serve_ephemeral_lan(files_map: dict, client: str, lan_ip: str, timeout_sec: int, max_downloads: int) -> None:
    """Serve generated iOS config(s) over LAN with a 128-bit random token and auto-shutdown."""
    token = secrets.token_urlsafe(16)
    base_prefix = f"/{token}"
    routes = {}
    for fname, (content_bytes, mime) in files_map.items():
        routes[f"{base_prefix}/{fname}"] = (content_bytes, mime, fname)

    use_landing_page = len(files_map) > 1 or client == "shadowrocket"
    entry_path = f"{base_prefix}/" if use_landing_page else f"{base_prefix}/{next(iter(files_map.keys()))}"

    download_counter = {"count": 0}
    stop_event = threading.Event()

    class OneShotHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            # Never log token or sensitive filenames to stderr
            pass

        def do_HEAD(self):
            if self.path == entry_path and use_landing_page:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
            elif self.path in routes:
                body, mime, fname = routes[self.path]
                self.send_response(200)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def do_GET(self):
            if self.path == entry_path and use_landing_page:
                items = []
                for fname in files_map:
                    url = f"{base_prefix}/{urllib.parse.quote(fname)}"
                    items.append(
                        f'<a class="btn" href="{html.escape(url)}">下載 {html.escape(fname)}</a>'
                    )
                if client in ("shadowrocket", "all"):
                    conf_full = f"http://{lan_ip}:{self.server.server_port}{base_prefix}/ios-claude-sub-shadowrocket.conf"
                    sr_conf_url = "shadowrocket://config/add/" + urllib.parse.quote(conf_full, safe="")
                    items.insert(0, f'<a class="btn primary" href="{html.escape(sr_conf_url)}">一鍵匯入小火箭配置 (.conf)</a>')
                    if "ios-claude-sub-shadowrocket-sub.txt" in files_map:
                        sub_full = f"http://{lan_ip}:{self.server.server_port}{base_prefix}/ios-claude-sub-shadowrocket-sub.txt"
                        sub_b64 = base64.urlsafe_b64encode(sub_full.encode("utf-8")).decode("ascii").rstrip("=")
                        items.insert(1, f'<a class="btn primary" href="sub://{sub_b64}">一鍵匯入小火箭雙跳節點</a>')
                page = (
                    "<!doctype html><html><head><meta charset='utf-8'>"
                    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                    "<title>iOS Claude 訂閱專用配置</title>"
                    "<style>body{font-family:-apple-system,sans-serif;max-width:460px;margin:28px auto;padding:0 16px;color:#111}"
                    "h2{font-size:20px}p{font-size:14px;color:#444;line-height:1.5}"
                    ".btn{display:block;text-align:center;padding:14px;margin:12px 0;border-radius:12px;text-decoration:none;"
                    "background:#eef1f6;color:#111;font-weight:600}.primary{background:#111;color:#fff}</style></head><body>"
                    "<h2>iOS Claude 訂閱專用配置</h2>"
                    "<p>此頁面僅存在於你的本機區網，下載完成後將自動銷毀。請依指示匯入並核對出口 IP 與 Mac 家寬一致。</p>"
                    + "".join(items)
                    + "</body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(page)
                return

            if self.path in routes:
                body, mime, fname = routes[self.path]
                self.send_response(200)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                download_counter["count"] += 1
                print(f"[區網傳檔] 已完成第 {download_counter['count']} 次拉取 ({fname})", file=sys.stderr, flush=True)
                if download_counter["count"] >= max_downloads:
                    stop_event.set()
                return

            self.send_response(404)
            self.end_headers()

    httpd = http.server.ThreadingHTTPServer(("0.0.0.0", 0), OneShotHandler)
    port = httpd.server_address[1]
    url = f"http://{lan_ip}:{port}{entry_path}"

    print("\n================ 本機區網一次性 QR Code 傳檔 ================", file=sys.stderr)
    print(f"• 請讓 iPhone 連上與 Mac 相同的 Wi-Fi，用 iPhone 相機掃描下方二維碼：", file=sys.stderr)
    print(f"• 暫時連結：{url}", file=sys.stderr)
    print(f"• 安全機制：拉取 {max_downloads} 次或 {timeout_sec} 秒後自動關閉銷毀（不經任何公網）\n", file=sys.stderr)
    print(render_qr_terminal(encode_qr_matrix(url)), file=sys.stderr, flush=True)

    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()
    start = time.monotonic()
    try:
        while not stop_event.is_set() and (time.monotonic() - start) < timeout_sec:
            time.sleep(0.25)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.shutdown()
        httpd.server_close()
        reason = "已達拉取次數自動關閉" if stop_event.is_set() else "已超時或手動中止自動關閉"
        print(f"\n[區網傳檔] 臨時 HTTP 服務{reason}，通道已銷毀。", file=sys.stderr, flush=True)


# =============================================================================
# 6. CLI Entrypoint
# =============================================================================

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate lightweight, anti-leak iOS configs for temporary Claude App Store subscription (sing-box MT / Stash / Shadowrocket)."
    )
    parser.add_argument("--front", help="Front node share URI, YAML snippet, or file path")
    parser.add_argument("--landing", help="Landing US residential node share URI, YAML snippet, or file path")
    parser.add_argument("--single", help="Single US residential node share URI/YAML (if not using two-hop)")
    parser.add_argument("--front-name", default="前置节点", help="Name for front node (default: 前置节点)")
    parser.add_argument("--landing-name", default="落地节点", help="Name for landing node (default: 落地节点)")
    parser.add_argument(
        "--client",
        choices=["singbox", "stash", "shadowrocket", "all"],
        default="singbox",
        help="Target iOS app: singbox (free sing-box MT 1.12-1.14+, default), stash, shadowrocket, or all",
    )
    parser.add_argument(
        "--keep-cn-bg-direct",
        action="store_true",
        help="Optional: bypass a minimal set of CN background apps (WeChat/Alipay/Netdisk); Apple & Claude STILL 100%% go through US residential PROXY",
    )
    parser.add_argument(
        "--output", "-o",
        type=Path,
        help="Output file path (for single client) or output directory (for --client all / shadowrocket)",
    )
    parser.add_argument("--serve-qr", action="store_true", help="Start an ephemeral LAN one-shot HTTP server with terminal QR code for iPhone import")
    parser.add_argument("--lan-ip", default="", help="Override detected LAN IPv4 address for --serve-qr")
    parser.add_argument("--timeout", type=int, default=180, help="Auto-shutdown timeout in seconds for --serve-qr (default: 180)")
    parser.add_argument("--max-downloads", type=int, default=2, help="Auto-shutdown after N file downloads for --serve-qr (default: 2)")
    parser.add_argument("--allow-non-routeguard", action="store_true", help="Warn instead of failing on strict two-hop node checks")
    parser.add_argument("--check-only", action="store_true", help="Validate nodes and print sanitized JSON without writing files")
    args = parser.parse_args()

    if args.single and (args.front or args.landing):
        print("錯誤：--single 與 --front/--landing 不可同時使用", file=sys.stderr)
        return 2
    if not args.single and not (args.front and args.landing):
        print("錯誤：請提供 --front 與 --landing（雙跳模式），或 --single（單節點模式）", file=sys.stderr)
        return 2

    front = None
    landing = None
    single = None
    nodes = []
    warnings = []
    errors = []

    if args.single:
        single = bcp.parse_node(args.single)
        single["name"] = args.landing_name
        single["udp"] = False
        nodes.append(single)
        for msg in bcp.validate_routeguard_node(single, "landing"):
            (warnings if args.allow_non_routeguard else errors).append(f"[單節點] {msg}")
    else:
        front = bcp.parse_node(args.front)
        landing = bcp.parse_node(args.landing)
        front["name"] = args.front_name
        landing["name"] = args.landing_name
        landing["udp"] = False
        nodes.extend([front, landing])
        for msg in bcp.validate_routeguard_node(front, "front"):
            (warnings if args.allow_non_routeguard else errors).append(f"[前置節點] {msg}")
        for msg in bcp.validate_routeguard_node(landing, "landing"):
            (warnings if args.allow_non_routeguard else errors).append(f"[落地節點] {msg}")

    report = {
        "purpose": "ios-temporary-claude-subscription",
        "client": args.client,
        "mode": "single-node" if single else "two-hop",
        "appleThroughUsProxy": True,
        "keepCnBgDirect": bool(args.keep_cn_bg_direct),
        "nodes": [bcp.sanitize_node_summary(n) for n in nodes],
        "outputFiles": [],
        "warnings": warnings,
        "errors": errors,
    }

    if errors:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1

    # Render requested artifacts
    artifacts = {}  # filename -> (text, mime)
    if args.client in ("singbox", "all"):
        artifacts["ios-claude-sub-singbox.json"] = (
            render_singbox_json(front, landing, single, args.keep_cn_bg_direct),
            "application/json; charset=utf-8",
        )
    if args.client in ("stash", "all"):
        artifacts["ios-claude-sub-stash.yaml"] = (
            render_stash_yaml(front, landing, single, args.keep_cn_bg_direct),
            "text/yaml; charset=utf-8",
        )
    if args.client in ("shadowrocket", "all"):
        artifacts["ios-claude-sub-shadowrocket.conf"] = (
            render_shadowrocket_conf(args.keep_cn_bg_direct),
            "text/plain; charset=utf-8",
        )
        uris = [node_to_share_uri(n) for n in nodes]
        sub_b64 = base64.b64encode(("\n".join(uris) + "\n").encode("utf-8")).decode("ascii")
        artifacts["ios-claude-sub-shadowrocket-sub.txt"] = (
            sub_b64 + "\n",
            "text/plain; charset=utf-8",
        )

    if args.check_only:
        report["artifactsReady"] = list(artifacts.keys())
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    # Write files to disk (unless only --serve-qr was requested without --output)
    written_paths = []
    if args.output or not args.serve_qr:
        default_dir = Path.home() / "Downloads"
        if args.output:
            target = args.output.expanduser().resolve()
            if len(artifacts) == 1 and target.suffix in (".json", ".yaml", ".yml", ".conf", ".txt"):
                fname, (content, _) = next(iter(artifacts.items()))
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                os.chmod(target, 0o600)
                written_paths.append(str(target))
            else:
                target.mkdir(parents=True, exist_ok=True)
                for fname, (content, _) in artifacts.items():
                    p = target / fname
                    p.write_text(content, encoding="utf-8")
                    os.chmod(p, 0o600)
                    written_paths.append(str(p))
        else:
            default_dir.mkdir(parents=True, exist_ok=True)
            for fname, (content, _) in artifacts.items():
                p = default_dir / fname
                p.write_text(content, encoding="utf-8")
                os.chmod(p, 0o600)
                written_paths.append(str(p))

    report["outputFiles"] = written_paths
    print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)

    if args.serve_qr:
        lan_ip = args.lan_ip.strip() or detect_lan_ip()
        files_bytes = {k: (v[0].encode("utf-8"), v[1]) for k, v in artifacts.items()}
        serve_ephemeral_lan(files_bytes, args.client, lan_ip, args.timeout, args.max_downloads)

    return 0


if __name__ == "__main__":
    sys.exit(main())
