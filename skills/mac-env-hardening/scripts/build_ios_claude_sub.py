#!/usr/bin/env python3
"""Offline client-specific configuration generation. Does not send or serve files."""
import base64
import json
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import safety
import profile_checks as checks
from safety import Refusal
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
# 1. sing-box MT (draft only. Validate on the selected client)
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
        if node.get("tls"):
            raise Refusal("UNREPRESENTED_SOCKS_TLS")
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
        "# Routing intent only. Verify on the target device.\n"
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
        if node.get("sni") or node.get("servername"):
            params.append(("sni", str(node.get("sni") or node["servername"])))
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
            "sni": str(node.get("servername") or node.get("sni") or ""),
        }
        b64 = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"

    if ptype == "hysteria2":
        pw = urllib.parse.quote(str(node["password"]), safe="")
        params = []
        if node.get("sni") or node.get("servername"):
            params.append(("sni", str(node.get("sni") or node["servername"])))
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
        "# Routing intent only. Verify on the target device.\n"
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


def check_conversion(node, client):
    kind = node["type"]
    if client in ("singbox", "shadowrocket", "all") and kind == "socks5" and node.get("tls"):
        raise Refusal("UNREPRESENTED_SOCKS_TLS")
    if client in ("shadowrocket", "all"):
        if kind == "vmess" and any(k in node for k in ("client-fingerprint", "alpn")):
            raise Refusal("UNREPRESENTED_TLS_OPTIONS")
        if kind == "http" and any(k in node for k in ("servername", "sni", "alpn", "client-fingerprint")):
            raise Refusal("UNREPRESENTED_TLS_OPTIONS")
        if kind == "hysteria2" and any(k in node for k in ("alpn", "client-fingerprint", "up", "down")):
            raise Refusal("UNREPRESENTED_HY2_OPTIONS")
    if client != "stash" and (node.get("fingerprint") or "support-x25519mlkem768" in node.get("reality-opts", {})):
        raise Refusal("UNREPRESENTED_TLS_OPTIONS")


def main() -> int:
    parser = safety.Parser(description="Generate iOS drafts offline, without any network service.")
    parser.add_argument("--front", help="Front node private file or -")
    parser.add_argument("--landing", help="Landing node private file or -")
    parser.add_argument("--single", help="Single node private file (if not using two-hop)")
    parser.add_argument("--front-name", default="前置节点", help="Name for front node (default: 前置节点)")
    parser.add_argument("--landing-name", default="落地节点", help="Name for landing node (default: 落地节点)")
    parser.add_argument(
        "--client",
        choices=["singbox", "stash", "shadowrocket", "all"],
        default="singbox",
        help="Target iOS app: singbox (free sing-box MT draft, default), stash, shadowrocket, or all",
    )
    parser.add_argument(
        "--keep-cn-bg-direct",
        action="store_true",
        help="Optional: bypass a minimal set of CN background apps (WeChat/Alipay/Netdisk); verify route selection on the device",
    )
    parser.add_argument(
        "--output", "-o",
        type=Path,
        help="Output file path (for single client) or output directory (for --client all / shadowrocket)",
    )
    parser.add_argument("--input-json", help="Private JSON file or - for redirected stdin")
    parser.add_argument("--serve-qr", action="store_true", help="Disabled. Use an encrypted transfer outside the tool.")
    parser.add_argument("--allow-non-routeguard", action="store_true", help="Warn instead of failing on strict two-hop node checks")
    parser.add_argument("--check-only", action="store_true", help="Validate nodes and print sanitized JSON without writing files")
    args = parser.parse_args()
    if args.serve_qr:
        raise Refusal("HTTP_DELIVERY_DISABLED", 2)
    safety.input_bundle(args, ios=True)
    checks.names(args.front_name, args.landing_name)
    if not args.output and not args.check_only:
        raise Refusal("OUTPUT_REQUIRED", 2)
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


    if errors:
        raise Refusal("INCOMPATIBLE_NODE")
    for n in nodes:
        check_conversion(n, args.client)
    report = {"client": args.client, "runtimeRouting": "UNKNOWN",
              "nodes": [checks.summary(n) for n in nodes], "warningCount": len(warnings)}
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


    report["artifactsReady"] = list(artifacts)
    report["written"] = 0
    if not args.check_only:
        if len(artifacts) == 1 and args.output.suffix:
            safety.atomic_write(args.output, next(iter(artifacts.values()))[0])
        else:
            destination = safety.private_dir(args.output)
            if any((destination / key).exists() or (destination / key).is_symlink() for key in artifacts):
                raise Refusal("DESTINATION_EXISTS")
            for key, (value, _) in artifacts.items():
                safety.atomic_write(destination / key, value)
        report["written"] = len(artifacts)
    report["status"] = "STATIC_VALID"
    safety.emit(report)
    return 0


if __name__ == "__main__":
    sys.exit(safety.cli(main))
