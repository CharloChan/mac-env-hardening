#!/usr/bin/env python3
"""Parse proxy share URIs or Clash YAML snippets, validate RouteGuard compatibility,
and generate a private Clash TUN candidate with optional subscription groups.

The default builder uses Python 3.9+ with the standard library.
"""

import base64
import json
import re
import sys
import urllib.parse
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parent))
import safety
import routing
import profile_checks as checks
from safety import Refusal

SKILL_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TEMPLATE = SKILL_ROOT / "resources" / "clash-tun-cn-whitelist.yaml"
DEFAULT_SUB_EXCLUDE_FILTER = r"(?i)(剩余|剩餘|流量|到期|重置|官网|官網|套餐|建议|建議|过滤|過濾|expire|traffic|notice|免费|免費|返利|群组|群組|公告|客服)"
CF_TUNNEL_DOMAINS = ["+.argotunnel.com", "+.cftunnel.com", "api.cloudflare.com"]
STEAM_DNS_DOMAINS = [
    "+.steampowered.com",
    "+.steamcommunity.com",
    "+.steamstatic.com",
    "+.steamcontent.com",
    "+.steamserver.net",
    "+.steamusercontent.com",
    "+.steamgames.com",
    "+.steam-chat.com",
    "+.steamstat.us",
    "+.s.team",
    "+.valvesoftware.com",
]

TCP_PROTOCOLS = {"ss", "vless", "vmess", "trojan", "socks5", "http"}
HY2_ALLOWED_KEYS = {
    "name",
    "type",
    "server",
    "port",
    "password",
    "obfs",
    "obfs-password",
    "sni",
    "skip-cert-verify",
    "alpn",
    "up",
    "down",
    "fingerprint",
    "udp",
    "interface-name",
    "dialer-proxy",
}
REALITY_TEXT_KEYS = {"public-key", "short-id"}
REALITY_BOOL_KEY = "support-x25519mlkem768"


def b64decode_padded(raw: str) -> bytes:
    s = raw.strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    return base64.b64decode(s + ("=" * pad), validate=True)


def parse_bool_param(val, default=False):
    if val is None:
        return default
    if str(val).lower() in ("1", "true", "yes", "on"):
        return True
    if str(val).lower() in ("0", "false", "no", "off"):
        return False
    raise Refusal("INVALID_BOOLEAN")


def strip_ipv6_brackets(host: str) -> str:
    if host.startswith("[") and host.endswith("]"):
        return host[1:-1]
    return host


def parse_host_port(netloc: str):
    if netloc.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+)$", netloc)
        if not m:
            raise ValueError(f"無效的 IPv6 地址與端口：{netloc}")
        return m.group(1), int(m.group(2))
    if ":" not in netloc:
        raise ValueError(f"缺少端口號：{netloc}")
    host, port_s = netloc.rsplit(":", 1)
    return host.strip(), int(port_s.strip())


def parse_vless(uri: str) -> dict:
    u = urllib.parse.urlsplit(uri)
    if not u.username or not u.hostname or not u.port:
        raise ValueError("VLESS 連結缺少 UUID、伺服器或端口")
    q = {k.lower(): v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    name = urllib.parse.unquote(u.fragment).strip() or f"vless-{u.hostname}"
    net = q.get("type", "tcp").strip().lower() or "tcp"
    security = q.get("security", "").strip().lower()
    node = {
        "name": name,
        "type": "vless",
        "server": strip_ipv6_brackets(u.hostname),
        "port": int(u.port),
        "uuid": urllib.parse.unquote(u.username, errors="strict"),
        "udp": True,
        "tls": security in ("tls", "reality"),
        "skip-cert-verify": parse_bool_param(q.get("allowinsecure") or q.get("insecure"), False),
        "network": net,
    }
    sni = q.get("sni") or q.get("servername")
    if sni:
        node["servername"] = sni
    if q.get("flow"):
        node["flow"] = q["flow"]
    if q.get("fp"):
        node["client-fingerprint"] = q["fp"]
    if q.get("alpn"):
        node["alpn"] = [x.strip() for x in q["alpn"].split(",") if x.strip()]
    if security == "reality":
        ropts = {}
        if q.get("pbk"):
            ropts["public-key"] = q["pbk"]
        ropts["short-id"] = q.get("sid", "")
        node["reality-opts"] = ropts
    return node


def parse_ss(uri: str) -> dict:
    body = uri[len("ss://") :]
    frag = ""
    if "#" in body:
        body, frag = body.split("#", 1)
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    q = {k.lower(): v[-1] for k, v in urllib.parse.parse_qs(query, keep_blank_values=True).items()}

    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        userinfo_unquoted = urllib.parse.unquote(userinfo, errors="strict")
        if ":" in userinfo_unquoted and not re.fullmatch(r"[A-Za-z0-9+/=_-]+", userinfo_unquoted):
            cred = userinfo_unquoted
        else:
            try:
                decoded = b64decode_padded(userinfo_unquoted).decode("utf-8")
                cred = decoded if ":" in decoded else userinfo_unquoted
            except Exception:
                cred = userinfo_unquoted
        if ":" not in cred:
            raise ValueError("Shadowsocks 連結缺少加密方式或密碼")
        cipher, password = cred.split(":", 1)
        host, port = parse_host_port(hostport)
    else:
        decoded = b64decode_padded(body).decode("utf-8")
        if "@" not in decoded:
            raise ValueError("無效的 Shadowsocks Base64 連結")
        cred, hostport = decoded.rsplit("@", 1)
        if ":" not in cred:
            raise ValueError("Shadowsocks 連結缺少加密方式或密碼")
        cipher, password = cred.split(":", 1)
        host, port = parse_host_port(hostport)

    name = urllib.parse.unquote(frag).strip() or f"ss-{host}"
    node = {
        "name": name,
        "type": "ss",
        "server": host,
        "port": port,
        "cipher": cipher.strip(),
        "password": password,
        "udp": True,
    }
    if q.get("plugin"):
        node["plugin"] = q["plugin"]
    return node


def parse_trojan(uri: str) -> dict:
    u = urllib.parse.urlsplit(uri)
    if not u.username or not u.hostname or not u.port:
        raise ValueError("Trojan 連結缺少密碼、伺服器或端口")
    q = {k.lower(): v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    name = urllib.parse.unquote(u.fragment).strip() or f"trojan-{u.hostname}"
    net = q.get("type", "tcp").strip().lower() or "tcp"
    node = {
        "name": name,
        "type": "trojan",
        "server": strip_ipv6_brackets(u.hostname),
        "port": int(u.port),
        "password": urllib.parse.unquote(u.username, errors="strict"),
        "udp": True,
        "skip-cert-verify": parse_bool_param(q.get("allowinsecure") or q.get("insecure"), False),
        "network": net,
    }
    sni = q.get("sni") or q.get("peer")
    if sni:
        node["sni"] = sni
    if q.get("fp"):
        node["client-fingerprint"] = q["fp"]
    if q.get("alpn"):
        node["alpn"] = [x.strip() for x in q["alpn"].split(",") if x.strip()]
    return node


def parse_vmess(uri: str) -> dict:
    raw = uri[len("vmess://") :].strip()
    data = safety.strict_json(b64decode_padded(raw).decode("utf-8"))
    if not isinstance(data, dict) or set(data) - {
        "v",
        "ps",
        "add",
        "port",
        "id",
        "aid",
        "scy",
        "net",
        "type",
        "host",
        "path",
        "tls",
        "sni",
        "fp",
        "alpn",
        "allowInsecure",
        "skip-cert-verify",
    }:
        raise Refusal("UNSUPPORTED_VMESS_FIELD")
    for flag in ("allowInsecure", "skip-cert-verify"):
        if flag in data and parse_bool_param(data[flag]):
            raise Refusal("CERTIFICATE_VERIFICATION_REQUIRED")
    for field in ("add", "id", "net", "scy", "host", "sni", "fp"):
        if field in data and not isinstance(data[field], str):
            raise Refusal("INVALID_VMESS_FIELD")
    if "aid" in data and (
        type(data["aid"]) not in (str, int) or not re.fullmatch("[0-9]{1,5}", str(data["aid"]))
    ):
        raise Refusal("INVALID_ALTER_ID")
    if data.get("type") not in (None, "", "none") or data.get("path") not in (None, "", "/"):
        raise Refusal("UNSUPPORTED_TRANSPORT")
    if str(data.get("tls", "")).lower() not in ("", "none", "tls", "0", "1", "false", "true"):
        raise Refusal("UNSUPPORTED_TLS_OPTION")
    if data.get("sni") and data.get("host") and data["sni"] != data["host"]:
        raise Refusal("AMBIGUOUS_SERVER_NAME")
    if type(data.get("port")) not in (str, int) or not re.fullmatch(r"[0-9]{1,5}", str(data.get("port"))):
        raise Refusal("INVALID_PORT")
    if not data.get("add") or not data.get("port") or not data.get("id"):
        raise ValueError("VMess 連結缺少伺服器、端口或 UUID")
    net = str(data.get("net") or "tcp").strip().lower() or "tcp"
    tls_on = str(data.get("tls") or "").strip().lower() in ("tls", "1", "true")
    node = {
        "name": str(data.get("ps") or f"vmess-{data['add']}").strip(),
        "type": "vmess",
        "server": str(data["add"]).strip(),
        "port": int(data["port"]),
        "uuid": str(data["id"]).strip(),
        "alterId": int(data.get("aid") or 0),
        "cipher": str(data.get("scy") or "auto").strip(),
        "udp": True,
        "tls": tls_on,
        "skip-cert-verify": parse_bool_param(
            data.get("skip-cert-verify") or data.get("allowInsecure"), False
        ),
        "network": net,
    }
    sni = data.get("sni") or data.get("host")
    if sni and not tls_on:
        raise Refusal("TLS_REQUIRED")
    if tls_on and sni:
        node["servername"] = str(sni).strip()
    if data.get("fp"):
        node["client-fingerprint"] = str(data["fp"]).strip()
    if data.get("alpn"):
        alpn = data["alpn"]
        node["alpn"] = (
            alpn if isinstance(alpn, list) else [x.strip() for x in str(alpn).split(",") if x.strip()]
        )
    return node


def parse_hysteria2(uri: str) -> dict:
    norm = "hysteria2://" + uri.split("://", 1)[1]
    u = urllib.parse.urlsplit(norm)
    if not u.username or not u.hostname or not u.port:
        raise ValueError("Hysteria2 連結缺少密碼、伺服器或端口")
    q = {k.lower(): v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    name = urllib.parse.unquote(u.fragment).strip() or f"hy2-{u.hostname}"
    node = {
        "name": name,
        "type": "hysteria2",
        "server": strip_ipv6_brackets(u.hostname),
        "port": int(u.port),
        "password": urllib.parse.unquote(u.username, errors="strict"),
        "skip-cert-verify": parse_bool_param(q.get("insecure") or q.get("allowinsecure"), False),
    }
    if q.get("sni"):
        node["sni"] = q["sni"]
    if q.get("obfs") and q["obfs"] != "none":
        node["obfs"] = q["obfs"]
    if q.get("obfs-password"):
        node["obfs-password"] = q["obfs-password"]
    if q.get("alpn"):
        node["alpn"] = [x.strip() for x in q["alpn"].split(",") if x.strip()]
    if q.get("mport") or q.get("ports"):
        node["ports"] = q.get("mport") or q.get("ports")
    return node


def parse_socks_or_http(uri: str, scheme: str) -> dict:
    u = urllib.parse.urlsplit(uri)
    if not u.hostname or not u.port:
        raise ValueError(f"{scheme.upper()} 連結缺少伺服器或端口")
    q = {k.lower(): v[-1] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
    ptype = "socks5" if scheme in ("socks", "socks5") else "http"
    name = urllib.parse.unquote(u.fragment).strip() or f"{ptype}-{u.hostname}"
    node = {
        "name": name,
        "type": ptype,
        "server": strip_ipv6_brackets(u.hostname),
        "port": int(u.port),
    }
    if u.username:
        node["username"] = urllib.parse.unquote(u.username, errors="strict")
    if u.password:
        node["password"] = urllib.parse.unquote(u.password, errors="strict")
    if scheme == "https" or parse_bool_param(q.get("tls"), False):
        node["tls"] = True
        node["skip-cert-verify"] = parse_bool_param(q.get("insecure") or q.get("allowinsecure"), False)
        if q.get("sni"):
            node["sni"] = q["sni"]
    return node


def parse_yaml_snippet(text):
    return checks.parse_mapping(text)


def parse_node(raw: str) -> dict:
    text = raw.strip()
    if not text:
        raise Refusal("INVALID_NODE")
    if re.match(r"^[a-zA-Z0-9]+://", text):
        checks.plain(text)
        parsed = urllib.parse.urlsplit(text)
        scheme = parsed.scheme.lower()
        if scheme not in {"vmess", "ss"} and any(c.isspace() for c in text.split("#", 1)[0]):
            raise Refusal("ENCODE_URI_WHITESPACE")
        if re.search(r"%(?![0-9a-fA-F]{2})", text):
            raise Refusal("INVALID_PERCENT_ENCODING")
        if scheme not in {"vmess", "ss"} and parsed.path not in {"", "/"}:
            raise Refusal("UNSUPPORTED_PATH")
        if scheme in {"vless", "trojan", "hysteria2", "hy2"} and parsed.password is not None:
            raise Refusal("ENCODE_USERINFO")
        if (
            scheme in {"socks5", "socks", "http", "https"}
            and parsed.username is not None
            and not (parsed.username and parsed.password)
        ):
            raise Refusal("INCOMPLETE_CREDENTIAL_PAIR")
        query = parsed.query
        pairs = (
            urllib.parse.parse_qsl(query, keep_blank_values=True, errors="strict", strict_parsing=True)
            if query
            else []
        )
        if len({k.lower() for k, v in pairs}) != len(pairs):
            raise Refusal("DUPLICATE_QUERY_KEY")
        opts = {k.lower(): v for k, v in pairs}
        common = {"insecure", "allowinsecure", "skip-cert-verify", "sni"}
        supported = {
            "trojan": common | {"type", "peer", "fp", "alpn", "security"},
            "vless": common
            | {"type", "security", "servername", "flow", "fp", "alpn", "pbk", "sid", "encryption"},
            "hysteria2": common | {"obfs", "obfs-password", "alpn"},
            "socks": common | {"tls"},
        }
        normalized = {"socks5": "socks", "http": "socks", "https": "socks", "hy2": "hysteria2"}.get(
            scheme, scheme
        )
        if set(opts) - supported.get(normalized, set()):
            raise Refusal("UNSUPPORTED_URI_FIELD")
        if scheme == "https" and not parse_bool_param(opts.get("tls"), True):
            raise Refusal("TLS_REQUIRED")
        if (
            normalized == "socks"
            and opts.get("sni")
            and scheme != "https"
            and not parse_bool_param(opts.get("tls"))
        ):
            raise Refusal("TLS_REQUIRED")
        if opts.get("encryption", "none") != "none" or (
            {"sid", "pbk"} & set(opts) and opts.get("security", "").lower() != "reality"
        ):
            raise Refusal("UNSUPPORTED_SECURITY_OPTION")
        if scheme == "trojan" and opts.get("security", "tls").lower() != "tls":
            raise Refusal("TLS_REQUIRED")
        if opts.get("sni") and any(opts.get(k, opts["sni"]) != opts["sni"] for k in ("peer", "servername")):
            raise Refusal("AMBIGUOUS_SERVER_NAME")
        for key, value in pairs:
            if key.lower() in {"insecure", "allowinsecure", "skip-cert-verify"} and parse_bool_param(value):
                raise Refusal("CERTIFICATE_VERIFICATION_REQUIRED")
            if key.lower() == "security" and value.lower() not in {"", "none", "tls", "reality"}:
                raise Refusal("UNSUPPORTED_TLS_OPTION")
    return checks.validate(_parse_input(text))


def _parse_input(text):
    low = text.lower()
    if low.startswith("vless://"):
        return parse_vless(text)
    if low.startswith("ss://"):
        return parse_ss(text)
    if low.startswith("trojan://"):
        return parse_trojan(text)
    if low.startswith("vmess://"):
        return parse_vmess(text)
    if low.startswith(("hysteria2://", "hy2://")):
        return parse_hysteria2(text)
    if low.startswith(("socks5://", "socks://", "http://", "https://")):
        scheme = low.split("://", 1)[0]
        return parse_socks_or_http(text, scheme)
    return parse_yaml_snippet(text)


def validate_routeguard_node(node: dict, role: str) -> list:
    """Return list of RouteGuard compatibility issues (empty list means compliant)."""
    issues = []
    ptype = str(node.get("type") or "").lower()
    if ptype == "hysteria2":
        if role != "front":
            issues.append("Hysteria2 僅支援作為前置節點，不可作為落地節點")
        extra = set(node) - HY2_ALLOWED_KEYS
        if extra:
            issues.append(f"Hysteria2 含未支援選項（如跳端口）：{', '.join(sorted(extra))}")
        if node.get("obfs") not in (None, "", "salamander"):
            issues.append("Hysteria2 僅支援 Salamander 混淆")
        if not isinstance(node.get("password"), str) or not node["password"]:
            issues.append("Hysteria2 缺少有效密碼")
        if node.get("obfs") and (not isinstance(node.get("obfs-password"), str) or not node["obfs-password"]):
            issues.append("Hysteria2 啟用混淆但缺少 obfs-password")
    elif ptype not in TCP_PROTOCOLS:
        issues.append(
            f"協議 {ptype or '未知'} 不受 RouteGuard 支援（僅支援 VLESS/Trojan/SS/VMess/SOCKS5/HTTP，前置另支援單端口 Hysteria2）"
        )

    net = str(node.get("network") or "tcp").lower()
    if net not in ("tcp", ""):
        issues.append(f"傳輸層 network={net} 不受 RouteGuard 支援（僅支援純 TCP，不支援 WS/gRPC 等）")

    for bad_key in ("plugin", "smux", "client-certificate", "client-key", "certificate"):
        if node.get(bad_key):
            issues.append(f"包含 RouteGuard 不支援的欄位：{bad_key}")

    if node.get("skip-cert-verify"):
        issues.append("節點關閉了憑證驗證（skip-cert-verify: true），RouteGuard 拒絕不驗證憑證的節點")

    port = node.get("port")
    if not isinstance(node.get("server"), str) or not node["server"].strip():
        issues.append("缺少有效的伺服器地址（server）")
    if not isinstance(port, int) or not (1 <= port <= 65535):
        issues.append(f"無效的端口號：{port}")

    ropts = node.get("reality-opts")
    if ropts is not None:
        if not isinstance(ropts, dict):
            issues.append("Reality 參數無效：reality-opts 應為物件")
        else:
            if not isinstance(ropts.get("public-key"), str) or not ropts.get("public-key", "").strip():
                issues.append("Reality 參數無效：缺少有效的 public-key")
            for rkey, rval in ropts.items():
                if rkey in REALITY_TEXT_KEYS:
                    if not isinstance(rval, str) or len(rval) >= 256:
                        issues.append(f"Reality 參數無效：{rkey} 應為長度小於 256 的字串")
                elif rkey == REALITY_BOOL_KEY:
                    if not isinstance(rval, bool):
                        issues.append(f"Reality 參數無效：{REALITY_BOOL_KEY} 應為布林值")
                else:
                    issues.append(f"Reality 參數無效：包含 RouteGuard 未支援的選項 {rkey}")

    return issues


def yaml_quote(val) -> str:
    # JSON string literals are valid YAML double-quoted scalars.
    return json.dumps(val, ensure_ascii=False, allow_nan=False)


def render_node_yaml(node: dict) -> str:
    preferred_order = [
        "name",
        "type",
        "server",
        "port",
        "uuid",
        "cipher",
        "alterId",
        "username",
        "password",
        "udp",
        "tls",
        "skip-cert-verify",
        "servername",
        "sni",
        "network",
        "reality-opts",
        "flow",
        "client-fingerprint",
        "alpn",
        "obfs",
        "obfs-password",
        "dialer-proxy",
    ]
    keys = [k for k in preferred_order if k in node] + [k for k in node if k not in preferred_order]
    lines = []
    for idx, k in enumerate(keys):
        prefix = "  - " if idx == 0 else "    "
        v = node[k]
        if isinstance(v, dict):
            lines.append(f"{prefix}{k}:")
            for sk, sv in v.items():
                lines.append(f"      {sk}: {yaml_quote(sv)}")
        elif isinstance(v, list):
            lines.append(f"{prefix}{k}:")
            for item in v:
                lines.append(f"      - {yaml_quote(item)}")
        else:
            lines.append(f"{prefix}{k}: {yaml_quote(v)}")
    return "\n".join(lines)


def strip_optional_block(content: str, tag: str) -> str:
    pattern = re.compile(
        rf"^[ \t]*# \[OPTIONAL:{re.escape(tag)}_START\].*?^[ \t]*# \[OPTIONAL:{re.escape(tag)}_END\]\n?",
        re.MULTILINE | re.DOTALL,
    )
    return pattern.sub("", content)


def strip_optional_markers(content: str) -> str:
    return re.sub(r"^[ \t]*# \[OPTIONAL:[A-Z_]+_(?:START|END)\]\n?", "", content, flags=re.MULTILINE)


def sanitize_node_summary(node):
    return checks.summary(node)


# Reserved service and health-check domains are evaluated before optional split rules.
PROTECTED_HOME_IP_DOMAINS = {
    "claude.ai",
    "anthropic.com",
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "google.com",
    "accounts.google.com",
    "myaccount.google.com",
    "myactivity.google.com",
    "gemini.google.com",
    "aistudio.google.com",
    "ipinfo.io",
    "api.ipify.org",
    "ipify.org",
    "recaptcha.net",
    "recaptcha.google.com",
    "recaptcha.com",
    "recaptchaenterprise.googleapis.com",
    "cursor.com",
    "cursor.sh",
    "windsurf.com",
    "stripe.com",
    "paypal.com",
    "wise.com",
}

# Built-in high-bandwidth rule bundles for optional secondary provider group (日常高流量)
# Enriched from battle-tested HK / CF / DMIT offload rules (100% generic, zero personal domains)
SUB_CATEGORY_RULES = {
    "dev_downloads": [
        "DOMAIN-SUFFIX,objects.githubusercontent.com",
        "DOMAIN-SUFFIX,release-assets.githubusercontent.com",
        "DOMAIN-SUFFIX,github-releases.githubusercontent.com",
        "DOMAIN-SUFFIX,codeload.github.com",
        "DOMAIN-SUFFIX,ghcr.io",
        "DOMAIN-SUFFIX,docker.io",
        "DOMAIN-SUFFIX,registry-1.docker.io",
        "DOMAIN-SUFFIX,gcr.io",
        "DOMAIN-SUFFIX,quay.io",
        "DOMAIN-SUFFIX,huggingface.co",
        "DOMAIN-SUFFIX,hf.co",
        "DOMAIN-SUFFIX,cdn-lfs.huggingface.co",
        "DOMAIN-SUFFIX,cdn-lfs-us-1.huggingface.co",
        "DOMAIN-SUFFIX,brew.sh",
        "DOMAIN-SUFFIX,argotunnel.com",
        "DOMAIN-SUFFIX,cftunnel.com",
        "DOMAIN,api.cloudflare.com",
        "DOMAIN-SUFFIX,r2.cloudflarestorage.com",
        "DOMAIN-SUFFIX,r2.dev",
        "DOMAIN-SUFFIX,adobe.com",
        "DOMAIN-SUFFIX,linux.do",
    ],
    "gaming": [
        "DOMAIN-SUFFIX,steampowered.com",
        "DOMAIN-SUFFIX,steamcommunity.com",
        "DOMAIN-SUFFIX,steamstatic.com",
        "DOMAIN-SUFFIX,steamcontent.com",
        "DOMAIN-SUFFIX,steamserver.net",
        "DOMAIN-SUFFIX,steamusercontent.com",
        "DOMAIN-SUFFIX,steamgames.com",
        "DOMAIN-SUFFIX,steam-chat.com",
        "DOMAIN-SUFFIX,steamstat.us",
        "DOMAIN-SUFFIX,s.team",
        "DOMAIN-SUFFIX,valvesoftware.com",
        "DOMAIN,steambroadcast.akamaized.net",
        "DOMAIN,steamcommunity-a.akamaihd.net",
        "DOMAIN,steamstore-a.akamaihd.net",
        "DOMAIN,steamusercontent-a.akamaihd.net",
        "DOMAIN,steamuserimages-a.akamaihd.net",
        "DOMAIN,steampipe.akamaized.net",
        "DOMAIN-SUFFIX,epicgames.com",
        "DOMAIN-SUFFIX,unrealengine.com",
        "DOMAIN-SUFFIX,blizzard.com",
        "DOMAIN-SUFFIX,battle.net",
        "DOMAIN-SUFFIX,playstation.com",
        "DOMAIN-SUFFIX,playstation.net",
        "DOMAIN-SUFFIX,nintendo.com",
        "DOMAIN-SUFFIX,nintendo.net",
    ],
    "media": [
        "DOMAIN-SUFFIX,googlevideo.com",
        "DOMAIN-SUFFIX,ytimg.com",
        "DOMAIN,yt3.googleusercontent.com",
        "DOMAIN-SUFFIX,youtube.com",
        "DOMAIN-SUFFIX,youtu.be",
        "DOMAIN-SUFFIX,yt.be",
        "DOMAIN-SUFFIX,youtube-nocookie.com",
        "DOMAIN-SUFFIX,youtubekids.com",
        "DOMAIN-SUFFIX,youtubegaming.com",
        "DOMAIN-SUFFIX,netflix.com",
        "DOMAIN-SUFFIX,nflxvideo.net",
        "DOMAIN-SUFFIX,nflximg.net",
        "DOMAIN-SUFFIX,nflxso.net",
        "DOMAIN-SUFFIX,spotify.com",
        "DOMAIN-SUFFIX,scdn.co",
        "DOMAIN-SUFFIX,pscdn.co",
        "DOMAIN-SUFFIX,spoti.fi",
        "DOMAIN-SUFFIX,spotify.link",
        "DOMAIN-SUFFIX,spotifycdn.com",
        "DOMAIN,audio-ak-spotify-com.akamaized.net",
        "DOMAIN,audio4-ak-spotify-com.akamaized.net",
        "DOMAIN,heads-ak-spotify-com.akamaized.net",
        "DOMAIN,heads4-ak-spotify-com.akamaized.net",
        "DOMAIN,spotify.map.fastly.net",
        "DOMAIN,spotify.map.fastlylb.net",
        "DOMAIN-SUFFIX,twitch.tv",
        "DOMAIN-SUFFIX,ttvnw.net",
        "DOMAIN-SUFFIX,vimeo.com",
        "DOMAIN-SUFFIX,vimeocdn.com",
        "DOMAIN-SUFFIX,tiktok.com",
        "DOMAIN-SUFFIX,tiktokcdn.com",
        "DOMAIN-SUFFIX,tiktokv.com",
    ],
    "social_media": [
        "DOMAIN-SUFFIX,x.com",
        "DOMAIN-SUFFIX,twitter.com",
        "DOMAIN-SUFFIX,t.co",
        "DOMAIN-SUFFIX,twimg.com",
        "DOMAIN-SUFFIX,twttr.com",
        "DOMAIN-SUFFIX,twttr.net",
        "DOMAIN-SUFFIX,tweetdeck.com",
        "DOMAIN-SUFFIX,pscp.tv",
        "DOMAIN-SUFFIX,instagram.com",
        "DOMAIN-SUFFIX,cdninstagram.com",
        "DOMAIN-SUFFIX,ig.me",
        "DOMAIN-SUFFIX,instagr.am",
        "DOMAIN-SUFFIX,igcdn.com",
        "DOMAIN-SUFFIX,igsonar.com",
        "DOMAIN-SUFFIX,facebook.com",
        "DOMAIN-SUFFIX,fbcdn.net",
        "DOMAIN-SUFFIX,fbsbx.com",
        "DOMAIN-SUFFIX,fb.com",
        "DOMAIN-SUFFIX,fb.me",
        "DOMAIN-SUFFIX,messenger.com",
        "DOMAIN-SUFFIX,m.me",
        "DOMAIN-SUFFIX,meta.com",
        "DOMAIN-SUFFIX,threads.net",
        "DOMAIN-SUFFIX,threads.com",
        "DOMAIN-SUFFIX,whatsapp.com",
        "DOMAIN-SUFFIX,whatsapp.net",
        "DOMAIN-SUFFIX,wa.me",
        "DOMAIN-SUFFIX,telegram.org",
        "DOMAIN-SUFFIX,t.me",
        "DOMAIN-SUFFIX,tdesktop.com",
        "DOMAIN-SUFFIX,discord.com",
        "DOMAIN-SUFFIX,discordapp.com",
        "DOMAIN-SUFFIX,discordapp.net",
        "DOMAIN-SUFFIX,reddit.com",
        "DOMAIN-SUFFIX,redd.it",
        "DOMAIN-SUFFIX,redditmedia.com",
        "DOMAIN-SUFFIX,pinterest.com",
        "DOMAIN-SUFFIX,pinimg.com",
    ],
}


TEMPLATE_SHA256 = "ffde24ac4416ca382fd5660693f23763f53205e0566d37d6da66a4fbfdd85175"


def main() -> int:
    parser = safety.Parser(
        description="Parse front/landing nodes (plus optional airport subscription) and generate a TUN + CN whitelist Clash YAML."
    )
    parser.add_argument("--front", help="Front node private file or - (URI, JSON or simple YAML)")
    parser.add_argument("--landing", help="Landing node private file or - (URI, JSON or simple YAML)")
    parser.add_argument("--single", help="Single node private file (not compatible with RouteGuard two-hop)")
    parser.add_argument(
        "--front-name", default="前置节点", help="Name for the front node (default: 前置节点)"
    )
    parser.add_argument(
        "--landing-name", default="落地节点", help="Name for the landing node (default: 落地节点)"
    )
    parser.add_argument(
        "--sub-url", action="append", default=[], help="Deprecated. Use --subscriptions-file or --input-json"
    )
    parser.add_argument(
        "--sub-name", default="日常高流量", help="Name of secondary airport proxy group (default: 日常高流量)"
    )
    parser.add_argument(
        "--sub-strategy",
        choices=["fallback", "url-test"],
        default="fallback",
        help="Selection strategy for the unified airport group: fallback (stable IP failover, default) or url-test (lowest latency)",
    )
    parser.add_argument(
        "--sub-filter",
        default="",
        help="Optional regex filter to include only specific nodes from airport subscriptions",
    )
    parser.add_argument(
        "--sub-exclude-filter",
        default=DEFAULT_SUB_EXCLUDE_FILTER,
        help="Regex exclude-filter to strip junk info/free nodes from airport subscriptions (pass empty string to disable)",
    )
    parser.add_argument(
        "--sub-categories",
        default="dev_downloads,gaming,media,social_media",
        help="Comma-separated high-traffic rule bundles for extra subscriptions: dev_downloads,gaming,media,social_media,none (default: all 4)",
    )
    parser.add_argument(
        "--allow-single-group",
        action="store_true",
        help="Select a single proxy group without extra subscriptions",
    )
    parser.add_argument(
        "--extra-sub-rule",
        action="append",
        default=[],
        help="Additional high-traffic rule routed to --sub-name (repeatable, e.g. DOMAIN-SUFFIX,example.com)",
    )
    parser.add_argument(
        "--extra-sub-file",
        type=Path,
        help="File containing newline-separated rules to route to --sub-name (e.g. reviewed snapshot)",
    )
    parser.add_argument(
        "--cn-geo-fallback",
        action="store_true",
        help="Opt-in safe CN fallback (GEOSITE,cn,DIRECT + GEOIP,CN,DIRECT,no-resolve + geosite:cn DoH) before MATCH,PROXY",
    )
    parser.add_argument(
        "--template", type=Path, default=DEFAULT_TEMPLATE, help="Path to base Clash YAML template"
    )
    parser.add_argument("--output", "-o", type=Path, help="Output path for generated Clash profile YAML")
    parser.add_argument("--no-apple-direct", action="store_true", help="Remove Apple/iCloud DIRECT rules")
    parser.add_argument("--no-docker-direct", action="store_true", help="Remove Docker CN DIRECT rules")
    parser.add_argument(
        "--no-remote-direct", action="store_true", help="Remove UURemote/ToDesk/AweSun DIRECT rules"
    )
    parser.add_argument(
        "--no-tailscale-direct",
        action="store_true",
        help="Remove Tailscale direct & DNS fake-ip-filter rules",
    )
    parser.add_argument(
        "--extra-direct",
        action="append",
        default=[],
        help="Additional Clash DIRECT rule (repeatable, e.g. from scan_split_routing.py)",
    )
    parser.add_argument(
        "--extra-direct-file", type=Path, help="File containing newline-separated Clash DIRECT rules to merge"
    )
    parser.add_argument(
        "--allow-non-routeguard",
        action="store_true",
        help="Warn instead of failing on RouteGuard constraints",
    )
    parser.add_argument(
        "--skip-mihomo-test", action="store_true", help="Compatibility flag. Static generation is offline"
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Validate nodes and print sanitized JSON without writing output",
    )
    parser.add_argument("--input-json", help="Private JSON file or - for redirected stdin")
    parser.add_argument("--subscriptions-file", help="Private file with one HTTPS URL per line")
    parser.add_argument(
        "--require-subscription", action="store_true", help="Require an extra subscription group"
    )
    parser.add_argument("--extra-direct-sha256", help="SHA-256 of the reviewed DIRECT snapshot")
    parser.add_argument("--extra-sub-sha256", help="SHA-256 of the reviewed group snapshot")
    parser.add_argument(
        "--approve-catalog-processes",
        action="store_true",
        help="Allow only reviewed bundled app paths in a pinned snapshot",
    )
    parser.add_argument(
        "--test-mihomo",
        action="store_true",
        help="Require the installed signed core to accept the candidate before publication",
    )
    parser.add_argument("--preset", help="Private non-sensitive choices only")
    args = parser.parse_args()
    if args.test_mihomo and (args.check_only or args.skip_mihomo_test):
        raise Refusal("CONFLICTING_TEST_MODES", 2)
    if args.allow_single_group and args.require_subscription:
        raise Refusal("CONFLICTING_GROUP_MODES", 2)
    settings = routing.load_preset(args.preset)
    for key in settings.get("omit", []):
        setattr(args, "no_" + key + "_direct", True)
    if "categories" in settings:
        if any(v.split("=", 1)[0] == "--sub-categories" for v in sys.argv[1:]):
            raise Refusal("AMBIGUOUS_PRESET", 2)
        args.sub_categories = ",".join(settings["categories"]) or "none"
    if "strategy" in settings:
        if any(v.split("=", 1)[0] == "--sub-strategy" for v in sys.argv[1:]):
            raise Refusal("AMBIGUOUS_PRESET", 2)
        args.sub_strategy = settings["strategy"]
    sub_urls = safety.input_bundle(args)
    checks.check_subscriptions(sub_urls)
    checks.names(args.front_name, args.landing_name, args.sub_name)
    if args.sub_filter:
        checks.plain(args.sub_filter)
    if args.sub_exclude_filter:
        checks.plain(args.sub_exclude_filter)
    if args.template != DEFAULT_TEMPLATE:
        raise Refusal("ONLY_BUNDLED_TEMPLATE")
    if not args.check_only and not args.output:
        raise Refusal("OUTPUT_REQUIRED", 2)
    if sub_urls and args.allow_single_group:
        raise Refusal("CONFLICTING_GROUP_MODES", 2)
    if not sub_urls and (args.require_subscription or args.extra_sub_rule or args.extra_sub_file):
        raise Refusal("SUBSCRIPTION_REQUIRED", 2)
    nodes = []
    warnings = []
    errors = []

    if args.single:
        node = parse_node(args.single)
        node["name"] = args.landing_name
        node["udp"] = False
        issues = validate_routeguard_node(node, "landing")
        warnings.append("單節點模式不相容「線路保護（RouteGuard）」的雙跳鏈路要求，僅適用於純 Clash TUN 方案")
        for msg in issues:
            (warnings if args.allow_non_routeguard else errors).append(f"[單節點] {msg}")
        nodes.append(node)
        group_members = [node["name"]]
    else:
        front = parse_node(args.front)
        landing = parse_node(args.landing)
        front["name"] = args.front_name
        landing["name"] = args.landing_name
        landing["dialer-proxy"] = args.front_name
        landing["udp"] = False

        for msg in validate_routeguard_node(front, "front"):
            (warnings if args.allow_non_routeguard else errors).append(f"[前置節點] {msg}")
        for msg in validate_routeguard_node(landing, "landing"):
            (warnings if args.allow_non_routeguard else errors).append(f"[落地節點] {msg}")

        nodes.extend([front, landing])
        # The front hop is never an alternative selection in the landing group.
        group_members = [landing["name"]]

    protected = PROTECTED_HOME_IP_DOMAINS
    if (
        (args.extra_direct_file and args.extra_direct)
        or (args.extra_sub_file and args.extra_sub_rule)
        or args.approve_catalog_processes
        and not args.extra_direct_file
    ):
        raise Refusal("AMBIGUOUS_SNAPSHOT_SCOPE", 2)
    selected = routing.snapshot(args.extra_direct_file, args.extra_direct_sha256)
    group_snapshot = routing.snapshot(args.extra_sub_file, args.extra_sub_sha256)
    allowed = routing.catalog() if args.approve_catalog_processes else set()
    validated_extra_proc = list(dict.fromkeys(rule for rule in selected if rule in allowed))
    direct = [
        checks.normalized_rule(r, "DIRECT", protected)
        for r in (args.extra_direct or []) + selected
        if r not in allowed
    ]
    validated_extra_other = list(dict.fromkeys(direct))
    sub_name = args.sub_name
    chosen_sub_cats = []
    validated_sub_rules = []
    if sub_urls:
        raw = []
        for cat in dict.fromkeys(args.sub_categories.split(",")):
            cat = cat.strip()
            if cat == "none":
                continue
            if cat not in SUB_CATEGORY_RULES:
                raise Refusal("UNKNOWN_CATEGORY", 2)
            chosen_sub_cats.append(cat)
            raw.extend(SUB_CATEGORY_RULES[cat])
        raw.extend(args.extra_sub_rule or [])
        raw.extend(group_snapshot)
        validated_sub_rules = list(dict.fromkeys(checks.normalized_rule(r, sub_name, protected) for r in raw))

    report = {
        "mode": "single-node" if args.single else "two-hop",
        "routeguardCompatible": not args.single and not errors and not warnings,
        "nodes": [sanitize_node_summary(n) for n in nodes],
        "airportSub": {
            "enabled": bool(sub_urls),
            "providerCount": len(sub_urls),
            "categories": chosen_sub_cats,
            "rulesCount": len(validated_sub_rules),
        },
        "runtimeRouting": "UNKNOWN",
        "profileLoaded": "UNKNOWN",
        "staticFormat": "PASS",
        "trafficVerified": "UNKNOWN",
        "approvedProcessCount": len(validated_extra_proc),
        "mihomoValidation": "NOT_TESTED",
        "extraDirectCount": len(validated_extra_other),
        "warningCount": len(warnings),
    }
    if errors:
        raise Refusal("INCOMPATIBLE_NODE")
    template_raw = safety.read_bytes(DEFAULT_TEMPLATE, private=False)
    if safety.digest(template_raw) != TEMPLATE_SHA256:
        raise Refusal("BUNDLED_TEMPLATE_CHANGED")
    template_text = template_raw.decode()
    if args.no_apple_direct:
        template_text = strip_optional_block(template_text, "APPLE")
    if args.no_docker_direct:
        template_text = strip_optional_block(template_text, "DOCKER")
    if args.no_remote_direct:
        for tag in ("REMOTE_DNS", "REMOTE_FAKEIP", "REMOTE_APPS", "REMOTE_DOMAINS"):
            template_text = strip_optional_block(template_text, tag)
    if args.no_tailscale_direct:
        for tag in ("TAILSCALE_DNS", "TAILSCALE_FAKEIP", "TAILSCALE_RULES"):
            template_text = strip_optional_block(template_text, tag)
    template_text = strip_optional_markers(template_text)
    trusted_rules = routing.rule_rows(template_text)
    front_block = "\n".join(f"  - {rule}" for rule in routing.protected_rows(protected))
    template_text = template_text.replace("# __PRIORITY_RULES__", front_block)

    proxies_yaml = "\n".join(render_node_yaml(n) for n in nodes)
    members_yaml = "\n".join(f"      - {yaml_quote(m)}" for m in group_members)

    if "# __PROXIES_BLOCK__" not in template_text or "# __PROXY_GROUP_MEMBERS__" not in template_text:
        print("錯誤：模板缺少佔位標記", file=sys.stderr)
        return 2

    existing_rules = {
        ln.strip()[2:].strip().strip("'\"")
        for ln in template_text.splitlines()
        if ln.strip().startswith("- ")
    }
    proc_to_insert = [r for r in validated_extra_proc if r not in existing_rules]
    other_to_insert = [r for r in validated_extra_other if r not in existing_rules]

    proc_block = ""
    if proc_to_insert:
        proc_block = "  # --- 依本機軟體掃描新增之直連進程 ---\n" + "\n".join(
            f"  - {r}" for r in proc_to_insert
        )
    other_block = ""
    if other_to_insert:
        other_block = "\n  # --- 依本機服務掃描新增之直連網域／IP ---\n" + "\n".join(
            f"  - {r}" for r in other_to_insert
        )

    # Dynamic DNS nameserver-policy & fake-ip-filter additions (CF Tunnel / Steam / linux.do / geosite:cn)
    extra_ns_lines = []
    extra_fakeip_lines = []
    if sub_urls:
        sub_doh = f"https://1.1.1.1/dns-query#{sub_name}"
        if "dev_downloads" in chosen_sub_cats:
            for d in CF_TUNNEL_DOMAINS:
                extra_fakeip_lines.append(f"    - '{d}'")
                extra_ns_lines.append(f"    '{d}':")
                extra_ns_lines.append(f"      - {yaml_quote(sub_doh)}")
            extra_ns_lines.append("    '+.linux.do':")
            extra_ns_lines.append(f"      - {yaml_quote(sub_doh)}")
        if "gaming" in chosen_sub_cats:
            for d in STEAM_DNS_DOMAINS:
                extra_ns_lines.append(f"    '{d}':")
                extra_ns_lines.append(f"      - {yaml_quote(sub_doh)}")
    if args.cn_geo_fallback:
        extra_ns_lines.extend(
            [
                "    'geosite:cn':",
                "      - https://dns.alidns.com/dns-query#DIRECT",
                "      - https://doh.pub/dns-query#DIRECT",
            ]
        )

    extra_ns_block = "\n".join(extra_ns_lines)
    extra_fakeip_block = "\n".join(extra_fakeip_lines)

    final_yaml = (
        template_text.replace("# __PROXIES_BLOCK__", proxies_yaml)
        .replace("      # __PROXY_GROUP_MEMBERS__", members_yaml)
        .replace("# __PROXY_GROUP_MEMBERS__", members_yaml)
    )

    if extra_ns_block:
        final_yaml = final_yaml.replace("# __EXTRA_NAMESERVER_POLICY__", extra_ns_block)
    else:
        final_yaml = final_yaml.replace("# __EXTRA_NAMESERVER_POLICY__\n", "").replace(
            "# __EXTRA_NAMESERVER_POLICY__", ""
        )
    if extra_fakeip_block:
        final_yaml = final_yaml.replace("# __EXTRA_FAKE_IP_FILTER__", extra_fakeip_block)
    else:
        final_yaml = final_yaml.replace("# __EXTRA_FAKE_IP_FILTER__\n", "").replace(
            "# __EXTRA_FAKE_IP_FILTER__", ""
        )
    # Clean empty nameserver-policy header if all optional blocks were disabled
    final_yaml = re.sub(r"(?m)^  nameserver-policy:\n(?=  fake-ip-filter:)", "", final_yaml)

    if sub_urls:
        provider_names = []
        prov_lines = ["proxy-providers:"]
        for idx, u in enumerate(sub_urls, 1):
            pname = "airport-sub" if len(sub_urls) == 1 else f"airport-sub-{idx}"
            provider_names.append(pname)
            prov_lines.extend(
                [
                    f"  {pname}:",
                    "    type: http",
                    f"    url: {yaml_quote(u)}",
                    f"    path: ./providers/{pname}.yaml",
                    "    interval: 21600",
                    "    proxy: DIRECT",
                    "    size-limit: 1500000",
                    "    header:",
                    "      User-Agent:",
                    "        - Clash Verge/v2.4",
                ]
            )
            if args.sub_filter:
                esc_flt = args.sub_filter.replace("'", "''")
                prov_lines.append(f"    filter: '{esc_flt}'")
            if args.sub_exclude_filter:
                esc_ex = args.sub_exclude_filter.replace("'", "''")
                prov_lines.append(f"    exclude-filter: '{esc_ex}'")
            prov_lines.extend(
                [
                    "    health-check:",
                    "      enable: true",
                    "      url: https://cp.cloudflare.com/generate_204",
                    "      interval: 180",
                    "      timeout: 3000",
                    "      lazy: true",
                    "      expected-status: 204",
                ]
            )
        providers_block = "\n".join(prov_lines) + "\n"

        # Single clean unified group supporting 1 or 2+ airports (no bloated child groups)
        sub_group_lines = [
            f"  - name: {yaml_quote(sub_name)}",
            f"    type: {args.sub_strategy}",
            "    use:",
        ]
        for pname in provider_names:
            sub_group_lines.append(f"      - {pname}")
        sub_group_lines.extend(
            [
                "    url: https://cp.cloudflare.com/generate_204",
                "    interval: 180" if args.sub_strategy == "fallback" else "    interval: 300",
                "    timeout: 3000",
                "    lazy: true",
                "    expected-status: 204",
            ]
        )
        if args.sub_strategy == "fallback":
            sub_group_lines.append("    max-failed-times: 2")
        else:
            sub_group_lines.append("    tolerance: 50")
        sub_groups_block = "\n".join(sub_group_lines)

        sub_rules_block = ""
        if validated_sub_rules:
            sub_rules_block = (
                f"\n  # ================= 5.5 高流量常用服務分流至普通機場（{sub_name}） =================\n"
                + "\n".join(f"  - {r}" for r in validated_sub_rules)
            )
        final_yaml = (
            final_yaml.replace("# __PROXY_PROVIDERS_BLOCK__\n", providers_block)
            .replace("# __SUB_PROXY_GROUPS_BLOCK__", sub_groups_block)
            .replace("# __SUB_PROXY_RULES_BLOCK__", sub_rules_block)
        )
    else:
        final_yaml = (
            final_yaml.replace("# __PROXY_PROVIDERS_BLOCK__\n", "")
            .replace("# __PROXY_PROVIDERS_BLOCK__", "")
            .replace("# __SUB_PROXY_GROUPS_BLOCK__\n", "")
            .replace("# __SUB_PROXY_GROUPS_BLOCK__", "")
            .replace("# __SUB_PROXY_RULES_BLOCK__\n", "")
            .replace("# __SUB_PROXY_RULES_BLOCK__", "")
        )

    if args.cn_geo_fallback:
        cn_geo_block = "\n".join(
            [
                "  # ================= 5.8 安全國內兜底（需 geosite.dat / Country.mmdb；no-resolve 防止外網 DNS 洩漏） =================",
                "  - GEOSITE,cn,DIRECT",
                "  - GEOIP,CN,DIRECT,no-resolve",
            ]
        )
        final_yaml = final_yaml.replace("# __CN_GEO_FALLBACK_BLOCK__", cn_geo_block)
    else:
        final_yaml = final_yaml.replace("# __CN_GEO_FALLBACK_BLOCK__\n", "").replace(
            "# __CN_GEO_FALLBACK_BLOCK__", ""
        )

    if proc_block:
        final_yaml = final_yaml.replace("# __EXTRA_DIRECT_PROCESS_RULES__", proc_block)
    else:
        final_yaml = final_yaml.replace("# __EXTRA_DIRECT_PROCESS_RULES__\n", "").replace(
            "# __EXTRA_DIRECT_PROCESS_RULES__", ""
        )
    if other_block:
        final_yaml = final_yaml.replace("# __EXTRA_DIRECT_DOMAIN_RULES__", other_block)
    else:
        final_yaml = final_yaml.replace("# __EXTRA_DIRECT_DOMAIN_RULES__\n", "").replace(
            "# __EXTRA_DIRECT_DOMAIN_RULES__", ""
        )

    if "# __" in final_yaml or "# [OPTIONAL:" in final_yaml:
        raise Refusal("UNRESOLVED_TEMPLATE_MARKER")
    routing.check_order(
        routing.rule_rows(final_yaml), protected, sub_name, trusted_rules, validated_extra_proc
    )
    if args.test_mihomo:
        report["testedKernel"] = routing.kernel_test(final_yaml)
        report["mihomoValidation"] = "PASS"
    if not args.check_only:
        safety.atomic_write(args.output, final_yaml)
        report["profileSha256"] = safety.digest(final_yaml.encode())
    report["status"] = "STATIC_VALID"
    report["written"] = not args.check_only
    safety.emit(report)
    return 0


if __name__ == "__main__":
    sys.exit(safety.cli(main))
