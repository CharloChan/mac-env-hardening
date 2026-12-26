#!/usr/bin/env python3
"""Parse proxy share URIs or Clash YAML snippets, validate RouteGuard compatibility,
and generate a sanitized single-group TUN + anti-leak DNS + CN whitelist Clash profile.

Zero external dependencies: runs on stock macOS /usr/bin/python3.
"""
import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TEMPLATE = SKILL_ROOT / "resources" / "clash-tun-cn-whitelist.yaml"
DEFAULT_SUB_EXCLUDE_FILTER = (
    r"(?i)(剩余|剩餘|流量|到期|重置|官网|官網|套餐|建议|建議|过滤|過濾|expire|traffic|notice|免费|免費|返利|群组|群組|公告|客服)"
)
CF_TUNNEL_DOMAINS = ["+.argotunnel.com", "+.cftunnel.com", "api.cloudflare.com"]
STEAM_DNS_DOMAINS = [
    "+.steampowered.com", "+.steamcommunity.com", "+.steamstatic.com",
    "+.steamcontent.com", "+.steamserver.net", "+.steamusercontent.com",
    "+.steamgames.com", "+.steam-chat.com", "+.steamstat.us",
    "+.s.team", "+.valvesoftware.com",
]

SECRET_KEYS = {"password", "uuid", "obfs-password", "username"}
TCP_PROTOCOLS = {"ss", "vless", "vmess", "trojan", "socks5", "http"}
HY2_ALLOWED_KEYS = {
    "name", "type", "server", "port", "password", "obfs", "obfs-password",
    "sni", "skip-cert-verify", "alpn", "up", "down", "fingerprint", "udp",
    "interface-name", "dialer-proxy",
}
YAML_BOOL_STRS = {
    "true", "false", "yes", "no", "on", "off", "null", "~", "y", "n",
}
REALITY_TEXT_KEYS = {"public-key", "short-id"}
REALITY_BOOL_KEY = "support-x25519mlkem768"
STRING_ONLY_KEYS = {
    "name", "password", "obfs-password", "uuid", "username",
    "server", "servername", "sni", "public-key", "short-id",
    "cipher", "flow", "client-fingerprint",
}


def b64decode_padded(raw: str) -> bytes:
    s = raw.strip().replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    return base64.b64decode(s + ("=" * pad))


def parse_bool_param(val, default=False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in ("1", "true", "yes", "on")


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
        "uuid": urllib.parse.unquote(u.username),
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
        if q.get("mldsa65verify") or q.get("pqv"):
            ropts["support-x25519mlkem768"] = True
        node["reality-opts"] = ropts
    return node


def parse_ss(uri: str) -> dict:
    body = uri[len("ss://"):]
    frag = ""
    if "#" in body:
        body, frag = body.split("#", 1)
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    q = {k.lower(): v[-1] for k, v in urllib.parse.parse_qs(query, keep_blank_values=True).items()}

    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        userinfo_unquoted = urllib.parse.unquote(userinfo)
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
        "password": urllib.parse.unquote(u.username),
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
    raw = uri[len("vmess://"):].strip()
    data = json.loads(b64decode_padded(raw).decode("utf-8"))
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
        "skip-cert-verify": parse_bool_param(data.get("skip-cert-verify") or data.get("allowInsecure"), False),
        "network": net,
    }
    sni = data.get("sni") or data.get("host")
    if tls_on and sni:
        node["servername"] = str(sni).strip()
    if data.get("fp"):
        node["client-fingerprint"] = str(data["fp"]).strip()
    if data.get("alpn"):
        alpn = data["alpn"]
        node["alpn"] = alpn if isinstance(alpn, list) else [x.strip() for x in str(alpn).split(",") if x.strip()]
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
        "password": urllib.parse.unquote(u.username),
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
        node["username"] = urllib.parse.unquote(u.username)
    if u.password:
        node["password"] = urllib.parse.unquote(u.password)
    if scheme == "https" or parse_bool_param(q.get("tls"), False):
        node["tls"] = True
        node["skip-cert-verify"] = parse_bool_param(q.get("insecure") or q.get("allowinsecure"), False)
        if q.get("sni"):
            node["sni"] = q["sni"]
    return node


def _parse_yaml_scalar(raw: str, force_str: bool = False):
    s = raw.strip()
    if s == "":
        return ""
    if (s.startswith("'") and s.endswith("'")) or (s.startswith('"') and s.endswith('"')):
        quote = s[0]
        inner = s[1:-1]
        if quote == "'":
            return inner.replace("''", "'")
        return bytes(inner, "utf-8").decode("unicode_escape")
    # Strip trailing inline comment for unquoted values
    if " #" in s:
        s = s.split(" #", 1)[0].rstrip()
    if force_str:
        return s
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    return s


def parse_yaml_snippet(text: str) -> dict:
    """Minimal stdlib YAML parser for a single Clash proxy node snippet (block or inline JSON/flow)."""
    stripped = text.strip()
    if stripped.startswith("- "):
        stripped = stripped[2:].lstrip()
    if stripped.startswith("{") and stripped.endswith("}"):
        # Handle inline Clash flow mapping: {name: foo, type: ss, ...}
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            inner = stripped[1:-1].strip()
            result = {}
            for pair in re.split(r",(?=(?:[^'\"]*['\"][^'\"]*['\"])*[^'\"]*$)", inner):
                if ":" not in pair:
                    continue
                k, v = pair.split(":", 1)
                key = k.strip().strip("'\"")
                result[key] = _parse_yaml_scalar(v, force_str=key in STRING_ONLY_KEYS)
            if result:
                return result

    lines = []
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        lines.append(raw_line)
    if not lines:
        raise ValueError("空白的 YAML 節點片段")

    # Normalize leading "- " on first item line
    first = lines[0]
    m = re.match(r"^(\s*)-\s+(.*)$", first)
    if m:
        base_indent = len(m.group(1)) + 2
        lines[0] = (" " * base_indent) + m.group(2)
    else:
        base_indent = len(first) - len(first.lstrip())

    node = {}
    current_key = None
    current_indent = None
    for line in lines:
        indent = len(line) - len(line.lstrip())
        content = line.strip()
        if indent <= base_indent:
            current_key = None
            current_indent = None
            if content.startswith("- "):
                # Ignore subsequent nodes if caller passed multiple; use first node only
                if node:
                    break
                content = content[2:].strip()
            if ":" not in content:
                continue
            k, v = content.split(":", 1)
            k = k.strip().strip("'\"")
            v = v.strip()
            if v == "":
                current_key = k
                current_indent = indent
                node[k] = None
            else:
                node[k] = _parse_yaml_scalar(v, force_str=k in STRING_ONLY_KEYS)
        elif current_key is not None and indent > current_indent:
            if content.startswith("- "):
                if not isinstance(node[current_key], list):
                    node[current_key] = []
                node[current_key].append(_parse_yaml_scalar(content[2:]))
            elif ":" in content:
                if not isinstance(node[current_key], dict):
                    node[current_key] = {}
                sk, sv = content.split(":", 1)
                skey = sk.strip().strip("'\"")
                node[current_key][skey] = _parse_yaml_scalar(sv, force_str=skey in STRING_ONLY_KEYS)
    if not node.get("type") or not node.get("server"):
        raise ValueError("無法從 YAML 片段解析出有效的 type 與 server 欄位")
    return node


def load_input_text(raw: str) -> str:
    s = raw.strip()
    if s == "-":
        return sys.stdin.read().strip()
    if "\n" not in s and len(s) < 512:
        p = Path(s).expanduser()
        if p.is_file():
            return p.read_text(encoding="utf-8").strip()
    return s


def parse_node(raw: str) -> dict:
    text = load_input_text(raw)
    low = text.lower()
    if low.startswith("vless://"):
        return parse_vless(text)
    if low.startswith("ss://"):
        return parse_ss(text)
    if low.startswith("trojan://"):
        return parse_trojan(text)
    if low.startswith("vmess://"):
        return parse_vmess(text)
    if low.startswith("hysteria2://") or low.startswith("hy2://"):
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
        issues.append(f"協議 {ptype or '未知'} 不受 RouteGuard 支援（僅支援 VLESS/Trojan/SS/VMess/SOCKS5/HTTP，前置另支援單端口 Hysteria2）")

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
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if val is None:
        return "null"
    s = str(val)
    if s == "":
        return "''"
    needs_quote = (
        s.lower() in YAML_BOOL_STRS
        or re.fullmatch(r"[-+]?(\d+(\.\d*)?|\.\d+)", s) is not None
        or s[0] in ("-", "?", ":", ",", "[", "]", "{", "}", "#", "&", "*", "!", "|", ">", "'", '"', "%", "@", "`", " ")
        or s[-1] == " "
        or any(ch in s for ch in (": ", " #", "\n", "\r", "\t"))
    )
    if needs_quote:
        return "'" + s.replace("'", "''") + "'"
    return s


def render_node_yaml(node: dict) -> str:
    preferred_order = [
        "name", "type", "server", "port", "uuid", "cipher", "alterId",
        "username", "password", "udp", "tls", "skip-cert-verify",
        "servername", "sni", "network", "reality-opts", "flow",
        "client-fingerprint", "alpn", "obfs", "obfs-password", "dialer-proxy",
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


def sanitize_node_summary(node: dict) -> dict:
    out = {}
    for k, v in node.items():
        if k in SECRET_KEYS:
            out[k] = "<redacted>"
        elif k == "reality-opts" and isinstance(v, dict):
            out[k] = {rk: "<redacted>" if rk in ("public-key", "short-id") else rv for rk, rv in v.items()}
        else:
            out[k] = v
    return out


# Core AI / US-strict / RouteGuard self-check domains that MUST NEVER be offloaded to an airport sub
PROTECTED_HOME_IP_DOMAINS = {
    "claude.ai", "anthropic.com", "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
    "google.com", "accounts.google.com", "myaccount.google.com", "myactivity.google.com",
    "gemini.google.com", "aistudio.google.com", "ipinfo.io", "api.ipify.org", "ipify.org",
    "recaptcha.net", "recaptcha.google.com", "recaptcha.com", "recaptchaenterprise.googleapis.com",
    "cursor.com", "cursor.sh", "windsurf.com", "stripe.com", "paypal.com", "wise.com",
}

# Built-in high-bandwidth rule bundles for mandatory secondary airport group (日常高流量)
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


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Parse front/landing nodes (plus optional airport subscription) and generate a TUN + CN whitelist Clash YAML."
    )
    parser.add_argument("--front", help="Front node share URI, YAML snippet, or file path")
    parser.add_argument("--landing", help="Landing node share URI, YAML snippet, or file path")
    parser.add_argument("--single", help="Single node share URI/YAML (not compatible with RouteGuard two-hop)")
    parser.add_argument("--front-name", default="前置节点", help="Name for the front node (default: 前置节点)")
    parser.add_argument("--landing-name", default="落地节点", help="Name for the landing node (default: 落地节点)")
    parser.add_argument("--sub-url", action="append", default=[], help="REQUIRED in standard three-lane mode: regular airport subscription URL (repeatable for multi-airport failover in one unified group)")
    parser.add_argument("--sub-name", default="日常高流量", help="Name of secondary airport proxy group (default: 日常高流量)")
    parser.add_argument("--sub-strategy", choices=["fallback", "url-test"], default="fallback", help="Selection strategy for the unified airport group: fallback (stable IP failover, default) or url-test (lowest latency)")
    parser.add_argument("--sub-filter", default="", help="Optional regex filter to include only specific nodes from airport subscriptions")
    parser.add_argument("--sub-exclude-filter", default=DEFAULT_SUB_EXCLUDE_FILTER, help="Regex exclude-filter to strip junk info/free nodes from airport subscriptions (pass empty string to disable)")
    parser.add_argument("--sub-categories", default="dev_downloads,gaming,media,social_media", help="Comma-separated high-traffic rule bundles for --sub-url: dev_downloads,gaming,media,social_media,none (default: all 4)")
    parser.add_argument("--allow-single-group", action="store_true", help="Explicit override ONLY when the user explicitly confirms in writing to skip the regular airport subscription")
    parser.add_argument("--extra-sub-rule", action="append", default=[], help="Additional high-traffic rule routed to --sub-name (repeatable, e.g. DOMAIN-SUFFIX,example.com)")
    parser.add_argument("--extra-sub-file", type=Path, help="File containing newline-separated rules to route to --sub-name (e.g. from scan_split_routing.py --export-sub-rules)")
    parser.add_argument("--cn-geo-fallback", action="store_true", help="Opt-in safe CN fallback (GEOSITE,cn,DIRECT + GEOIP,CN,DIRECT,no-resolve + geosite:cn DoH) before MATCH,PROXY")
    parser.add_argument("--template", type=Path, default=DEFAULT_TEMPLATE, help="Path to base Clash YAML template")
    parser.add_argument("--output", "-o", type=Path, help="Output path for generated Clash profile YAML")
    parser.add_argument("--no-apple-direct", action="store_true", help="Remove Apple/iCloud DIRECT rules")
    parser.add_argument("--no-docker-direct", action="store_true", help="Remove Docker CN DIRECT rules")
    parser.add_argument("--no-remote-direct", action="store_true", help="Remove UURemote/ToDesk/AweSun DIRECT rules")
    parser.add_argument("--no-tailscale-direct", action="store_true", help="Remove Tailscale direct & DNS fake-ip-filter rules")
    parser.add_argument("--extra-direct", action="append", default=[], help="Additional Clash DIRECT rule (repeatable, e.g. from scan_split_routing.py)")
    parser.add_argument("--extra-direct-file", type=Path, help="File containing newline-separated Clash DIRECT rules to merge")
    parser.add_argument("--allow-non-routeguard", action="store_true", help="Warn instead of failing on RouteGuard constraints")
    parser.add_argument("--skip-mihomo-test", action="store_true", help="Skip automatic verge-mihomo -t kernel syntax validation")
    parser.add_argument("--check-only", action="store_true", help="Validate nodes and print sanitized JSON without writing output")
    args = parser.parse_args()

    sub_urls = [u.strip() for u in (args.sub_url or []) if u and u.strip()]

    if args.single and (args.front or args.landing):
        print("錯誤：--single 與 --front/--landing 不可同時使用", file=sys.stderr)
        return 2
    if not args.single and not (args.front and args.landing):
        print("錯誤：請提供 --front 與 --landing（雙跳模式），或提供 --single（單節點模式）", file=sys.stderr)
        return 2
    if not args.check_only and not args.output:
        print("錯誤：請指定 --output <輸出路徑> 或使用 --check-only", file=sys.stderr)
        return 2
    if not sub_urls and not args.allow_single_group:
        print("錯誤：標準三軌模式必須提供 --sub-url <普通機場訂閱連結>（支援重複傳入多條訂閱自動容災）；僅在使用者明確書面放棄普通機場分流時才可加 --allow-single-group", file=sys.stderr)
        return 2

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
        # Keep landing first so PROXY defaults to the chained landing node,
        # while also listing front so Clash Verge UI displays both nodes for visibility & latency tests.
        group_members = [landing["name"], front["name"]]

    # Parse & validate optional extra DIRECT rules (from scan_split_routing.py or user selection)
    raw_extra_rules = list(args.extra_direct or [])
    if args.extra_direct_file:
        ef = args.extra_direct_file.expanduser()
        if not ef.is_file():
            print(f"錯誤：找不到自訂分流規則檔 {ef}", file=sys.stderr)
            return 2
        for ln in ef.read_text(encoding="utf-8").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("- "):
                s = s[2:].strip()
            raw_extra_rules.append(s)

    validated_extra_proc = []
    validated_extra_other = []
    seen_extra = set()
    for rule in raw_extra_rules:
        r = rule.strip().strip("'\"")
        if not r or r in seen_extra:
            continue
        upper = r.upper()
        if upper.startswith("GEOIP,CN,DIRECT") or upper.startswith("MATCH,DIRECT"):
            errors.append(f"[自訂分流拒絕] 嚴禁加入全域直連規則（違反嚴格白名單防漏設計）：{r}")
            continue
        if not (upper.endswith(",DIRECT") or upper.endswith(",DIRECT,NO-RESOLVE")):
            errors.append(f"[自訂分流拒絕] 僅允許注入 DIRECT 分流規則，收到：{r}")
            continue
        seen_extra.add(r)
        if upper.startswith(("PROCESS-", "AND,((PROCESS-")):
            validated_extra_proc.append(r)
        else:
            validated_extra_other.append(r)

    # Parse & validate optional secondary airport subscription(s) & high-traffic offload rules
    sub_name = args.sub_name.strip() or "日常高流量"
    validated_sub_rules = []
    seen_sub = set()
    chosen_sub_cats = []

    if sub_urls:
        bad_url = False
        for u in sub_urls:
            if not (u.startswith("http://") or u.startswith("https://")):
                errors.append("[普通機場訂閱] --sub-url 必須為 http:// 或 https:// 訂閱連結")
                bad_url = True
        if not bad_url:
            raw_cats = [c.strip().lower() for c in (args.sub_categories or "").split(",") if c.strip()]
            raw_sub_entries = []
            for cat in raw_cats:
                if cat == "none":
                    continue
                if cat not in SUB_CATEGORY_RULES:
                    errors.append(f"[普通機場分流] 未知分類 {cat}（可用: {', '.join(SUB_CATEGORY_RULES.keys())}, none）")
                    continue
                chosen_sub_cats.append(cat)
                raw_sub_entries.extend(SUB_CATEGORY_RULES[cat])

            raw_sub_entries.extend(args.extra_sub_rule or [])
            if args.extra_sub_file:
                sf = args.extra_sub_file.expanduser()
                if not sf.is_file():
                    print(f"錯誤：找不到高流量分流規則檔 {sf}", file=sys.stderr)
                    return 2
                for ln in sf.read_text(encoding="utf-8").splitlines():
                    s = ln.strip()
                    if not s or s.startswith("#"):
                        continue
                    if s.startswith("- "):
                        s = s[2:].strip()
                    raw_sub_entries.append(s)

            for entry in raw_sub_entries:
                e = entry.strip().strip("'\"")
                if not e:
                    continue
                parts = [p.strip() for p in e.split(",")]
                if len(parts) < 2:
                    errors.append(f"[高流量分流拒絕] 無效規則格式：{e}")
                    continue
                rtype = parts[0].upper()
                val = parts[1]
                if rtype in ("GEOIP", "MATCH"):
                    errors.append(f"[高流量分流拒絕] 不可將 {e} 導向普通機場")
                    continue
                # Hard guard: NEVER allow core AI / Google Account / RouteGuard self-check domains into airport sub
                val_low = val.lower()
                if rtype in ("DOMAIN", "DOMAIN-SUFFIX") and any(
                    val_low == p or val_low.endswith("." + p) for p in PROTECTED_HOME_IP_DOMAINS
                ):
                    errors.append(f"[防風控紅線] 核心美區／AI／自檢網域 ({val}) 禁止分流至普通機場，必須留在家寬 PROXY！")
                    continue
                no_res = ",no-resolve" if any(p.lower() == "no-resolve" for p in parts[2:]) else ""
                full_rule = f"{rtype},{val},{sub_name}{no_res}"
                if full_rule not in seen_sub:
                    seen_sub.add(full_rule)
                    validated_sub_rules.append(full_rule)
    elif args.extra_sub_rule or args.extra_sub_file:
        warnings.append("提供了 --extra-sub-rule / --extra-sub-file 但未提供 --sub-url，已略過普通機場分組。")

    report = {
        "mode": "single-node" if args.single else "two-hop",
        "routingTopology": "two-group-with-airport-offload" if sub_urls else "single-group",
        "routeguardCompatible": (not args.single) and (len(errors) == 0) and (len(warnings) == 0),
        "tailscaleDirect": not args.no_tailscale_direct,
        "cnGeoFallback": bool(args.cn_geo_fallback),
        "nodes": [sanitize_node_summary(n) for n in nodes],
        "proxyGroupMembers": group_members,
        "extraDirectRulesAdded": validated_extra_proc + validated_extra_other,
        "airportSub": {
            "enabled": bool(sub_urls),
            "providerCount": len(sub_urls),
            "groupName": sub_name if sub_urls else None,
            "strategy": args.sub_strategy if sub_urls else None,
            "excludeJunkNodes": bool(args.sub_exclude_filter) if sub_urls else False,
            "urls": ["<redacted>"] * len(sub_urls),
            "categories": chosen_sub_cats,
            "rulesCount": len(validated_sub_rules),
        },
        "warnings": warnings,
        "errors": errors,
    }

    if errors:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1

    if args.check_only:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    template_text = args.template.read_text(encoding="utf-8")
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
        proc_block = "  # --- 依本機軟體掃描新增之直連進程 ---\n" + "\n".join(f"  - {r}" for r in proc_to_insert)
    other_block = ""
    if other_to_insert:
        other_block = "\n  # --- 依本機服務掃描新增之直連網域／IP ---\n" + "\n".join(f"  - {r}" for r in other_to_insert)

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
        extra_ns_lines.extend([
            "    'geosite:cn':",
            "      - https://dns.alidns.com/dns-query#DIRECT",
            "      - https://doh.pub/dns-query#DIRECT",
        ])

    extra_ns_block = "\n".join(extra_ns_lines)
    extra_fakeip_block = "\n".join(extra_fakeip_lines)

    final_yaml = template_text.replace("# __PROXIES_BLOCK__", proxies_yaml).replace(
        "      # __PROXY_GROUP_MEMBERS__", members_yaml
    ).replace(
        "# __PROXY_GROUP_MEMBERS__", members_yaml
    )

    if extra_ns_block:
        final_yaml = final_yaml.replace("# __EXTRA_NAMESERVER_POLICY__", extra_ns_block)
    else:
        final_yaml = final_yaml.replace("# __EXTRA_NAMESERVER_POLICY__\n", "").replace("# __EXTRA_NAMESERVER_POLICY__", "")
    if extra_fakeip_block:
        final_yaml = final_yaml.replace("# __EXTRA_FAKE_IP_FILTER__", extra_fakeip_block)
    else:
        final_yaml = final_yaml.replace("# __EXTRA_FAKE_IP_FILTER__\n", "").replace("# __EXTRA_FAKE_IP_FILTER__", "")
    # Clean empty nameserver-policy header if all optional blocks were disabled
    final_yaml = re.sub(r"(?m)^  nameserver-policy:\n(?=  fake-ip-filter:)", "", final_yaml)

    if sub_urls:
        provider_names = []
        prov_lines = ["proxy-providers:"]
        for idx, u in enumerate(sub_urls, 1):
            pname = "airport-sub" if len(sub_urls) == 1 else f"airport-sub-{idx}"
            provider_names.append(pname)
            prov_lines.extend([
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
            ])
            if args.sub_filter:
                esc_flt = args.sub_filter.replace("'", "''")
                prov_lines.append(f"    filter: '{esc_flt}'")
            if args.sub_exclude_filter:
                esc_ex = args.sub_exclude_filter.replace("'", "''")
                prov_lines.append(f"    exclude-filter: '{esc_ex}'")
            prov_lines.extend([
                "    health-check:",
                "      enable: true",
                "      url: https://cp.cloudflare.com/generate_204",
                "      interval: 180",
                "      timeout: 3000",
                "      lazy: true",
                "      expected-status: 204",
            ])
        providers_block = "\n".join(prov_lines) + "\n"

        # Single clean unified group supporting 1 or 2+ airports (no bloated child groups)
        sub_group_lines = [
            f"  - name: {yaml_quote(sub_name)}",
            f"    type: {args.sub_strategy}",
            "    use:",
        ]
        for pname in provider_names:
            sub_group_lines.append(f"      - {pname}")
        sub_group_lines.extend([
            "    url: https://cp.cloudflare.com/generate_204",
            "    interval: 180" if args.sub_strategy == "fallback" else "    interval: 300",
            "    timeout: 3000",
            "    lazy: true",
            "    expected-status: 204",
        ])
        if args.sub_strategy == "fallback":
            sub_group_lines.append("    max-failed-times: 2")
        else:
            sub_group_lines.append("    tolerance: 50")
        sub_groups_block = "\n".join(sub_group_lines)

        sub_rules_block = ""
        if validated_sub_rules:
            sub_rules_block = (
                f"\n  # ================= 5.5 高流量常用服務分流至普通機場（{sub_name}，替美區家寬省流量） =================\n"
                + "\n".join(f"  - {r}" for r in validated_sub_rules)
            )
        final_yaml = (
            final_yaml
            .replace("# __PROXY_PROVIDERS_BLOCK__\n", providers_block)
            .replace("# __SUB_PROXY_GROUPS_BLOCK__", sub_groups_block)
            .replace("# __SUB_PROXY_RULES_BLOCK__", sub_rules_block)
        )
    else:
        final_yaml = (
            final_yaml
            .replace("# __PROXY_PROVIDERS_BLOCK__\n", "")
            .replace("# __PROXY_PROVIDERS_BLOCK__", "")
            .replace("# __SUB_PROXY_GROUPS_BLOCK__\n", "")
            .replace("# __SUB_PROXY_GROUPS_BLOCK__", "")
            .replace("# __SUB_PROXY_RULES_BLOCK__\n", "")
            .replace("# __SUB_PROXY_RULES_BLOCK__", "")
        )

    if args.cn_geo_fallback:
        cn_geo_block = "\n".join([
            "  # ================= 5.8 安全國內兜底（需 geosite.dat / Country.mmdb；no-resolve 防止外網 DNS 洩漏） =================",
            "  - GEOSITE,cn,DIRECT",
            "  - GEOIP,CN,DIRECT,no-resolve",
        ])
        final_yaml = final_yaml.replace("# __CN_GEO_FALLBACK_BLOCK__", cn_geo_block)
    else:
        final_yaml = final_yaml.replace("# __CN_GEO_FALLBACK_BLOCK__\n", "").replace("# __CN_GEO_FALLBACK_BLOCK__", "")

    if proc_block:
        final_yaml = final_yaml.replace("# __EXTRA_DIRECT_PROCESS_RULES__", proc_block)
    else:
        final_yaml = final_yaml.replace("# __EXTRA_DIRECT_PROCESS_RULES__\n", "").replace("# __EXTRA_DIRECT_PROCESS_RULES__", "")
    if other_block:
        final_yaml = final_yaml.replace("# __EXTRA_DIRECT_DOMAIN_RULES__", other_block)
    else:
        final_yaml = final_yaml.replace("# __EXTRA_DIRECT_DOMAIN_RULES__\n", "").replace("# __EXTRA_DIRECT_DOMAIN_RULES__", "")

    out_path = args.output.expanduser().resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(final_yaml, encoding="utf-8")
    os.chmod(out_path, 0o600)

    # Best-effort offline Mihomo kernel syntax validation if Clash Verge is installed
    mihomo_bin = Path("/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo")
    clash_data_dir = Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
    if args.skip_mihomo_test:
        report["mihomoValidation"] = "skipped_by_flag"
    elif not mihomo_bin.is_file():
        report["mihomoValidation"] = "skipped_clash_verge_not_installed"
    else:
        # Prepare a temporary test dir symlinking geo files if readable, so we never write to Clash data dir
        tdir = Path(tempfile.mkdtemp(prefix="mihomo-validate-"))
        try:
            geo_ready = False
            for gfn in ("Country.mmdb", "geoip.dat", "geosite.dat", "ASN.mmdb"):
                src = clash_data_dir / gfn
                try:
                    if src.is_file():
                        os.symlink(src, tdir / gfn)
                        if gfn == "geosite.dat":
                            geo_ready = True
                except OSError:
                    pass
            if args.cn_geo_fallback and not geo_ready:
                report["mihomoValidation"] = "skipped_geosite_unreadable_in_current_env"
            else:
                res = subprocess.run(
                    [str(mihomo_bin), "-t", "-d", str(tdir), "-f", str(out_path)],
                    capture_output=True, text=True, timeout=15,
                )
                combined = (res.stdout or "") + "\n" + (res.stderr or "")
                if res.returncode == 0:
                    report["mihomoValidation"] = "passed"
                elif any(tok in combined.lower() for tok in ("operation not permitted", "no such host", "network is unreachable", "can't download", "download mmdb", "geosite")):
                    report["mihomoValidation"] = "skipped_offline_or_sandbox"
                else:
                    report["mihomoValidation"] = "failed"
                    report["errors"].append(f"[Mihomo 內核校驗失敗] {combined.strip()[-400:]}")
                    print(json.dumps(report, ensure_ascii=False, indent=2))
                    return 1
        except Exception as exc:
            report["mihomoValidation"] = f"skipped_error:{exc}"
        finally:
            shutil.rmtree(tdir, ignore_errors=True)

    report["outputPath"] = str(out_path)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
