"""Static input checks. They do not attest to client or route availability."""

import ipaddress
import re
import urllib.parse
from uuid import UUID

from safety import Refusal, strict_json


def plain(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 16384:
        raise Refusal("INVALID_STRING")
    if any(ord(c) < 32 or ord(c) == 127 or c in "\u0085\u2028\u2029" for c in value):
        raise Refusal("CONTROL_CHARACTER")
    if "# __" in value or "# [OPTIONAL:" in value:
        raise Refusal("RESERVED_MARKER")
    value.encode("utf-8")
    return value


def hostname(value):
    clean = plain(value).strip().lower()
    if clean.endswith("."):
        clean = clean[:-1]
    if not clean or clean.endswith(".") or len(clean) > 253:
        raise Refusal("INVALID_HOST")
    # Require canonical ASCII IDNA on input. No implicit rewriting of Unicode names.
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in clean.split(".")):
        raise Refusal("INVALID_HOST")
    return clean


def names(*values):
    seen = {
        "DIRECT",
        "PROXY",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "GLOBAL",
        "COMPATIBLE",
        "GUARD_FIXED_V4",
        "GUARD_EXIT",
        "DNS-LOCAL",
        "DNS-REMOTE",
        "TUN-IN",
    }
    for value in values:
        if not re.fullmatch(r"[\w .-]{1,64}", plain(value)) or value != value.strip():
            raise Refusal("INVALID_LABEL")
        if value.upper() in seen:
            raise Refusal("RESERVED_OR_DUPLICATE_LABEL")
        seen.add(value.upper())


def check_subscriptions(urls):
    if len(urls) > 16 or len(set(urls)) != len(urls):
        raise Refusal("DUPLICATE_OR_EXCESS_SUBSCRIPTIONS")
    for url in urls:
        u = urllib.parse.urlsplit(plain(url))
        if (
            u.scheme != "https"
            or not u.hostname
            or u.username is not None
            or u.password is not None
            or u.fragment
            or any(x.isspace() for x in url)
            or "\\" in url
            or u.port == 0
        ):
            raise Refusal("HTTPS_SUBSCRIPTION_REQUIRED")
        hostname(u.hostname)


REQUIRED = {
    "ss": ("password", "cipher"),
    "trojan": ("password",),
    "hysteria2": ("password",),
    "vmess": ("uuid",),
    "vless": ("uuid",),
    "socks5": (),
    "http": (),
}
COMMON = {"name", "type", "server", "port", "udp", "network"}
TLS_FIELDS = {"tls", "sni", "servername", "skip-cert-verify", "alpn", "client-fingerprint"}
EXTRA = {
    "ss": {"cipher", "password"},
    "socks5": TLS_FIELDS | {"username", "password"},
    "http": TLS_FIELDS | {"username", "password"},
    "trojan": TLS_FIELDS | {"password"},
    "vmess": TLS_FIELDS | {"cipher", "uuid", "alterId"},
    "vless": TLS_FIELDS | {"uuid", "flow", "reality-opts"},
    "hysteria2": TLS_FIELDS | {"password", "obfs", "obfs-password", "up", "down", "fingerprint"},
}


def validate(node):
    if not isinstance(node, dict) or node.get("type") not in REQUIRED:
        raise Refusal("UNSUPPORTED_PROTOCOL")
    kind = node["type"]
    if set(node) - COMMON - EXTRA[kind]:
        raise Refusal("UNSUPPORTED_NODE_FIELD")
    for key in REQUIRED[kind]:
        if not isinstance(node.get(key), str) or not node[key].strip():
            raise Refusal("REQUIRED_FIELD_MISSING")
    if "uuid" in node:
        uid = UUID(node["uuid"])
        if not uid.int or str(uid) != node["uuid"].lower():
            raise Refusal("INVALID_UUID")
    if kind == "ss" and node.get("cipher") not in {
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    }:
        raise Refusal("UNREVIEWED_SS_CIPHER")
    if kind == "vmess" and node.get("cipher", "auto") not in {"auto", "aes-128-gcm", "chacha20-poly1305"}:
        raise Refusal("UNREVIEWED_VMESS_CIPHER")
    if node.get("flow") and node["flow"] != "xtls-rprx-vision":
        raise Refusal("UNREVIEWED_FLOW")
    if kind == "hysteria2" and node.get("obfs") not in (None, "salamander"):
        raise Refusal("UNREVIEWED_OBFS")
    for key in ("sni", "servername"):
        if key in node:
            hostname(node[key])
            if node[key] != node[key].strip():
                raise Refusal("INVALID_SERVER_NAME")
    if node.get("skip-cert-verify") is not None and node["skip-cert-verify"] is not False:
        raise Refusal("CERTIFICATE_VERIFICATION_REQUIRED")
    if node.get("network", "tcp") != "tcp":
        raise Refusal("UNSUPPORTED_TRANSPORT")
    if type(node.get("port")) is not int or not 1 <= node["port"] <= 65535:
        raise Refusal("INVALID_PORT")
    server = plain(node.get("server"))
    if server != server.strip() or "%" in server:
        raise Refusal("INVALID_SERVER")
    try:
        ipaddress.ip_address(server)
    except ValueError:
        hostname(server)
    for key, value in node.items():
        if key == "port":
            continue
        if key in {"tls", "udp", "skip-cert-verify"}:
            if type(value) is not bool:
                raise Refusal("BOOLEAN_REQUIRED")
        elif key == "alterId":
            if type(value) is not int or value < 0:
                raise Refusal("INVALID_ALTER_ID")
        elif key == "alpn":
            if not isinstance(value, list) or not value:
                raise Refusal("INVALID_ALPN")
            for v in value:
                plain(v)
        elif key == "reality-opts":
            if (
                not node.get("tls")
                or not isinstance(value, dict)
                or set(value) - {"public-key", "short-id", "support-x25519mlkem768"}
            ):
                raise Refusal("INVALID_TLS_OPTIONS")
            if not re.fullmatch("[0-9A-Za-z_-]{43}", plain(value.get("public-key"))):
                raise Refusal("INVALID_TLS_PUBLIC_KEY")
            if value.get("short-id") != "" and "short-id" in value:
                if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}){1,8}", plain(value["short-id"])):
                    raise Refusal("INVALID_TLS_SHORT_ID")
            if type(value.get("support-x25519mlkem768", False)) is not bool:
                raise Refusal("INVALID_TLS_OPTIONS")
        elif key in {"up", "down"}:
            if not (
                type(value) is int
                and value > 0
                or isinstance(value, str)
                and re.fullmatch(r"[1-9][0-9]{0,7}(?: ?(?:K|M|G)?bps)?", value, re.I)
            ):
                raise Refusal("INVALID_BANDWIDTH")
        else:
            plain(value)
    if (
        kind in {"socks5", "http", "vmess", "vless"}
        and not node.get("tls")
        and (set(node) & {"alpn", "servername", "sni", "client-fingerprint", "flow", "reality-opts"})
    ):
        raise Refusal("TLS_REQUIRED")
    if kind == "hysteria2" and ("obfs-password" in node) != ("obfs" in node):
        raise Refusal("INCOMPLETE_OBFS")
    if kind in {"trojan", "hysteria2"} and node.get("tls") is False:
        raise Refusal("TLS_REQUIRED")
    if node.get("servername") and node.get("sni") and node["servername"] != node["sni"]:
        raise Refusal("AMBIGUOUS_SERVER_NAME")
    if kind in {"http", "socks5"} and ("username" in node) != ("password" in node):
        raise Refusal("INCOMPLETE_CREDENTIAL_PAIR")
    return node


def parse_mapping(source):
    """Strict, small node-only subset when a full YAML parser isn't installed."""
    raw = source.strip()
    if raw.startswith("- "):
        raw = raw[2:].lstrip()
        # A single YAML list item indents all its remaining fields by two spaces.
        raw = "\n".join(
            [raw.splitlines()[0]] + [ln[2:] if ln.startswith("  ") else ln for ln in raw.splitlines()[1:]]
        )
    if raw.startswith("{"):
        return strict_json(raw)
    data = {}
    parent = None
    for line in raw.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        m = re.fullmatch(r"(  )?([A-Za-z][A-Za-z0-9-]*):(?: +(.*))?", line.rstrip())
        if not m:
            raise Refusal("UNSUPPORTED_YAML_USE_JSON")
        indent, key, value = m.groups()
        if not indent:
            parent = None
            target = data
        elif parent is not None:
            target = parent
        else:
            raise Refusal("UNEXPECTED_NESTING")
        if key in target:
            raise Refusal("DUPLICATE_KEY")
        if value is None:
            if indent or key != "reality-opts":
                raise Refusal("MISSING_SCALAR")
            parent = target[key] = {}
        elif value.startswith(('"', "[")):
            target[key] = strict_json(value)
        elif value.startswith("'"):
            if not re.fullmatch(r"'(?:[^']|'')*'", value):
                raise Refusal("INVALID_QUOTED_STRING")
            target[key] = value[1:-1].replace("''", "'")
        elif value[0] in "!&*|>{%@#" or " #" in value or ": " in value:
            raise Refusal("UNSUPPORTED_YAML_USE_JSON")
        elif key in ("port", "alterId") and re.fullmatch(r"[0-9]{1,9}", value):
            target[key] = int(value)
        elif key in {"tls", "udp", "skip-cert-verify", "support-x25519mlkem768"} and value in (
            "true",
            "false",
        ):
            target[key] = value == "true"
        else:
            target[key] = value
    return data


def normalized_rule(rule, target, protected):
    parts = [p.strip() for p in plain(rule).strip().split(",")]
    kind = parts[0].upper()
    if kind not in ("DOMAIN", "DOMAIN-SUFFIX") or len(parts) not in (2, 3):
        raise Refusal("MANUAL_RULE_REVIEW_REQUIRED")
    if target == "DIRECT" and len(parts) != 3:
        raise Refusal("DIRECT_TARGET_REQUIRED")
    if len(parts) == 3 and parts[2] != target:
        raise Refusal("UNEXPECTED_RULE_TARGET")
    value = hostname(parts[1])
    if kind == "DOMAIN-SUFFIX" and (
        value
        in {
            "co.uk",
            "co.jp",
            "com.au",
            "com.cn",
            "net.cn",
            "org.cn",
            "edu.cn",
            "gov.cn",
            "co.nz",
            "com.hk",
            "com.tw",
            "github.io",
            "pages.dev",
            "appspot.com",
            "cloudfront.net",
        }
        or re.fullmatch(r"(?:ac|edu|com|co|gov|go|net|org|mil)\.[a-z]{2}", value)
    ):
        raise Refusal("OVERBROAD_SUFFIX")
    if "." not in value:
        raise Refusal("OVERBROAD_DOMAIN")
    if any(
        value == p or value.endswith("." + p) or (kind == "DOMAIN-SUFFIX" and p.endswith("." + value))
        for p in protected
    ):
        raise Refusal("PROTECTED_DOMAIN_CONFLICT")
    return f"{kind},{value},{target}"


def summary(node):
    kind = node.get("type")
    return {"type": kind if kind in REQUIRED else "unknown", "tlsRequested": node.get("tls") is True}
