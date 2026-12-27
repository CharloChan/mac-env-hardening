"""Compare the approved file, the selected runtime file and the local controller."""

import ipaddress
import os
import re
from pathlib import Path

import journal
import platform_state as host
import runtime_io
import safety
from safety import Refusal

KIND = {
    "DOMAIN": "Domain",
    "DOMAIN-SUFFIX": "DomainSuffix",
    "IP-CIDR": "IPCIDR",
    "IP-CIDR6": "IPCIDR",
    "PROCESS-PATH-REGEX": "ProcessPathRegex",
    "PROCESS-NAME": "ProcessName",
    "NETWORK": "Network",
    "MATCH": "Match",
    "GEOIP": "GeoIP",
    "GEOSITE": "GeoSite",
}


def runtime_path(source):
    if source == "verge":
        return (
            Path.home()
            / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml"
        )
    if source == "service":
        return Path(
            f"/Library/Application Support/clash-verge-service/users/{os.getuid()}/runtime/config.yaml"
        )
    raise Refusal("UNAPPROVED_RUNTIME_SOURCE", 2)


def candidate(spec):
    raw = safety.read_bytes(spec["profile"], runtime_io.LIMIT)
    if safety.digest(raw) != spec["profile_sha256"]:
        raise Refusal("APPROVED_PROFILE_CHANGED")
    obj = runtime_io.yaml_document(raw)
    nodes, groups, rules = obj.get("proxies"), obj.get("proxy-groups"), obj.get("rules")
    if (
        not isinstance(nodes, list)
        or len(nodes) not in (1, 2)
        or not isinstance(groups, list)
        or not groups
        or not isinstance(rules, list)
        or not rules
        or rules[-1] != "MATCH,PROXY"
        or any(not isinstance(x, str) for x in rules)
        or obj.get("mode") != "rule"
        or obj.get("allow-lan") is not False
        or obj.get("ipv6") is not False
    ):
        raise Refusal("UNSUPPORTED_CANDIDATE")
    import build_clash_profile as builder
    import routing
    import profile_checks

    prefix = routing.protected_rows(builder.PROTECTED_HOME_IP_DOMAINS)
    if rules[: len(prefix)] != prefix or len(rules) != len(set(rules)):
        raise Refusal("MISSING_PRIORITY_RULES")
    for idx, node in enumerate(nodes):
        if not isinstance(node, dict):
            raise Refusal("INVALID_NODE")
        copy = dict(node)
        if idx == 1:
            if copy.pop("dialer-proxy", None) != nodes[0].get("name"):
                raise Refusal("INVALID_TWO_HOP")
        profile_checks.validate(copy)
    profile_checks.names(*(n.get("name") for n in nodes))
    if (
        nodes[-1].get("udp") is not False
        or groups[0].get("name") != "PROXY"
        or groups[0].get("proxies") != [nodes[-1].get("name")]
    ):
        raise Refusal("UNSAFE_GROUP_SELECTION")
    if bool(obj.get("proxy-providers")) != spec.get("subscription", False):
        raise Refusal("SUBSCRIPTION_SCOPE_MISMATCH")
    return obj


def expected_rule(line):
    if line.startswith("AND,"):
        match = re.fullmatch(
            r"AND,\(\((DOMAIN-SUFFIX|PROCESS-NAME),([^,()]+)\),\((IP-CIDR|GEOIP|NETWORK),([^,()]+)(?:,no-resolve)?\)\),(DIRECT|REJECT)",
            line,
        )
        if not match:
            raise Refusal("UNKNOWN_ORDERED_RULE")
        a, x, b, y, proxy = match.groups()
        if b in ("NETWORK", "GEOIP"):
            y = y.lower()
        return ("AND", f"(({KIND[a]},{x}) && ({KIND[b]},{y}))", proxy)
    parts = line.split(",")
    if parts[-1] == "no-resolve":
        parts.pop()
    if parts[0] == "MATCH" and len(parts) == 2:
        return "Match", "", parts[1]
    if len(parts) != 3 or parts[0] not in KIND:
        raise Refusal("UNKNOWN_ORDERED_RULE")
    return KIND[parts[0]], parts[1].lower() if parts[0] in ("GEOIP", "GEOSITE") else parts[1], parts[2]


def rule_type(name):
    # Different supported builds vary only in acronym casing for these names.
    return {"IPCIDR6": "IPCIDR", "GeoIP": "GEOIP", "GeoSite": "GEOSITE", "GeoSITE": "GEOSITE"}.get(name, name)


def rule_match(row, line):
    kind, payload, target = expected_rule(line)
    if (
        not isinstance(row, dict)
        or row.get("disabled", False) is not False
        or rule_type(row.get("type")) != rule_type(kind)
        or row.get("proxy") != target
    ):
        return False
    actual = row.get("payload")
    if kind == "AND" and isinstance(actual, str):
        return actual.replace("(GEOIP,", "(GeoIP,").replace("(IPCIDR6,", "(IPCIDR,") == payload
    return actual == payload


def prefix_matches(rows):
    if not rows or len(rows) % 2:
        return False
    process = False
    for a, b in zip(rows[::2], rows[1::2]):
        kind, value = b.get("type"), b.get("payload")
        if (
            kind not in {"ProcessPathRegex", "DomainSuffix"}
            or not value
            or b.get("proxy") != "GUARD_FIXED_V4"
            or a.get("type") != "AND"
            or a.get("proxy") != "REJECT"
            or a.get("payload") != f"(({kind},{value}) && (Network,udp))"
            or a.get("disabled", False) is not False
            or b.get("disabled", False) is not False
        ):
            return False
        process = process or kind == "ProcessPathRegex"
    return process


def runtime_matches(plan, active, info, rules, proxies, full=False):
    for key in ("proxies", "proxy-groups", "proxy-providers", "rules", "dns"):
        if not journal.same(plan.get(key), active.get(key)):
            return False
    for key in ("allow-lan", "mode", "ipv6", "find-process-mode"):
        if not journal.same(plan.get(key), active.get(key)) or not journal.same(plan.get(key), info.get(key)):
            return False
    selected = plan["proxies"][-1]["name"]
    group = proxies.get("PROXY", {})
    if group.get("now") != selected or group.get("all") != [selected]:
        return False
    for node in plan["proxies"]:
        item = proxies.get(node["name"], {})
        type_value = str(item.get("type", "")).lower()
        if {"shadowsocks": "ss", "socks": "socks5"}.get(type_value, type_value) != node["type"]:
            return False
    for idx, item in enumerate(rules):
        if not isinstance(item, dict) or item.get("index", idx) != idx:
            return False
        if "extra" in item and (
            not isinstance(item["extra"], dict) or item["extra"].get("disabled") is not False
        ):
            return False
    extra = len(rules) - len(plan["rules"])
    if (
        extra < 0
        or not full
        and extra
        or full
        and (not prefix_matches(rules[:extra]) or "GUARD_FIXED_V4" not in proxies)
    ):
        return False
    return all(rule_match(row, expected) for row, expected in zip(rules[extra:], plan["rules"]))


def subscription_live(config, proxies):
    groups = config.get("proxy-groups", [])[1:]
    if len(groups) != 1:
        return False
    group = proxies.get(groups[0]["name"], {})
    members = group.get("all")
    selected = group.get("now")
    return bool(
        isinstance(members, list)
        and members
        and selected in members
        and selected in proxies
        and selected not in {"DIRECT", "REJECT", "PROXY", "COMPATIBLE"}
        and not set(members).intersection({"DIRECT", "REJECT", "COMPATIBLE"})
    )


def route(runner, address):
    ip = ipaddress.ip_address(address)
    raw = host.output(runner, ["/sbin/route", "-n", "get", "-inet" if ip.version == 4 else "-inet6", str(ip)])
    return host.field(raw, "interface")


def tun_match(plan, active, info, runner):
    want = plan["tun"]
    actual = info.get("tun")
    if not isinstance(actual, dict) or not actual.get("device"):
        return None
    device = actual["device"]
    if not re.fullmatch("utun[0-9]+", device):
        return False
    for source in (want, active.get("tun", {}), actual):
        if (
            source.get("enable") is not True
            or source.get("auto-route") is not True
            or source.get("device") != device
        ):
            return False
    if not host.output(runner, ["/sbin/ifconfig", device]):
        return None
    path = route(runner, "192.0.2.1")
    return device == path if path else None


def dns_match(config, info, servers, runner):
    tun = info.get("tun") or {}
    dns = config.get("dns") or {}
    if not servers or not tun.get("device") or not isinstance(tun.get("dns-hijack"), list):
        return None
    if (
        tun.get("enable") is not True
        or dns.get("enable") is not True
        or dns.get("enhanced-mode") != "fake-ip"
        or set(tun["dns-hijack"]) != set(config["tun"].get("dns-hijack", []))
        or set(tun["dns-hijack"]) != {"any:53", "tcp://any:53"}
    ):
        return False
    for ip in servers:
        actual = route(runner, ip)
        if not actual or actual != tun["device"]:
            # The resolver may be intercepted elsewhere. Do not infer a leak or success.
            return None
    return True


def snapshot(reader=runtime_io.request):
    return {k: reader("/" + k) for k in ("version", "configs", "rules", "proxies")}


def stable_view(data):
    # Exclude counters, histories and probe delays.
    proxies = data["proxies"].get("proxies", {})
    return journal.fingerprint(
        [
            data["version"],
            data["configs"],
            [
                [
                    {k: r.get(k) for k in ("index", "type", "proxy", "payload", "disabled")},
                    (r.get("extra") or {}).get("disabled"),
                ]
                for r in data["rules"]["rules"]
            ],
            {k: {f: p.get(f) for f in ("type", "now", "all")} for k, p in proxies.items()},
        ]
    )
