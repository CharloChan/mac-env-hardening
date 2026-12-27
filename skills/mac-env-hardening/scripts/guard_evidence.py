"""RouteGuard 1.0.2 status evidence. Never send a mutating request."""

import ipaddress
import json
import math
import re
import time
from pathlib import Path

import checks
import safety
import trust
from safety import Refusal

# Source revision and compatibility notes are in references/deployment.md.
LIMITS = {
    "firewall": 25,
    "main-core": 25,
    "core": 25,
    "power": 25,
    "configuration": 25,
    "network": 25,
    "tun": 25,
    "chain": 25,
    "app-route": 25,
    "lan-proxy": 25,
    "udp": 25,
    "ipv6-policy": 25,
    "privacy": 25,
    "dns": 120,
    "exit": 120,
    "tcp-leak": 75,
    "dns-leak": 75,
    "ipv6-leak": 75,
    "launch": 30,
    "launch-proof": 60,
    "integrity": 65,
    "dns-tcp-leak": 75,
    "browser": 24,
    "browser-dns": 24,
    "webrtc": 24,
}
STARTUP = {"browser", "browser-dns", "webrtc", "privacy"}
KEYS = ("two_hop", "guard_targets", "guard_state", "guard_selftest", "egress_match")


def node_id(node):
    # RouteGuard computes the ID of a local proxy from this exact representation.
    return safety.digest(json.dumps(["本地配置", node], sort_keys=True, ensure_ascii=False).encode())


def named_targets(items, strict=False):
    if not isinstance(items, list) or not 1 <= len(items) <= 16:
        return None
    result = []
    for item in items:
        if not isinstance(item, dict) or (strict and set(item) != {"kind", "path", "bundleID"}):
            return None
        bid, path, kind = item.get("bundleID"), item.get("path"), item.get("kind")
        if (
            kind not in {"cli", "app"}
            or not isinstance(bid, str)
            or not bid
            or not isinstance(path, str)
            or not path.isprintable()
            or not Path(path).is_absolute()
            or ".." in Path(path).parts
        ):
            return None
        result.append((kind, path, bid))
    if len(set(r[1] for r in result)) != len(result):
        return None
    return sorted(result)


def fresh(value):
    return type(value) in (float, int) and math.isfinite(value) and value > 0


def evaluate_checks(data, now, wake=0):
    raw = data.get("checks")
    since = data.get("guardedSince")
    if (
        not isinstance(raw, list)
        or not raw
        or not fresh(since)
        or since > now
        or since < wake
        or not data.get("configurationRevision")
    ):
        return "UNKNOWN", None
    by_name = {}
    for item in raw:
        if not isinstance(item, dict) or item.get("id") not in LIMITS or item["id"] in by_name:
            return "UNKNOWN", None
        by_name[item["id"]] = item
    if any(item.get("status") == "failed" for item in raw):
        return "FAIL", None
    if set(by_name) != set(LIMITS):
        return "UNKNOWN", None
    for key, item in by_name.items():
        when = item.get("checkedAt")
        if not fresh(when) or not wake <= when <= now or item.get("status") != "passed":
            return "UNKNOWN", None
        if item.get("cadence") == "activation":
            if key not in STARTUP or not since - 300 <= when <= since + 2:
                return "UNKNOWN", None
        elif now - when > LIMITS[key]:
            return "UNKNOWN", None
    return "PASS", by_name["exit"]


def observed_ip(data, row, expected):
    try:
        expected = ipaddress.IPv4Address(expected)
        if ipaddress.IPv4Address(data.get("expectedIP")) != expected:
            return "FAIL"
        if not row:
            return "UNKNOWN"
        entries = row.get("evidence")
        if not isinstance(entries, list) or len(entries) < 2 or not all(isinstance(i, dict) for i in entries):
            return "UNKNOWN"
        if entries[0].get("label") != "预期出口" or entries[0].get("value") != str(expected):
            return "UNKNOWN"
        hits = []
        for sample in entries[1:]:
            if not sample.get("label") or sample["label"] == "预期出口":
                return "UNKNOWN"
            value = str(sample.get("value", "")).split(" · ", 1)[0]
            try:
                hits.append(ipaddress.IPv4Address(value))
            except ValueError:
                continue
        if not hits:
            return "UNKNOWN"
        return "PASS" if all(value == expected for value in hits) else "FAIL"
    except (ValueError, TypeError, AttributeError):
        return "UNKNOWN"


def guard_rows(data, spec, nodes, now=None, wake=0):
    now = time.time() if now is None else now
    if not isinstance(data, dict) or "error" in data:
        return [checks.check(k, checks.UNKNOWN, "GUARD_UNAVAILABLE") for k in KEYS]

    def decide(value):
        return "UNKNOWN" if value is None else "PASS" if value else "FAIL"

    targets = named_targets(data.get("protectedApps"))
    desired = named_targets(spec.get("targets"), strict=True)
    apps = decide(targets == desired if targets and desired else None)
    chain = None
    if isinstance(nodes, list) and len(nodes) == 2 and all(isinstance(x, dict) for x in nodes):
        order = [n.get("name") for n in nodes]
        if all(data.get(k) for k in ("chain", "frontNodeID", "landingNodeID")):
            chain = (
                order == data["chain"]
                and len(set(order)) == 2
                and nodes[1].get("dialer-proxy") == order[0]
                and nodes[1].get("udp") is False
                and [data["frontNodeID"], data["landingNodeID"]] == [node_id(n) for n in nodes]
            )
    elif nodes:
        chain = False
    client = data.get("proxyClient")
    client_id = client.get("id") if isinstance(client, dict) else None
    phase = data.get("phase")
    state = decide(
        phase == "GUARDED" and client_id == "clash-verge" and data.get("networkReleased") is False
        if phase and client_id and client_id != "unknown" and "networkReleased" in data
        else None
    )
    if state == "PASS":
        import runtime_io
        import live_profile

        actual = (client.get("controller"), client.get("originalConfig"))
        selected = (str(runtime_io.CONTROLLER), str(live_profile.runtime_path(spec.get("runtime"))))
        state = decide(actual == selected if all(actual) else None)
    health, exit_row = evaluate_checks(data, now, wake)
    egress = observed_ip(data, exit_row, spec.get("expected_ip"))
    if (apps != "PASS" or chain is not True or state != "PASS" or health != "PASS") and egress == "PASS":
        egress = "UNKNOWN"
    states = [decide(chain), apps, state, health, egress]
    reasons = (
        "NODE_BINDING",
        "TARGET_SET",
        "GUARD_PHASE_AND_CLIENT",
        "GUARD_CHECK_SET",
        "GUARD_EXIT_EVIDENCE",
    )
    return [checks.check(k, v, r + "_" + v) for k, v, r in zip(KEYS, states, reasons)]


def santa(runner, locator=trust.installed):
    app = locator("santa")
    results = {"santa_identity": "UNKNOWN", "santa_extension": "UNKNOWN", "santa_service": "UNKNOWN"}
    if app is None:
        results["santa_identity"] = "FAIL"
    else:
        try:
            trust.verify_app("santa", app, runner, assess=False)
            results["santa_identity"] = "PASS"
            rc, text, _ = runner(["/usr/bin/systemextensionsctl", "list"])
            if rc == 0 and text.strip():
                enabled = [
                    ln
                    for ln in text.splitlines()
                    if "ZMCG7MLDV9" in ln.split()
                    and "com.northpolesec.santa.daemon" in ln.split()
                    and "[activated enabled]" in ln
                ]
                results["santa_extension"] = "PASS" if len(enabled) == 1 else "FAIL"
            ctl = app / "Contents/MacOS/santactl"
            if results["santa_extension"] == "PASS" and ctl.is_file() and not ctl.is_symlink():
                trust.signature(ctl, "com.northpolesec.santa.ctl", "ZMCG7MLDV9", runner)
                rc, text, _ = runner([str(ctl), "status", "--json"])
                if rc == 0 and (safety.strict_json(text).get("daemon") or {}).get("mode") in (
                    "Monitor",
                    "Lockdown",
                    "Standalone",
                ):
                    results["santa_service"] = "PASS"
        except (OSError, ValueError, TypeError, AttributeError):
            pass
    return [checks.check(k, v, k.upper() + "_" + v) for k, v in results.items()]


def service_status(runner):
    checks.guard_endpoint()
    rc, raw, _ = runner(["/bin/launchctl", "print", "system/local.routeguard"])
    if rc != 0 or not re.search(r"(?m)^\s*state = running\s*$", raw):
        raise Refusal("GUARD_SERVICE_UNAVAILABLE")
    data = checks.read_guard()
    if not isinstance(data, dict) or not data.get("phase") or "error" in data:
        raise Refusal("GUARD_SERVICE_UNAVAILABLE")
    return data
