"""Read-only checks. Response codes are stable. Raw system data never enters reports."""

import ipaddress
import stat
import os
import re
import socket
import subprocess
import time
from pathlib import Path

import safety

PASS, FAIL, UNKNOWN, NA = "PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE"
GUARD_SOCKET = Path("/var/run/local.routeguard/control.sock")
KNOWN_SERVICES = ("Claude Safe Storage", "Claude Code-credentials", "Claude Code-write-check")
PROCESS = re.compile(
    r"(^|/)(Claude|Claude Helper|ClaudeSwitch|Claude Switch|claude|claude-switch)(-zh)?(\s|$)"
    r"|/\.local/share/claude/versions/|/Application Support/Claude/claude-code"
)


def run(argv, timeout=8, stdin=None):
    """All tool paths are absolute. Never run a shell or inherit proxy/loader variables."""
    if not os.path.isabs(argv[0]):
        raise safety.Refusal("ABSOLUTE_TOOL_REQUIRED")
    try:
        r = subprocess.run(
            argv,
            input=stdin,
            capture_output=True,
            text=True,
            errors="replace",
            env={
                "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                "HOME": str(Path.home()),
                "LC_ALL": "C",
                "LANG": "C",
            },
            timeout=timeout,
        )
        return r.returncode, r.stdout, r.stderr
    except (OSError, subprocess.TimeoutExpired):
        return None, "", ""


def check(key, state, reason):
    if state not in (PASS, FAIL, UNKNOWN, NA) or not re.fullmatch(r"[A-Z0-9_]+", reason):
        raise safety.Refusal("INVALID_EVIDENCE", 2)
    return {"id": key, "state": state, "reason": reason}


def result(rows, required):
    required = tuple(required)
    names = [row["id"] for row in rows]
    if not required or len(required) != len(set(required)) or len(names) != len(set(names)):
        raise safety.Refusal("INVALID_EVIDENCE_SET", 2)
    values = {row["id"]: row["state"] for row in rows}
    if set(values) - set(required):
        raise safety.Refusal("UNEXPECTED_EVIDENCE", 2)
    failed = [k for k in required if values.get(k) == FAIL]
    unknown = [k for k in required if values.get(k) not in (PASS, FAIL)]
    return {
        "status": FAIL if failed else UNKNOWN if unknown else PASS,
        "checks": rows,
        "failed": failed,
        "unknown": unknown,
    }


def process_list(runner=run):
    """A truncated/permission-limited process list cannot authorize a move."""
    rc, text, err = runner(["/bin/ps", "-axww", "-o", "pid=,comm="])
    if rc != 0 or err.strip() or not text.strip() or "\ufffd" in text:
        return None
    processes = {}
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9]{1,10}", parts[0]):
            return None
        pid = int(parts[0])
        if pid in processes:
            return None
        processes[pid] = parts[1]
    if processes.get(1) not in ("launchd", "/sbin/launchd"):
        return None
    return processes


def process_state(runner=run):
    processes = process_list(runner)
    if processes is None:
        return UNKNOWN, None
    hits = sum(1 for pid, name in processes.items() if pid != os.getpid() and PROCESS.search(name))
    return (FAIL if hits else PASS), hits


def service_state(service, runner=run):
    if service not in KNOWN_SERVICES:
        raise safety.Refusal("UNAPPROVED_SERVICE", 2)
    # Never pass -w or -g. Only query whether a named service exists.
    rc, _, stderr = runner(["/usr/bin/security", "find-generic-password", "-s", service])
    if rc == 0:
        return FAIL
    if rc == 44 and "could not be found" in stderr.lower():
        return PASS
    return UNKNOWN


def claude_checks(services, runner=run):
    state, hits = process_state(runner)
    rows = [check("process_idle", state, {PASS: "IDLE", FAIL: "ACTIVE", UNKNOWN: "PS_UNAVAILABLE"}[state])]
    for service in dict.fromkeys(services):
        status = service_state(service, runner)
        rows.append(
            check(
                "service_" + str(KNOWN_SERVICES.index(service)),
                status,
                {PASS: "NOT_FOUND", FAIL: "PRESENT", UNKNOWN: "LOOKUP_UNAVAILABLE"}[status],
            )
        )
    return rows


def parse_primary_dns(text):
    """Require a real primary unscoped resolver, never confuse #10 with #1."""
    main = text.split("DNS configuration (for scoped queries)", 1)[0]
    blocks = re.split(r"(?m)^resolver #", main)[1:]
    servers = []
    for block in blocks:
        lines = block.splitlines()
        if not lines or lines[0].strip() != "1" or re.search(r"(?m)^\s*domain\s*:", block):
            continue
        for value in re.findall(r"(?m)^\s*nameserver\[\d+\]\s*:\s*(\S+)", block):
            try:
                servers.append(str(ipaddress.ip_address(value.split("%", 1)[0])))
            except ValueError:
                return []
    return servers


def dns_check(text, expected=None):
    servers = parse_primary_dns(text)
    if not servers:
        return check("dns", UNKNOWN, "PRIMARY_RESOLVER_UNAVAILABLE")
    if not expected:
        return check("dns", PASS, "RESOLVER_PRESENT_ONLY")
    match = set(servers) == {str(ipaddress.ip_address(x)) for x in expected}
    return check("dns", PASS if match else FAIL, "RESOLVER_MATCH" if match else "RESOLVER_MISMATCH")


def validate_guard_socket(parent, endpoint):
    # Root guards the directory. RouteGuard chowns the control socket to its selected user.
    if (
        parent.st_uid != 0
        or not stat.S_ISDIR(parent.st_mode)
        or parent.st_mode & 0o022
        or not stat.S_ISSOCK(endpoint.st_mode)
        or endpoint.st_uid != os.getuid()
        or stat.S_IMODE(endpoint.st_mode) != 0o600
    ):
        raise safety.Refusal("UNTRUSTED_GUARD_ENDPOINT")


def guard_endpoint(path=GUARD_SOCKET):
    with safety.parent_fd(path) as (fd, name):
        validate_guard_socket(os.fstat(fd), os.stat(name, dir_fd=fd, follow_symlinks=False))


def read_guard(path=GUARD_SOCKET):
    guard_endpoint(path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(2.5)
        sock.connect(str(path))
        sock.sendall(b'{"action":"status"}\n')
        end = time.monotonic() + 3
        data = bytearray()
        while b"\n" not in data and len(data) < 2**20 and time.monotonic() < end:
            part = sock.recv(65536)
            if not part:
                break
            data.extend(part)
        if not data or b"\n" not in data or len(data) >= 2**20:
            raise ValueError("GUARD_RESPONSE")
        state = safety.strict_json(bytes(data).split(b"\n")[0])
        if not isinstance(state, dict):
            raise ValueError("GUARD_RESPONSE")
        return state


def guard_check(reader=read_guard):
    try:
        data = reader()
        if not data or not isinstance(data, dict):
            return check("guard_state", UNKNOWN, "GUARD_UNAVAILABLE")
        if data.get("phase") != "GUARDED":
            return check("guard_state", FAIL if data.get("phase") else UNKNOWN, "NOT_GUARDED")
        client = (data.get("proxyClient") or {}).get("id")
        if not client or client == "unknown":
            return check("guard_state", UNKNOWN, "CLIENT_UNKNOWN")
        if client != "clash-verge":
            return check("guard_state", FAIL, "UNEXPECTED_CLIENT")
        apps, tests = data.get("protectedApps"), data.get("checks")
        if not isinstance(apps, list) or not apps or not isinstance(tests, list) or not tests:
            return check("guard_state", UNKNOWN, "INCOMPLETE_GUARD_STATUS")
        states = [test.get("status") for test in tests]
        if "failed" in states:
            return check("guard_state", FAIL, "SELFTEST_FAILED")
        if set(states) != {"passed"}:
            return check("guard_state", UNKNOWN, "INCOMPLETE_SELFTEST")
        return check("guard_state", PASS, "GUARDED_STATUS_ONLY")
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return check("guard_state", UNKNOWN, "GUARD_UNAVAILABLE")


def local_timezone():
    try:
        return os.readlink("/etc/localtime").split("/zoneinfo/", 1)[1]
    except (OSError, IndexError):
        return None


def exit_checks(runner=run, timezone=None, expected_ip=None):
    """Opt-in egress query. A backup that returns only an IP cannot attest to a timezone."""

    def request(url):
        return runner(
            [
                "/usr/bin/curl",
                "-q",
                "-fsS",
                "--max-filesize",
                "65536",
                "--max-time",
                "7",
                "--proto",
                "=https",
                url,
            ],
            timeout=9,
        )

    rc, raw, _ = request("https://ipinfo.io/json")
    data = {}
    if rc == 0:
        try:
            data = safety.strict_json(raw)
            if not isinstance(data, dict):
                data = {}
        except ValueError:
            pass
    else:
        rc, raw, _ = request("https://api.ipify.org")
        if rc == 0:
            data = {"ip": raw.strip()}
    try:
        ip = ipaddress.ip_address(str(data.get("ip")))
    except ValueError:
        ip = None
    match = ip and (not expected_ip or ip == ipaddress.ip_address(expected_ip))
    rows = [
        check(
            "egress",
            UNKNOWN if not ip else PASS if match else FAIL,
            "NO_VALID_IP"
            if not ip
            else "IP_MISMATCH"
            if not match
            else "IP_MATCH"
            if expected_ip
            else "IP_OBSERVED_ONLY",
        )
    ]
    zone = data.get("timezone")
    if not ip or not timezone or not isinstance(zone, str) or not re.fullmatch(r"[a-zA-Z0-9+_/-]+", zone):
        rows.append(check("timezone_match", UNKNOWN, "ZONE_UNAVAILABLE"))
    else:
        rows.append(
            check(
                "timezone_match",
                PASS if zone == timezone else FAIL,
                "ZONE_MATCH" if zone == timezone else "ZONE_MISMATCH",
            )
        )
    return rows


def order_changes(steps, writer, readback):
    """Stop on the first failed write or missing read-back. No action is retried here."""
    rows = []
    for key, expected in steps:
        if not writer(key, expected):
            rows.append(check(key, FAIL, "WRITE_FAILED"))
            break
        actual = readback(key)
        if actual is None:
            rows.append(check(key, UNKNOWN, "NO_READBACK"))
            break
        if actual != expected:
            rows.append(check(key, FAIL, "READBACK_MISMATCH"))
            break
        rows.append(check(key, PASS, "VERIFIED"))
    return result(rows, [key for key, _ in steps])
