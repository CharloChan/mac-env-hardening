"""Read-only, bounded macOS preflight. No network requests or privilege prompts."""

import os
import re
from pathlib import Path

import checks
import journal
from safety import Refusal

IDENT = re.compile(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")
GUARD_PLIST = Path("/Library/LaunchDaemons/local.routeguard.plist")
SCUTIL = "/usr/sbin/scutil"


def output(runner, args, **kwargs):
    code, text, _ = runner(args, **kwargs)
    return text.strip() if code == 0 and text.strip() else None


def sc(runner, command):
    value = output(runner, [SCUTIL], stdin=command + "\nquit\n")
    if not value or "No such key" in value or "error" in value.lower():
        return None
    return value


def field(raw, key):
    values = re.findall(r"(?m)^[ \t]*" + re.escape(key) + r"[ \t]*:[ \t]*([^\r\n]+)", raw or "")
    return values[0].strip() if len(values) == 1 else None


def enrollment(runner):
    text = output(runner, ["/usr/bin/profiles", "status", "-type", "enrollment"])
    if not text:
        return None
    dep, mdm = field(text, "Enrolled via DEP"), field(text, "MDM enrollment")
    if any(isinstance(x, str) and x.startswith("Yes") for x in (dep, mdm)):
        return True
    if dep == mdm == "No":
        return False
    return None


def guarded_status(reader=checks.read_guard):
    if reader is checks.read_guard:
        try:
            checks.guard_endpoint()
        except FileNotFoundError:
            for p in (
                GUARD_PLIST,
                Path.home() / "Applications/线路保护.app",
                Path("/Applications/线路保护.app"),
                Path("/Applications/RouteGuard.app"),
                checks.GUARD_SOCKET.parent,
            ):
                try:
                    p.lstat()
                    return None
                except FileNotFoundError:
                    continue
                except OSError:
                    return None
            return False
        except (OSError, Refusal):
            return None
    try:
        state = reader()
        if not isinstance(state, dict) or "error" in state:
            return None
        if state.get("phase") == "PAUSED":
            if (
                state.get("networkReleased") is True
                and "networkMaintenance" in state
                and state["networkMaintenance"] in (False, None)
            ):
                return False
            return None
        return True if state.get("phase") else None
    except (OSError, ValueError, TypeError):
        return None


def local_context(runner):
    values = [
        output(runner, ["/usr/sbin/sysctl", "-n", k])
        for k in ("kern.boottime", "kern.waketime", "kern.osversion")
    ]
    if any(x is None for x in values):
        raise Refusal("BOOT_OR_WAKE_UNAVAILABLE")
    return journal.fingerprint([os.getuid(), *values])


def network_context(runner):
    active = sc(runner, "show State:/Network/Global/IPv4")
    primary = field(active, "PrimaryService")
    if not primary or not IDENT.fullmatch(primary):
        raise Refusal("NETWORK_ID_UNKNOWN")
    physical = sc(runner, "show State:/Network/Service/" + primary + "/IPv4")
    if not physical or not field(physical, "InterfaceName"):
        raise Refusal("ACTIVE_INTERFACE_UNKNOWN")
    return journal.fingerprint([local_context(runner), active, physical])


def service(runner, ident):
    if not isinstance(ident, str) or not IDENT.fullmatch(ident):
        raise Refusal("INVALID_SERVICE_ID", 2)
    base = "show Setup:/Network/Service/" + ident
    name = field(sc(runner, base), "UserDefinedName")
    interface = field(sc(runner, base + "/Interface"), "DeviceName")
    if (
        not name
        or name.startswith(("-", "*"))
        or not name.isprintable()
        or len(name) > 128
        or not re.fullmatch(r"en[0-9]+", interface or "")
    ):
        raise Refusal("UNSUPPORTED_OR_UNKNOWN_SERVICE")
    raw = output(runner, ["/usr/sbin/networksetup", "-listallnetworkservices"])
    if not raw or raw.splitlines().count(name) != 1 or any(ln == ("*" + name) for ln in raw.splitlines()):
        raise Refusal("SERVICE_DISABLED_OR_AMBIGUOUS")
    return {"id": ident, "name": name, "interface": interface}


def inventory(runner):
    raw = sc(runner, "list Setup:/Network/Service/.*")
    if not raw:
        raise Refusal("SERVICE_LIST_UNAVAILABLE")
    identifiers = sorted(set(re.findall(r"(?m)Setup:/Network/Service/([A-Fa-f0-9-]{36})\s*$", raw)))
    rows = []
    for ident in identifiers:
        try:
            rows.append(service(runner, ident))
        except Refusal:
            pass
    if not rows:
        raise Refusal("NO_SUPPORTED_SERVICES")
    return rows
