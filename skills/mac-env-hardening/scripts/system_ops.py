"""One selected network service, or explicit power/time preferences. No firewalls."""

import ipaddress
import os
import re
from pathlib import Path

import checks
import journal
import platform_state as host
import safety
from safety import Refusal

NETWORKSETUP = "/usr/sbin/networksetup"
PROXIES = {
    "http_proxy": ("webproxy", "webproxy"),
    "https_proxy": ("securewebproxy", "securewebproxy"),
    "socks_proxy": ("socksfirewallproxy", "socksfirewallproxy"),
    "pac": ("autoproxyurl", "autoproxy"),
}
NETWORK = ("http_proxy", "https_proxy", "socks_proxy", "pac", "ipv6", "dns")
POWER = {"sleep_ac": ("AC Power", "-c"), "sleep_battery": ("Battery Power", "-b")}
PREFS = ("timezone", "sleep_ac", "sleep_battery")
OPTIONS = (
    "personal_device",
    "allow_interruption",
    "recovery_ready",
    "remote",
    "out_of_band",
    "no_disconnect",
    "preserve_dns",
)


def parse_dns(text, name):
    if not text:
        return None
    if text == "There aren't any DNS Servers set on " + name + ".":
        return {"mode": "automatic"}
    try:
        values = [str(ipaddress.ip_address(v.strip())) for v in text.splitlines()]
    except ValueError:
        return None
    if not 1 <= len(values) <= 8 or len(values) != len(set(values)):
        return None
    return {"mode": "explicit", "servers": values}


def parse_proxy(text):
    if not text:
        return None
    state = host.field(text, "Enabled")
    if state not in ("Yes", "No") or "Server:" not in text and "URL:" not in text:
        return None
    other = [ln for ln in text.splitlines() if not ln.strip().startswith("Enabled:")]
    return {"enabled": state == "Yes", "reference": journal.fingerprint(other)}


def sleep_minutes(text, mode):
    groups = re.split(r"(?m)^([a-zA-Z ]+):[ \t]*$", text or "")
    blocks = [v for k, v in zip(groups[1::2], groups[2::2]) if k.strip() == mode]
    if len(blocks) != 1:
        return None
    vals = re.findall(r"(?m)^[ \t]*sleep[ \t]+([0-9]+)[ \t]*$", blocks[0])
    return int(vals[0]) if len(vals) == 1 else None


def zone_valid(name):
    return bool(
        isinstance(name, str)
        and re.fullmatch(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*", name)
        and (Path("/usr/share/zoneinfo") / name).is_file()
    )


class MacSystem:
    scope = "system"

    def __init__(self, runner=checks.run, guard=host.guarded_status):
        self.run = runner
        self.guard = guard

    def validate(self, spec):
        if not isinstance(spec, dict) or set(spec) != {"options", "service", "changes"}:
            raise Refusal("INVALID_CHANGESET", 2)
        chosen, options = spec["changes"], spec["options"]
        if (
            not isinstance(chosen, dict)
            or not chosen
            or set(chosen) - set(NETWORK + PREFS)
            or not isinstance(options, dict)
            or set(options) != set(OPTIONS)
            or any(type(x) is not bool for x in options.values())
        ):
            raise Refusal("INVALID_CHANGESET", 2)
        network = set(chosen) & set(NETWORK)
        if network:
            if set(chosen) & set(PREFS):
                raise Refusal("SEPARATE_NETWORK_AND_PREFERENCES", 2)
            if not isinstance(spec["service"], str) or not host.IDENT.fullmatch(spec["service"]):
                raise Refusal("SELECT_ONE_SERVICE", 2)
        elif spec["service"] is not None:
            raise Refusal("UNUSED_SERVICE", 2)
        for key, val in chosen.items():
            if key in PROXIES and val != "off":
                raise Refusal("ONLY_DISABLE_SELECTED_PROXY", 2)
            if key == "ipv6" and val not in {"automatic", "off"}:
                raise Refusal("INVALID_IPV6_MODE", 2)
            if key == "dns" and val != "automatic":
                if (
                    not isinstance(val, list)
                    or not 1 <= len(val) <= 8
                    or len(set(val)) != len(val)
                    or any(
                        not isinstance(v, str) or "%" in v or str(ipaddress.ip_address(v)) != v for v in val
                    )
                ):
                    raise Refusal("INVALID_DNS", 2)
            if key == "timezone" and not zone_valid(val):
                raise Refusal("INVALID_TIMEZONE", 2)
            if key in POWER and (type(val) is not int or not 0 <= val <= 1440):
                raise Refusal("INVALID_SLEEP_MINUTES", 2)

    def keys(self, spec):
        return [k for k in NETWORK + PREFS if k in spec["changes"]]

    def preflight(self, spec):
        opts = spec["options"]
        if not opts["personal_device"] or os.geteuid() == 0:
            raise Refusal("REQUIRE_PERSONAL_UNPRIVILEGED_SESSION")
        if host.enrollment(self.run) is not False:
            raise Refusal("MANAGED_OR_UNKNOWN")
        if self.guard() is not False:
            raise Refusal("PROTECTION_OWNERSHIP_UNCLEAR")
        if spec["service"]:
            if opts["no_disconnect"] or not (opts["allow_interruption"] and opts["recovery_ready"]):
                raise Refusal("INTERRUPTION_OR_RECOVERY_UNAPPROVED")
            if opts["preserve_dns"]:
                raise Refusal("PRESERVE_DNS_REQUIRES_REVIEW")
            if (opts["remote"] or os.getenv("SSH_CONNECTION") or os.getenv("SSH_TTY")) and not opts[
                "out_of_band"
            ]:
                raise Refusal("REMOTE_RECOVERY_REQUIRED")
            host.service(self.run, spec["service"])
        if "timezone" in spec["changes"]:
            value = host.output(
                self.run,
                ["/usr/bin/defaults", "read", "/Library/Preferences/com.apple.timezone.auto", "Active"],
            )
            if value != "0":
                raise Refusal("AUTOMATIC_TIMEZONE_OR_UNKNOWN")

    def context(self, spec):
        if not spec["service"]:
            return host.local_context(self.run)
        return [host.network_context(self.run), host.service(self.run, spec["service"])]

    def read(self, spec, key):
        if key in NETWORK:
            name = host.service(self.run, spec["service"])["name"]
            flag = (
                "-get" + PROXIES[key][0]
                if key in PROXIES
                else "-getinfo"
                if key == "ipv6"
                else "-getdnsservers"
            )
            value = host.output(self.run, [NETWORKSETUP, flag, name])
            if key in PROXIES:
                return parse_proxy(value)
            if key == "dns":
                return parse_dns(value, name)
            return {
                "Automatic": "automatic",
                "Off": "off",
                "Link-local only": "linklocal",
                "Link-local": "linklocal",
            }.get(host.field(value, "IPv6"))
        if key in POWER:
            val = host.output(self.run, ["/usr/bin/pmset", "-g", "custom"])
            return sleep_minutes(val, POWER[key][0])
        if key == "timezone":
            value = checks.local_timezone()
            return value if zone_valid(value) else None
        raise Refusal("UNSUPPORTED_PREFERENCE")

    def desired(self, spec, key, old):
        selection = spec["changes"][key]
        if key in PROXIES:
            return {"enabled": False, "reference": old["reference"]}
        if key == "dns":
            if selection == "automatic":
                return {"mode": "automatic"}
            return {"mode": "explicit", "servers": selection}
        return selection

    def describe(self, spec, item):
        k = item["key"]
        old, new = item["old"], item["new"]
        if k == "dns":
            old, new = old["mode"], new["mode"]
        if k in PROXIES:
            old, new = old["enabled"], new["enabled"]
        return {
            "key": k,
            "before": old,
            "after": new,
            "changed": item["old"] != item["new"],
            "service": spec["service"],
        }

    def write(self, spec, key, before, target, undo):
        # Mutable external state is re-checked after the journal's write-ahead commit.
        self.preflight(spec)
        if not journal.same(self.read(spec, key), before):
            return False
        if key in NETWORK:
            name = host.service(self.run, spec["service"])["name"]
            if key in PROXIES:
                args = [
                    NETWORKSETUP,
                    "-set" + PROXIES[key][1] + "state",
                    name,
                    "on" if target["enabled"] else "off",
                ]
            elif key == "ipv6":
                args = [
                    NETWORKSETUP,
                    {"automatic": "-setv6automatic", "off": "-setv6off", "linklocal": "-setv6LinkLocal"}[
                        target
                    ],
                    name,
                ]
            else:
                args = [
                    NETWORKSETUP,
                    "-setdnsservers",
                    name,
                    *(["Empty"] if target["mode"] == "automatic" else target["servers"]),
                ]
        elif key in POWER:
            args = ["/usr/bin/pmset", POWER[key][1], "sleep", str(target)]
        elif key == "timezone" and zone_valid(target):
            args = ["/usr/sbin/systemsetup", "-settimezone", target]
        else:
            raise Refusal("UNSUPPORTED_CHANGE")
        code, text, error = self.run(["/usr/bin/sudo", "-n", *args], timeout=15)
        return code == 0 and not error.strip() and "error" not in text.lower()


def main(argv):
    p = safety.Parser(
        description="Scoped changes. Default is preview. A stored plan and exact approval are required to apply."
    )
    journal.action_flags(p)
    p.add_argument(
        "--list-services", action="store_true", help="Display local eligible service IDs and names"
    )
    p.add_argument("--service-id")
    for k in OPTIONS:
        p.add_argument("--" + k.replace("_", "-"), action="store_true")
    for k in PROXIES:
        p.add_argument("--" + k.replace("_", "-"), choices=["off"])
    p.add_argument("--ipv6", choices=["automatic", "off"])
    dns = p.add_mutually_exclusive_group()
    dns.add_argument("--dns", action="append")
    dns.add_argument("--clear-dns", action="store_true")
    p.add_argument("--timezone")
    p.add_argument("--sleep-ac", type=int, help="Minutes. 0 explicitly disables idle sleep on AC.")
    p.add_argument("--sleep-battery", type=int)
    args = p.parse_args(argv)
    if args.list_services:
        if len(argv) != 1:
            raise Refusal("INVENTORY_ONLY", 2)
        safety.emit({"status": "INVENTORY_ONLY", "services": host.inventory(checks.run)})
        return 0
    options = {k: getattr(args, k) for k in OPTIONS}
    changes = {k: getattr(args, k) for k in NETWORK + PREFS if getattr(args, k) is not None}
    if args.clear_dns:
        changes["dns"] = "automatic"
    spec = None
    if args.service_id is not None or changes or any(options.values()):
        spec = {"options": options, "service": args.service_id, "changes": changes}
    return journal.dispatch(MacSystem(), args, spec)
