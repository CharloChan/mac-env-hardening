"""Local checks or fresh, explicitly scoped deployment evidence. No activation commands."""

import ipaddress
import platform
import re
import time
from pathlib import Path

import checks
import guard_evidence as guard
import journal
import live_profile as live
import platform_state as host
import policy
import runtime_io
import safety
import trust
from safety import Refusal


def specification(mode, file):
    if mode == "local":
        if file:
            raise Refusal("LOCAL_DOES_NOT_READ_PROFILES", 2)
        return {}
    if not file:
        raise Refusal("PRIVATE_AUDIT_SPEC_REQUIRED", 2)
    spec = safety.strict_json(safety.read_text(file))
    keys = {
        "profile",
        "profile_sha256",
        "runtime",
        "expected_dns",
        "subscription",
        "network_plan",
        "expected_ip",
    }
    if mode == "full":
        keys.update(("targets", "guard_cdhash"))
    if not isinstance(spec, dict) or set(spec) - keys:
        raise Refusal("INVALID_AUDIT_SPEC", 2)
    if (
        not isinstance(spec.get("profile"), str)
        or not Path(spec["profile"]).is_absolute()
        or not re.fullmatch(r"[0-9a-f]{64}", spec.get("profile_sha256", ""))
        or spec.get("runtime") not in ("service", "verge")
        or type(spec.get("subscription", False)) is not bool
        or not isinstance(spec.get("expected_dns"), list)
        or not 1 <= len(spec["expected_dns"]) <= 8
    ):
        raise Refusal("INVALID_AUDIT_SPEC", 2)
    dns = spec["expected_dns"]
    if len(dns) != len(set(dns)) or not all(
        isinstance(x, str) and str(ipaddress.ip_address(x)) == x for x in dns
    ):
        raise Refusal("INVALID_RESOLVERS", 2)
    if "network_plan" in spec and not journal.PLAN_ID.fullmatch(spec["network_plan"]):
        raise Refusal("INVALID_NETWORK_PLAN", 2)
    if "expected_ip" in spec:
        if (
            not isinstance(spec["expected_ip"], str)
            or str(ipaddress.IPv4Address(spec["expected_ip"])) != spec["expected_ip"]
        ):
            raise Refusal("EXPECTED_IPV4_REQUIRED", 2)
    if mode == "full" and (
        not guard.named_targets(spec.get("targets"), strict=True)
        or not re.fullmatch(r"[a-fA-F0-9]{40}", spec.get("guard_cdhash", ""))
        or not spec.get("expected_ip")
    ):
        raise Refusal("DEFINE_GUARD_SCOPE_AND_IDENTITY", 2)
    return spec


def compile_request(args, spec):
    extras = []
    if args.check_ip or args.mode == "basic" and spec.get("expected_ip"):
        extras.extend(["egress", "timezone_match"])
    if args.expected_tz:
        extras.append("timezone")
    if args.check_claude_clean:
        extras.extend(["process_idle", "data_scope"])
    if spec.get("network_plan"):
        extras.append("network_plan")
    if spec.get("subscription"):
        extras.append("subscription")
    if args.mode != "local" and (args.expected_dns or args.check_claude_clean):
        raise Refusal("SEPARATE_LOCAL_OPTIONS", 2)
    if len(set(args.expected_dns)) != len(args.expected_dns) or any(
        str(ipaddress.ip_address(v)) != v for v in args.expected_dns
    ):
        raise Refusal("INVALID_RESOLVERS", 2)
    # Removing an offline restriction must invalidate the plan before any probe.
    digest = journal.fingerprint(
        [
            args.mode,
            args.expected_tz,
            args.expected_dns,
            args.check_ip,
            args.offline,
            args.check_claude_clean,
            spec,
        ]
    )
    return policy.plan(args.mode, extras, digest, ident=args.verify)


def row(key, value, reason):
    status = "UNKNOWN" if value is None else "PASS" if value is True else "FAIL"
    return checks.check(key, status, reason + "_" + status)


def attempt(fn, default=None):
    try:
        return fn()
    except (
        OSError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        AttributeError,
        RuntimeError,
        OverflowError,
    ):
        return default


class Backend:
    def __init__(self, runner=checks.run):
        self.run = runner

    def dns(self):
        return host.output(self.run, ["/usr/sbin/scutil", "--dns"]) or ""

    def context(self):
        return host.network_context(self.run)

    def wake(self):
        raw = host.output(self.run, ["/usr/sbin/sysctl", "-n", "kern.waketime"])
        found = re.search(r"\bsec\s*=\s*(\d+)", raw or "")
        return int(found.group(1)) if found else None

    def app(self):
        app = trust.installed("clash")
        if not app:
            return None
        trust.verify_app("clash", app, self.run, arch=platform.machine(), assess=False)
        return app

    def version(self, app):
        return trust.verify_engine(app, self.run)[1]

    def configuration(self, spec):
        config = live.candidate(spec)
        active = runtime_io.yaml_document(
            safety.read_bytes(live.runtime_path(spec["runtime"]), runtime_io.LIMIT, private=False)
        )
        return config, active

    def runtime(self):
        return live.snapshot()

    def platform(self):
        version = host.output(self.run, ["/usr/bin/sw_vers", "-productVersion"])
        cpu = host.output(self.run, ["/usr/sbin/sysctl", "-n", "hw.optional.arm64"])
        if not version or not cpu:
            return None
        return int(version.split(".")[0]) >= 14 and cpu == "1"

    def guard_install(self, spec):
        app = trust.installed("routeguard")
        return trust.guard_installation(app, spec["guard_cdhash"], self.run) if app else False

    def guard_state(self):
        return guard.service_status(self.run)

    def santa(self):
        return guard.santa(self.run)

    def network_plan(self, ident):
        import system_ops

        result = journal.execute(system_ops.MacSystem(), ident, "verify")
        return {"PASS": True, "FAIL": False, "RESTORED": False}.get(result["status"])


def guard_context(data):
    keys = (
        "phase",
        "guardedSince",
        "configurationRevision",
        "expectedIP",
        "frontNodeID",
        "landingNodeID",
        "chain",
        "protectedApps",
        "proxyClient",
        "networkReleased",
    )
    return journal.fingerprint([data.get(k) for k in keys])


def inspect(compiled, args, spec, backend=None, clock=time.time):
    backend = backend or Backend()
    mode = compiled["scope"]
    rows = []
    dns_raw = attempt(backend.dns, "")
    servers = checks.parse_primary_dns(dns_raw)
    start = clock()
    origin = journal.fingerprint([compiled["spec"], servers]) if mode == "local" else attempt(backend.context)
    environment = origin
    guard_snapshot = None

    def add(item, source):
        rows.append(policy.stamp(compiled, origin, item, source, clock()))

    # Leave any non-collected required checks UNKNOWN in the final evidence table.
    if mode == "local":
        add(checks.dns_check(dns_raw, args.expected_dns), "local")
        if args.check_claude_clean:
            add(checks.claude_checks([], backend.run)[0], "local")
            add(checks.check("data_scope", "UNKNOWN", "VERIFY_AN_EXACT_DATA_PLAN"), "scope")
    else:
        app = attempt(backend.app)
        add(row("app_identity", True if app else None, "VERIFIED_CLASH_IDENTITY"), "client")
        version = attempt(lambda: backend.version(app)) if app else None
        profiles = view = baseline = None
        try:
            profiles = backend.configuration(spec)
        except Refusal as exc:
            code = (
                exc.code
                if exc.code
                in {
                    "PY_YAML_REQUIRED",
                    "APPROVED_PROFILE_CHANGED",
                    "UNSUPPORTED_CANDIDATE",
                    "MISSING_PRIORITY_RULES",
                    "SUBSCRIPTION_SCOPE_MISMATCH",
                    "UNSAFE_GROUP_SELECTION",
                    "INVALID_TWO_HOP",
                    "INVALID_CONFIGURATION",
                    "RUNTIME_YAML_UNSUPPORTED",
                }
                else "PROFILE_CHECK_UNAVAILABLE"
            )
            add(
                checks.check(
                    "profile_loaded",
                    "FAIL"
                    if code
                    in {
                        "APPROVED_PROFILE_CHANGED",
                        "INVALID_TWO_HOP",
                        "UNSAFE_GROUP_SELECTION",
                        "MISSING_PRIORITY_RULES",
                        "SUBSCRIPTION_SCOPE_MISMATCH",
                    }
                    else "UNKNOWN",
                    code,
                ),
                "client",
            )
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            add(checks.check("profile_loaded", "UNKNOWN", "PROFILE_FILE_UNAVAILABLE"), "client")
        if app and version:
            view = attempt(backend.runtime)
            if view:
                baseline = attempt(lambda: live.stable_view(view))
        active_version = attempt(lambda: view["version"]["version"])
        matches = None
        if version and isinstance(active_version, str):
            matches = bool(
                re.fullmatch(r"(?:Mihomo Meta )?v?" + re.escape(version) + r"(?:[-+ ]\S.*)?", active_version)
            )
        add(row("engine", matches, "SIGNED_AND_RUNNING_VERSION"), "client")
        expected = spec["expected_dns"]
        add(
            row("network_readback", set(servers) == set(expected) if servers else None, "RESOLVER_READBACK"),
            "system",
        )
        if spec.get("network_plan"):
            add(
                row(
                    "network_plan", attempt(lambda: backend.network_plan(spec["network_plan"])), "SYSTEM_PLAN"
                ),
                "journal",
            )
        if profiles and baseline and matches:
            plan, active = profiles
            info = view["configs"]
            proxies = view["proxies"].get("proxies", {})
            loaded = attempt(
                lambda: live.runtime_matches(
                    plan, active, info, view["rules"]["rules"], proxies, mode == "full"
                )
            )
            add(row("profile_loaded", loaded, "RUNTIME_PROFILE_AND_RULES"), "client")
            tun = attempt(lambda: live.tun_match(plan, active, info, backend.run))
            add(row("tun", tun, "TUN_AND_ROUTE"), "client")
            dns = (
                attempt(lambda: live.dns_match(plan, info, servers, backend.run)) if loaded and tun else None
            )
            add(row("dns_path", dns, "TUN_DNS_PATH"), "client")
            if spec.get("subscription"):
                add(
                    row(
                        "subscription",
                        attempt(lambda: live.subscription_live(plan, proxies)),
                        "ACTIVE_PROVIDER_GROUP",
                    ),
                    "client",
                )
        if mode == "full":
            add(row("platform", attempt(backend.platform), "SUPPORTED_PLATFORM"), "system")
            for item in attempt(backend.santa, []):
                add(item, "system")
            trusted = attempt(lambda: backend.guard_install(spec))
            add(row("guard_install", trusted, "PINNED_GUARD_IDENTITY"), "guard")
            state = attempt(backend.guard_state) if trusted else None
            add(row("guard_service", True if state else None, "GUARD_SERVICE"), "guard")
            if state:
                guard_snapshot = state
                latest = attempt(backend.wake)
                observations = attempt(
                    lambda: guard.guard_rows(
                        state,
                        spec,
                        profiles[0]["proxies"] if profiles else None,
                        now=clock(),
                        wake=latest if latest is not None else float("inf"),
                    ),
                    [],
                )
                for item in observations:
                    if args.offline and item["id"] == "egress_match":
                        item = checks.check("egress_match", "UNKNOWN", "OFFLINE_NO_CURRENT_EGRESS")
                    add(item, "guard")
        if baseline:
            if (
                attempt(lambda: live.stable_view(backend.runtime())) != baseline
                or profiles
                and attempt(lambda: journal.fingerprint(backend.configuration(spec)))
                != journal.fingerprint(profiles)
            ):
                environment = None
    zone = checks.local_timezone() if args.expected_tz or args.check_ip else None
    if args.expected_tz:
        add(row("timezone", zone == args.expected_tz if zone else None, "LOCAL_TIMEZONE"), "local")
    if "egress" in compiled["required"]:
        if args.check_ip and not args.offline:
            for item in checks.exit_checks(backend.run, zone, spec.get("expected_ip")):
                add(item, "opt_in_request")
        else:
            for k in ("egress", "timezone_match"):
                add(checks.check(k, "UNKNOWN", "NO_ACTIVE_REQUEST"), "scope")
    if mode != "local" and (
        origin != attempt(backend.context) or servers != checks.parse_primary_dns(attempt(backend.dns, ""))
    ):
        environment = None
    if mode == "local" and args.check_ip and servers != checks.parse_primary_dns(attempt(backend.dns, "")):
        environment = None
    if guard_snapshot:
        final = attempt(backend.guard_state)
        if not final or attempt(lambda: guard_context(final)) != guard_context(guard_snapshot):
            environment = None
        else:
            # Re-sample after optional slow probes so fresh failures cannot be hidden by a prior PASS.
            latest = attempt(backend.wake)
            updated = attempt(
                lambda: guard.guard_rows(
                    final,
                    spec,
                    profiles[0]["proxies"] if profiles else None,
                    now=clock(),
                    wake=latest if latest is not None else float("inf"),
                ),
                [],
            )
            if not updated:
                environment = None
            else:
                for item in updated:
                    if item["state"] == "PASS":
                        continue
                    for index, previous in enumerate(rows):
                        if previous["id"] == item["id"] and previous["state"] != "FAIL":
                            rows[index] = policy.stamp(compiled, origin, item, "guard", clock())
    if clock() - start > 120:
        environment = None
    return policy.decide(compiled, rows, environment, clock())


def main(argv):
    p = safety.Parser(description="Fresh local or deployment checks. Online lookups require --check-ip.")
    p.add_argument("--mode", choices=["local", "basic", "full"], default="local")
    p.add_argument("--spec", help="Review a private deployment specification")
    actions = p.add_mutually_exclusive_group()
    actions.add_argument(
        "--plan", action="store_true", help="Record scope and digest only. Does not contact clients."
    )
    actions.add_argument(
        "--verify", metavar="AUDIT_PLAN_ID", help="Recheck a frozen plan using the same inputs"
    )
    p.add_argument("--expected-tz")
    p.add_argument("--check-ip", action="store_true")
    p.add_argument(
        "--offline",
        action="store_true",
        help="No active external checks. Requested external evidence remains unknown.",
    )
    p.add_argument("--expected-dns", action="append", default=[])
    p.add_argument(
        "--check-claude-clean",
        action="store_true",
        help="Compatibility only. Verify a specific data plan instead.",
    )
    p.add_argument("--strict", action="store_true", help="Always strict")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    spec = specification(args.mode, args.spec)
    compiled = compile_request(args, spec)
    if args.plan:
        if spec:
            if safety.digest(safety.read_bytes(spec["profile"], runtime_io.LIMIT)) != spec["profile_sha256"]:
                raise Refusal("APPROVED_PROFILE_CHANGED")
        policy.audit_plan(compiled)
        safety.emit(
            {
                "status": "PLANNED",
                "scope": args.mode,
                "plan_id": compiled["id"],
                "required": compiled["required"],
                "networkRequests": 0,
                "systemWrites": 0,
            }
        )
        return 0
    if args.verify is not None:
        policy.audit_plan(compiled, args.verify)
    result = inspect(compiled, args, spec)
    safety.emit(result)
    return result["exit_code"]
