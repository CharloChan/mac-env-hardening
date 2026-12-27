"""Single entry for guarded legacy shell commands."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import checks
import safety


def report(rows, required, scope):
    status = checks.result(rows, required)
    status["scope"] = scope
    safety.emit(status)
    return 0 if status["status"] == checks.PASS else 1


def audit(argv):
    p = safety.Parser(description="Local by default. External requests need --check-ip.")
    p.add_argument("--mode", choices=["local", "basic", "full"], default="local")
    p.add_argument("--expected-tz")
    p.add_argument("--check-ip", action="store_true")
    p.add_argument("--expected-dns", action="append", default=[])
    p.add_argument("--check-claude-clean", action="store_true")
    p.add_argument("--strict", action="store_true", help="Strict by default")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    rc, text, _ = checks.run(["/usr/sbin/scutil", "--dns"])
    rows = [checks.dns_check(text if rc == 0 else "", args.expected_dns)]
    required = ["dns"]
    zone = checks.local_timezone()
    if args.expected_tz:
        rows.append(checks.check("timezone", checks.UNKNOWN if not zone else checks.PASS
                                  if zone == args.expected_tz else checks.FAIL, "LOCAL_TIMEZONE"))
        required.append("timezone")
    if args.check_ip:
        required.extend(["egress", "timezone_match"])
        rows.extend(checks.exit_checks(timezone=zone))
    if args.mode == "full":
        rows.append(checks.guard_check())
        required.append("guard_state")
    if args.mode != "local":
        rows.append(checks.check("deployment", checks.UNKNOWN, "INDEPENDENT_VERIFICATION_REQUIRED"))
        required.append("deployment")
    if args.check_claude_clean:
        required.extend(["process_idle", "data_scope"])
        rows.extend(checks.claude_checks([]))
        rows.append(checks.check("data_scope", checks.UNKNOWN, "DEFINE_RETENTION_SCOPE"))
    return report(rows, required, args.mode)


def claude(argv):
    p = safety.Parser(description="Check process state and optionally a selected Keychain metadata item. No deletion.")
    p.add_argument("--audit", action="store_true")
    p.add_argument("--strict", action="store_true")
    p.add_argument("--keychain-service", choices=checks.KNOWN_SERVICES, action="append", default=[])
    args = p.parse_args(argv)
    rows = checks.claude_checks(args.keychain_service)
    return report(rows, [r["id"] for r in rows], "selected_prerequisites_only")


def main():
    if len(sys.argv) < 2:
        raise safety.Refusal("COMMAND_REQUIRED", 2)
    command, argv = sys.argv[1], sys.argv[2:]
    if command == "audit":
        return audit(argv)
    if command == "claude":
        return claude(argv)
    if command == "system" and "--dry-run" in argv:
        safety.emit({"status": "PREVIEW_ONLY", "writes": 0,
                     "reason": "NO_APPROVED_SERVICE_OR_ROLLBACK_PLAN"})
        return 0
    if command in {"deps", "system"} and argv in (["--help"], ["-h"]):
        print("v2.5.1: automated replacement and system writes are paused. No changes made.")
        return 0
    raise safety.Refusal("UNVERIFIED_MUTATION_DISABLED", 2)


if __name__ == "__main__":
    sys.exit(safety.cli(main))
