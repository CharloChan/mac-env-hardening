"""Reversible operations on exact non-credential targets. No recursive removal."""

import json
import os
import re
import secrets
import time
from pathlib import Path

import checks
import controlled_fs as fs
import journal
import platform_state as host
import safety
from safety import Refusal

TARGETS = {
    "stale_lock": ".claude/.oauth_refresh.lock",
    "desktop_cache": "Library/Caches/com.anthropic.claudefordesktop",
    "permission_rule": ".claude/settings.json",
    "user_app": "Applications/Claude.app",
}
RULES = ("Bash(security *)", "Bash(/usr/bin/security *)")


def add_rules(raw):
    content = safety.strict_json(raw)
    if not isinstance(content, dict):
        raise Refusal("SETTINGS_NOT_AN_OBJECT")
    permissions = content.setdefault("permissions", {})
    if not isinstance(permissions, dict):
        raise Refusal("UNSAFE_PERMISSION_SHAPE")
    deny = permissions.setdefault("deny", [])
    if not isinstance(deny, list) or not all(isinstance(x, str) for x in deny):
        raise Refusal("UNSAFE_PERMISSION_SHAPE")
    missing = [r for r in RULES if r not in deny]
    if not missing:
        return raw
    deny.extend(missing)
    return (json.dumps(content, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except (PermissionError, OSError, OverflowError):
        return None


def stale(path, current, probe):
    raw = safety.read_text(path, 1024).strip()
    if raw.startswith("{"):
        content = safety.strict_json(raw)
        if not isinstance(content, dict) or set(content) != {"pid"} or type(content["pid"]) is not int:
            raise Refusal("LOCK_FORMAT_UNKNOWN")
        raw = str(content["pid"])
    if not re.fullmatch("[1-9][0-9]{0,8}", raw):
        raise Refusal("LOCK_FORMAT_UNKNOWN")
    if time.time() - current["mtime"] / 1e9 < 900 or probe(int(raw)) is not False:
        raise Refusal("LOCK_NOT_PROVEN_STALE")


class LocalData:
    scope = "claude"

    def __init__(self, home=None, runner=checks.run, guard=host.guarded_status, pid_probe=pid_alive):
        self.home = Path(home or Path.home())
        self.run = runner
        self.guard = guard
        self.pid_probe = pid_probe

    def validate(self, spec):
        if (
            not isinstance(spec, dict)
            or set(spec) != {"target", "slot"}
            or spec["target"] not in TARGETS
            or not re.fullmatch(r"[0-9a-f]{32}", spec["slot"])
        ):
            raise Refusal("INVALID_DATA_TARGET", 2)

    def keys(self, spec):
        return [spec["target"]]

    def paths(self, spec):
        src = self.home / TARGETS[spec["target"]]
        parent = src.parent / ".mac-env-hardening-recovery" / spec["slot"]
        dst = parent / src.name
        return src, dst

    def context(self, spec):
        src, _ = self.paths(spec)
        with safety.parent_fd(src) as (fd, _):
            st = os.fstat(fd)
            bound = [host.local_context(self.run), st.st_dev, st.st_ino, st.st_uid]
            if spec["target"] == "permission_rule":
                # On a swap the original inode moves into the private recovery slot.
                _, dst = self.paths(spec)
                original = fs.identity(dst) or fs.identity(src)
                if not original:
                    raise Refusal("SETTINGS_CHANGED_REVIEW")
                bound.append(original["object"])
            return bound

    def preflight(self, spec):
        state, _ = checks.process_state(self.run)
        if state != checks.PASS:
            raise Refusal("PROCESS_ACTIVE_OR_UNKNOWN")
        if self.guard() is not False:
            raise Refusal("PROTECTION_OWNERSHIP_UNCLEAR")
        if (
            os.geteuid() == 0
            or os.getenv("CLAUDE_CONFIG_DIR")
            and spec["target"] in {"stale_lock", "permission_rule"}
        ):
            raise Refusal("CUSTOM_CONFIG_OR_ROOT_UNSUPPORTED")
        if spec["target"] in {"permission_rule", "user_app"} and host.enrollment(self.run) is not False:
            raise Refusal("MANAGED_OR_UNKNOWN")

    def item(self, path, key):
        obj = fs.identity(path)
        if not obj:
            return None
        if obj["directory"] != (key in {"desktop_cache", "user_app"}):
            raise Refusal("UNEXPECTED_DATA_TYPE")
        if key == "permission_rule":
            raw = safety.read_bytes(path)
            if obj["mode"] != 0o600:
                raise Refusal("PRIVATE_SETTINGS_REQUIRED")
            return {"sha": safety.digest(raw), "mode": 0o600}
        if key == "stale_lock":
            stale(path, obj, self.pid_probe)
        if key == "user_app":
            if (
                self.run(["/usr/bin/codesign", "--verify", "--strict", "--deep", str(path)], timeout=45)[0]
                != 0
                or self.run(
                    [
                        "/usr/bin/codesign",
                        "--verify",
                        "--strict",
                        "-R",
                        '=anchor apple generic and identifier "com.anthropic.claudefordesktop"',
                        str(path),
                    ],
                    timeout=45,
                )[0]
                != 0
                or self.run(["/usr/sbin/spctl", "--assess", "--type", "execute", str(path)], timeout=45)[0]
                != 0
            ):
                raise Refusal("APP_IDENTITY_NOT_VERIFIED")
        obj["sha"] = fs.tree_hash(path, allow_app_links=key == "user_app")
        return obj

    def read(self, spec, key):
        src, dst = self.paths(spec)
        primary, saved = self.item(src, key), self.item(dst, key)
        if not primary and not saved:
            raise Refusal("TARGET_MISSING")
        return {"current": primary, "saved": saved}

    def desired(self, spec, key, old):
        if old["saved"] is not None or not old["current"]:
            raise Refusal("RECOVERY_SLOT_OCCUPIED")
        if key != "permission_rule":
            return {"current": None, "saved": old["current"]}
        src, dst = self.paths(spec)
        # Only use the copy that still matches the reviewed input.
        for path in (dst, src):
            if fs.identity(path):
                raw = safety.read_bytes(path)
                if safety.digest(raw) == old["current"]["sha"]:
                    new = add_rules(raw)
                    if new == raw:
                        return old
                    return {"current": {"sha": safety.digest(new), "mode": 0o600}, "saved": old["current"]}
        raise Refusal("SETTINGS_CHANGED_REVIEW")

    def describe(self, spec, item):
        return {
            "key": item["key"],
            "relativeTarget": TARGETS[item["key"]],
            "recoverySlot": spec["slot"],
            "reversible": True,
            "action": "MERGE_DENY_RULES" if item["key"] == "permission_rule" else "MOVE_TO_PRIVATE_RECOVERY",
            "changed": not journal.same(item["old"], item["new"]),
        }

    def write(self, spec, key, before, target, undo):
        src, dst = self.paths(spec)
        self.preflight(spec)
        if not journal.same(self.read(spec, key), before):
            return False
        if not undo:
            safety.private_dir(dst.parent.parent)
            safety.private_dir(dst.parent)
        if key != "permission_rule":
            source, result = (dst, src) if undo else (src, dst)
            original = before["saved" if undo else "current"]["object"]
            fs.change(source, result, expected=original)
            return True
        if not undo:
            updated = add_rules(safety.read_bytes(src))
            if safety.digest(updated) != target["current"]["sha"]:
                raise Refusal("SETTINGS_CHANGED_REVIEW")
            safety.atomic_write(dst, updated)
        left, right = fs.identity(src), fs.identity(dst)
        if self.item(src, key) != before["current"] or self.item(dst, key) != (
            before["saved"] if undo else target["current"]
        ):
            raise Refusal("SETTINGS_CHANGED_REVIEW")
        fs.change(src, dst, swap=True, expected=left["object"], target_expected=right["object"])
        if undo:
            # Keep the replaced version in the same private directory for inspection.
            fs.change(dst, dst.with_name("after.json"), expected=left["object"])
        return True


def logout_state(code, raw):
    try:
        data = safety.strict_json(raw)
        if isinstance(data, dict):
            if data.get("loggedIn") is False and code == 1 and data.get("authMethod") == "none":
                return checks.PASS
            if data.get("loggedIn") is True and code == 0:
                return checks.FAIL
    except ValueError:
        pass
    return checks.UNKNOWN


def main(argv):
    parser = safety.Parser(
        description="Exact targets only. Logout, credentials and project data are separate."
    )
    journal.action_flags(parser)
    choose = parser.add_mutually_exclusive_group()
    for key in TARGETS:
        choose.add_argument("--" + key.replace("_", "-"), dest="selected", action="store_const", const=key)
    choose.add_argument("--audit", action="store_true")
    choose.add_argument("--logout-guide", choices=("code", "desktop"))
    choose.add_argument("--check-logout-stdin", action="store_true")
    parser.add_argument("--keychain-service", choices=checks.KNOWN_SERVICES, action="append", default=[])
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args(argv)
    if args.audit or args.logout_guide or args.check_logout_stdin or args.keychain_service:
        if (
            args.plan
            or args.dry_run
            or args.confirm is not None
            or args.selected
            or any(x is not None for x in (args.apply, args.rollback, args.resume, args.verify))
            or args.keychain_service
            and not args.audit
        ):
            raise Refusal("DO_NOT_COMBINE_SCOPES", 2)
        if args.logout_guide:
            safety.emit(
                {
                    "status": "GUIDANCE_ONLY",
                    "client": args.logout_guide,
                    "writes": 0,
                    "action": "claude auth logout" if args.logout_guide == "code" else "USE_APP_LOGOUT",
                    "verification": "UNKNOWN",
                }
            )
            return 0
        if args.check_logout_stdin:
            envelope = safety.strict_json(safety.read_text("-", 65536))
            if (
                not isinstance(envelope, dict)
                or set(envelope) != {"code", "status"}
                or type(envelope["code"]) is not int
            ):
                raise Refusal("INVALID_STATUS_INPUT", 2)
            state = logout_state(envelope["code"], json.dumps(envelope["status"]))
            safety.emit({"status": state, "scope": "provided_cli_auth_status_only"})
            return 0 if state == checks.PASS else 1
        rows = checks.claude_checks(args.keychain_service, checks.run)
        status = checks.result(rows, [r["id"] for r in rows])
        status["scope"] = "selected_prerequisites_only"
        safety.emit(status)
        return 0 if status["status"] == checks.PASS else 1
    spec = {"target": args.selected, "slot": secrets.token_hex(16)} if args.selected else None
    return journal.dispatch(LocalData(), args, spec)
