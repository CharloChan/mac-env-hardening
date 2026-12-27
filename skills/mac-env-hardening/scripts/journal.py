"""Private write-ahead plans for reversible, allowlisted macOS operations."""

import fcntl
import hmac
import json
import os
import re
import secrets
import time
from contextlib import contextmanager
from pathlib import Path

import safety
from safety import Refusal

SCHEMA = 1
WINDOW = 900
PLAN_ID = re.compile(r"[0-9a-f]{32}")
STAGES = {
    "READY",
    "UNCHANGED",
    "SUBMITTING",
    "FAILED",
    "VERIFIED",
    "OBSERVED",
    "RESTORING",
    "RESTORE_FAILED",
    "RESTORED",
}


def encoded(obj):
    return json.dumps(
        obj, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode()


def same(a, b):
    return encoded(a) == encoded(b)


def fingerprint(obj):
    return safety.digest(encoded(obj))


def timestamp():
    return int(time.time())


def token(plan, purpose):
    return fingerprint([purpose, plan])


def root_dir():
    return Path.home() / "Library/Application Support/mac-env-hardening/v2.6"


@contextmanager
def lock(root, *, shared=False):
    """Use one lock per account for operations, including rollback and staging."""
    if not shared:
        safety.private_dir(root)
    try:
        with safety.parent_fd(root / ".lock") as (fd, _):
            st = os.fstat(fd)
            if st.st_uid != os.getuid() or st.st_mode & 0o077:
                raise Refusal("UNSAFE_STATE_ROOT")
            try:
                fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Refusal("OPERATION_IN_PROGRESS") from None
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
    except FileNotFoundError:
        raise Refusal("STATE_OR_TARGET_MISSING") from None


def read_plan(root, ident):
    if not isinstance(ident, str) or not PLAN_ID.fullmatch(ident):
        raise Refusal("INVALID_PLAN_ID", 2)
    obj = safety.strict_json(safety.read_text(root / (ident + ".json")))
    if not isinstance(obj, dict) or set(obj) != {"plan", "state", "checksum"}:
        raise Refusal("INVALID_JOURNAL", 2)
    plan, state = obj["plan"], obj["state"]
    if obj["checksum"] != fingerprint([plan, state]):
        raise Refusal("INVALID_JOURNAL", 2)
    if (
        not isinstance(plan, dict)
        or plan.get("id") != ident
        or plan.get("schema") != SCHEMA
        or plan.get("uid") != os.getuid()
        or plan.get("release") != "2.6.0"
    ):
        raise Refusal("WRONG_JOURNAL_OWNER_OR_VERSION", 2)
    return plan, state


def store(root, plan, state, *, new=False):
    envelope = {"plan": plan, "state": state, "checksum": fingerprint([plan, state])}
    path = root / (plan["id"] + ".json")
    safety.atomic_write(path, encoded(envelope), replace=not new)
    if not same(read_plan(root, plan["id"]), [plan, state]):
        raise Refusal("JOURNAL_READBACK_FAILED")


def required_value(value):
    if value is None:
        raise Refusal("CURRENT_VALUE_UNKNOWN")
    return value


def preview(adapter, spec, *, persist=False, root=None, now=timestamp):
    """Freeze exactly the reviewed scope, priors and requested values."""
    base = Path(root or root_dir())

    def produce():
        adapter.validate(spec)
        keys = adapter.keys(spec)
        if not keys or len(keys) != len(set(keys)):
            raise Refusal("EMPTY_OR_DUPLICATE_SELECTION", 2)
        adapter.preflight(spec)
        environment = fingerprint(required_value(adapter.context(spec)))
        ops, state = [], {}
        for k in keys:
            old = required_value(adapter.read(spec, k))
            new = required_value(adapter.desired(spec, k, old))
            ops.append({"key": k, "old": old, "new": new})
            state[k] = "UNCHANGED" if same(old, new) else "READY"
        if environment != fingerprint(required_value(adapter.context(spec))):
            raise Refusal("ENVIRONMENT_CHANGED")
        plan = {
            "schema": SCHEMA,
            "id": secrets.token_hex(16),
            "uid": os.getuid(),
            "release": "2.6.0",
            "scope": adapter.scope,
            "created": now(),
            "environment": environment,
            "spec": spec,
            "ops": ops,
        }
        res = {
            "status": "PLANNED" if persist else "PREVIEW_ONLY",
            "scope": adapter.scope,
            "writes": 0,
            "items": [adapter.describe(spec, item) for item in ops],
            "changes": sum(v == "READY" for v in state.values()),
            "stages": state,
        }
        if persist:
            store(base, plan, state, new=True)
            res.update(
                plan_id=plan["id"],
                confirm=token(plan, "apply"),
                rollback_confirm=token(plan, "rollback"),
                expires=plan["created"] + WINDOW,
            )
        return res

    if not persist:
        return produce()
    with lock(base):
        return produce()


def validate_plan(adapter, plan, state):
    if adapter.scope != plan["scope"]:
        raise Refusal("PLAN_SCOPE_MISMATCH", 2)
    spec = plan["spec"]
    adapter.validate(spec)
    keys = adapter.keys(spec)
    if (
        not keys
        or len(keys) != len(set(keys))
        or [op["key"] for op in plan["ops"]] != keys
        or set(state) != set(keys)
        or not set(state.values()) <= STAGES
    ):
        raise Refusal("INCONSISTENT_PLAN", 2)
    for op in plan["ops"]:
        if (
            set(op) != {"key", "new", "old"}
            or not same(op["new"], adapter.desired(spec, op["key"], required_value(op["old"])))
            or same(op["new"], op["old"]) != (state[op["key"]] == "UNCHANGED")
        ):
            raise Refusal("INCONSISTENT_PLAN", 2)
    return spec


def execute(adapter, ident, action, confirm=None, *, root=None, now=timestamp):
    """Never blindly replay a submission, including an interrupted restore."""
    if action not in {"apply", "verify", "resume", "rollback"}:
        raise Refusal("INVALID_ACTION", 2)
    base = Path(root or root_dir())
    read_only, undo = action == "verify", action == "rollback"
    with lock(base, shared=read_only):
        plan, state = read_plan(base, ident)
        spec = validate_plan(adapter, plan, state)
        if not read_only:
            expected = token(plan, "rollback" if undo else "apply")
            if not isinstance(confirm, str) or not hmac.compare_digest(confirm, expected):
                raise Refusal("REVIEWED_PLAN_REQUIRED", 2)
        ops = plan["ops"]
        writes = 0

        def response(status, reason=None, key=None):
            row = {
                "scope": adapter.scope,
                "plan_id": ident,
                "status": status,
                "stages": dict(state),
                "writes": writes,
            }
            if reason:
                row["reason"] = reason
            if key:
                row["item"] = key
            return row

        def context_check():
            if fingerprint(required_value(adapter.context(spec))) != plan["environment"]:
                raise Refusal("ENVIRONMENT_CHANGED")

        def checkpoint(key, stage):
            state[key] = stage
            store(base, plan, state)

        def current(op):
            value = required_value(adapter.read(spec, op["key"]))
            if same(value, op["old"]):
                return "old" if not same(value, op["new"]) else "same"
            if same(value, op["new"]):
                return "new"
            return "other"

        try:
            context_check()
            observed = {op["key"]: current(op) for op in ops}
            for key, pos in observed.items():
                stage = state[key]
                if (
                    pos == "other"
                    or (stage == "READY" and pos != "old")
                    or (stage in ("OBSERVED", "VERIFIED") and pos != "new")
                    or (stage == "RESTORED" and pos != "old")
                ):
                    return response("FAIL", "EXTERNAL_CHANGE", key)
            if read_only:
                context_check()
                if all(
                    state[k] in {"UNCHANGED", "VERIFIED", "OBSERVED"} and p in ("same", "new")
                    for k, p in observed.items()
                ):
                    return response("PASS")
                if any(v == "RESTORED" for v in state.values()) and all(
                    p in {"same", "old"} for p in observed.values()
                ):
                    return response("RESTORED")
                return response("UNKNOWN", "INCOMPLETE_OR_UNCERTAIN")
            if not undo and any(s in {"RESTORED", "RESTORING", "RESTORE_FAILED"} for s in state.values()):
                return response("FAIL", "ALREADY_IN_RECOVERY")
            if action == "apply" and any(s in {"SUBMITTING", "FAILED"} for s in state.values()):
                return response("UNKNOWN", "USE_RESUME_TO_RECONCILE")
            if undo and any(
                s == "OBSERVED" or s in {"FAILED", "SUBMITTING"} and observed[k] == "new"
                for k, s in state.items()
            ):
                return response("UNKNOWN", "OWNERSHIP_UNCONFIRMED")
            if any(p == ("new" if undo else "old") for p in observed.values()):
                adapter.preflight(spec)
            for item in reversed(ops) if undo else ops:
                key = item["key"]
                stage = state[key]
                context_check()
                pos = current(item)
                if pos != observed[key]:
                    return response("FAIL", "EXTERNAL_CHANGE", key)
                if stage == "UNCHANGED":
                    continue
                if undo:
                    if pos == "old":
                        if stage != "RESTORED":
                            checkpoint(key, "RESTORED")
                        continue
                    if stage != "VERIFIED":
                        return response("UNKNOWN", "RESTORE_NOT_REPEATED", key)
                else:
                    if pos == "new":
                        if stage not in {"VERIFIED", "OBSERVED"}:
                            checkpoint(key, "OBSERVED")
                        continue
                    if stage != "READY":
                        return response("UNKNOWN", "SUBMISSION_NOT_REPEATED", key)
                    if not (0 <= now() - plan["created"] <= WINDOW):
                        return response("UNKNOWN", "APPROVAL_EXPIRED")
                adapter.preflight(spec)
                before, target = (item["new"], item["old"]) if undo else (item["old"], item["new"])
                if not same(required_value(adapter.read(spec, key)), before):
                    return response("FAIL", "EXTERNAL_CHANGE", key)
                context_check()
                checkpoint(key, "RESTORING" if undo else "SUBMITTING")
                writes += 1
                ok = adapter.write(spec, key, before, target, undo)
                actual = adapter.read(spec, key)
                if ok is not True or actual is None or not same(actual, target):
                    checkpoint(key, "RESTORE_FAILED" if undo else "FAILED")
                    reason = (
                        "WRITE_FAILED"
                        if ok is not True
                        else ("NO_READBACK" if actual is None else "READBACK_MISMATCH")
                    )
                    return response("UNKNOWN" if actual is None else "FAIL", reason, key)
                checkpoint(key, "RESTORED" if undo else "VERIFIED")
            context_check()
            for item in ops:
                if current(item) not in ({"same", "old"} if undo else {"same", "new"}):
                    return response("FAIL", "FINAL_READBACK_MISMATCH", item["key"])
            context_check()
            return response("RESTORED" if undo else "PASS")
        except Refusal as exc:
            return response("UNKNOWN", exc.code)
        except (OSError, KeyboardInterrupt):
            return response("UNKNOWN", "INTERRUPTED_RECHECK")


def action_flags(parser):
    actions = parser.add_mutually_exclusive_group()
    for opt in ("plan", "dry-run"):
        actions.add_argument("--" + opt, action="store_true")
    for opt in ("apply", "verify", "resume", "rollback"):
        actions.add_argument("--" + opt, metavar="PLAN_ID")
    parser.add_argument("--confirm", metavar="APPROVAL_DIGEST")


def dispatch(adapter, args, spec):
    action = next(
        (k for k in ("apply", "verify", "resume", "rollback") if getattr(args, k) is not None), None
    )
    if action:
        if spec is not None or action == "verify" and args.confirm is not None:
            raise Refusal("PLAN_IS_IMMUTABLE", 2)
        result = execute(adapter, getattr(args, action), action, args.confirm)
    elif args.confirm:
        raise Refusal("UNEXPECTED_CONFIRMATION", 2)
    elif spec is None:
        if not args.dry_run:
            raise Refusal("SELECT_TARGETS", 2)
        result = {
            "scope": adapter.scope,
            "status": "PREVIEW_ONLY",
            "writes": 0,
            "changes": 0,
            "reason": "NO_TARGETS_SELECTED",
        }
    else:
        result = preview(adapter, spec, persist=args.plan)
    safety.emit(result)
    return 0 if result["status"] in {"PREVIEW_ONLY", "PLANNED", "PASS", "RESTORED"} else 1
