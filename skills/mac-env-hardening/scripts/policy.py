"""Compile evidence from the requested scope. A missing or stale check never passes."""

import math
import os
import re
import secrets
import time
from pathlib import Path

import checks
import journal
from safety import Refusal

BASIC = ("app_identity", "engine", "profile_loaded", "tun", "dns_path", "network_readback")
FULL = BASIC + (
    "platform",
    "two_hop",
    "santa_identity",
    "santa_extension",
    "santa_service",
    "guard_install",
    "guard_service",
    "guard_targets",
    "guard_state",
    "guard_selftest",
    "egress_match",
)
OPTIONAL = {
    "local": {"timezone", "egress", "timezone_match", "process_idle", "data_scope"},
    "basic": {"subscription", "network_plan", "timezone", "egress", "timezone_match"},
    "full": {"subscription", "network_plan", "timezone", "egress", "timezone_match"},
}
STAGES = ("scope", "preflight", "plan", "dependencies", "switch", "optional", "protection", "acceptance")


def required(scope, extras=()):
    if scope not in OPTIONAL or set(extras) - OPTIONAL[scope] or len(extras) != len(set(extras)):
        raise Refusal("INVALID_AUDIT_SCOPE", 2)
    return list({"local": ("dns",), "basic": BASIC, "full": FULL}[scope]) + sorted(extras)


def plan(scope, extras, spec_hash, *, ident=None):
    return {
        "id": ident or secrets.token_hex(16),
        "scope": scope,
        "revision": 1,
        "required": required(scope, extras),
        "spec": spec_hash,
    }


def audit_plan(compiled, ident=None, *, root=None):
    """Store a private scope fingerprint. Never persist actual addresses or permissions."""
    base = Path(root or journal.root_dir())
    if ident is None:
        with journal.lock(base):
            doc = {
                "id": compiled["id"],
                "scope": "audit",
                "uid": os.getuid(),
                "schema": journal.SCHEMA,
                "release": "2.6.0",
                "compiled": compiled,
            }
            journal.store(base, doc, {}, new=True)
    else:
        with journal.lock(base, shared=True):
            doc, state = journal.read_plan(base, ident)
            if doc["scope"] != "audit" or state or not journal.same(doc["compiled"], compiled):
                raise Refusal("AUDIT_SCOPE_CHANGED", 2)
    return compiled


def stamp(compiled, environment, row, source, now):
    return {
        **row,
        "plan_id": compiled["id"],
        "revision": compiled["revision"],
        "environment": environment,
        "checked_at": now,
        "source": source,
    }


def decide(compiled, observations, environment, now=None):
    now = time.time() if now is None else now
    scope = compiled["scope"]
    extras = set(compiled["required"]) - set(required(scope))
    keys = required(scope, sorted(extras))
    if (
        keys != compiled["required"]
        or not journal.PLAN_ID.fullmatch(compiled["id"])
        or type(compiled["revision"]) is not int
        or compiled["revision"] < 1
    ):
        raise Refusal("INVALID_COMPILED_PLAN", 2)
    seen = {}
    for row in observations:
        if not isinstance(row, dict) or set(row) != {
            "id",
            "state",
            "reason",
            "plan_id",
            "revision",
            "environment",
            "source",
            "checked_at",
        }:
            raise Refusal("MALFORMED_EVIDENCE", 2)
        key = row["id"]
        if (
            key not in keys
            or key in seen
            or row["state"] not in {checks.PASS, checks.FAIL, checks.UNKNOWN, checks.NA}
            or not isinstance(row["source"], str)
            or row["source"]
            not in {"local", "client", "system", "guard", "journal", "opt_in_request", "scope", "policy"}
            or not re.fullmatch("[A-Z][A-Z0-9_]{0,70}", row["reason"])
            or type(row["checked_at"]) not in (int, float)
            or not math.isfinite(row["checked_at"])
        ):
            raise Refusal("UNEXPECTED_OR_DUPLICATE_EVIDENCE", 2)
        if (
            not environment
            or row["environment"] != environment
            or row["plan_id"] != compiled["id"]
            or type(row["revision"]) is not int
            or row["revision"] != compiled["revision"]
            or not 0 <= now - row["checked_at"] <= 120
        ):
            row = stamp(
                compiled, environment, checks.check(key, "UNKNOWN", "STALE_OR_CHANGED_CONTEXT"), "policy", now
            )
        seen[key] = row
    for key in keys:
        if key not in seen:
            seen[key] = stamp(
                compiled, environment, checks.check(key, "UNKNOWN", "MISSING_CHECK"), "policy", now
            )
    result = checks.result([seen[k] for k in keys], keys)
    result.update(
        scope=scope,
        plan_id=compiled["id"],
        revision=compiled["revision"],
        required=keys,
        exit_code=0 if result["status"] == checks.PASS else 1,
    )
    if scope != "local":
        result["stages"] = dashboard(result)
    return result


def dashboard(result):
    # A read-only audit does not certify past actions it did not witness.
    def group(keys):
        states = [row["state"] for row in result["checks"] if row["id"] in keys]
        if not states:
            return checks.NA
        if checks.FAIL in states:
            return checks.FAIL
        return checks.PASS if all(v == checks.PASS for v in states) else checks.UNKNOWN

    full = result["scope"] == "full"
    return dict(
        zip(
            STAGES,
            [
                "DEFINED",
                group(("platform", "app_identity")),
                "DEFINED",
                group(("app_identity", "engine", "santa_identity", "santa_extension", "santa_service")),
                group(("profile_loaded", "tun", "dns_path", "network_readback", "network_plan")),
                group(("subscription", "timezone", "egress", "timezone_match")),
                group(
                    set(FULL)
                    - set(BASIC)
                    - {"platform", "santa_identity", "santa_extension", "santa_service"}
                )
                if full
                else checks.NA,
                result["status"],
            ],
        )
    )
