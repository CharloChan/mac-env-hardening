"""Interrupt any step without running real system commands."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "skills/mac-env-hardening/scripts"
sys.path.insert(0, str(SCRIPTS))
import journal
import safety


class Platform:
    scope = "fixture"

    def __init__(self):
        self.values = {"dns": [], "proxy": True, "ipv6": "Automatic"}
        self.want = {"dns": ["192.0.2.1"], "proxy": False, "ipv6": "Off"}
        self.block = False
        self.env = "ethernet"
        self.calls = []
        self.mode = "ok"
        self.at = "proxy"

    def validate(self, spec):
        if spec != {"selection": "tests"}:
            raise safety.Refusal("WRONG_SCOPE")

    def keys(self, spec):
        return list(self.want)

    def preflight(self, spec):
        if self.block:
            raise safety.Refusal("GUARD_OWNS_NETWORK")

    def context(self, spec):
        return self.env

    def desired(self, spec, k, old):
        return self.want[k]

    def read(self, spec, k):
        return self.values[k]

    def write(self, spec, k, old, new, undo):
        self.calls.append((k, undo))
        if self.at == k and self.mode == "denied":
            return False
        if self.at == k and self.mode == "lie":
            return True
        if self.at == k and self.mode == "before":
            raise KeyboardInterrupt()
        self.values[k] = new
        if self.at == k and self.mode == "after":
            raise KeyboardInterrupt()
        if self.at == k and self.mode == "switch":
            self.env = "wifi"
        if self.at == k and self.mode == "guard":
            self.block = True
        if self.at == k and self.mode == "uncertain":
            return False
        return True

    def describe(self, spec, item):
        return {"key": item["key"]}


class Transaction(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name).resolve() / "journal"
        self.p = Platform()
        self.old = dict(self.p.values)
        self.spec = {"selection": "tests"}
        self.now = 5000

    def plan(self):
        self.review = journal.preview(self.p, self.spec, root=self.root, persist=True, now=lambda:self.now)
        self.pid = self.review["plan_id"]
        return self.review

    def run_action(self, action="apply", token=None):
        if token is None and action != "verify":
            token = self.review["rollback_confirm" if action == "rollback" else "confirm"]
        return journal.execute(self.p, self.pid, action, token, root=self.root, now=lambda:self.now)

    def test_preview_no_writes(self):
        row = journal.preview(self.p, self.spec, root=self.root)
        self.assertEqual(row["changes"], 3)
        self.assertFalse(self.root.exists())
        self.assertEqual(self.p.calls, [])
        self.assertNotIn("192.0.2", json.dumps(row))

    def test_approval_and_permissions(self):
        row = self.plan()
        self.assertNotIn("192.0.2", json.dumps(row))
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        self.assertEqual(next(self.root.iterdir()).stat().st_mode & 0o777, 0o600)
        for bad in ("", "other-plan", row["rollback_confirm"]):
            with self.assertRaises(safety.Refusal):
                self.run_action(token=bad)
        self.assertEqual(self.p.calls, [])

    def test_apply_verify_idempotent_reverse(self):
        self.plan()
        self.assertEqual(self.run_action("verify")["status"], "UNKNOWN")
        self.assertEqual(self.run_action()["status"], "PASS")
        self.assertEqual(self.run_action()["writes"], 0)
        self.assertEqual(self.run_action("verify")["status"], "PASS")
        self.assertEqual(self.run_action("rollback")["status"], "RESTORED")
        self.assertEqual(self.p.calls[3:], [("ipv6", True), ("proxy", True), ("dns", True)])
        self.assertEqual(self.p.values, self.old)
        self.assertEqual(self.run_action("verify")["status"], "RESTORED")
        self.assertEqual(self.run_action("rollback")["writes"], 0)
        self.assertNotEqual(self.run_action()["status"], "PASS")

    def test_skips_equal(self):
        self.p.want = dict(self.old)
        self.assertEqual(self.plan()["changes"], 0)
        self.assertEqual(self.run_action()["status"], "PASS")
        self.assertFalse(self.p.calls)

    def test_resume_after_side_effect_not_replayed(self):
        self.plan()
        self.p.mode = "after"
        self.assertEqual(self.run_action()["status"], "UNKNOWN")
        self.assertEqual(self.run_action()["writes"], 0)
        self.assertEqual(self.run_action("resume")["status"], "PASS")
        self.assertEqual(self.p.calls.count(("proxy",False)), 1)
        self.assertEqual(self.run_action("rollback")["reason"], "OWNERSHIP_UNCONFIRMED")

    def test_no_write_on_stale_plan(self):
        self.plan()
        self.now += journal.WINDOW + 1
        self.assertEqual(self.run_action()["reason"], "APPROVAL_EXPIRED")
        self.assertFalse(self.p.calls)
        self.now = 4000
        self.assertEqual(self.run_action()["reason"], "APPROVAL_EXPIRED")

    def test_interruption_before_effect_never_replays(self):
        self.plan()
        self.p.mode = "before"
        self.assertEqual(self.run_action()["status"], "UNKNOWN")
        self.assertEqual(self.run_action("resume")["reason"], "SUBMISSION_NOT_REPEATED")
        self.assertEqual(self.run_action("rollback")["status"], "RESTORED")
        self.assertEqual(self.p.values, self.old)

    def test_failed_submission_isnt_success(self):
        self.plan()
        self.p.mode = "uncertain"
        result = self.run_action()
        self.assertEqual((result["status"], result["reason"]), ("FAIL","WRITE_FAILED"))
        self.assertEqual(len(self.p.calls), 2)
        self.assertEqual(self.run_action("verify")["status"], "UNKNOWN")

    def test_write_denied(self):
        self.plan()
        self.p.mode = "denied"
        self.p.at = "dns"
        result = self.run_action()
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(len(self.p.calls), 1)
        self.assertEqual(self.run_action("resume")["writes"], 0)

    def test_false_success(self):
        self.plan()
        self.p.mode = "lie"
        self.assertEqual(self.run_action()["reason"], "READBACK_MISMATCH")
        self.assertEqual(len(self.p.calls), 2)

    def test_missing_or_corrupt_journal(self):
        self.plan()
        path = self.root / (self.pid + ".json")
        original = json.loads(path.read_text())
        original["plan"]["ops"][0]["new"] = ["fake"]
        path.write_text(json.dumps(original))
        with self.assertRaises(safety.Refusal):
            self.run_action()
        self.pid = "0" * 32
        with self.assertRaises(safety.Refusal):
            self.run_action()
        self.assertFalse(self.p.calls)

    def test_preflight_failure_and_unknown(self):
        self.p.block = True
        with self.assertRaises(safety.Refusal):
            self.plan()
        self.p.block = False
        self.p.values["proxy"] = None
        with self.assertRaises(safety.Refusal):
            self.plan()
        self.assertFalse(self.p.calls)

    def test_readback_all_before_any_mutation(self):
        self.plan()
        self.p.values["ipv6"] = "external"
        self.assertEqual(self.run_action()["reason"], "EXTERNAL_CHANGE")
        self.assertFalse(self.p.calls)

    def test_new_value_before_first_write_is_external(self):
        self.plan()
        self.p.values["proxy"] = False
        self.assertEqual(self.run_action()["reason"], "EXTERNAL_CHANGE")
        self.assertFalse(self.p.calls)

    def test_rollback_wont_replace_external_change(self):
        self.plan()
        self.run_action()
        self.p.values["dns"] = ["192.0.2.44"]
        self.assertEqual(self.run_action("rollback")["writes"], 0)
        self.assertEqual(self.p.values["dns"], ["192.0.2.44"])

    def test_context_changed(self):
        self.plan()
        self.p.env = "woken"
        self.assertEqual(self.run_action()["reason"], "ENVIRONMENT_CHANGED")
        self.assertFalse(self.p.calls)

    def test_mid_run_context_changed_or_guard(self):
        self.plan()
        self.p.mode = "guard"
        self.assertEqual(self.run_action()["reason"], "GUARD_OWNS_NETWORK")
        self.assertEqual(len(self.p.calls), 2)
        self.assertEqual(self.run_action("rollback")["reason"], "GUARD_OWNS_NETWORK")
        self.p.block = False
        self.assertEqual(self.run_action("resume")["status"], "PASS")

    def test_recovery_failure_is_never_retried(self):
        self.plan()
        self.run_action()
        self.p.mode = "denied"
        self.assertEqual(self.run_action("rollback")["status"], "FAIL")
        self.assertEqual(self.run_action("rollback")["writes"], 0)
        self.assertEqual(self.p.values["dns"], ["192.0.2.1"])

    def test_single_writer(self):
        self.plan()
        with journal.lock(self.root):
            with self.assertRaises(safety.Refusal):
                self.run_action()
        self.assertFalse(self.p.calls)

    def test_disk_full_before_effect(self):
        self.plan()
        with patch.object(journal, "store", side_effect=OSError(28, "disk full")):
            self.assertEqual(self.run_action()["status"], "UNKNOWN")
        self.assertFalse(self.p.calls)

    def test_disk_full_after_effect(self):
        self.plan()
        save = journal.store
        def store(*args, **kwargs):
            if len(self.p.calls):
                raise OSError(28, "disk full")
            return save(*args, **kwargs)
        with patch.object(journal, "store", store):
            self.assertEqual(self.run_action()["status"], "UNKNOWN")
        self.assertEqual(self.run_action("resume")["status"], "PASS")
        self.assertEqual(len(self.p.calls), 3)
