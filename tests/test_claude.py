"""Real filesystem transactions against synthetic, private macOS fixtures only."""

import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "skills/mac-env-hardening/scripts"
sys.path.insert(0, str(SCRIPTS))
import checks
import claude_data as data
import controlled_fs as fs
import journal
import safety


class Logout(unittest.TestCase):
    def test_native_logout_guidance_no_execution(self):
        for target in ("code", "desktop"):
            buf = io.StringIO()
            with patch.object(checks, "run", side_effect=AssertionError()), contextlib.redirect_stdout(buf):
                self.assertEqual(data.main(["--logout-guide", target]), 0)
            self.assertEqual(json.loads(buf.getvalue())["writes"], 0)

    def test_logout_status_exact(self):
        for code, status, expected in (
            (0, {"loggedIn": True}, "FAIL"),
            (1, {"loggedIn": False, "authMethod": "none"}, "PASS"),
            (1, {}, "UNKNOWN"),
            (1, {"loggedIn": False, "authMethod": "api_key"}, "UNKNOWN"),
            (0, {"loggedIn": False}, "UNKNOWN"),
        ):
            self.assertEqual(data.logout_state(code, json.dumps(status)), expected)
        buf = io.StringIO()
        raw = '{"code":1,"status":{"loggedIn":false,"authMethod":"none","email":"canary@invalid"}}'
        with patch.object(sys, "stdin", io.StringIO(raw)), contextlib.redirect_stdout(buf):
            self.assertEqual(data.main(["--check-logout-stdin"]), 0)
        self.assertNotIn("canary", buf.getvalue())


@unittest.skipUnless(sys.platform == "darwin", "Uses macOS renameatx_np")
class ReversibleData(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.home = Path(t.name).resolve()
        self.root = self.home / "private-journal"
        self.proc = (0, "1 launchd\n99 fixture", "")
        self.guard = False
        self.pid = False
        self.sign = 0
        self.op = data.LocalData(self.home, self.run_command, lambda: self.guard, lambda pid: self.pid)
        for ctx in (
            patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": ""}),
            patch.object(os, "geteuid", return_value=501),
        ):
            ctx.start()
            self.addCleanup(ctx.stop)
        self.settings = self.home / data.TARGETS["permission_rule"]
        self.history = self.home / ".claude/history.jsonl"
        self.skill = self.home / ".claude/skills/fixture/SKILL.md"
        self.project = self.home / ".claude/projects/demo.json"
        self.credential = self.home / ".claude/.credentials.json"
        for file in (self.history, self.skill, self.project, self.credential):
            safety.atomic_write(file, "untouched")
        self.old = b'{"env":{"TEST":"PRIVATE-value"},"permissions":{"allow":["Read"],"deny":["Write"]}}'
        safety.atomic_write(self.settings, self.old)
        self.cache = self.home / data.TARGETS["desktop_cache"]
        safety.atomic_write(self.cache / "fixture/a", "keep")
        self.lock = self.home / data.TARGETS["stale_lock"]
        safety.atomic_write(self.lock, '{"pid":8765}')
        self.age_lock()
        self.slot = "a" * 32

    def tearDown(self):
        for path in (self.skill, self.history, self.project, self.credential):
            self.assertEqual(safety.read_text(path), "untouched")

    def age_lock(self):
        old = time.time() - 3600
        os.utime(self.lock, (old, old))

    def run_command(self, args, **kw):
        if args[0] == "/bin/ps":
            return self.proc
        if args[0] == "/usr/sbin/sysctl":
            return 0, "fixture", ""
        if args[0] == "/usr/bin/profiles":
            return 0, "Enrolled via DEP: No\nMDM enrollment: No", ""
        if args[0] in ("/usr/bin/codesign", "/usr/sbin/spctl"):
            return self.sign, "", ""
        raise AssertionError(args)

    def plan(self, key):
        self.spec = {"target": key, "slot": self.slot}
        self.src, self.dst = self.op.paths(self.spec)
        self.row = journal.preview(self.op, self.spec, persist=True, root=self.root)
        self.assertNotIn("PRIVATE-value", json.dumps(self.row))
        self.assertNotIn("PRIVATE-value", next(self.root.iterdir()).read_text())
        return self.row

    def act(self, action="apply"):
        return journal.execute(
            self.op,
            self.row["plan_id"],
            action,
            self.row["rollback_confirm" if action == "rollback" else "confirm"],
            root=self.root,
        )

    def test_real_cache_roundtrip(self):
        self.plan("desktop_cache")
        inode = self.cache.stat().st_ino
        self.assertEqual(self.act()["status"], "PASS")
        self.assertFalse(self.cache.exists())
        self.assertEqual(self.dst.stat().st_ino, inode)
        self.assertEqual(self.dst.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(safety.read_text(self.dst / "fixture/a"), "keep")
        self.assertEqual(self.act()["writes"], 0)
        self.assertEqual(self.act("rollback")["status"], "RESTORED")
        self.assertEqual(self.cache.stat().st_ino, inode)
        self.assertEqual(safety.read_bytes(self.settings), self.old)

    def test_failed_move_preserves_original(self):
        self.plan("desktop_cache")
        with patch.object(fs, "change", side_effect=OSError(28, "disk full")):
            self.assertEqual(self.act()["status"], "UNKNOWN")
        self.assertEqual(safety.read_text(self.cache / "fixture/a"), "keep")
        self.assertFalse(self.dst.exists())

    def test_restore_failure_retains_last_copy(self):
        self.plan("desktop_cache")
        self.act()
        with patch.object(fs, "change", side_effect=OSError(5, "not available")):
            self.assertEqual(self.act("rollback")["status"], "UNKNOWN")
        self.assertEqual(safety.read_text(self.dst / "fixture/a"), "keep")
        self.assertEqual(self.act("rollback")["writes"], 0)

    def test_recreated_directory_not_overwritten(self):
        self.plan("desktop_cache")
        self.act()
        safety.atomic_write(self.cache / "new", "external")
        self.assertEqual(self.act("rollback")["reason"], "EXTERNAL_CHANGE")
        self.assertEqual(safety.read_text(self.cache / "new"), "external")
        self.assertEqual(safety.read_text(self.dst / "fixture/a"), "keep")

    def test_changed_content_or_link_rejected(self):
        self.plan("desktop_cache")
        (self.cache / "fixture/a").write_text("external")
        self.assertEqual(self.act()["writes"], 0)
        (self.cache / "bad").symlink_to(self.history)
        with self.assertRaises(safety.Refusal):
            self.plan("desktop_cache")

    def test_unsupported_symlink_and_replacement(self):
        self.plan("stale_lock")
        self.lock.rename(self.lock.with_name("old"))
        self.lock.symlink_to(self.project)
        result = self.act()
        self.assertNotEqual(result["status"], "PASS")
        self.assertFalse(self.dst.exists())

    def test_real_settings_swap_retains_original_and_permissions(self):
        self.plan("permission_rule")
        self.assertEqual(self.act()["status"], "PASS")
        new = json.loads(safety.read_bytes(self.settings))
        self.assertEqual(new["permissions"]["allow"], ["Read"])
        self.assertEqual(new["permissions"]["deny"], ["Write", *data.RULES])
        self.assertEqual(safety.read_bytes(self.dst), self.old)
        self.assertEqual(safety.read_bytes(self.settings), data.add_rules(safety.read_bytes(self.settings)))
        self.assertEqual(self.act("rollback")["status"], "RESTORED")
        self.assertEqual(safety.read_bytes(self.settings), self.old)
        self.assertEqual(self.settings.stat().st_mode & 0o777, 0o600)

    def test_merge_failure_preserves_last_copy(self):
        self.plan("permission_rule")
        with patch.object(fs, "change", side_effect=OSError(28, "disk full")):
            self.assertEqual(self.act()["status"], "UNKNOWN")
        self.assertEqual(safety.read_bytes(self.settings), self.old)
        self.assertTrue(self.dst.exists())

    def test_malformed_settings_never_coerced(self):
        for raw in (b'{"permissions":[]}', b'{"permissions":{"deny":{}}}', b'{"a":1,"a":2}', b"[]"):
            with self.assertRaises(safety.Refusal):
                data.add_rules(raw)

    def test_fresh_live_ambiguous_lock(self):
        for value in (True, None):
            self.pid = value
            with self.assertRaises(safety.Refusal):
                self.plan("stale_lock")
        self.pid = False
        os.utime(self.lock, None)
        with self.assertRaises(safety.Refusal):
            self.plan("stale_lock")
        self.lock.write_text("unknown")
        self.age_lock()
        with self.assertRaises(safety.Refusal):
            self.plan("stale_lock")

    def test_stale_lock_only(self):
        self.plan("stale_lock")
        self.assertEqual(self.act()["status"], "PASS")
        self.assertFalse(self.lock.exists())
        self.assertEqual(self.act("rollback")["status"], "RESTORED")
        self.assertTrue(self.lock.exists())
        self.assertEqual(safety.read_bytes(self.settings), self.old)

    def test_busy_and_unreadable(self):
        for proc in ((0, "7 claude\n8 Claude", ""), (1, "", ""), (0, "malformed", "")):
            self.proc = proc
            for key in ("permission_rule", "desktop_cache", "stale_lock"):
                with self.assertRaises(safety.Refusal):
                    self.plan(key)
        self.assertTrue(self.lock.exists())
        self.assertTrue(self.cache.exists())

    def test_recheck_process_and_guard(self):
        self.plan("desktop_cache")
        self.proc = (0, "2 claude", "")
        self.assertEqual(self.act()["writes"], 0)
        self.proc = (0, "1 launchd", "")
        self.guard = None
        self.assertEqual(self.act()["writes"], 0)

    def test_user_app_only(self):
        app = self.home / data.TARGETS["user_app"]
        safety.atomic_write(app / "Contents/Info.plist", "fixture")
        self.sign = 1
        with self.assertRaises(safety.Refusal):
            self.plan("user_app")
        self.sign = 0
        self.plan("user_app")
        self.assertEqual(self.act()["status"], "PASS")
        self.assertFalse(app.exists())
        self.assertTrue(self.cache.exists())
        self.assertEqual(self.act("rollback")["status"], "RESTORED")
        self.assertTrue(app.exists())
