"""Signed-identity decision fixtures and true atomic exchanges of synthetic apps."""

import contextlib
import io
import json
import os
import plistlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/mac-env-hardening/scripts"))
import installations as inst
import journal
import safety
import trust

CLASH_URL = trust.RELEASES["clash"] + "/download/v2.5.10/Clash.Verge_2.5.10_aarch64.dmg"


def app(path, product="clash", version="2.5.10"):
    identifier = trust.APPS[product][1]
    safety.atomic_write(
        path / "Contents/Info.plist",
        plistlib.dumps(
            {
                "CFBundleIdentifier": identifier,
                "CFBundleShortVersionString": version,
                "CFBundleExecutable": "fixture",
            }
        ),
    )
    safety.atomic_write(path / "Contents/MacOS/fixture", b"not executable")


class Install(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.user = self.home / "Applications"
        self.user.mkdir(mode=0o700)
        self.system = self.home / "system"
        self.system.mkdir(mode=0o700)
        self.candidate = self.home / "Clash Verge.app"
        app(self.candidate)
        self.dmg = self.home / CLASH_URL.rsplit("/", 1)[-1]
        safety.atomic_write(self.dmg, b"synthetic")
        self.info = {
            "version": "2.5.10",
            "arch": "arm64",
            "url": CLASH_URL,
            "sha256": trust.file_digest(self.dmg),
        }
        self.info_file = self.home / "advisory"
        safety.atomic_write(self.info_file, json.dumps(self.info))
        self.sign = True
        self.system_accept = True
        self.team = "JPH3Z7PPBB"
        self.product = "clash"
        self.pkgID = "com.northpolesec.santa"
        self.pkgTeam = "ZMCG7MLDV9"
        self.history = []
        self.runroot = self.home / "journal"
        self.adapter = inst.UserApp("clash", self.home, self.runroot, self.system, self.runner, lambda: False)
        for ctx in (
            patch.object(inst.platform, "machine", return_value="arm64"),
            patch.object(os, "geteuid", return_value=501),
        ):
            ctx.start()
            self.addCleanup(ctx.stop)

    def runner(self, argv, **kw):
        self.history.append(argv)
        exe = argv[0]
        if exe == "/usr/bin/codesign":
            return (
                (0 if self.sign else 1),
                "",
                (
                    "Identifier="
                    + trust.APPS[self.product][1]
                    + "\nTeamIdentifier="
                    + self.team
                    + "\nCDHash="
                    + "a" * 40
                    + "\n"
                ),
            )
        if exe == "/usr/sbin/spctl":
            return (0 if self.system_accept else 1), "", ""
        if exe == "/usr/bin/lipo":
            return 0, "arm64", ""
        if exe == "/usr/bin/profiles":
            return 0, "Enrolled via DEP: No\nMDM enrollment: No", ""
        if exe == "/bin/ps":
            return 0, "1 launchd", ""
        if exe == "/usr/sbin/sysctl":
            return 0, "fixture", ""
        if exe == "/usr/bin/ditto":
            if Path(argv[-2]).is_dir():
                shutil.copytree(argv[-2], argv[-1])
            else:
                shutil.copy2(argv[-2], argv[-1])
            return 0, "", ""
        if exe == "/usr/sbin/pkgutil":
            if argv[1] == "--check-signature":
                return 0, "  1. Developer ID Installer: Test (" + self.pkgTeam + ")", ""
            safety.atomic_write(
                Path(argv[-1]) / "app.pkg/PackageInfo",
                '<pkg-info identifier="' + self.pkgID + '" version="2026.3.12"/>',
            )
            return 0, "", ""
        raise AssertionError(argv)

    def tearDown(self):
        for cmd in self.history:
            self.assertNotIn(Path(cmd[0]).name, {"sudo", "installer", "xattr", "rm", "launchctl"})

    def plan(self, upgrade=False):
        @contextlib.contextmanager
        def synthetic(*args):
            yield self.home

        with patch.object(inst, "mounted", synthetic):
            self.row = inst.prepare(
                "clash", self.info_file, self.dmg, upgrade=upgrade, runner=self.runner, adapter=self.adapter
            )
        self.stage = self.runroot / "install" / self.row["items"][0]["recoverySlot"] / self.candidate.name
        self.target = self.user / self.candidate.name

    def execute(self, undo=False):
        return journal.execute(
            self.adapter,
            self.row["plan_id"],
            "rollback" if undo else "apply",
            self.row["rollback_confirm" if undo else "confirm"],
            root=self.runroot,
        )

    def test_manifest_exact_url_digest_cpu(self):
        inst.verify_artifact("clash", self.info, self.dmg, "arm64")
        for opt in (
            {"url": CLASH_URL + "?mirror=x"},
            {"url": CLASH_URL.replace("github.com", "github.com.invalid")},
            {"version": "1.2.3"},
            {"arch": "x86_64"},
            {"sha256": "0" * 64},
            {"name": "test"},
        ):
            with self.assertRaises(safety.Refusal):
                inst.verify_artifact("clash", {**self.info, **opt}, self.dmg, "arm64")
        with self.assertRaises(safety.Refusal):
            inst.verify_artifact("clash", self.info, self.home / "bad.dmg", "arm64")

    def test_publisher_name_architecture_assessment(self):
        self.assertEqual(trust.verify_app("clash", self.candidate, self.runner, arch="arm64"), "2.5.10")
        for opts in ({"arch": "x86_64"}, {"version": "1.0"}):
            with self.assertRaises(safety.Refusal):
                trust.verify_app("clash", self.candidate, self.runner, **opts)
        with self.assertRaises(safety.Refusal):
            trust.verify_app("chrome", self.candidate, self.runner)
        for field, value in (("team", "OTHERTEAM1"), ("sign", False), ("system_accept", False)):
            with patch.object(self, field, value), self.assertRaises(safety.Refusal):
                trust.verify_app("clash", self.candidate, self.runner)

    def test_ad_hoc_and_untrusted_rejected(self):
        self.product = "routeguard"
        path = self.home / "线路保护.app"
        app(path, product="routeguard", version="1.0.2")
        with self.assertRaises(safety.Refusal):
            trust.verify_app("routeguard", path, self.runner)
        with self.assertRaises(safety.Refusal):
            trust.guard_installation(path, "0" * 40, self.runner)
        self.assertTrue(trust.guard_installation(path, "a" * 40, self.runner))

    def test_existing_santa_never_touches_downloads(self):
        stale = self.home / "Downloads/santa-latest.pkg"
        safety.atomic_write(stale, "legacy")
        buf = io.StringIO()
        with (
            patch.object(trust, "installed", return_value=self.system / "Santa.app"),
            patch.object(inst, "prepare", side_effect=AssertionError()),
            patch.object(inst.checks, "run", side_effect=AssertionError()),
            patch.object(safety, "read_text", side_effect=AssertionError()),
            contextlib.redirect_stdout(buf),
        ):
            self.assertEqual(
                inst.main(["santa", "--verify-package", "--manifest", "none", "--artifact", str(stale)]), 0
            )
        self.assertEqual(json.loads(buf.getvalue())["status"], "ALREADY_PRESENT")
        self.assertEqual(safety.read_text(stale), "legacy")
        self.assertFalse(self.history)

    def test_no_legacy_flags(self):
        for opt in ("--install-pkg", "--force", "--mirror", "--local-dmg"):
            with self.assertRaises(safety.Refusal):
                inst.main(["santa", opt])
        self.assertFalse(self.history)

    def test_package_identity_and_assessment(self):
        inst.santa_package(self.dmg, "2026.3", self.runner)
        for field, value in (("pkgTeam", "OTHERTEAM1"), ("pkgID", "bad.app"), ("system_accept", False)):
            with patch.object(self, field, value), self.assertRaises(safety.Refusal):
                inst.santa_package(self.dmg, "2026.3", self.runner)

    def test_changed_media_or_stage_never_committed(self):
        self.plan()
        (self.stage / "Contents/MacOS/fixture").write_text("replaced")
        self.assertEqual(self.execute()["reason"], "EXTERNAL_CHANGE")
        self.assertFalse(self.target.exists())

    def test_failed_assessment_no_stage(self):
        self.system_accept = False
        with self.assertRaises(safety.Refusal):
            self.plan()
        self.assertFalse(list(self.user.iterdir()))

    def test_external_app_never_overwritten(self):
        self.plan()
        app(self.target, version="2.5.9")
        self.assertEqual(self.execute()["writes"], 0)
        self.assertEqual(trust.verify_app("clash", self.target, self.runner), "2.5.9")

    @unittest.skipUnless(sys.platform == "darwin", "real atomic macOS rename")
    def test_first_user_install_and_undo(self):
        self.plan()
        self.assertEqual(self.execute()["status"], "PASS")
        self.assertTrue(self.target.is_dir())
        self.assertEqual(self.execute()["writes"], 0)
        self.assertEqual(self.execute(True)["status"], "RESTORED")
        self.assertTrue(self.stage.is_dir())
        self.assertFalse(self.target.exists())

    @unittest.skipUnless(sys.platform == "darwin", "real atomic macOS exchange")
    def test_preserve_old_user_version(self):
        original = self.user / self.candidate.name
        app(original, version="2.5.9")
        identity = original.stat().st_ino
        self.plan(True)
        self.assertEqual(self.execute()["status"], "PASS")
        self.assertEqual(self.stage.stat().st_ino, identity)
        self.assertEqual(self.execute(True)["status"], "RESTORED")
        self.assertEqual(original.stat().st_ino, identity)

    def test_failed_copy_no_old_version_loss(self):
        original = self.user / self.candidate.name
        app(original, version="2.5.9")
        with (
            patch.object(shutil, "copytree", side_effect=OSError(28, "disk full")),
            self.assertRaises(OSError),
        ):
            self.plan(True)
        self.assertEqual(trust.verify_app("clash", original, self.runner), "2.5.9")

    def test_mount_cleanup_after_error(self):
        commands = []

        def cmd(argv, **k):
            commands.append(argv[1])
            return 0, "", ""

        with patch.object(os.path, "ismount", side_effect=[False, True, True, False]):
            with self.assertRaises(ValueError), inst.mounted(self.dmg, self.home, cmd):
                raise ValueError()
        self.assertEqual(commands, ["attach", "detach"])
