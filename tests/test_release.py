"""Exercise public entry points as shipped and check discoverability of linked resources."""

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import unittest
from unittest.mock import patch

from test_safety import Fixtures, PAIR, SCRIPTS, invoke, mac, safety

import deployment
import entry
import installations
import selftest
import system_ops

SKILL = SCRIPTS.parent
REPO = SKILL.parents[1]
VERSION = "2.6.0"
WRAPPERS = {
    "audit_env.sh": "audit",
    "claude_clean.sh": "claude",
    "download_deps.sh": "deps",
    "harden_system.sh": "system",
}


class Release(Fixtures):
    def test_no_hidden_doc_dependencies(self):
        self.assertTrue((SKILL / "SKILL.md").read_text().startswith("---\nname: mac-env-hardening\n"))
        todo = [SKILL / "SKILL.md", REPO / "README.md"]
        visited = set()
        while todo:
            document = todo.pop()
            if document in visited:
                continue
            visited.add(document)
            text = document.read_text()
            for target in re.findall(r"\]\(([^)]+)\)", text):
                if target.startswith("https://"):
                    continue
                path = (document.parent / target.split("#", 1)[0]).resolve()
                self.assertTrue(path.is_file(), (document.name, target))
                self.assertTrue(path.is_relative_to(SKILL))
                if path.suffix == ".md":
                    todo.append(path)
        self.assertTrue(set((SKILL / "references").glob("*.md")) <= visited)
        self.assertEqual(hashlib.sha256(mac.DEFAULT_TEMPLATE.read_bytes()).hexdigest(), mac.TEMPLATE_SHA256)

    def test_selftest_cannot_inspect_user_state(self):
        with patch.dict(os.environ, {"HOME": str(self.tmp), "TMPDIR": str(self.tmp)}):
            rc, report = invoke(selftest, [])
        self.assertEqual((rc, report["version"], report["status"]), (0, VERSION, "PASS"))
        self.assertEqual(report["liveSystem"], "NOT_TESTED")
        self.assertEqual(len(report["checks"]), 8)
        self.assertTrue(all(report["checks"].values()))
        self.assertEqual(list(self.tmp.iterdir()), [])
        self.assertEqual(invoke(selftest, ["--apply"])[0], 2)

    def test_version_is_usable_before_client_discovery(self):
        for name in WRAPPERS.values():
            code, row = invoke(entry, [name, "--version"])
            self.assertEqual(code, 0)
            self.assertEqual(row, {"name": "mac-env-hardening", "version": VERSION, "command": name})

    @unittest.skipUnless(sys.platform == "darwin", "Needs macOS zsh and system Python")
    def test_wrappers_use_installed_modules_without_shadow_imports(self):
        (self.tmp / "safety.py").write_text('raise SystemExit("unexpected import")')
        env = {
            "HOME": str(self.tmp),
            "TMPDIR": str(self.tmp),
            "PYTHONPATH": str(self.tmp),
            "PATH": "/usr/bin:/bin",
        }
        self.assertEqual({p.name for p in SCRIPTS.glob("*.sh")}, set(WRAPPERS))
        for wrapper, command in WRAPPERS.items():
            path = SCRIPTS / wrapper
            self.assertTrue(path.stat().st_mode & stat.S_IXUSR)
            out = subprocess.run(
                [str(path), "--version"], cwd=self.tmp, env=env, text=True, capture_output=True, timeout=10
            )
            self.assertEqual((out.returncode, out.stderr), (0, ""))
            self.assertEqual(json.loads(out.stdout)["command"], command)
            self.assertEqual(json.loads(out.stdout)["version"], VERSION)

    def test_ambiguous_single_options_fail_before_any_access(self):
        for module, argv in (
            (deployment, ["--mode", "local", "--mode=basic"]),
            (system_ops, ["--dry-run", "--service-id", "old", "--service-id", "new"]),
            (installations, ["chrome", "--plan", "--artifact", "one", "--artifact", "two"]),
        ):
            with self.assertRaisesRegex(safety.Refusal, "DUPLICATE_OPTION"):
                module.main(argv)
        rc, r = invoke(mac, ["--input-json", "-", "-o", self.out, "--output", self.tmp / "other"], PAIR)
        self.assertEqual((rc, r["reason"]), (2, "DUPLICATE_OPTION"))
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_append_flags_remain_repeatable(self):
        rc, report = invoke(
            mac,
            [
                "--input-json",
                "-",
                "--output",
                self.out,
                "--extra-direct",
                "DOMAIN,test-a.invalid,DIRECT",
                "--extra-direct",
                "DOMAIN,test-b.invalid,DIRECT",
            ],
            PAIR,
        )
        self.assertEqual(rc, 0, report)
        self.assertIn("DOMAIN,test-a.invalid,DIRECT", self.out.read_text())
        self.assertIn("DOMAIN,test-b.invalid,DIRECT", self.out.read_text())
