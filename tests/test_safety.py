"""Public entry points and stable, data-free safety contracts. All inputs are fixtures."""

import contextlib
import io
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "skills/mac-env-hardening/scripts"
sys.path.insert(0, str(SCRIPTS))
import checks
import safety
import build_clash_profile as mac
import build_ios_claude_sub as ios
import scan_split_routing as scan

SECRET = "PRIVATE-canary-12345"
PAIR = {
    "front": "socks5://test:" + SECRET + "@front.invalid:9050",
    "landing": "socks5://demo:fixture@last.invalid:9090",
}


def invoke(module, args, data=None):
    buf = io.StringIO()
    if not isinstance(data, str):
        data = json.dumps(data, ensure_ascii=False)
    with (
        patch.object(sys, "argv", [module.__file__] + list(map(str, args))),
        patch.object(sys, "stdin", io.StringIO(data)),
        contextlib.redirect_stdout(buf),
        contextlib.redirect_stderr(buf),
    ):
        rc = safety.cli(module.main)
    output = buf.getvalue()
    if SECRET in output or "https://" in output or "Traceback" in output:
        raise AssertionError("Sensitive or unstructured output")
    return rc, json.loads(output)


class Fixtures(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.tmp = Path(t.name).resolve()
        self.out = self.tmp / "draft.yaml"


class FileSafety(Fixtures):
    def test_no_clobber_or_unsafe_replace(self):
        safety.atomic_write(self.out, "first")
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            safety.atomic_write(self.out, "second")
        self.assertEqual(safety.read_text(self.out), "first")
        self.out.chmod(0o644)
        with self.assertRaises(safety.Refusal):
            safety.read_text(self.out)
        with self.assertRaises(safety.Refusal):
            safety.atomic_write(self.out, "changed", replace=True)
        self.assertEqual(self.out.read_text(), "first")

    def test_symlink_and_hardlink(self):
        safety.atomic_write(self.out, "keep")
        linked = self.tmp / "alias"
        linked.symlink_to(self.out)
        with self.assertRaises(OSError):
            safety.read_text(linked)
        with self.assertRaises((OSError, safety.Refusal)):
            safety.atomic_write(linked, "no", replace=True)
        alias = self.tmp / "path"
        alias.symlink_to(self.tmp)
        with self.assertRaises(OSError):
            safety.atomic_write(alias / "refused", "no")
        os.link(self.out, self.tmp / "duplicate")
        with self.assertRaises(safety.Refusal):
            safety.read_text(self.out)
        self.assertEqual(self.out.read_text(), "keep")

    def test_write_interruption_private_from_creation(self):
        observed = []

        def broken(fd):
            observed.append(stat.S_IMODE(os.fstat(fd).st_mode))
            raise OSError(28, "fixture")

        with patch.object(os, "fsync", broken), self.assertRaises(OSError):
            safety.atomic_write(self.out, SECRET)
        self.assertEqual(observed, [0o600])
        self.assertFalse(list(self.tmp.iterdir()))

    def test_bounded_io_and_paths(self):
        safety.atomic_write(self.out, "你好")
        with self.assertRaises(safety.Refusal):
            safety.read_text(self.out, 2)
        with self.assertRaises(safety.Refusal):
            safety.path_for(self.tmp / ".." / "out")
        with self.assertRaises(safety.Refusal):
            safety.strict_json('{"a":{"b":1,"b":2}}')
        with self.assertRaises(safety.Refusal):
            safety.strict_json('{"a":NaN}')

    def test_unsafe_directory(self):
        parent = self.tmp / "shared"
        parent.mkdir()
        parent.chmod(0o777)
        with self.assertRaises(safety.Refusal):
            safety.atomic_write(parent / "out", "no")


class CheckContracts(unittest.TestCase):
    def test_process_busy_idle_and_unknown(self):
        for rc, raw, state, count in (
            (0, "1 launchd\n321 /Applications/Claude.app/Contents/MacOS/Claude\n322 claude", "FAIL", 2),
            (0, "1 launchd\n99 /Applications/NotClaude.app/Contents/MacOS/NotClaude", "PASS", 0),
            (0, "bad", "UNKNOWN", None),
            (1, "", "UNKNOWN", None),
            (0, "", "UNKNOWN", None),
        ):
            self.assertEqual(checks.process_state(lambda a, rc=rc, raw=raw: (rc, raw, "")), (state, count))

    def test_partial_process_coverage_does_not_authorize_writes(self):
        for raw, stderr in (
            ("73 system", ""),
            ("1 launchd\n10 fixture\n10 other", ""),
            ("1 launchd\n37 /Applications/Fixture", "permission denied"),
            ("1 /sbin/launchd\n2 \ufffd", ""),
        ):
            runner = lambda args, raw=raw, err=stderr: (0, raw, err)
            self.assertEqual(checks.process_state(runner), ("UNKNOWN", None))
        self.assertEqual(checks.process_state(lambda _: (0, "1 /sbin/launchd\n77 /bin/ps", "")), ("PASS", 0))

    def test_keychain_query_is_exact_and_read_only(self):
        service = checks.KNOWN_SERVICES[0]
        for rc, error, status in (
            (0, "", "FAIL"),
            (44, "item could not be found", "PASS"),
            (44, "", "UNKNOWN"),
            (1, "permission denied", "UNKNOWN"),
        ):

            def query(argv, rc=rc, error=error):
                self.assertEqual(argv, ["/usr/bin/security", "find-generic-password", "-s", service])
                return rc, SECRET, error

            self.assertEqual(checks.service_state(service, query), status)
        with self.assertRaises(safety.Refusal):
            checks.service_state(service + " other", lambda _: self.fail("unexpected query"))

    def test_readback_mandatory_and_stop_order(self):
        steps = [(str(i), True) for i in range(6)]
        for fail_at in range(6):
            calls = []

            def write(k, v, calls=calls, fail_at=fail_at):
                calls.append(k)
                return k != str(fail_at)

            r = checks.order_changes(steps, write, lambda k: True)
            self.assertEqual(r["status"], "FAIL")
            self.assertEqual(len(calls), fail_at + 1)
        for read, status in ((None, "UNKNOWN"), (False, "FAIL"), (True, "PASS")):
            self.assertEqual(
                checks.order_changes(steps, lambda *_: True, lambda _, read=read: read)["status"], status
            )

    def test_zone_and_fallback(self):
        for seq, states in (
            ([(0, '{"ip":"192.0.2.2","timezone":"Etc/UTC"}')], ["PASS", "PASS"]),
            ([(0, '{"ip":"192.0.2.2","timezone":"Asia/Tokyo"}')], ["PASS", "FAIL"]),
            ([(1, ""), (0, "192.0.2.2")], ["PASS", "UNKNOWN"]),
            ([(0, "{bad")], ["UNKNOWN", "UNKNOWN"]),
            ([(1, ""), (1, "")], ["UNKNOWN", "UNKNOWN"]),
            ([(0, '{"ip":"192.0.2.9","timezone":"Etc/UTC"}')], ["FAIL", "PASS"]),
        ):

            def runner(argv, timeout, seq=seq):
                self.assertIn("=https", argv)
                code, txt = seq.pop(0)
                return code, txt, SECRET

            rows = checks.exit_checks(runner, "Etc/UTC", "192.0.2.2")
            self.assertEqual([r["state"] for r in rows], states)
            self.assertNotIn(SECRET, json.dumps(rows))
            self.assertNotIn("192.0", json.dumps(rows))

    def test_primary_dns(self):
        fixture = "resolver #1\n  nameserver[0] : 192.0.2.2\n"
        for raw in (
            "",
            fixture.replace("#1", "#10"),
            fixture.replace("192.0.2.2", "oops"),
            "DNS configuration (for scoped queries)\n" + fixture,
            fixture + "  domain : local\n",
        ):
            self.assertEqual(checks.dns_check(raw)["state"], "UNKNOWN")
        self.assertEqual(checks.dns_check(fixture, ["192.0.2.2"])["state"], "PASS")
        self.assertEqual(checks.dns_check(fixture, ["192.0.2.3"])["state"], "FAIL")

    def test_guard_status_alone(self):
        ok = {
            "phase": "GUARDED",
            "protectedApps": ["test"],
            "checks": [{"status": "passed"}],
            "proxyClient": {"id": "clash-verge"},
        }
        for raw, expected in (
            (ok, "PASS"),
            ({**ok, "checks": []}, "UNKNOWN"),
            ({**ok, "protectedApps": []}, "UNKNOWN"),
            (None, "UNKNOWN"),
            ({**ok, "phase": "BLOCKED"}, "FAIL"),
            ({**ok, "checks": [{"status": "failed"}]}, "FAIL"),
        ):
            self.assertEqual(checks.guard_check(lambda raw=raw: raw)["state"], expected)

        def denied():
            raise PermissionError()

        self.assertEqual(checks.guard_check(denied)["state"], "UNKNOWN")

    def test_evidence(self):
        item = checks.check("x", "PASS", "OK")
        self.assertEqual(checks.result([item], ["x", "y"])["status"], "UNKNOWN")
        for rows, keys in (([item, item], ["x"]), ([item], ["other"]), ([], [])):
            with self.assertRaises(safety.Refusal):
                checks.result(rows, keys)

    def test_absolute_command_only(self):
        with self.assertRaises(safety.Refusal):
            checks.run(["mock-tool"])


class ProfileContracts(Fixtures):
    def run_build(self, data, flags=(), module=mac):
        return invoke(module, ["--input-json", "-", "-o", self.out] + list(flags), data)

    def test_check_only_is_offline_and_redacted(self):
        with patch("subprocess.run", side_effect=AssertionError("external call")):
            for data in (
                PAIR,
                {"single": PAIR["front"]},
                {**PAIR, "subscriptions": ["https://example.invalid/sub?t=" + SECRET]},
            ):
                rc, r = self.run_build(data, ["--check-only"])
                self.assertEqual(rc, 0, r)
                self.assertEqual(r["runtimeRouting"], "UNKNOWN")
                self.assertFalse(self.out.exists())

    def test_private_path_and_no_overwrite(self):
        source = self.tmp / "input"
        safety.atomic_write(source, json.dumps(PAIR))
        args = ["--input-json", source, "--allow-single-group", "-o", self.out]
        rc, r = invoke(mac, args)
        self.assertEqual(rc, 0, r)
        self.assertIn(SECRET, safety.read_text(self.out))
        self.assertNotEqual(invoke(mac, args)[0], 0)

    def test_inline_secret_rejected(self):
        for args in (
            ["--single", PAIR["front"]],
            ["--sub-url", "https://invalid/" + SECRET],
            ["--garbage", "Authorization: Bearer " + SECRET],
        ):
            self.assertNotEqual(invoke(mac, args + ["--check-only"])[0], 0)

    def test_invalid_input_never_echoed(self):
        for data in (
            {"single": {"type": "ss", "secret": {"auth": SECRET}}},
            {"single": "trojan://password@" + SECRET + ":99999"},
            {"front": "not_a_secret", "single": SECRET},
            '{"single":"x","single":"' + SECRET + '"}',
            {**PAIR, "subscriptions": ["http://invalid/" + SECRET]},
        ):
            self.assertNotEqual(self.run_build(data, ["--check-only"])[0], 0)
            self.assertFalse(self.out.exists())

    def test_rule_scope_and_protected_domain(self):
        for rule in (
            "DOMAIN,Claude.ai.,DIRECT",
            "DOMAIN-SUFFIX,ai,DIRECT",
            "DOMAIN,api.Anthropic.Com,DIRECT",
            "DOMAIN-SUFFIX,googleapis.com,DIRECT",
            "MATCH,DIRECT",
            "PROCESS-NAME,Claude,DIRECT",
            "DOMAIN-KEYWORD,claude,DIRECT",
            "IP-CIDR,0.0.0.0/0,DIRECT",
            "DOMAIN,abc.invalid,PROXY",
        ):
            self.assertNotEqual(self.run_build(PAIR, ["--check-only", "--extra-direct", rule])[0], 0, rule)
        self.assertEqual(
            self.run_build(PAIR, ["--check-only", "--extra-direct", "DOMAIN,notclaude.ai,DIRECT"])[0], 0
        )

    def test_extra_subscription_is_explicit(self):
        self.assertNotEqual(self.run_build(PAIR, ["--check-only", "--require-subscription"])[0], 0)
        self.assertEqual(
            self.run_build(
                {**PAIR, "subscriptions": ["https://test.invalid/token"]},
                ["--check-only", "--require-subscription"],
            )[0],
            0,
        )

    def test_protocol_validation_never_bypassed(self):
        sample = {"type": "trojan", "server": "fake.invalid", "port": 443}
        for bad in (
            sample,
            {**sample, "password": SECRET, "port": True},
            {**sample, "password": SECRET, "port": -1},
            {**sample, "password": SECRET, "skip-cert-verify": True},
            {**sample, "password": SECRET, "network": "ws"},
            "type: trojan\nport: 99\nport: 6\npassword: " + SECRET + "\nserver: fake.invalid",
        ):
            self.assertNotEqual(
                self.run_build({"single": bad}, ["--check-only", "--allow-non-routeguard"])[0], 0
            )

    def test_unicode_and_non_ambiguous_yaml(self):
        raw = 'type: trojan\nport: 443\nserver: fake.invalid\npassword: "中文测试"\n'
        self.assertEqual(mac.parse_node(raw)["password"], "中文测试")
        self.assertIn("中文测试", mac.render_node_yaml(mac.parse_node(raw)))

    def test_ios_no_server_and_lossy_tls_refused(self):
        for args in (
            ["--serve-qr"],
            ["--client", "shadowrocket"],
            ["--client", "singbox"],
            ["--client", "all"],
        ):
            node = {"single": {"type": "socks5", "server": "example.invalid", "port": 99, "tls": True}}
            self.assertNotEqual(
                self.run_build(node, [*args, "--check-only", "--allow-non-routeguard"], ios)[0], 0
            )
            self.assertFalse(self.out.exists())

    def test_uri_options_cannot_downgrade_tls(self):
        for value in (
            "socks5://test.invalid:99?security=tls",
            "socks5://test.invalid:99?tls=true&tls=false",
            "https://test.invalid:99?tls=off",
            "trojan://x@test.invalid:443?allowinsecure=1",
            "trojan://x@test.invalid:443?peer=a&sni=b",
            "http://test.invalid:80?sni=lost",
            "socks5://x:%FF@test.invalid:99",
            "socks5://x:@test.invalid:99",
        ):
            self.assertNotEqual(
                self.run_build({"single": value}, ["--check-only", "--allow-non-routeguard"])[0], 0
            )

    def test_no_other_sources_in_default_scan(self):
        import contextlib

        with contextlib.ExitStack() as stack:
            for name in (
                "detect_dev_mirrors",
                "detect_local_services",
                "detect_http_storages",
                "detect_network_clis",
                "detect_legacy_proxy_direct_rules",
                "detect_active_outbound_processes",
                "detect_clash_live_connections",
                "scan_browser_history",
            ):
                stack.enter_context(patch.object(scan, name, side_effect=AssertionError(name)))
            r = scan.scan_environment(apps_dirs=[self.tmp])
        self.assertIsNone(r["browserHistory"])

    def test_ios_all_preview(self):
        rc, row = self.run_build(PAIR, ["--check-only", "--client", "all"], ios)
        self.assertEqual(rc, 0, row)
        self.assertEqual(len(row["artifactsReady"]), 4)
        self.assertFalse(self.out.exists())


class SourceSelection(Fixtures):
    def test_chromium_counts_visits_in_half_open_interval(self):
        path = self.tmp / "History"
        now = 1800000000
        with contextlib.closing(sqlite3.connect(path)) as c:
            c.executescript(
                "CREATE TABLE urls(id INTEGER, url TEXT, visit_count INTEGER);"
                "CREATE TABLE visits(url INTEGER, visit_time INTEGER);"
            )
            c.execute("INSERT INTO urls VALUES (1,?,900)", ("https://sample.cn/" + SECRET,))
            c.executemany(
                "INSERT INTO visits VALUES (1,?)",
                [(int((now + 11644473600 + offset) * 1e6),) for offset in (-86401, -86400, -1, 0, 1)],
            )
            c.commit()
        with patch.object(scan.time, "time", return_value=now):
            r = scan.scan_browser_history(1, override_history_paths=[str(path)])
        self.assertEqual(r["recommendedCnDomains"][0]["visits"], 2)
        self.assertNotIn(SECRET, json.dumps(r))

    def test_safari_counts_only_recent(self):
        path = self.tmp / "History.db"
        now = 1800000000
        with contextlib.closing(sqlite3.connect(path)) as c:
            c.executescript(
                "CREATE TABLE history_items(id INTEGER,url TEXT);"
                "CREATE TABLE history_visits(id INTEGER,history_item INTEGER,visit_time REAL);"
                "INSERT INTO history_items VALUES (1,'https://sample.cn/a');"
            )
            c.executemany(
                "INSERT INTO history_visits VALUES (?,1,?)",
                [(i, now - 978307200 + t) for i, t in enumerate((-86401, -86400, -1, 0))],
            )
            c.commit()
        with patch.object(scan.time, "time", return_value=now):
            r = scan.scan_browser_history(1, override_history_paths=[str(path)])
        self.assertEqual(r["recommendedCnDomains"][0]["visits"], 2)

    def test_bookmarks_not_implicitly_included(self):
        path = self.tmp / "Bookmarks"
        path.write_text(json.dumps({"roots": {"x": {"type": "url", "url": "https://sample.cn/" + SECRET}}}))
        self.assertFalse(scan.scan_browser_history(1, override_history_paths=[str(path)])["scannedSources"])
        self.assertFalse(
            scan.scan_browser_history(1, history=False, bookmarks=True, override_history_paths=[str(path)])[
                "incompleteSources"
            ]
        )

    def test_no_history_without_consent(self):
        with patch.object(scan, "scan_browser_history") as history:
            rc, _ = invoke(scan, ["--history-file", self.tmp / "History", "--apps-dir", self.tmp])
            self.assertNotEqual(rc, 0)
            history.assert_not_called()


@unittest.skipUnless(sys.platform == "darwin", "macOS command wrappers")
class EntryPoints(Fixtures):
    def test_legacy_writes_blocked(self):
        for script, args in (
            ("claude_clean.sh", ["--clean", "--yes", "--keep-skills"]),
            ("claude_clean.sh", ["--fix-lock", "--yes"]),
            ("harden_system.sh", ["--yes"]),
            ("download_deps.sh", ["--install", "--yes"]),
        ):
            r = subprocess.run(
                [str(SCRIPTS / script)] + args,
                capture_output=True,
                timeout=10,
                cwd=self.tmp,
                env={"HOME": str(self.tmp), "PATH": "/usr/bin:/bin"},
            )
            self.assertNotEqual(r.returncode, 0)
        self.assertFalse(list(self.tmp.iterdir()))

    def test_dry_run(self):
        r = subprocess.run(
            [str(SCRIPTS / "harden_system.sh"), "--dry-run"],
            capture_output=True,
            timeout=10,
            cwd=self.tmp,
            env={"HOME": str(self.tmp), "PATH": "/usr/bin:/bin"},
        )
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["writes"], 0)
        self.assertFalse(list(self.tmp.iterdir()))
