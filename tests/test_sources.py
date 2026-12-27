"""Inventory source separation with private fake home and mocked system tools."""

import json
import sqlite3
import os
import plistlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from test_safety import Fixtures, scan, safety, invoke, SECRET


class SourceFixtures(Fixtures):
    def setUp(self):
        super().setUp()
        for p in (
            patch.object(Path, "home", return_value=self.tmp),
            patch.dict(os.environ, {"HOME": str(self.tmp), "TMPDIR": str(self.tmp)}, clear=True),
        ):
            p.start()
            self.addCleanup(p.stop)

    def test_dedicated_developer_and_shell_permissions(self):
        safety.atomic_write(self.tmp / ".npmrc", "registry=https://registry.npmmirror.com\n_token=" + SECRET)
        safety.atomic_write(self.tmp / ".ssh/config", "Host mirrors.ustc.edu.cn\nUser " + SECRET)
        safety.atomic_write(
            self.tmp / ".docker/daemon.json", json.dumps({"registry-mirrors": ["https://demo.cn/" + SECRET]})
        )
        with patch.dict(os.environ, {"GOPROXY": "https://mirrors.aliyun.com/" + SECRET}):
            dev = scan.detect_dev_mirrors()
            other = scan.detect_dev_mirrors(include_shell=True, include_dev=False)
            self.assertTrue(any("npmmirror" in entry["domain"] for entry in dev))
            self.assertTrue(any(entry["domain"] == "demo.cn" for entry in dev))
            self.assertFalse(any(".ssh" in entry["source"] for entry in dev))
            self.assertTrue(any(".ssh" in entry["source"] for entry in other))
            self.assertFalse(any(".npmrc" in entry["source"] for entry in other))
            self.assertNotIn(SECRET, json.dumps([dev, other]))
            rc, r = invoke(scan, ["--no-apps", "--source", "dev"])
            self.assertEqual(rc, 0, r)
            self.assertNotIn("domains", r)

    def test_domain_boundaries(self):
        for h in (
            None,
            "127.0.0.1",
            "::1",
            "localhost",
            "x.local",
            "test.lan",
            "test.internal",
            "host.bad,name",
            "co.uk",
            "a/b.example.cn",
            "a..test.cn",
        ):
            self.assertIsNone(scan.extract_etld1(h), h)
        self.assertEqual(scan.extract_etld1("FOO.demo.co.uk."), "demo.co.uk")
        self.assertEqual(scan.extract_etld1("site.github.io"), "site.github.io")

    def test_plist_discovery_without_executing_apps(self):
        apps = self.tmp / "Applications"
        for key in ("Fixture", "WeChat", "Utilities/apple", "Feishu"):
            safety.atomic_write(
                apps / (key + ".app") / "Contents/Info.plist",
                plistlib.dumps(
                    {"CFBundleIdentifier": "com.apple.Example" if "apple" in key else "example.fixture"}
                ),
            )
        (apps / "Misleading.app").symlink_to(apps / "Fixture.app")
        result = scan.scan_environment(apps_dirs=[apps])
        self.assertEqual(result["totalAppsScanned"], 4)
        self.assertEqual([r["id"] for r in result["recommendedDirect"]], ["feishu"])
        self.assertNotIn("apple.app", [r["name"] for r in result["unclassifiedThirdParty"]])

    def test_history_discovery_separate(self):
        profile = self.tmp / "Library/Application Support/Google/Chrome/Profile 1"
        for f in ("History", "Bookmarks"):
            safety.atomic_write(profile / f, "not valid")
        safety.atomic_write(self.tmp / "Library/Safari/History.db", "not valid")
        self.assertEqual(
            [v[1] for v in scan.discover_browser_sources(bookmarks=True, history=False)],
            ["chromium_bookmarks"],
        )
        self.assertEqual(
            {v[1] for v in scan.discover_browser_sources()}, {"safari_history", "chromium_history"}
        )
        res = scan.scan_browser_history(1)
        self.assertEqual(res["incompleteSources"], 2)

    def test_services_by_filenames_and_cli_presence(self):
        plist = self.tmp / "LaunchAgents/cloudflared.plist"
        safety.atomic_write(plist, SECRET)
        cloud = self.tmp / "CloudStorage"
        (cloud / "Dropbox").mkdir(parents=True)
        (self.tmp / ".aliyun").mkdir()
        with patch.object(safety, "read_text", side_effect=AssertionError()):
            services = scan.detect_local_services(set(), launch_dirs=[plist.parent], cloudstorage_dir=cloud)
        self.assertEqual(
            {r["source"] for r in services}, {"LaunchAgents/Daemons", "LocalCLI", "CloudStorage"}
        )
        self.assertNotIn(SECRET, json.dumps(services))

    def test_storages_and_binaries_only(self):
        hs = self.tmp / "storages"
        for name in ("com.tencent.demo", "com.apple.Other", "Unknown", "foo.binarycookies"):
            safety.atomic_write(hs / name, SECRET)
        cli = self.tmp / "bin"
        for name in ("cloudflared", "unrelated", "rclone"):
            safety.atomic_write(cli / name, SECRET)
        with patch.object(safety, "read_text", side_effect=AssertionError()):
            stores = scan.detect_http_storages(set(), set(), hs)
            tools = scan.detect_network_clis(set(), [cli])
        self.assertTrue(stores["accessible"])
        self.assertEqual(stores["otherThirdPartyCount"], 1)
        self.assertEqual(len(stores["cnBundles"]), 1)
        self.assertEqual({r["binary"] for r in tools}, {"cloudflared", "rclone"})
        self.assertNotIn(SECRET, json.dumps([stores, tools]))
        rc, r = invoke(
            scan,
            [
                "--source",
                "storage",
                "--http-storage-dir",
                hs,
                "--source",
                "clis",
                "--bin-dir",
                cli,
                "--no-apps",
                "--details",
            ],
        )
        self.assertEqual(rc, 0, r)

    def test_restricted_source_incomplete(self):
        for argv in (
            ["--source", "legacy", "--legacy-config", self.tmp / "missing"],
            ["--source", "storage", "--http-storage-dir", self.tmp / "missing"],
        ):
            rc, r = invoke(scan, ["--no-apps", *argv])
            self.assertEqual((rc, r["status"]), (1, "UNKNOWN"))
            rc, _ = invoke(scan, ["--no-apps", *argv, "--export-rules", self.out])
            self.assertNotEqual(rc, 0)
            self.assertFalse(self.out.exists())

    def test_legacy_review_has_no_other_sections_or_broad_rules(self):
        legacy = self.tmp / "private.yaml"
        safety.atomic_write(
            legacy,
            "proxies:\n  - password: "
            + SECRET
            + "\nrules:\n  - DOMAIN,example.cn,DIRECT\n  - IP-CIDR,10.0.0.0/8,DIRECT\n"
            "  - DOMAIN-SUFFIX,openai.com,DIRECT\n  - PROCESS-NAME,foo,DIRECT\n"
            "  - GEOIP,CN,DIRECT\n  - DOMAIN,other.cn,PROXY\ndns:\n  - DOMAIN,widen.cn,DIRECT\n",
        )
        rc, r = invoke(
            scan,
            [
                "--no-apps",
                "--source",
                "legacy",
                "--legacy-config",
                legacy,
                "--include",
                "legacy_direct",
                "--export-rules",
                self.out,
            ],
        )
        self.assertEqual(rc, 0, r)
        self.assertEqual(safety.read_text(self.out), "DOMAIN,example.cn,DIRECT\n")
        self.assertGreaterEqual(r["unsupportedOrDuplicate"], 1)

    def test_live_connection_summary(self):
        source = {
            "connections": [
                {
                    "metadata": {"host": domain, "process": SECRET},
                    "chains": [chain],
                    "upload": 100,
                    "download": 50,
                    "rule": "Match",
                }
                for domain, chain in (
                    ("example.cn", "Proxy"),
                    ("another.invalid", "Proxy"),
                    ("claude.ai", "DIRECT"),
                    ("blocked.cn", "REJECT"),
                    ("sensitive.cn", ""),
                    ("192.0.2.1", "DIRECT"),
                )
            ]
        }
        text = (
            "COMMAND PID USER FD TYPE DEVICE SIZE NODE NAME\n"
            "Fixture 2 user fd ipv4 test 0 TCP 192.0.2.3:01->192.0.2.1:99\n"
            "Other 3 user fd ipv4 test 0 TCP 127.0.0.1:210->127.0.0.1:99\n"
        )
        with (
            patch.object(scan.runtime_io, "request", return_value=source),
            patch.object(scan.subprocess, "run", return_value=SimpleNamespace(stdout=text, returncode=0)),
        ):
            live = scan.detect_clash_live_connections()
            self.assertEqual(len(live["cnTrafficHittingProxy"]), 1)
            self.assertEqual(len(live["overseasHittingDirect"]), 1)
            self.assertEqual(len(live["topMatchProxyDomains"]), 1)
            rc, r = invoke(scan, ["--no-apps", "--source", "live"])
            self.assertEqual(rc, 0, r)
            self.assertEqual(r["activeProcesses"], 1)
            self.assertEqual(r["protectedDirectObservations"], 1)
            self.assertNotIn("example.cn", json.dumps(r))

    def test_live_unavailable(self):
        with (
            patch.object(scan.runtime_io, "request", side_effect=PermissionError()),
            patch.object(scan.subprocess, "run", side_effect=OSError()),
        ):
            self.assertEqual(invoke(scan, ["--source", "live", "--no-apps"])[0], 1)

    def test_sensitive_sources_do_not_alias(self):
        for args in (
            ["--bin-dir", self.tmp],
            ["--http-storage-dir", self.tmp],
            ["--legacy-config", self.tmp],
            ["--source", "live", "--skip-live-net"],
            ["--no-apps"],
            ["--history-file", self.tmp],
        ):
            self.assertEqual(invoke(scan, args)[0], 2)

    def test_selected_browser_domains_only(self):
        source = self.tmp / "Bookmarks"
        roots = [
            {"type": "url", "url": u}
            for u in (
                "https://example.cn/" + SECRET,
                "https://claude.ai",
                "https://another.invalid/1",
                "https://another.invalid/2",
            )
        ]
        safety.atomic_write(source, json.dumps({"roots": {"x": {"children": roots}}}))
        rc, r = invoke(
            scan,
            [
                "--source",
                "bookmarks",
                "--history-file",
                source,
                "--no-apps",
                "--details",
                "--export-rules",
                self.out,
                "--include",
                "browser_cn",
            ],
        )
        self.assertEqual(rc, 0, r)
        self.assertEqual(safety.read_text(self.out), "DOMAIN-SUFFIX,example.cn,DIRECT\n")
        self.assertNotIn("claude.ai", json.dumps(r))

    def make_history(self):
        path = self.tmp / "History"
        connection = sqlite3.connect(path)
        self.addCleanup(connection.close)
        self.assertEqual(connection.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
        connection.execute("PRAGMA wal_autocheckpoint=0")
        connection.executescript(
            "CREATE TABLE urls(id INTEGER, url TEXT);CREATE TABLE visits(url INTEGER, visit_time INTEGER);"
        )
        connection.execute("INSERT INTO urls VALUES (1,?)", ("https://sample.cn/" + SECRET,))
        connection.executemany(
            "INSERT INTO visits VALUES (1,?)",
            [(int((scan.time.time() + 11644473600 - i) * 1e6),) for i in (10, 20, 30)],
        )
        connection.commit()
        self.assertGreater(Path(str(path) + "-wal").stat().st_size, 0)
        return path, connection

    def test_read_recent_wal_snapshot_and_cleanup(self):
        path, _ = self.make_history()
        args = ["--scan-browser-history", "--history-file", path, "--no-apps", "--details"]
        before = scan.history_signature(path)
        real_copy = scan.copy_history_part
        stages = []

        def inspect_files(source, dest):
            real_copy(source, dest)
            self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
            self.assertEqual(dest.parent.stat().st_mode & 0o777, 0o700)
            stages.append(dest.parent)

        with patch.object(scan, "copy_history_part", inspect_files):
            rc, result = invoke(scan, args)
        self.assertEqual(rc, 0, result)
        self.assertEqual(result["domains"], [{"domain": "sample.cn", "visits": 3}])
        self.assertEqual(before, scan.history_signature(path))
        self.assertTrue(stages and not any(p.exists() for p in stages))

    def test_database_mutation_between_parts_refuses_export(self):
        path, connection = self.make_history()
        real_copy = scan.copy_history_part

        def busy(source, dest):
            real_copy(source, dest)
            if source == path:
                connection.execute("INSERT INTO visits VALUES (1,1)")
                connection.commit()

        with patch.object(scan, "copy_history_part", busy):
            rc, result = invoke(
                scan,
                [
                    "--no-apps",
                    "--scan-browser-history",
                    "--history-file",
                    path,
                    "--include",
                    "browser_cn",
                    "--export-rules",
                    self.out,
                ],
            )
        self.assertNotEqual(rc, 0)
        self.assertEqual(result["reason"], "EMPTY_OR_INCOMPLETE_CANDIDATES")
        self.assertFalse(self.out.exists())

    def test_duplicate_history_source_not_counted_twice(self):
        path, _ = self.make_history()
        rc, result = invoke(
            scan,
            [
                "--no-apps",
                "--scan-browser-history",
                "--history-file",
                path,
                "--history-file",
                path,
                "--details",
            ],
        )
        self.assertEqual((rc, result["status"]), (1, "UNKNOWN"))
        self.assertEqual(result["domains"][0]["visits"], 3)
        self.assertEqual(result["unavailableBrowserSources"], 1)

    def test_symlinked_sources_and_missing_selected_dirs_are_incomplete(self):
        directory = self.tmp / "apps"
        (directory / "Feishu.app").mkdir(parents=True)
        linked = self.tmp / "alias"
        linked.symlink_to(directory)
        for path in (linked, self.tmp / "missing"):
            for args, scope in (
                (["--apps-dir", path], "apps"),
                (["--no-apps", "--source", "clis", "--bin-dir", path], "clis"),
            ):
                rc, result = invoke(scan, args)
                self.assertEqual((rc, result["inventoryGaps"]), (1, [scope]))
                self.assertEqual(result["candidateCount"], 0)

    def test_restricted_dev_source_not_assumed_empty(self):
        safety.atomic_write(self.tmp / ".npmrc", SECRET)
        with patch.object(scan.safety, "read_text", side_effect=PermissionError("private")):
            items = set()
            self.assertFalse(scan.detect_dev_mirrors(gaps=items))
            self.assertEqual(items, {"dev"})

    def test_no_export_without_distinct_rules_scope(self):
        with patch.object(scan, "scan_environment", side_effect=AssertionError("inventory not allowed")):
            rc, result = invoke(scan, ["--export-rules", self.out])
        self.assertEqual((rc, result["reason"]), (2, "SELECT_EXPORT_SCOPE"))
        self.assertFalse(self.out.exists())
