"""Tests use only generated profiles, toy application names and private fake snapshots."""

import json
from unittest.mock import patch

from test_safety import Fixtures, invoke, PAIR, mac, scan, safety
import routing
import runtime_io


class RoutePolicy(Fixtures):
    def build(self, args=(), data=PAIR):
        return invoke(mac, ["--input-json", "-", "-o", self.out, *args], data)

    def test_default_no_subscription_and_only_chain_selected(self):
        rc, r = self.build()
        self.assertEqual(rc, 0, r)
        self.assertFalse(r["airportSub"]["enabled"])
        text = safety.read_text(self.out)
        self.assertEqual(r["profileSha256"], safety.digest(text.encode()))
        rules = routing.rule_rows(text)
        expect = routing.protected_rows(mac.PROTECTED_HOME_IP_DOMAINS)
        self.assertEqual(rules[: len(expect)], expect)
        group = text.split("proxy-groups:\n")[-1].split("\nrules:\n")[0]
        self.assertIn("落地节点", group)
        self.assertNotIn("前置节点", group)

    def test_conflicting_groups(self):
        data = {**PAIR, "subscriptions": ["https://example.invalid/sub"]}
        for a, b in (
            ("DOMAIN,doc.example.org,DIRECT", "DOMAIN-SUFFIX,example.org"),
            ("DOMAIN-SUFFIX,example.org,DIRECT", "DOMAIN,doc.example.org"),
            ("DOMAIN,example.org,DIRECT", "DOMAIN,EXAMPLE.ORG."),
            ("DOMAIN-SUFFIX,example.org,DIRECT", "DOMAIN-SUFFIX,other.example.org"),
        ):
            rc, r = self.build(["--extra-direct", a, "--extra-sub-rule", b], data)
            self.assertNotEqual(rc, 0)
            self.assertEqual(r["reason"], "CONFLICTING_DOMAIN_POLICY")
            self.assertFalse(self.out.exists())

    def test_inherited_direct_and_custom_group_conflict(self):
        rc, r = self.build(
            ["--extra-sub-rule", "DOMAIN,docs.apple.com"],
            {**PAIR, "subscriptions": ["https://example.invalid/sub"]},
        )
        self.assertEqual(r["reason"], "CONFLICTING_DOMAIN_POLICY")
        self.assertFalse(self.out.exists())

    def test_mutated_rule_order(self):
        self.build()
        rules = routing.rule_rows(safety.read_text(self.out))
        front = routing.protected_rows(mac.PROTECTED_HOME_IP_DOMAINS)
        original = rules[len(front) :]
        for invalid in (
            [rules[-1]] + rules[:-1],
            rules[:2] + ["MATCH,DIRECT"] + rules[2:],
            rules[:-1] + ["DOMAIN-KEYWORD,ai,DIRECT", rules[-1]],
            rules[2:] + rules[:2],
            rules + ["MATCH,PROXY"],
        ):
            with self.assertRaises(safety.Refusal):
                routing.check_order(invalid, mac.PROTECTED_HOME_IP_DOMAINS, "test", original)

    def test_scan_confirm_apply_exactly_once(self):
        (self.tmp / "Feishu.app").mkdir()
        snap = self.tmp / "candidates.txt"
        rc, report = invoke(scan, ["--apps-dir", self.tmp, "--export-rules", snap, "--include", "feishu"])
        self.assertEqual(rc, 0, report)
        self.assertEqual(report["catalogProcesses"], 1)
        self.assertEqual(snap.stat().st_mode & 0o777, 0o600)
        args = ["--extra-direct-file", snap, "--extra-direct-sha256", report["snapshotSha256"]]
        self.assertNotEqual(self.build(args)[0], 0)
        with patch.object(scan, "discover_installed_apps", side_effect=AssertionError()):
            rc, result = self.build([*args, "--approve-catalog-processes"])
        self.assertEqual(rc, 0, result)
        self.assertEqual(result["approvedProcessCount"], 1)
        self.assertIn(safety.read_text(snap).strip(), safety.read_text(self.out))

    def test_no_expansion_after_approval(self):
        snap = self.tmp / "review"
        safety.atomic_write(snap, "DOMAIN,example.org,DIRECT\n")
        sha = safety.digest(snap.read_bytes())
        self.assertNotEqual(self.build(["--extra-direct-file", snap])[0], 0)
        snap.write_text("DOMAIN,other.invalid,DIRECT\n")
        rc, r = self.build(["--extra-direct-file", snap, "--extra-direct-sha256", sha])
        self.assertEqual(r["reason"], "SNAPSHOT_CHANGED")
        self.assertFalse(self.out.exists())

    def test_snapshot_cannot_enable_unknown_process(self):
        snap = self.tmp / "review"
        safety.atomic_write(snap, "PROCESS-PATH-REGEX,.*,DIRECT\n")
        sha = safety.digest(snap.read_bytes())
        self.assertNotEqual(
            self.build(
                ["--extra-direct-file", snap, "--extra-direct-sha256", sha, "--approve-catalog-processes"]
            )[0],
            0,
        )
        self.assertFalse(self.out.exists())

    def test_preset_has_no_permissions(self):
        for i, field in enumerate(
            ("allow_interruption", "keychain", "subscription", "password", "assumeApproved")
        ):
            source = self.tmp / str(i)
            safety.atomic_write(source, json.dumps({field: True}))
            self.assertNotEqual(self.build(["--preset", source])[0], 0)
        good = self.tmp / "good"
        safety.atomic_write(good, '{"omit":["apple","tailscale"],"categories":[]}')
        self.assertEqual(self.build(["--preset", good])[0], 0)
        self.assertNotIn("DOMAIN-SUFFIX,apple.com,DIRECT", safety.read_text(self.out))

    def test_failed_kernel_check_preserves_destination(self):
        safety.atomic_write(self.out, "original")
        with patch.object(routing, "kernel_test", side_effect=safety.Refusal("KERNEL_TEST_NOT_CONFIRMED")):
            rc, r = self.build(["--test-mihomo"])
            self.assertNotEqual(rc, 0)
            self.assertEqual(r["reason"], "KERNEL_TEST_NOT_CONFIRMED")
        self.assertEqual(safety.read_text(self.out), "original")

    def test_single_node(self):
        rc, r = self.build(data={"single": PAIR["landing"]})
        self.assertEqual(rc, 0, r)
        self.assertFalse(r["routeguardCompatible"])
        self.assertNotIn("dialer-proxy:", safety.read_text(self.out))

    def test_select_only_bookmarks(self):
        source = self.tmp / "Bookmarks"
        source.write_text('{"roots":{"other":{"type":"url","url":"https://fixture.cn/private"}}}')
        with patch.object(scan, "discover_installed_apps", side_effect=AssertionError()):
            rc, r = invoke(scan, ["--no-apps", "--source", "bookmarks", "--history-file", source])
        self.assertEqual(rc, 0, r)
        self.assertFalse(r["history"])
        self.assertFalse(r["appsSelected"])
        self.assertNotIn("fixture", json.dumps(r))

    def test_failed_history_not_clean(self):
        path = self.tmp / "History"
        path.write_text("bad sqlite")
        rc, r = invoke(scan, ["--no-apps", "--scan-browser-history", "--history-file", path])
        self.assertEqual(rc, 1)
        self.assertEqual(r["status"], "UNKNOWN")
        self.assertEqual(r["unavailableBrowserSources"], 1)

    def test_controller_rejects_unknown_endpoints(self):
        for path in ("/configs?force=true", "/restart", "/rules/disable", "http://127.0.0.1:80"):
            with self.assertRaises(safety.Refusal):
                runtime_io.request(path)

    def test_runtime_yaml_refuses_aliases_and_duplicates(self):
        for raw in (b"a: &alias [one]\nb: *alias", b"a: 1\na: 2", b"a: !!python/object/new:os.system []"):
            with self.assertRaises(safety.Refusal):
                runtime_io.yaml_document(raw)
