"""Real temporary files. Neither URLs nor device sessions are contacted."""

import json
import sys
import unittest
from unittest.mock import patch
from test_safety import Fixtures, PAIR, SECRET, safety, ios, invoke

VERSIONS = [
    "--client-version",
    "singbox=1.12.20",
    "--client-version",
    "stash=3.3.0",
    "--client-version",
    "shadowrocket=2.2.94",
]


class IOS(Fixtures):
    def render(self, client, args, data=PAIR):
        return invoke(ios, ["--input-json", "-", "--output", self.out, "--client", client, *args], data)

    def test_require_versions_before_export(self):
        for client, args in (
            ("singbox", []),
            ("stash", ["--client-version", "3.2.4"]),
            ("singbox", ["--client-version", "1.11.0"]),
            ("all", ["--client-version", "1.12.20"]),
            ("shadowrocket", ["--client-version", "2.2.94"]),
            ("all", VERSIONS),
            ("all", VERSIONS[:-2]),
        ):
            rc, r = self.render(client, args)
            self.assertNotEqual(rc, 0, r)
            self.assertFalse(self.out.exists())

    def test_unreviewed_stash_rejected_in_preview(self):
        rc, report = self.render("stash", ["--client-version", "3.2.4", "--check-only"])
        self.assertNotEqual(rc, 0)
        self.assertEqual(report["reason"], "UNREVIEWED_CLIENT_SERIES")
        self.assertFalse(self.out.exists())

    def test_do_not_emit_unsupported_http_network(self):
        rc, r = self.render(
            "singbox",
            ["--client-version", "1.13.0"],
            {
                "single": {
                    "type": "http",
                    "server": "proxy.invalid",
                    "port": 443,
                    "tls": True,
                    "sni": "proxy.invalid",
                }
            },
        )
        self.assertEqual(rc, 0, r)
        obj = json.loads(safety.read_bytes(self.out))
        self.assertEqual(obj["dns"]["rules"][0]["rcode"], "NXDOMAIN")
        self.assertNotIn("network", obj["outbounds"][1])
        self.assertEqual(obj["outbounds"][1]["tls"]["server_name"], "proxy.invalid")
        self.assertEqual(obj["route"]["rules"][-1], {"network": "udp", "action": "reject"})
        self.assertEqual(r["deviceImport"], "UNKNOWN")

    def test_reject_dropped_properties(self):
        base = {"server": "test.invalid", "port": 1234, "password": SECRET}
        for kind, extra in (
            ("hysteria2", {"up": 2}),
            ("hysteria2", {"obfs": "other", "obfs-password": "xx"}),
            ("socks5", {"username": "x", "tls": True}),
            ("http", {"username": "x", "tls": True, "alpn": ["h2"]}),
            ("socks5", {"username": "ambiguous@"}),
        ):
            rc, r = self.render(
                "all",
                [*VERSIONS, "--allow-non-routeguard", "--allow-manual-chain"],
                {**PAIR, "front": {**base, "type": kind, **extra}},
            )
            self.assertNotEqual(rc, 0, r)
            self.assertFalse(self.out.exists())

    def test_output_collision_does_not_overwrite(self):
        safety.atomic_write(self.out, "old")
        rc, _ = self.render("all", [*VERSIONS, "--allow-manual-chain"])
        self.assertNotEqual(rc, 0)
        self.assertEqual(self.out.read_text(), "old")

    def test_interrupted_multi_output_no_partial_bundle(self):
        write = safety.atomic_write
        count = [0]

        def fault(*args, **kwargs):
            count[0] += 1
            if count[0] == 3:
                raise OSError(28, "disk full")
            return write(*args, **kwargs)

        with patch.object(safety, "atomic_write", fault):
            rc, r = self.render("all", [*VERSIONS, "--allow-manual-chain"])
        self.assertEqual(count[0], 3)
        self.assertNotEqual(rc, 0)
        self.assertFalse(list(self.tmp.iterdir()))

    @unittest.skipUnless(sys.platform == "darwin", "atomic directory publication")
    def test_all_or_nothing(self):
        rc, r = self.render("all", [*VERSIONS, "--allow-manual-chain"])
        self.assertEqual(rc, 0, r)
        self.assertEqual(r["written"], 4)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o700)
        self.assertEqual(len(list(self.out.iterdir())), 4)
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in self.out.iterdir()))
        self.assertTrue(r["manualChainRequired"])

    def test_zero_server_calls(self):
        with patch("socket.socket", side_effect=AssertionError("unexpected server")):
            for client in ("singbox", "stash", "shadowrocket", "all"):
                rc, r = self.render(client, ["--serve-qr", "--check-only"])
                self.assertEqual(rc, 2)
                self.assertEqual(r["reason"], "HTTP_DELIVERY_DISABLED")
