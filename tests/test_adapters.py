"""Bounded responses, fake system commands, real policy decisions and no network."""

import contextlib
import io
import json
import os
import stat
import sys
import subprocess
from types import SimpleNamespace as NS
from unittest.mock import patch

from test_safety import Fixtures, SECRET, safety, checks
from test_evidence import health_data, inspect_model, Model
import deployment
import entry
import guard_evidence as guard
import platform_state as host
import runtime_io
import trust


class ReadOnlyAdapters(Fixtures):
    def test_guard_permissions_match_upstream(self):
        directory = NS(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        endpoint = NS(st_uid=os.getuid(), st_mode=stat.S_IFSOCK | 0o600)
        checks.validate_guard_socket(directory, endpoint)
        for owner, pm, item, sm in (
            (501, 0o755, os.getuid(), 0o600),
            (0, 0o777, os.getuid(), 0o600),
            (0, 0o755, os.getuid() + 1, 0o600),
            (0, 0o755, os.getuid(), 0o644),
        ):
            with self.assertRaises(safety.Refusal):
                checks.validate_guard_socket(
                    NS(st_uid=owner, st_mode=stat.S_IFDIR | pm), NS(st_uid=item, st_mode=stat.S_IFSOCK | sm)
                )

    def test_guard_socket_is_status_only(self):
        with patch.object(checks, "guard_endpoint"), patch.object(checks.socket, "socket") as factory:
            mock = factory.return_value.__enter__.return_value
            mock.recv.side_effect = [b'{"phase":', b'"GUARDED"}\n']
            self.assertEqual(checks.read_guard()["phase"], "GUARDED")
            mock.sendall.assert_called_once_with(b'{"action":"status"}\n')
            for raw in (b"{}", b"[]\n", b'{"a":1,"a":2}\n', b"bad\n", b"x" * (2**20)):
                mock.recv.side_effect = [raw, b""]
                with self.assertRaises(ValueError):
                    checks.read_guard()

    def test_launch_daemon_without_activation(self):
        with (
            patch.object(checks, "guard_endpoint"),
            patch.object(checks, "read_guard", return_value=health_data()),
        ):
            self.assertEqual(guard.service_status(lambda a: (0, "state = running", ""))["phase"], "GUARDED")
            with self.assertRaises(safety.Refusal):
                guard.service_status(lambda a: (0, "state = not running", ""))

    def test_santa_status_and_extension(self):
        app = self.tmp / "Santa.app"
        safety.atomic_write(app / "Contents/MacOS/santactl", "stub")
        enabled = "* * ZMCG7MLDV9 com.northpolesec.santa.daemon (1) [activated enabled]"

        def status(line, response):
            def runner(argv, **kw):
                if argv[0] == "/usr/bin/systemextensionsctl":
                    return 0, line, ""
                self.assertEqual(argv[1:], ["status", "--json"])
                return 0, response, SECRET

            with patch.object(trust, "verify_app"), patch.object(trust, "signature"):
                return {k["id"]: k["state"] for k in guard.santa(runner, lambda product: app)}

        self.assertEqual(set(status(enabled, '{"daemon":{"mode":"Monitor"}}').values()), {"PASS"})
        self.assertEqual(status(enabled, "{}")["santa_service"], "UNKNOWN")
        for raw in (
            '{"daemon":{"mode":"Unknown (4)"}}',
            '{"daemon":{"mode":false}}',
            '{"daemon":{"mode":1}}',
        ):
            self.assertEqual(status(enabled, raw)["santa_service"], "UNKNOWN")
        self.assertEqual(status(enabled.replace("enabled", "disabled"), "{}")["santa_extension"], "FAIL")
        self.assertEqual(status(enabled.replace("ZMCG7MLDV9", "WRONG"), "{}")["santa_extension"], "FAIL")
        self.assertEqual(guard.santa(None, lambda product: None)[0]["state"], "FAIL")

    def test_guard_safety_fresh_at_completion(self):
        m = Model(True)

        def state():
            m.guard_reads += 1
            obj = health_data()
            if m.guard_reads == 2:
                obj["checks"][0]["status"] = "failed"
            return obj

        m.guard_state = state
        self.assertIn("guard_selftest", inspect_model(m)["failed"])

    def test_guard_controller_must_be_same(self):
        for k in ("controller", "originalConfig"):
            m = Model(True)
            m.guard["proxyClient"][k] = "/private/other/"
            self.assertIn("guard_state", inspect_model(m)["failed"])

    def test_guard_pause_readback(self):
        self.assertFalse(
            host.guarded_status(
                lambda: {"phase": "PAUSED", "networkReleased": True, "networkMaintenance": None}
            )
        )
        self.assertIsNone(host.guarded_status(lambda: {"phase": "PAUSED", "networkReleased": True}))
        self.assertIsNone(host.guarded_status(lambda: {"error": "denied"}))

    def test_controller_read_only_bounded_and_closed(self):
        @contextlib.contextmanager
        def fake_fd(p):
            yield 17, "demo.sock"

        with (
            patch.object(safety, "parent_fd", fake_fd),
            patch.object(runtime_io.os, "stat", return_value=NS(st_uid=0, st_mode=stat.S_IFSOCK | 0o600)),
            patch.object(runtime_io.os, "fstat", return_value=NS(st_uid=0, st_mode=stat.S_IFDIR | 0o755)),
            patch.object(runtime_io, "LocalController") as factory,
        ):
            client = factory.return_value
            response = client.getresponse.return_value
            for status, raw in (
                (200, b'{"version":"v1.19.33"}'),
                (401, b"{}"),
                (200, b"[]"),
                (200, b"x" * (runtime_io.LIMIT + 1)),
                (200, b"{} garbage"),
            ):
                response.status = status
                response.read.return_value = raw
                if raw.startswith(b'{"version"'):
                    self.assertEqual(runtime_io.request("/version")["version"], "v1.19.33")
                else:
                    with self.assertRaises(ValueError):
                        runtime_io.request("/version")
                self.assertEqual(client.request.call_args.args[:2], ("GET", "/version"))
            self.assertEqual(client.close.call_count, 5)

    def test_no_user_environment_in_subprocess(self):
        with (
            patch.dict(os.environ, {"HTTP_PROXY": SECRET, "DYLD_INSERT_LIBRARIES": SECRET}),
            patch.object(subprocess, "run", return_value=NS(returncode=0, stdout="ok", stderr="")) as run,
        ):
            self.assertEqual(checks.run(["/bin/ps"])[0], 0)
            self.assertNotIn(SECRET, json.dumps(run.call_args.kwargs))
            run.side_effect = OSError(5, SECRET)
            self.assertIsNone(checks.run(["/bin/ps"])[0])

    def test_all_dispatch_routes_with_fixtures(self):
        for args in (
            ["claude", "--logout-guide", "code"],
            ["system", "--dry-run"],
            ["audit", "--mode", "local"],
            ["deps", "santa", "--dry-run"],
        ):
            buf = io.StringIO()
            with (
                patch.object(sys, "argv", ["entry.py", *args]),
                patch.object(trust, "installed", return_value=None),
                patch.object(
                    deployment.Backend, "dns", return_value="resolver #1\n nameserver[0] : 192.0.2.3"
                ),
                contextlib.redirect_stdout(buf),
            ):
                code = safety.cli(entry.main)
            self.assertEqual(code, 0, buf.getvalue())
        for args in ([], ["unknown"]):
            with patch.object(sys, "argv", ["entry.py", *args]), self.assertRaises(safety.Refusal):
                entry.main()

    def test_changing_runtime_or_ambiguous_order_is_unknown(self):
        m = Model(False)
        first = m.runtime

        def read():
            data = first()
            if m.socket_reads > 1:
                data["configs"]["ipv6"] = True
            return data

        m.runtime = read
        self.assertEqual(inspect_model(m, "basic")["status"], "UNKNOWN")

    def test_scoped_egress_needs_both_timezone_and_ip(self):
        backend = Model(False)
        req = {"expected_ip": "192.0.2.123", "expected_dns": ["198.18.0.2"]}
        result = inspect_model(backend, "basic", spec=req)
        self.assertIn("egress", result["unknown"])
        self.assertFalse(any(a[0] == "/usr/bin/curl" for a in backend.calls))

    def test_timezone_and_platform_missing(self):
        b = deployment.Backend(lambda a: (1, "", ""))
        self.assertIsNone(b.platform())
        self.assertIsNone(b.wake())

        def runner(a):
            if "kern.waketime" in a:
                return 0, "{ sec = 100, usec = 1 }", ""
            if "hw.optional.arm64" in a:
                return 0, "1", ""
            return 0, "14.2.1", ""

        b = deployment.Backend(runner)
        self.assertTrue(b.platform())
        self.assertEqual(b.wake(), 100)

    def test_same_content_different_settings_inode_blocks_merge(self):
        import claude_data

        runner = lambda a: (0, "fixture", "")
        d = claude_data.LocalData(self.tmp, runner, lambda: False)
        target = self.tmp / ".claude/settings.json"
        safety.atomic_write(target, "{}")
        spec = {"target": "permission_rule", "slot": "a" * 32}
        before = d.context(spec)
        target.rename(target.parent / "original.json")
        safety.atomic_write(target, "{}")
        self.assertNotEqual(before, d.context(spec))
