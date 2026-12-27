"""Allowlisted macOS command emulator. No host network or admin command runs."""

import io
import os
import sys
import json
import tempfile
import unittest
import contextlib
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "skills/mac-env-hardening/scripts"
sys.path.insert(0, str(SCRIPTS))
import safety
import journal
import platform_state as host
import system_ops as system

UUID = "11111111-2222-3333-4444-555555555555"


def spec(changes=None, **opts):
    options = dict.fromkeys(system.OPTIONS, False)
    options.update(personal_device=True, allow_interruption=True, recovery_ready=True)
    options.update(opts)
    return {
        "service": UUID,
        "options": options,
        "changes": changes or {**dict.fromkeys(system.PROXIES, "off"), "ipv6": "off", "dns": "automatic"},
    }


class Commands:
    def __init__(self):
        self.calls = []
        self.writes = []
        self.enroll = "Enrolled via DEP: No\nMDM enrollment: No"
        self.name = "Fixture LAN"
        self.state = {
            "webproxy": "Yes",
            "securewebproxy": "Yes",
            "socksfirewallproxy": "Yes",
            "autoproxy": "Yes",
            "ipv6": "Automatic",
            "dns": ["192.0.2.1"],
        }
        self.missing = None
        self.fail = self.lie = None
        self.changed = None
        self.pm = {"-b": 10, "-c": 15}

    def __call__(self, args, **kw):
        self.calls.append(args)
        cmd = args[0]
        if self.missing == cmd:
            return 1, "", "permission denied"
        if cmd == "/usr/bin/profiles":
            text = self.enroll
        elif cmd == "/usr/sbin/scutil":
            key = kw["stdin"].splitlines()[0]
            if key.startswith("list "):
                text = "subKey [0] = Setup:/Network/Service/" + UUID
            elif key.endswith("/Interface"):
                text = "DeviceName : en0"
            elif key.endswith(UUID):
                text = "UserDefinedName : " + self.name
            elif key.endswith("Global/IPv4"):
                text = "PrimaryService : " + UUID
            elif key.endswith("/IPv4"):
                text = "InterfaceName : en0\nRouter : 192.0.2.2"
            else:
                raise AssertionError(args)
        elif cmd == "/usr/sbin/sysctl":
            text = "version-" + args[-1]
        elif cmd == "/usr/bin/pmset":
            text = (
                "Battery Power:\n  sleep  "
                + str(self.pm["-b"])
                + "\nAC Power:\n  sleep  "
                + str(self.pm["-c"])
            )
        elif cmd == system.NETWORKSETUP:
            opt = args[1]
            if opt == "-listallnetworkservices":
                text = "An asterisk (*) means disabled\n" + self.name + "\nOther"
            else:
                assert args[2] == self.name
                if opt == "-getinfo":
                    text = "IPv6: " + self.state["ipv6"]
                elif opt == "-getdnsservers":
                    text = (
                        "\n".join(self.state["dns"])
                        or "There aren't any DNS Servers set on " + self.name + "."
                    )
                else:
                    key = opt[4:].replace("autoproxyurl", "autoproxy")
                    text = (
                        "Enabled: " + self.state[key] + "\n" + ("URL: " if key == "autoproxy" else "Server: ")
                    )
                    text += "https://sensitive.invalid/private" if self.changed != key else "other"
        elif cmd == "/usr/bin/sudo":
            assert args[1] == "-n" and args[2] in (system.NETWORKSETUP, "/usr/bin/pmset")
            self.writes.append(args)
            if len(self.writes) == self.fail:
                return 1, "", "not allowed"
            if len(self.writes) == self.lie:
                return 0, "", ""
            if args[2] == "/usr/bin/pmset":
                assert args[4] == "sleep"
                self.pm[args[3]] = int(args[5])
                return 0, "", ""
            assert args[4] == self.name
            flag = args[3]
            if flag == "-setdnsservers":
                self.state["dns"] = [] if args[5:] == ["Empty"] else args[5:]
            elif flag.startswith("-setv6"):
                self.state["ipv6"] = {"-setv6automatic": "Automatic", "-setv6off": "Off"}[flag]
            else:
                name = flag[4:-5]
                assert name in self.state
                self.state[name] = {"on": "Yes", "off": "No"}[args[-1]]
            return 0, "", ""
        else:
            raise AssertionError(args)
        return 0, text, ""


class SystemContracts(unittest.TestCase):
    def setUp(self):
        self.fixture = Commands()
        self.blocked = False
        self.adapter = system.MacSystem(self.fixture, lambda: self.blocked)
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name).resolve() / "state"
        p = patch.dict(os.environ, {"SSH_CONNECTION": "", "SSH_TTY": ""})
        p.start()
        self.addCleanup(p.stop)
        e = patch.object(os, "geteuid", return_value=501)
        e.start()
        self.addCleanup(e.stop)

    def plan(self, selection=None):
        self.row = journal.preview(self.adapter, selection or spec(), persist=True, root=self.root)
        return self.row

    def act(self, action="apply"):
        return journal.execute(
            self.adapter,
            self.row["plan_id"],
            action,
            self.row["rollback_confirm" if action == "rollback" else "confirm"],
            root=self.root,
        )

    def test_plan_all_six_and_restore(self):
        original = dict(self.fixture.state)
        self.assertEqual(self.plan()["changes"], 6)
        self.assertEqual(self.fixture.writes, [])
        self.assertNotIn("sensitive", next(self.root.iterdir()).read_text())
        self.assertEqual(self.act()["status"], "PASS")
        self.assertEqual(len(self.fixture.writes), 6)
        self.assertEqual(self.fixture.state["dns"], [])
        self.assertEqual(self.act("rollback")["status"], "RESTORED")
        self.assertEqual(original, self.fixture.state)
        self.assertTrue(all(cmd[4] == "Fixture LAN" for cmd in self.fixture.writes))

    def test_dns_automatic_differs_from_empty_and_explicit(self):
        self.assertIsNone(system.parse_dns("", "x"))
        self.assertIsNone(system.parse_dns("There aren't any DNS Servers set on other.", "x"))
        self.fixture.state["dns"] = []
        self.plan(spec({"dns": ["192.0.2.99"]}))
        self.assertEqual(self.act()["status"], "PASS")
        self.assertEqual(self.act("rollback")["status"], "RESTORED")
        self.assertEqual(self.fixture.writes[-1][-1], "Empty")

    def test_no_readback_match(self):
        self.fixture.lie = 2
        self.plan()
        self.assertEqual(self.act()["reason"], "READBACK_MISMATCH")
        self.assertEqual(len(self.fixture.writes), 2)

    def test_six_failure_positions(self):
        for n in range(1, 7):
            new = Commands()
            new.fail = n
            self.adapter = system.MacSystem(new, lambda: False)
            self.plan()
            self.assertEqual(self.act()["reason"], "WRITE_FAILED")
            self.assertEqual(len(new.writes), n)

    def test_wrong_network_and_modified_proxy(self):
        self.plan()
        self.fixture.name = "New"
        self.assertEqual(self.act()["reason"], "ENVIRONMENT_CHANGED")
        self.fixture.name = "Fixture LAN"
        self.fixture.changed = "autoproxy"
        self.assertEqual(self.act()["reason"], "EXTERNAL_CHANGE")
        self.assertFalse(self.fixture.writes)

    def test_policy_and_remote(self):
        for opt in (
            dict(personal_device=False),
            dict(no_disconnect=True),
            dict(preserve_dns=True),
            dict(remote=True),
            dict(recovery_ready=False),
            dict(allow_interruption=False),
        ):
            with self.assertRaises(safety.Refusal):
                self.plan(spec(**opt))
        with patch.dict(os.environ, {"SSH_TTY": "fixture"}), self.assertRaises(safety.Refusal):
            self.plan()
        for raw in ("", "MDM enrollment: No", "MDM enrollment: Yes (User Approved)"):
            self.fixture.enroll = raw
            with self.assertRaises(safety.Refusal):
                self.plan()
        self.assertEqual(self.fixture.writes, [])

    def test_ownership(self):
        self.assertIsNone(host.guarded_status(lambda: None))
        self.assertIsNone(host.guarded_status(lambda: {"phase": "PAUSED"}))
        self.assertTrue(host.guarded_status(lambda: {"phase": "GUARDED"}))
        self.assertFalse(
            host.guarded_status(
                lambda: {"phase": "PAUSED", "networkReleased": True, "networkMaintenance": False}
            )
        )
        for value in (None, True):
            self.blocked = value
            with self.assertRaises(safety.Refusal):
                self.plan()

    def test_unavailable_service_or_route(self):
        for name in ("/usr/sbin/scutil", "/usr/sbin/sysctl", system.NETWORKSETUP):
            self.fixture.missing = name
            with self.assertRaises(safety.Refusal):
                self.plan()
        self.assertFalse(self.fixture.writes)

    def test_explicit_preference_only(self):
        self.plan({**spec({"sleep_ac": 0}), "service": None})
        self.assertEqual(self.act()["status"], "PASS")
        self.assertEqual(self.fixture.pm, {"-b": 10, "-c": 0})
        self.assertEqual(self.act("rollback")["status"], "RESTORED")
        self.assertEqual(self.fixture.pm, {"-b": 10, "-c": 15})
        self.assertFalse(any(cmd[0] == system.NETWORKSETUP for cmd in self.fixture.calls))

    def test_service_list(self):
        self.assertEqual(
            host.inventory(self.fixture), [{"name": "Fixture LAN", "id": UUID, "interface": "en0"}]
        )

    def test_immutable_scope(self):
        with self.assertRaises(safety.Refusal):
            system.main(["--apply", "0" * 32, "--dns", "192.0.2.5"])
        with self.assertRaises(safety.Refusal):
            self.plan(spec({"dns": "automatic", "sleep_ac": 15}))
        with self.assertRaises(safety.Refusal):
            self.plan({**spec(), "service": "test\nquit"})

    def test_command_flow(self):
        def call(argv):
            buf = io.StringIO()
            with (
                contextlib.redirect_stdout(buf),
                patch.object(system, "MacSystem", return_value=self.adapter),
                patch.object(journal, "root_dir", return_value=self.root),
            ):
                rc = safety.cli(lambda: system.main(argv))
            return rc, json.loads(buf.getvalue())

        args = [
            "--service-id",
            UUID,
            "--personal-device",
            "--recovery-ready",
            "--allow-interruption",
            "--ipv6",
            "off",
        ]
        self.assertEqual(call(args)[1]["status"], "PREVIEW_ONLY")
        self.assertFalse(self.root.exists())
        _, plan = call(["--plan", *args])
        self.assertEqual(call(["--apply", plan["plan_id"]])[0], 2)
        self.assertEqual(call(["--apply", plan["plan_id"], "--confirm", plan["confirm"]])[0], 0)
        self.assertEqual(call(["--verify", plan["plan_id"]])[1]["status"], "PASS")
        self.assertEqual(
            call(["--rollback", plan["plan_id"], "--confirm", plan["rollback_confirm"]])[1]["status"],
            "RESTORED",
        )
