"""Controlled local client, RouteGuard and system evidence. Never inspect live user data."""

import argparse
import contextlib
import copy
import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch
from test_safety import Fixtures, PAIR, SECRET, safety, checks, invoke, mac
import deployment
import guard_evidence as guard
import journal
import live_profile as live
import policy
import runtime_io

NOW = 1800000000
IP = "192.0.2.123"
TARGET = {"kind": "app", "bundleID": "org.example.demo", "path": "/Applications/Fixture.app"}
NODES = [
    {"name": "front", "type": "socks5", "server": "test.invalid", "port": 9999},
    {
        "name": "last",
        "type": "socks5",
        "server": "example.invalid",
        "port": 9998,
        "udp": False,
        "dialer-proxy": "front",
    },
]


def args_for(mode, **kwargs):
    d = {
        "mode": mode,
        "expected_tz": None,
        "expected_dns": [],
        "check_ip": False,
        "check_claude_clean": False,
        "offline": False,
        "plan": False,
        "verify": None,
    }
    return argparse.Namespace(**{**d, **kwargs})


def specification(full=True):
    values = {
        "profile": "/private/fixture/profile.yaml",
        "profile_sha256": "a" * 64,
        "runtime": "service",
        "expected_dns": ["198.18.0.2"],
    }
    if full:
        values.update(targets=[TARGET], guard_cdhash="1" * 40, expected_ip=IP)
    return values


def health_data(nodes=None):
    nodes = nodes or NODES
    health = []
    for k in guard.LIMITS:
        record = {"id": k, "status": "passed", "checkedAt": NOW - 2}
        if k in guard.STARTUP:
            record.update(cadence="activation", checkedAt=NOW - 101)
        if k == "exit":
            record["evidence"] = [
                {"label": "预期出口", "value": IP},
                {"label": "service", "value": IP + " · 3 ms"},
            ]
        health.append(record)
    return {
        "phase": "GUARDED",
        "proxyClient": {
            "id": "clash-verge",
            "controller": str(runtime_io.CONTROLLER),
            "originalConfig": str(live.runtime_path("service")),
        },
        "networkReleased": False,
        "configurationRevision": "rev1",
        "guardedSince": NOW - 100,
        "protectedApps": [dict(TARGET)],
        "expectedIP": IP,
        "frontNodeID": guard.node_id(nodes[0]),
        "landingNodeID": guard.node_id(nodes[1]),
        "chain": [n["name"] for n in nodes],
        "checks": health,
    }


def verdict(data, spec=None, wake=0):
    return {k["id"]: k["state"] for k in guard.guard_rows(data, spec or specification(), NODES, NOW, wake)}


class GuardEvidence(unittest.TestCase):
    def test_current_complete_positive(self):
        self.assertEqual(set(verdict(health_data()).values()), {"PASS"})

    def test_missing_each_or_duplicate(self):
        for i in range(len(guard.LIMITS)):
            obj = health_data()
            obj["checks"].pop(i)
            self.assertEqual(verdict(obj)["guard_selftest"], "UNKNOWN")
        obj = health_data()
        obj["checks"] += [obj["checks"][0]]
        self.assertEqual(verdict(obj)["guard_selftest"], "UNKNOWN")

    def test_freshness(self):
        for key in guard.LIMITS:
            data = health_data()
            item = next(r for r in data["checks"] if r["id"] == key)
            item["checkedAt"] = NOW - 800
            self.assertEqual(verdict(data)["guard_selftest"], "UNKNOWN")
        self.assertEqual(verdict(health_data(), wake=NOW - 25)["guard_selftest"], "UNKNOWN")
        obj = health_data()
        obj["checks"][0]["checkedAt"] = NOW + 1
        self.assertEqual(verdict(obj)["guard_selftest"], "UNKNOWN")

    def test_other_app_or_chain(self):
        for field, value, key in (
            ("protectedApps", [], "guard_targets"),
            ("protectedApps", [{**TARGET, "bundleID": "org.example.other"}], "guard_targets"),
            ("protectedApps", [TARGET, TARGET], "guard_targets"),
            ("frontNodeID", "x", "two_hop"),
            ("chain", ["last", "front"], "two_hop"),
            ("networkReleased", True, "guard_state"),
            ("phase", "PAUSED", "guard_state"),
            ("proxyClient", {"id": "other"}, "guard_state"),
        ):
            obj = health_data()
            obj[field] = value
            self.assertNotEqual(verdict(obj)[key], "PASS")
            self.assertNotEqual(verdict(obj)["egress_match"], "PASS")

    def test_expected_only_is_not_actual(self):
        data = health_data()
        r = next(r for r in data["checks"] if r["id"] == "exit")
        for entries in (
            [],
            r["evidence"][:1],
            [r["evidence"][0], r["evidence"][0]],
            [r["evidence"][0], {"label": "service", "value": "timeout"}],
        ):
            r["evidence"] = entries
            self.assertEqual(verdict(data)["egress_match"], "UNKNOWN")

    def test_disagreeing_exit_evidence_fails(self):
        data = health_data()
        row = next(r for r in data["checks"] if r["id"] == "exit")
        row["evidence"].append({"label": "service2", "value": "192.0.2.96"})
        self.assertEqual(verdict(data)["egress_match"], "FAIL")
        self.assertEqual(verdict({**health_data(), "expectedIP": "192.0.2.96"})["egress_match"], "FAIL")

    def test_stale_and_failed_rows(self):
        for state, want in (("failed", "FAIL"), ("pending", "UNKNOWN"), ("previous", "UNKNOWN")):
            obj = health_data()
            obj["checks"][1]["status"] = state
            self.assertEqual(verdict(obj)["guard_selftest"], want)
            self.assertNotEqual(verdict(obj)["egress_match"], "PASS")


class Decision(Fixtures):
    def test_invalid_and_missing(self):
        plan = policy.plan("local", [], "demo")
        good = policy.stamp(plan, "current", checks.check("dns", "PASS", "OK"), "local", NOW)
        self.assertEqual(policy.decide(plan, [good], "current", NOW)["exit_code"], 0)
        self.assertEqual(policy.decide(plan, [], "current", NOW)["unknown"], ["dns"])
        for rows in (
            [good, good],
            [{**good, "id": "other"}],
            [{**good, "unknown": True}],
            [{**good, "state": "?!"}],
            [{**good, "reason": "raw address"}],
        ):
            with self.assertRaises(safety.Refusal):
                policy.decide(plan, rows, "current", NOW)

    def test_old_or_different_context(self):
        plan = policy.plan("local", [], "demo")
        good = policy.stamp(plan, "current", checks.check("dns", "PASS", "OK"), "local", NOW)
        for changed in (
            {"plan_id": "a"},
            {"revision": 2},
            {"environment": "other"},
            {"checked_at": NOW - 121},
            {"checked_at": NOW + 20},
            {"state": "NOT_APPLICABLE"},
        ):
            self.assertEqual(policy.decide(plan, [{**good, **changed}], "current", NOW)["exit_code"], 1)

    def test_private_audit_plan_immutable(self):
        base = self.tmp / "plan"
        plan = policy.plan("basic", [], "demo")
        policy.audit_plan(plan, root=base)
        self.assertEqual(policy.audit_plan(plan, plan["id"], root=base), plan)
        with self.assertRaises(safety.Refusal):
            policy.audit_plan({**plan, "spec": "changed"}, plan["id"], root=base)

    def test_offline_plan_cannot_gain_network_access_on_verify(self):
        root = self.tmp / "audit-plans"
        args = args_for("local", check_ip=True, offline=True)
        frozen = deployment.compile_request(args, {})
        policy.audit_plan(frozen, root=root)
        with (
            patch.object(journal, "root_dir", return_value=root),
            patch.object(deployment, "inspect", side_effect=AssertionError("attempted probe")),
            self.assertRaisesRegex(safety.Refusal, "AUDIT_SCOPE_CHANGED"),
        ):
            deployment.main(["--verify", frozen["id"], "--check-ip"])

    def test_explicit_target_requirements(self):
        for i, change in enumerate(
            (
                {"targets": []},
                {"guard_cdhash": ""},
                {"targets": [TARGET, TARGET]},
                {"expected_ip": "not_ip"},
                {"password": SECRET},
                {"runtime": "arbitrary"},
            )
        ):
            path = self.tmp / str(i)
            safety.atomic_write(path, json.dumps({**specification(), **change}))
            with self.assertRaises(ValueError):
                deployment.specification("full", path)
        self.assertNotIn("subscription", policy.required("full"))
        self.assertNotIn("guard_selftest", policy.required("basic"))

    def test_cli_plan_no_live_reads(self):
        source = self.tmp / "spec"
        safety.atomic_write(self.out, "synthetic")
        spec = {
            **specification(),
            "profile": str(self.out),
            "profile_sha256": safety.digest(self.out.read_bytes()),
        }
        safety.atomic_write(source, json.dumps(spec))
        buf = io.StringIO()
        with (
            patch.object(journal, "root_dir", return_value=self.tmp / "base"),
            patch.object(deployment, "inspect", side_effect=AssertionError("live probe")),
            contextlib.redirect_stdout(buf),
        ):
            rc = deployment.main(["--mode", "full", "--plan", "--spec", str(source)])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["systemWrites"], 0)
        self.assertNotIn(IP, buf.getvalue())
        self.assertNotIn("Fixture.app", buf.getvalue())


def api_rule(row):
    t, p, proxy = live.expected_rule(row)
    return {"type": t, "payload": p, "proxy": proxy, "extra": {"disabled": False, "hitCount": 2}}


class Model:
    def __init__(self, full, config=None):
        self.network = "fixture"
        self.guard = health_data()
        self.changes = False
        self.guard_changes = False
        self.socket_reads = self.network_reads = self.guard_reads = 0
        self.calls = []
        self.active = "utun1024"
        self.dns_device = self.active
        self.platform_ok = True
        self.guard_trusted = True
        self.santa_ok = True
        self.config = config or {
            "proxies": NODES,
            "proxy-groups": [{"name": "PROXY", "proxies": ["last"]}],
            "allow-lan": False,
            "ipv6": False,
            "mode": "rule",
            "find-process-mode": "always",
            "tun": {
                "enable": True,
                "device": self.active,
                "auto-route": True,
                "dns-hijack": ["any:53", "tcp://any:53"],
            },
            "dns": {"enable": True, "enhanced-mode": "fake-ip"},
            "rules": ["DOMAIN-SUFFIX,example.invalid,PROXY", "NETWORK,udp,REJECT", "MATCH,PROXY"],
        }
        self.file = copy.deepcopy(self.config)
        self.rules = [api_rule(r) for r in self.file["rules"]]
        self.info = {
            k: copy.deepcopy(self.file[k]) for k in ("ipv6", "mode", "allow-lan", "find-process-mode", "tun")
        }
        last = self.file["proxies"][-1]["name"]
        self.proxies = {n["name"]: {"type": "Socks5"} for n in self.file["proxies"]}
        self.proxies["PROXY"] = {"now": last, "all": [last]}
        if full:
            self.guard = health_data(self.file["proxies"])
            self.proxies["GUARD_FIXED_V4"] = {"type": "Socks5"}
            self.rules[:0] = [
                {
                    "type": "AND",
                    "payload": "((ProcessPathRegex,^/Fixture) && (Network,udp))",
                    "proxy": "REJECT",
                },
                {"type": "ProcessPathRegex", "payload": "^/Fixture", "proxy": "GUARD_FIXED_V4"},
            ]

    def run(self, argv, **kw):
        self.calls.append(argv)
        if argv[0] == "/sbin/route":
            dev = self.active if argv[-1] == "192.0.2.1" else self.dns_device
            return (0, "interface: " + dev, "") if dev else (1, "", "")
        if argv[0] == "/sbin/ifconfig":
            return 0, "flags=UP", ""
        if argv[0] == "/usr/bin/curl":
            return 0, json.dumps({"ip": IP, "timezone": "UTC"}), ""
        raise AssertionError(argv)

    def context(self):
        self.network_reads += 1
        return "new" if self.changes and self.network_reads > 1 else self.network

    def dns(self):
        return "resolver #1\n  nameserver[0] : 198.18.0.2\n"

    def wake(self):
        return NOW - 300

    def platform(self):
        return self.platform_ok

    def app(self):
        return Path("/fixture")

    def configuration(self, spec):
        return self.config, self.file

    def version(self, app):
        return "1.19.33"

    def runtime(self):
        self.socket_reads += 1
        return {
            "version": {"version": "v1.19.33"},
            "configs": self.info,
            "rules": {"rules": self.rules},
            "proxies": {"proxies": self.proxies},
        }

    def guard_state(self):
        self.guard_reads += 1
        if self.guard_changes and self.guard_reads > 1:
            return {**self.guard, "configurationRevision": "new"}
        return self.guard

    def guard_install(self, spec):
        return self.guard_trusted

    def santa(self):
        return [
            checks.check(k, "PASS" if self.santa_ok else "UNKNOWN", "FIXTURE")
            for k in ("santa_identity", "santa_service", "santa_extension")
        ]

    def network_plan(self, ident):
        return False


def inspect_model(model, mode="full", spec=None, **kw):
    args = args_for(mode, **kw)
    missing = {} if mode == "local" else specification(mode == "full")
    spec = spec or missing
    compiled = deployment.compile_request(args, spec)
    return deployment.inspect(compiled, args, spec, model, lambda: NOW)


class Deployment(Fixtures):
    def test_basic_and_full(self):
        for mode in ("basic", "full"):
            backend = Model(mode == "full")
            result = inspect_model(backend, mode)
            self.assertEqual(result["status"], "PASS", result["failed"] + result["unknown"])
            self.assertEqual(result["exit_code"], 0)
            self.assertEqual(len(result["stages"]), 8)
            self.assertNotIn(IP, json.dumps(result))
            self.assertNotIn("Fixture.app", json.dumps(result))
            self.assertFalse([a for a in backend.calls if "curl" in a[0]])
            if mode == "basic":
                self.assertEqual(backend.guard_reads, 0)
                self.assertEqual(result["stages"]["protection"], "NOT_APPLICABLE")

    def test_real_generated_yaml_and_live_view_model(self):
        rc, r = invoke(mac, ["--input-json", "-", "-o", self.out], PAIR)
        self.assertEqual(rc, 0)
        spec = {**specification(), "profile": str(self.out), "profile_sha256": r["profileSha256"]}
        try:
            config = live.candidate(spec)
        except safety.Refusal as ex:
            if ex.code != "PY_YAML_REQUIRED":
                raise
            self.assertEqual(inspect_model(Model(True), spec=spec)["status"], "PASS")
            with patch.object(Model, "configuration", side_effect=ex):
                result = inspect_model(Model(True), spec=spec)
                self.assertIn("profile_loaded", result["unknown"])
            return
        result = inspect_model(Model(True, config), spec=spec)
        self.assertEqual(result["status"], "PASS")
        self.assertNotIn(SECRET, json.dumps(result))

    def test_offline_no_active_request(self):
        model = Model(True)
        result = inspect_model(model, check_ip=True, offline=True)
        self.assertIn("egress_match", result["unknown"])
        self.assertIn("egress", result["unknown"])
        self.assertFalse([x for x in model.calls if "curl" in x[0]])

    def test_ordinary_request_never_substitutes_guard_exit(self):
        model = Model(True)
        model.guard["expectedIP"] = "192.0.2.9"
        with patch.object(checks, "local_timezone", return_value="UTC"):
            result = inspect_model(model, check_ip=True)
        self.assertIn("egress_match", result["failed"])
        self.assertEqual(next(k for k in result["checks"] if k["id"] == "egress")["state"], "PASS")

    def test_guard_or_network_drift_during_collection(self):
        for option in ("changes", "guard_changes"):
            model = Model(True)
            setattr(model, option, True)
            result = inspect_model(model)
            self.assertEqual(result["status"], "UNKNOWN")
            self.assertEqual(result["exit_code"], 1)

    def test_unknown_route_or_wrong_device(self):
        model = Model(False)
        model.dns_device = "en0"
        self.assertIn("dns_path", inspect_model(model, "basic")["unknown"])
        model.active = None
        self.assertIn("tun", inspect_model(model, "basic")["unknown"])

    def test_disabled_or_extra_rule_and_wrong_node(self):
        for change in ("disabled", "priority", "proxy", "extra", "wrong_dialer"):
            m = Model(False)
            if change == "disabled":
                m.rules[0]["extra"]["disabled"] = True
            if change == "priority":
                m.rules.reverse()
            if change == "proxy":
                m.proxies["PROXY"]["now"] = "front"
            if change == "extra":
                m.rules.insert(0, api_rule("MATCH,DIRECT"))
            if change == "wrong_dialer":
                m.file["proxies"][1]["dialer-proxy"] = "other"
            self.assertIn("profile_loaded", inspect_model(m, "basic")["failed"], change)

    def test_dependent_evidence_missing(self):
        for flag in ("platform_ok", "guard_trusted", "santa_ok"):
            m = Model(True)
            setattr(m, flag, False)
            self.assertEqual(inspect_model(m)["exit_code"], 1)
            if flag == "guard_trusted":
                self.assertEqual(m.guard_reads, 0)

    def test_explicit_network_plan_must_verify(self):
        m = Model(False)
        result = inspect_model(m, "basic", spec={**specification(False), "network_plan": "a" * 32})
        self.assertIn("network_plan", result["failed"])

    def test_subscription_optional(self):
        m = Model(False)
        spec = {**specification(False), "subscription": True}
        self.assertIn("subscription", inspect_model(m, "basic", spec=spec)["failed"])
        m.config["proxy-groups"].append({"name": "extra"})
        m.file = copy.deepcopy(m.config)
        m.proxies.update(extra={"now": "node", "all": ["node"]}, node={"type": "vless"})
        self.assertEqual(inspect_model(m, "basic", spec=spec)["status"], "PASS")

    def test_local_no_runtime_or_external_requests(self):
        m = Model(False)
        result = inspect_model(m, "local")
        self.assertEqual(result["status"], "PASS")
        self.assertFalse(m.calls)
        self.assertEqual(m.guard_reads + m.socket_reads, 0)

    def test_known_native_rule_examples(self):
        self.assertTrue(
            live.rule_match(
                {
                    "type": "AND",
                    "payload": "((DomainSuffix,example.org) && (Network,udp))",
                    "proxy": "REJECT",
                },
                "AND,((DOMAIN-SUFFIX,example.org),(NETWORK,UDP)),REJECT",
            )
        )
        self.assertTrue(
            live.rule_match(
                {"type": "GeoIP", "payload": "cn", "proxy": "DIRECT"}, "GEOIP,CN,DIRECT,no-resolve"
            )
        )
        self.assertTrue(live.rule_match({"type": "Match", "payload": "", "proxy": "PROXY"}, "MATCH,PROXY"))
