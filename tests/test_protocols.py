"""URI handling, safe YAML subset, mandatory TLS attributes and secret hygiene."""

import base64
import json
from test_safety import Fixtures, PAIR, SECRET, safety, mac, ios, invoke

UID = "f883f2c9-f387-4510-8b1c-641193b40138"


def b64(value):
    return base64.b64encode(value.encode()).decode().rstrip("=")


class Protocols(Fixtures):
    def test_uri_roundtrips(self):
        for raw in [
            "trojan://%E6%B5%8B%E8%AF%95@a.invalid:443?sni=t.invalid&alpn=h2,http/1.1&fp=chrome",
            f"vless://{UID}@a.invalid:443?security=tls&flow=xtls-rprx-vision&sni=t.invalid&fp=chrome&alpn=h2",
            "ss://" + b64("aes-128-gcm:pass@a.invalid:99"),
            "ss://" + b64("aes-128-gcm:pass") + "@a.invalid:99",
            "ss://aes-128-gcm:password@[2001:db8::1]:123",
            "vmess://"
            + b64(
                json.dumps(
                    {
                        "add": "a.invalid",
                        "port": "443",
                        "id": UID,
                        "net": "tcp",
                        "tls": "tls",
                        "sni": "x.invalid",
                    }
                )
            ),
            "hy2://secret@a.invalid:443?sni=t.invalid&obfs=salamander&obfs-password=abc",
            "https://user:p%3Ass@foo.invalid:443",
            "http://foo.invalid:8080",
            f"vless://{UID}@a.invalid:443?security=reality&fp=chrome&pbk=" + "a" * 43 + "&sid=0123",
        ]:
            n = mac.parse_node(raw)
            uri = ios.node_to_share_uri(n)
            parsed = mac.parse_node(uri)
            for field in (
                "type",
                "server",
                "port",
                "username",
                "password",
                "tls",
                "sni",
                "servername",
                "flow",
                "alpn",
                "reality-opts",
                "uuid",
                "obfs",
                "obfs-password",
            ):
                self.assertEqual(n.get(field), parsed.get(field), field)
            self.assertNotIn("password", mac.sanitize_node_summary(n))

    def test_bad_uris(self):
        for raw in (
            "vless://no-id@host:99",
            "ss://broken",
            "ss://invalid@@a.invalid:300",
            "trojan://a:b@test.invalid:443",
            "ss://none:pwd@a.invalid:123",
            "hy2://pwd@a.invalid:443?obfs=none&obfs-password=test",
            "hy2://pwd@a.invalid:443?mport=443,444",
            "https://test.invalid:8080/path",
            "http://user:pass@test.invalid:8080?allowInsecure=1",
            "socks5://foo.invalid:0",
            "https://test.invalid:443?tls=maybe",
            "trojan://test@test.invalid:123?type=grpc",
            f"vless://{UID}@test.invalid:443?security=reality&pbk=bad",
            f"vless://{UID}@test.invalid:443?security=tls&pbk=ignored",
            f"vless://{UID}@test.invalid:443?security=unknown",
            "vmess://" + b64(json.dumps({"id": UID, "add": "x.invalid", "port": True})),
            "vmess://"
            + b64(
                json.dumps(
                    {
                        "id": UID,
                        "add": "x.invalid",
                        "port": "123",
                        "allowInsecure": True,
                        "skip-cert-verify": "0",
                    }
                )
            ),
        ):
            rc, r = invoke(
                mac, ["--input-json", "-", "--check-only", "--allow-non-routeguard"], {"single": raw}
            )
            self.assertNotEqual(rc, 0, r)

    def test_yaml_subsets(self):
        variants = (
            "- type: socks5\n  server: a.invalid\n  port: 9000\n",
            'type: socks5\nserver: "a.invalid"\nport: 9000\nudp: false\n',
        )
        for raw in variants:
            self.assertEqual(mac.parse_node(raw)["port"], 9000)
        valid = f"""type: vless
server: a.invalid
port: 443
uuid: '{UID}'
tls: true
servername: abc.invalid
alpn: ["h2", "http/1.1"]
reality-opts:
  public-key: {"a" * 43}
  short-id: '0000'
"""
        node = mac.parse_node(valid)
        self.assertEqual(node["reality-opts"]["short-id"], "0000")
        self.assertEqual(node["alpn"], ["h2", "http/1.1"])
        for fragment in (
            "alias: &x abc",
            "unknown: !!str x",
            "port: 44",
            "nested:\n    x: test",
            "injection: [x]",
            "x: abc # comment",
            "name: 'not-closed",
        ):
            with self.assertRaises(ValueError):
                mac.parse_node(valid + fragment)

    def test_secure_bundle_and_separate_files(self):
        f, l, sub = (self.tmp / k for k in ("front", "landing", "sub"))
        for path, value in (
            (f, PAIR["front"]),
            (l, PAIR["landing"]),
            (sub, "https://fixture.invalid/?token=" + SECRET),
        ):
            safety.atomic_write(path, value)
        rc, r = invoke(mac, ["--front", f, "--landing", l, "--subscriptions-file", sub, "--check-only"])
        self.assertEqual(rc, 0, r)
        self.assertEqual(r["airportSub"]["providerCount"], 1)
        for flags in (
            ["--front", "-", "--landing", "-"],
            ["--input-json", "-", "--front", f],
            ["--input-json", "-", "--sub-name", "PROXY"],
            ["--input-json", "-", "--landing-name", "one\nname"],
            ["--input-json", "-", "--front-name", "DIRECT"],
        ):
            self.assertNotEqual(invoke(mac, [*flags, "--check-only"], PAIR)[0], 0)

    def test_invalid_subscription_and_reserved_markers(self):
        for u in [
            "ftp://x.invalid/file",
            "https://user:pass@x.invalid/sub",
            "https://foo.invalid/a#b",
            "https://foo.invalid:0/a",
            "https://x.invalid/a\nkey",
            "https://x.invalid/a path",
        ]:
            self.assertNotEqual(
                invoke(mac, ["--input-json", "-", "--check-only"], {**PAIR, "subscriptions": [u]})[0], 0
            )
        for val in ("# __PROXIES_BLOCK__", "# [OPTIONAL:APPLE]", "\x01", "bad\u2028pwd"):
            rc, _ = invoke(
                mac,
                ["--input-json", "-", "--check-only"],
                {"single": {"type": "trojan", "server": "proxy.invalid", "port": 443, "password": val}},
            )
            self.assertNotEqual(rc, 0)

    def test_protected_or_overbroad_suffix(self):
        for domain in ("github.io", "co.uk", "com.cn", "co.nz", "org.cn", "anthropic.com.", "gOoGLe.com"):
            rc, _ = invoke(
                mac,
                [
                    "--input-json",
                    "-",
                    "--check-only",
                    "--extra-direct",
                    "DOMAIN-SUFFIX," + domain + ",DIRECT",
                ],
                PAIR,
            )
            self.assertNotEqual(rc, 0, domain)

    def test_nested_sensitive_unknown_never_printed(self):
        for flags in (["--check-only"], ["-o", self.out]):
            value = {
                "single": {
                    "type": "trojan",
                    "port": 443,
                    "server": "a.invalid",
                    "password": SECRET,
                    "nested": {"Authorization": "Bearer " + SECRET},
                }
            }
            for module in (mac, ios):
                rc, r = invoke(module, ["--input-json", "-", *flags], value)
                self.assertNotEqual(rc, 0)
                self.assertFalse(self.out.exists())
