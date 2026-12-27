"""Synthetic client matrix. Optional pinned macOS sing-box binaries only run check -c stdin."""

import argparse
import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_safety import invoke, ios, safety, SECRET
from matrix import NoDuplicates, require

UUID = "f883f2c9-f387-4510-8b1c-641193b40138"
TYPES = {
    "socks5": {"username": "demo", "password": SECRET},
    "http": {"username": "demo", "password": SECRET, "tls": True},
    "ss": {"password": SECRET, "cipher": "aes-128-gcm"},
    "trojan": {"password": SECRET, "sni": "test.invalid"},
    "vless": {"uuid": UUID, "tls": True, "servername": "test.invalid"},
    "vmess": {"uuid": UUID, "tls": True, "servername": "test.invalid", "alterId": 0, "cipher": "auto"},
    "hysteria2": {"password": SECRET, "sni": "test.invalid"},
}


def node(t, idx):
    return {**TYPES[t], "type": t, "server": "127.0.0.1", "port": 18000 + idx}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, action="append", default=[])
    args = parser.parse_args()
    versions = {}
    with tempfile.TemporaryDirectory(prefix="ios-fixture-") as d:
        base = Path(d).resolve()
        env = {"HOME": d, "TMPDIR": d, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "en_US.UTF-8"}
        for binary in args.engine:
            version = (
                subprocess.run(
                    [str(binary.resolve()), "version"],
                    timeout=10,
                    cwd=base,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                .stdout.splitlines()[0]
                .split()[-1]
            )
            require(version in ("1.12.20", "1.13.0") and version not in versions, "known distinct version")
            versions[version] = binary.resolve()
        stats = {
            "singbox": 0,
            "stash": 0,
            "shadowrocket": 0,
            "kernel": {v: 0 for v in versions},
            "synthetic": True,
        }
        for front in (None, *TYPES):
            for last in list(TYPES)[:-1]:
                for keep in (False, True):
                    label = f"{front}-{last}-{int(keep)}"
                    dest = base / label
                    pair = (
                        {"front": node(front, 0), "landing": node(last, 1)}
                        if front
                        else {"single": node(last, 1)}
                    )
                    flags = [
                        "--input-json",
                        "-",
                        "--client",
                        "all",
                        "--client-version",
                        "singbox=1.12.20",
                        "--client-version",
                        "stash=3.3.0",
                        "--client-version",
                        "shadowrocket=2.2.94",
                        "--allow-manual-chain",
                        "--output",
                        dest,
                    ]
                    if keep:
                        flags.append("--keep-cn-bg-direct")
                    rc, report = invoke(ios, flags, pair)
                    require(rc == 0, (label, report))
                    require(
                        report["manualChainRequired"] == bool(front) and report["deviceImport"] == "UNKNOWN",
                        label,
                    )
                    require(dest.stat().st_mode & 0o777 == 0o700 and len(list(dest.iterdir())) == 4, label)
                    require(all(p.stat().st_mode & 0o777 == 0o600 for p in dest.iterdir()), label)
                    content = safety.read_bytes(dest / "ios-claude-sub-singbox.json")
                    obj = safety.strict_json(content)
                    out = obj["outbounds"]
                    require(out[0]["outbounds"] == ["落地节点"] and out[-2]["tag"] == "落地节点", label)
                    require((out[-2].get("detour") == "前置节点") == bool(front), label)
                    require(obj["dns"]["rules"][0]["rcode"] == "NXDOMAIN", label)
                    require(
                        ("network" not in out[-2]) if last == "http" else out[-2]["network"] == "tcp", label
                    )
                    require(any("domain_suffix" in r for r in obj["route"]["rules"]) == keep, label)
                    stats["singbox"] += 1
                    for version, binary in versions.items():
                        proc = subprocess.run(
                            [str(binary), "check", "-c", "stdin"],
                            input=content,
                            cwd=base,
                            env=env,
                            capture_output=True,
                            timeout=10,
                        )
                        require(proc.returncode == 0, (label, version))
                        stats["kernel"][version] += 1
                    stash = yaml.load(
                        safety.read_bytes(dest / "ios-claude-sub-stash.yaml"), Loader=NoDuplicates
                    )
                    require(stash["proxy-groups"][0]["proxies"] == ["落地节点"], label)
                    require((stash["proxies"][-1].get("dialer-proxy") == "前置节点") == bool(front), label)
                    require(stash["proxies"][-1]["udp"] is False, label)
                    stats["stash"] += 1
                    uris = base64.b64decode(
                        safety.read_bytes(dest / "ios-claude-sub-shadowrocket-sub.txt").strip(), validate=True
                    )
                    require(len(uris.splitlines()) == 1 + bool(front), label)
                    conf = safety.read_text(dest / "ios-claude-sub-shadowrocket.conf")
                    require("FINAL,PROXY" in conf and "close-if-proxy-chain-missing = true" in conf, label)
                    stats["shadowrocket"] += 1
        print(json.dumps(stats))


if __name__ == "__main__":
    main()
