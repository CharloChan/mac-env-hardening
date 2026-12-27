"""Check 96 synthetic combinations. Optional full validation uses only mihomo -t."""

import argparse
import itertools
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/mac-env-hardening/scripts"
sys.path.insert(0, str(SCRIPTS))
import build_clash_profile as builder


class NoDuplicates(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    pass


def mapping(loader, node, deep=False):
    result = {}
    for k, v in node.value:
        key = loader.construct_object(k, deep=deep)
        if key in result:
            raise ValueError("Duplicate YAML key")
        result[key] = loader.construct_object(v, deep=deep)
    return result


NoDuplicates.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)


def require(condition, case):
    if not condition:
        raise AssertionError("Failed invariant in " + str(case))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--engine", type=Path, help="Explicit trusted verge-mihomo binary. Without it, parse YAML only."
    )
    opts = p.parse_args()
    toggles = [
        "--no-apple-direct",
        "--no-docker-direct",
        "--no-remote-direct",
        "--no-tailscale-direct",
        "--cn-geo-fallback",
    ]
    results = []
    engine_version = None
    with tempfile.TemporaryDirectory(prefix="fixture-") as base:
        temp = Path(base).resolve()
        env = dict(PATH="/usr/bin:/bin:/usr/sbin:/sbin", HOME=str(temp), TMPDIR=str(temp), LANG="en_US.UTF-8")
        if opts.engine:
            binary = opts.engine.resolve()
            assets = binary.parent.parent / "Resources/resources"
            for name in ("Country.mmdb", "geoip.dat", "geosite.dat", "ASN.mmdb"):
                shutil.copyfile(assets / name, temp / name)
            engine_version = subprocess.run(
                [str(binary), "-v"], timeout=10, check=True, capture_output=True, text=True, cwd=temp, env=env
            ).stdout.splitlines()[0]
        for bit in itertools.product([False, True], repeat=5):
            for count in [0, 1, 2]:
                case = "".join(str(int(v)) for v in bit) + "-" + str(count)
                dest = temp / (case + ".yaml")
                args = [
                    sys.executable,
                    "-IB",
                    str(SCRIPTS / "build_clash_profile.py"),
                    "--input-json",
                    "-",
                    "--output",
                    str(dest),
                ]
                args += [flag for flag, enabled in zip(toggles, bit) if enabled]
                if not count:
                    args.append("--allow-single-group")
                if count == 2:
                    args.extend(["--sub-strategy", "url-test"])
                bundle = dict(
                    front="socks5://demo:PRIVATE-VALUE@127.0.0.1:19001",
                    landing="socks5://demo:PRIVATE-VALUE@127.0.0.1:19002",
                    subscriptions=[f"https://endpoint{j}.invalid/sub" for j in range(count)],
                )
                gen = subprocess.run(
                    args,
                    cwd=temp,
                    env=env,
                    timeout=12,
                    text=True,
                    input=json.dumps(bundle),
                    capture_output=True,
                )
                require(gen.returncode == 0 and "PRIVATE-VALUE" not in gen.stdout + gen.stderr, case)
                require("endpoint" not in gen.stdout and json.loads(gen.stdout)["routeguardCompatible"], case)
                text = dest.read_text(encoding="utf-8")
                cfg = yaml.load(text, Loader=NoDuplicates)
                rules = cfg["rules"]
                checks = [
                    dest.stat().st_mode & 0o777 == 0o600,
                    cfg["proxy-groups"][0]["proxies"] == ["落地节点"],
                    cfg["proxies"][1]["dialer-proxy"] == "前置节点",
                    len(cfg.get("proxy-providers", {})) == count,
                    len(cfg["proxy-groups"]) == 1 + bool(count),
                    rules[-1] == "MATCH,PROXY",
                    "NETWORK,udp,REJECT" in rules,
                    len(rules) == len(set(rules)),
                    "GEOIP,CN,DIRECT" not in rules,
                    ("GEOIP,CN,DIRECT,no-resolve" in rules) == bit[4],
                    ("DOMAIN-SUFFIX,apple.com,DIRECT" in rules) == (not bit[0]),
                    ("PROCESS-NAME,tailscaled,DIRECT" in rules) == (not bit[3]),
                    ("com.docker.backend" in text) == (not bit[1]),
                    ("UURemote" in text) == (not bit[2]),
                    "# __" not in text and "# [OPTIONAL:" not in text,
                    not any(
                        rule.startswith(("DOMAIN,", "DOMAIN-SUFFIX,"))
                        and rule.split(",")[1] in builder.PROTECTED_HOME_IP_DOMAINS
                        for rule in rules
                        if ",DIRECT" in rule or ",日常高流量" in rule
                    ),
                ]
                require(all(checks), case)
                if opts.engine:
                    test = subprocess.run(
                        [str(binary), "-t", "-d", str(temp), "-f", str(dest)],
                        cwd=temp,
                        env=env,
                        timeout=20,
                        capture_output=True,
                    )
                    require(test.returncode == 0 and b"test is successful" in test.stdout + test.stderr, case)
                results.append(
                    dict(case=case, rules=len(rules), digest=hashlib.sha256(dest.read_bytes()).hexdigest())
                )
    print(
        json.dumps(
            dict(
                engine=engine_version,
                yaml=len(results),
                kernel=len(results) if opts.engine else 0,
                simulated=True,
                cases=results,
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
