"""Validate a synthetic landing node or an explicit pair for each supported protocol."""

import argparse
import json
import shutil
import sys
import subprocess
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ios_matrix import node, TYPES
from test_safety import invoke, mac, safety
from matrix import NoDuplicates, require
import yaml


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--engine", required=True, type=Path)
    args = p.parse_args()
    binary = args.engine.resolve()
    report = {"synthetic": True, "kernel": 0, "single": 0, "twoHop": 0, "pairs": []}
    with tempfile.TemporaryDirectory(prefix="profile-protocols-") as d:
        base = Path(d).resolve()
        env = dict(PATH="/usr/bin:/bin:/usr/sbin:/sbin", LANG="en_US.UTF-8", HOME=d, TMPDIR=d)
        for name in ("Country.mmdb", "geoip.dat", "geosite.dat", "ASN.mmdb"):
            shutil.copyfile(binary.parent.parent / "Resources/resources" / name, base / name)
        for front in (None, *TYPES):
            for last in list(TYPES)[:-1]:
                label = f"{front}-{last}"
                dest = base / (label + ".yaml")
                pair = (
                    {"front": node(front, 0), "landing": node(last, 1)}
                    if front
                    else {"single": node(last, 1)}
                )
                rc, r = invoke(mac, ["--input-json", "-", "--output", dest], pair)
                require(rc == 0 and r["routeguardCompatible"] == bool(front), label)
                parsed = yaml.load(safety.read_bytes(dest), Loader=NoDuplicates)
                require(parsed["proxies"][-1]["type"] == last, label)
                require(parsed["proxy-groups"][0]["proxies"] == ["落地节点"], label)
                if front:
                    require(parsed["proxies"][0]["type"] == front, label)
                    require(parsed["proxies"][1]["dialer-proxy"] == "前置节点", label)
                test = subprocess.run(
                    [str(binary), "-t", "-d", str(base), "-f", str(dest)],
                    env=env,
                    cwd=d,
                    capture_output=True,
                    timeout=15,
                )
                require(test.returncode == 0 and b"test is successful" in test.stdout + test.stderr, label)
                report["kernel"] += 1
                report["twoHop" if front else "single"] += 1
                report["pairs"].append(label)
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
