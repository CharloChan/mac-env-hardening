#!/usr/bin/env python3
"""Offline smoke test for an installed skill. No client, account or user data access."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import safety


def main():
    if len(sys.argv) != 1:
        raise safety.Refusal("NO_ARGUMENTS_EXPECTED", 2)
    data = {
        "front": "socks5://demo:local-only@first.invalid:8080",
        "landing": "socks5://demo:local-only@last.invalid:8081",
    }
    results = {}
    with tempfile.TemporaryDirectory(prefix="skill-selftest-") as directory:
        root = Path(directory).resolve()
        env = {"HOME": str(root), "TMPDIR": str(root), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}

        def call(script, *args):
            argv = [sys.executable, "-IB", str(HERE / script), *args]
            proc = subprocess.run(
                argv, env=env, cwd=root, input=json.dumps(data), text=True, capture_output=True, timeout=15
            )
            if proc.stderr or "local-only" in proc.stdout or "first.invalid" in proc.stdout:
                raise safety.Refusal("UNEXPECTED_TEST_OUTPUT")
            return proc.returncode, safety.strict_json(proc.stdout)

        mac = "build_clash_profile.py"
        flags = ["--input-json", "-", "--output", str(root / "result.yaml")]
        rc, report = call(mac, *flags, "--check-only")
        results["preview"] = (
            rc == 0 and report.get("written") is False and not (root / "result.yaml").exists()
        )
        rc, report = call(mac, *flags)
        saved = safety.read_bytes(root / "result.yaml")
        results["private_profile"] = rc == 0 and safety.digest(saved) == report.get("profileSha256")
        rc, report = call(mac, *flags)
        results["no_overwrite"] = (
            rc != 0
            and report.get("reason") == "DESTINATION_EXISTS"
            and saved == safety.read_bytes(root / "result.yaml")
        )
        rc, report = call(mac, *flags, "--check-only", "--extra-direct", "DOMAIN,foo.claude.ai,DIRECT")
        results["rule_conflict"] = rc != 0 and report.get("reason") == "PROTECTED_DOMAIN_CONFLICT"
        rc, report = call("build_ios_claude_sub.py", "--input-json", "-", "--client", "all", "--check-only")
        results["ios_preview"] = (
            rc == 0 and report.get("written") == 0 and len(report.get("artifactsReady", [])) == 4
        )
        rc, report = call("entry.py", "system", "--dry-run")
        results["no_system_writes"] = rc == 0 and report.get("writes") == 0
        for key, command, flags in (
            ("legacy_cleanup", "claude", ["--clean", "--yes", "--keep-skills"]),
            ("legacy_install", "deps", ["santa", "--install-pkg"]),
        ):
            rc, report = call("entry.py", command, *flags)
            results[key] = rc == 2 and report.get("status") == "FAIL"
    ok = all(results.values())
    safety.emit(
        {
            "scope": "synthetic_smoke_only",
            "version": "2.6.0",
            "status": "PASS" if ok else "FAIL",
            "checks": results,
            "liveSystem": "NOT_TESTED",
        }
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(safety.cli(main))
