"""Validate combined, ordered routing policy and explicit reviewed snapshots."""

import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import profile_checks as inputs
import safety
import trust
from safety import Refusal


def snapshot(path, expected):
    if not path:
        if expected:
            raise Refusal("SNAPSHOT_PATH_REQUIRED", 2)
        return []
    if not expected or not re.fullmatch("[0-9a-f]{64}", expected):
        raise Refusal("APPROVED_SNAPSHOT_REQUIRED", 2)
    raw = safety.read_bytes(path)
    if safety.digest(raw) != expected:
        raise Refusal("SNAPSHOT_CHANGED")
    rows = [
        ln.strip().removeprefix("- ").strip()
        for ln in raw.decode().splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if len(rows) > 2000:
        raise Refusal("RULE_LIMIT")
    return rows


def catalog():
    # Import data only. Importing this module never runs an inventory.
    from scan_split_routing import RECOMMENDED_DIRECT_APPS

    return frozenset(
        r
        for item in RECOMMENDED_DIRECT_APPS
        for r in item.get("rules", [])
        if r.startswith("PROCESS-PATH-REGEX,^/(Applications|Users/[^/]+/Applications)/")
        and r.endswith("/Contents/.+$,DIRECT")
        and r.count(",") == 2
    )


def protected_rows(protected):
    result = []
    for domain in sorted(protected):
        result += [f"AND,((DOMAIN-SUFFIX,{domain}),(NETWORK,UDP)),REJECT", f"DOMAIN-SUFFIX,{domain},PROXY"]
    return result


def rule_rows(yaml):
    if yaml.count("\nrules:\n") != 1:
        raise Refusal("INVALID_RULES_BLOCK")
    lines = yaml.split("\nrules:\n", 1)[1].splitlines()
    if any(not ln.startswith("  - ") for ln in lines if ln.strip() and not ln.strip().startswith("#")):
        raise Refusal("UNSUPPORTED_RULE_SYNTAX")
    return [ln[4:] for ln in lines if ln.startswith("  - ")]


def check_order(rules, protected, sub_name, trusted, approved_processes=()):
    """Cross-check domain labels and effective suffix overlap across all groups."""
    prefix = protected_rows(protected)
    if (
        rules[: len(prefix)] != prefix
        or not rules
        or rules[-1] != "MATCH,PROXY"
        or rules.count("NETWORK,udp,REJECT") != 1
        or len(rules) != len(set(rules))
    ):
        raise Refusal("RULE_ORDER_OR_DUPLICATE")
    whitelist = set(trusted) | set(approved_processes) | {"GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve"}
    base = set(trusted)
    if [r for r in rules[len(prefix) :] if r in base] != list(trusted):
        raise Refusal("TEMPLATE_ORDER_CHANGED")
    cutoff = rules.index("NETWORK,udp,REJECT")
    exact = {}
    suffix = {}
    for idx, line in enumerate(rules[len(prefix) :], len(prefix)):
        if line.startswith(("DOMAIN,", "DOMAIN-SUFFIX,")):
            if line.count(",") != 2:
                raise Refusal("UNSUPPORTED_RULE_SYNTAX")
            kind, domain, target = line.split(",")
            if line not in whitelist and target not in ("DIRECT", sub_name):
                raise Refusal("UNAPPROVED_RULE_TARGET")
            if target == sub_name and idx <= cutoff:
                raise Refusal("UDP_PRIORITY_CHANGED")
            normalized = inputs.hostname(domain)
            if target != "REJECT":
                inputs.normalized_rule(line, target, protected)
            key = suffix if kind == "DOMAIN-SUFFIX" else exact
            if normalized in key and key[normalized] != target:
                raise Refusal("CONFLICTING_DOMAIN_POLICY")
            key[normalized] = target
        elif line not in whitelist:
            raise Refusal("UNREVIEWED_RULE")
        elif line.startswith("MATCH,") and idx != len(rules) - 1:
            raise Refusal("EARLY_CATCH_ALL")
    for mapping in (exact, suffix):
        for name, target in mapping.items():
            parts = name.split(".")
            for i in range(len(parts)):
                parent = ".".join(parts[i:])
                if parent in suffix and suffix[parent] != target:
                    # The bundled mask.icloud.com deny remains ahead of optional Apple DIRECT.
                    if target == "REJECT" and f"DOMAIN,{name},REJECT" in whitelist:
                        continue
                    raise Refusal("CONFLICTING_DOMAIN_POLICY")


def load_preset(path):
    if not path:
        return {}
    settings = safety.strict_json(safety.read_text(path))
    if not isinstance(settings, dict) or set(settings) - {"omit", "categories", "strategy"}:
        raise Refusal("INVALID_PRESET", 2)
    for key, valid in (
        ("omit", {"apple", "remote", "docker", "tailscale"}),
        ("categories", {"dev_downloads", "gaming", "media", "social_media"}),
    ):
        values = settings.get(key, [])
        if not isinstance(values, list) or not set(values) <= valid or len(set(values)) != len(values):
            raise Refusal("INVALID_PRESET", 2)
    if settings.get("strategy", "fallback") not in {"fallback", "url-test"}:
        raise Refusal("INVALID_PRESET", 2)
    return settings


def kernel_test(yaml):
    app = trust.installed("clash")
    if not app:
        raise Refusal("TRUSTED_ENGINE_REQUIRED")
    trust.verify_app("clash", app, assess=False)
    binary, version = trust.verify_engine(app)
    with tempfile.TemporaryDirectory(prefix="mac-env-validate-") as d:
        directory = safety.private_dir(Path(d).resolve())
        for name in ("Country.mmdb", "geoip.dat", "geosite.dat", "ASN.mmdb"):
            src = app / "Contents/Resources/resources" / name
            if src.is_symlink() or not src.is_file():
                raise Refusal("OFFLINE_DATA_MISSING")
            shutil.copyfile(src, directory / name)
        config = directory / "candidate.yaml"
        safety.atomic_write(config, yaml)
        env = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(directory),
            "TMPDIR": str(directory),
            "LANG": "en_US.UTF-8",
        }
        # The engine only performs its config test. A denied sandbox is never bypassed.
        argv = [
            "/usr/bin/sandbox-exec",
            "-p",
            "(version 1)(allow default)(deny network*)",
            str(binary),
            "-t",
            "-d",
            str(directory),
            "-f",
            str(config),
        ]
        try:
            proc = subprocess.run(argv, cwd=directory, env=env, timeout=25, capture_output=True)
        except (OSError, subprocess.TimeoutExpired):
            raise Refusal("KERNEL_TEST_UNAVAILABLE") from None
        if proc.returncode != 0 or b"test is successful" not in proc.stdout + proc.stderr:
            raise Refusal("KERNEL_TEST_NOT_CONFIRMED")
        return version
