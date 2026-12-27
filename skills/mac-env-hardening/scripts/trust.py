"""Pinned product identities. Trust decisions never come from an installer itself."""

import hashlib
import os
import plistlib
import re
import stat
from pathlib import Path

import checks
import safety
from safety import Refusal

# Require an independent release digest as well as the signing identity for staging.
APPS = {
    "clash": ("Clash Verge.app", "io.github.clash-verge-rev.clash-verge-rev", "JPH3Z7PPBB"),
    "santa": ("Santa.app", "com.northpolesec.santa", "ZMCG7MLDV9"),
    "chrome": ("Google Chrome.app", "com.google.Chrome", "EQHXZ8M8AV"),
    "routeguard": ("线路保护.app", "local.routeguard.app", None),
}
RELEASES = {
    "clash": "https://github.com/clash-verge-rev/clash-verge-rev/releases",
    "santa": "https://github.com/northpolesec/santa/releases",
    "chrome": "https://www.google.com/chrome/",
    "routeguard": "https://github.com/CharloChan/RouteGuard/releases",
}
CLASH = Path("/Applications/Clash Verge.app")
ENGINE = "Contents/MacOS/verge-mihomo"


def installed(product, home=None, system=None):
    filename = APPS[product][0]
    locations = [Path(system or "/Applications") / filename]
    if product != "santa":
        locations.append(Path(home or Path.home()) / "Applications" / filename)
    matches = []
    for p in locations:
        try:
            with safety.parent_fd(p) as (fd, name):
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if not stat.S_ISDIR(st.st_mode):
                    raise Refusal("INVALID_INSTALL_LOCATION")
                matches.append(p)
        except FileNotFoundError:
            pass
    if len(matches) > 1:
        raise Refusal("AMBIGUOUS_INSTALLATION")
    return matches[0] if matches else None


def file_digest(path):
    with safety.parent_fd(path) as (fd, name):
        raw = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(raw, "rb") as handle:
            st = os.fstat(raw)
            if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= 1024**3:
                raise Refusal("INVALID_INSTALLER_FILE")
            digest = hashlib.sha256()
            remaining = st.st_size
            while remaining:
                block = handle.read(min(1024 * 1024, remaining))
                if not block:
                    raise Refusal("ARTIFACT_CHANGED")
                digest.update(block)
                remaining -= len(block)
            end = os.fstat(raw)
            if end.st_size != st.st_size or end.st_mtime_ns != st.st_mtime_ns:
                raise Refusal("ARTIFACT_CHANGED")
    return digest.hexdigest()


def run_ok(runner, args, code, timeout=45):
    rc, out, err = runner(args, timeout=timeout)
    if rc is None:
        raise Refusal("VERIFICATION_UNAVAILABLE")
    if rc != 0:
        raise Refusal(code)
    return out, err


def signature(path, identifier, team, runner, deep=False):
    if not team:
        raise Refusal("MANUAL_PUBLISHER_REVIEW")
    rule = f'=anchor apple generic and identifier "{identifier}" and certificate leaf[subject.OU] = "{team}"'
    args = ["/usr/bin/codesign", "--verify", "--strict"]
    if deep:
        run_ok(runner, [*args, "--deep", str(path)], "INVALID_CODE_SIGNATURE")
    run_ok(runner, [*args, "-R", rule, str(path)], "UNVERIFIED_SIGNER")
    _, meta = run_ok(runner, ["/usr/bin/codesign", "-dv", "--verbose=4", str(path)], "NO_SIGNATURE_DETAILS")
    if re.findall(r"(?m)^TeamIdentifier=(.+)$", meta) != [team] or re.findall(
        r"(?m)^Identifier=(.+)$", meta
    ) != [identifier]:
        raise Refusal("PUBLISHER_OR_ID_MISMATCH")


def verify_app(product, path, runner=checks.run, *, version=None, arch=None, assess=True):
    name, identifier, team = APPS[product]
    if path.name != name or path.is_symlink() or not path.is_dir():
        raise Refusal("APPLICATION_NAME_MISMATCH")
    meta = plistlib.loads(safety.read_bytes(path / "Contents/Info.plist", private=False))
    if not isinstance(meta, dict) or meta.get("CFBundleIdentifier") != identifier:
        raise Refusal("BUNDLE_ID_MISMATCH")
    current = meta.get("CFBundleShortVersionString")
    if (
        not isinstance(current, str)
        or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,4}", current)
        or version
        and current != version
    ):
        raise Refusal("VERSION_MISMATCH")
    signature(path, identifier, team, runner, deep=True)
    if arch:
        exe_name = meta.get("CFBundleExecutable")
        if (
            not isinstance(exe_name, str)
            or not re.fullmatch(r"[A-Za-z0-9_ .-]{1,90}", exe_name)
            or exe_name in (".", "..")
        ):
            raise Refusal("INVALID_EXECUTABLE")
        exe = path / "Contents/MacOS" / exe_name
        if exe.is_symlink() or not exe.is_file():
            raise Refusal("INVALID_EXECUTABLE")
        cpu, _ = run_ok(runner, ["/usr/bin/lipo", "-archs", str(exe)], "ARCHITECTURE_UNAVAILABLE")
        if arch not in cpu.strip().split():
            raise Refusal("ARCHITECTURE_MISMATCH")
    if assess:
        run_ok(
            runner,
            ["/usr/sbin/spctl", "--assess", "--type", "execute", str(path)],
            "SYSTEM_ASSESSMENT_FAILED",
        )
    return current


def verify_engine(app, runner=checks.run):
    binary = app / ENGINE
    if binary.is_symlink() or not binary.is_file():
        raise Refusal("ENGINE_UNAVAILABLE")
    signature(binary, "verge-mihomo", APPS["clash"][2], runner)
    info, _ = run_ok(runner, [str(binary), "-v"], "ENGINE_UNAVAILABLE", timeout=8)
    version = re.search(r"^Mihomo Meta v(\d+)\.(\d+)\.(\d+)\b", info)
    if not version or tuple(map(int, version.groups()))[:2] != (1, 19):
        raise Refusal("UNTESTED_ENGINE_SERIES")
    return binary, ".".join(version.groups())


def guard_installation(path, pinned, runner=checks.run):
    if not pinned or not re.fullmatch(r"[0-9a-fA-F]{40}", pinned):
        raise Refusal("GUARD_TRUST_PIN_REQUIRED")
    if path.name != APPS["routeguard"][0] or path.is_symlink():
        raise Refusal("INVALID_GUARD_PATH")
    run_ok(
        runner, ["/usr/bin/codesign", "--verify", "--deep", "--strict", str(path)], "INVALID_CODE_SIGNATURE"
    )
    _, meta = run_ok(runner, ["/usr/bin/codesign", "-dv", "--verbose=4", str(path)], "NO_SIGNATURE_DETAILS")
    if re.findall(r"(?m)^Identifier=(.+)$", meta) != [APPS["routeguard"][1]] or re.findall(
        r"(?m)^cdhash=(.+)$", meta.lower()
    ) != [pinned.lower()]:
        raise Refusal("GUARD_IDENTITY_MISMATCH")
    return True
