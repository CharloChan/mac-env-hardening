"""Browser-mediated official releases, verified offline artifacts and reversible user apps."""

import os
import platform
import re
import secrets
import tempfile
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from pathlib import Path

import checks
import controlled_fs as fs
import journal
import platform_state as host
import safety
import trust
from safety import Refusal

PRODUCTS = ("clash", "chrome")


def manifest(product, entry, arch):
    if (
        not isinstance(entry, dict)
        or set(entry) != {"version", "arch", "sha256", "url"}
        or not all(isinstance(value, str) for value in entry.values())
    ):
        raise Refusal("INVALID_RELEASE_MANIFEST", 2)
    version = entry["version"]
    if (
        product not in (*PRODUCTS, "santa")
        or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,4}", version)
        or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])
        or arch not in ("arm64", "x86_64")
        or entry["arch"] != arch
    ):
        raise Refusal("INVALID_RELEASE_OR_ARCHITECTURE")
    if product == "chrome":
        url = "https://dl.google.com/chrome/mac/universal/stable/GGRO/googlechrome.dmg"
    elif product == "clash":
        suffix = "aarch64" if arch == "arm64" else "x64"
        url = trust.RELEASES[product] + f"/download/v{version}/Clash.Verge_{version}_{suffix}.dmg"
    else:
        url = trust.RELEASES[product] + f"/download/{version}/santa-{version}.pkg"
    if entry["url"] != url:
        raise Refusal("UNAPPROVED_RELEASE_URL")
    return url.rsplit("/", 1)[1]


def verify_artifact(product, obj, file, arch):
    if file.name != manifest(product, obj, arch):
        raise Refusal("ARTIFACT_NAME_MISMATCH")
    if trust.file_digest(file) != obj["sha256"]:
        raise Refusal("DIGEST_MISMATCH")


def santa_package(file, version, runner):
    text, error = trust.run_ok(
        runner, ["/usr/sbin/pkgutil", "--check-signature", str(file)], "INVALID_PACKAGE_SIGNATURE"
    )
    if not re.search(r"(?m)^\s*1\.\s+Developer ID Installer: [^\n]+ \(ZMCG7MLDV9\)\s*$", text + "\n" + error):
        raise Refusal("PACKAGE_PUBLISHER_MISMATCH")
    trust.run_ok(
        runner, ["/usr/sbin/spctl", "--assess", "--type", "install", str(file)], "SYSTEM_ASSESSMENT_FAILED"
    )
    with tempfile.TemporaryDirectory(prefix="package-check-") as d:
        root = Path(d).resolve() / "components"
        trust.run_ok(runner, ["/usr/sbin/pkgutil", "--expand", str(file), str(root)], "PACKAGE_EXPAND_FAILED")
        infos = list(root.rglob("PackageInfo"))
        if len(infos) != 1:
            raise Refusal("AMBIGUOUS_PACKAGE")
        raw = safety.read_bytes(infos[0], limit=2**20, private=False)
        if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
            raise Refusal("INVALID_PACKAGE_INFO")
        try:
            pkg = ET.fromstring(raw)
        except ET.ParseError:
            raise Refusal("INVALID_PACKAGE_INFO") from None
        if (
            pkg.tag != "pkg-info"
            or pkg.get("identifier") != trust.APPS["santa"][1]
            or not re.fullmatch(re.escape(version) + r"(?:\.\d+)?", pkg.get("version", ""))
        ):
            raise Refusal("PACKAGE_ID_MISMATCH")


@contextmanager
def mounted(file, root, runner):
    # Never recursively remove a mount. Always detach the specific mount owned by this call.
    path = safety.private_dir(root / "image")
    attempted = False
    try:
        if any(path.iterdir()) or os.path.ismount(path):
            raise Refusal("BUSY_MOUNT_DIRECTORY")
        attempted = True
        trust.run_ok(
            runner,
            [
                "/usr/bin/hdiutil",
                "attach",
                "-readonly",
                "-nobrowse",
                "-noautoopen",
                "-mountpoint",
                str(path),
                str(file),
            ],
            "IMAGE_MOUNT_FAILED",
            timeout=90,
        )
        if not os.path.ismount(path):
            raise Refusal("MOUNT_NOT_VERIFIED")
        yield path
    finally:
        if attempted and os.path.ismount(path):
            trust.run_ok(runner, ["/usr/bin/hdiutil", "detach", str(path)], "MANUAL_DETACH_REQUIRED")
            if os.path.ismount(path):
                raise Refusal("MANUAL_DETACH_REQUIRED")


def ensure_idle(product, runner):
    names = {
        "clash": ("clash-verge", "Clash Verge", "verge-mihomo"),
        "chrome": ("Google Chrome", "Google Chrome Helper"),
    }[product]
    processes = checks.process_list(runner)
    if processes is None:
        raise Refusal("PROCESS_STATE_UNKNOWN")
    for command in processes.values():
        if Path(command).name.startswith(names):
            raise Refusal("QUIT_APP_BEFORE_REPLACEMENT")


class UserApp:
    scope = "install"

    def __init__(
        self, product, home=None, base=None, system=None, runner=checks.run, guard=host.guarded_status
    ):
        self.product = product
        self.run = runner
        self.guard = guard
        self.home = Path(home or Path.home())
        self.base = Path(base or journal.root_dir())
        self.system = Path(system or "/Applications")

    def validate(self, spec):
        if (
            not isinstance(spec, dict)
            or set(spec) != {"product", "slot", "manifest", "upgrade"}
            or spec["product"] != self.product
            or self.product not in PRODUCTS
            or type(spec["upgrade"]) is not bool
            or not re.fullmatch(r"[0-9a-f]{32}", spec["slot"])
        ):
            raise Refusal("UNAPPROVED_DEPENDENCY", 2)
        manifest(self.product, spec["manifest"], platform.machine())

    def paths(self, spec):
        name = trust.APPS[self.product][0]
        return (self.home / "Applications" / name, self.base / "install" / spec["slot"] / name)

    def keys(self, spec):
        return ["user_app"]

    def preflight(self, spec):
        if os.geteuid() == 0 or host.enrollment(self.run) is not False or self.guard() is not False:
            raise Refusal("MANAGED_PROTECTED_OR_UNKNOWN")
        app = trust.installed(self.product, self.home, self.system)
        if app and app.parent != self.home / "Applications":
            raise Refusal("SYSTEM_APPLICATION_EXISTS")
        parent = fs.identity(self.home / "Applications")
        if not parent or not parent["directory"]:
            raise Refusal("USER_APPLICATIONS_DIR_REQUIRED")
        ensure_idle(self.product, self.run)

    def context(self, spec):
        return [host.local_context(self.run), fs.identity(self.home / "Applications")["object"]]

    def item(self, path):
        identity = fs.identity(path)
        if not identity:
            return None
        version = trust.verify_app(self.product, path, self.run, arch=platform.machine())
        tree = fs.tree_hash(path, allow_app_links=True)
        return {"identity": identity, "version": version, "tree": tree}

    def read(self, spec, key):
        src, dst = self.paths(spec)
        return {"installed": self.item(src), "staged": self.item(dst)}

    def desired(self, spec, key, old):
        candidate, current = old["staged"], old["installed"]
        if not candidate or candidate["version"] != spec["manifest"]["version"]:
            raise Refusal("CANDIDATE_MISSING_OR_WRONG")
        if bool(current) != spec["upgrade"]:
            raise Refusal("UNAPPROVED_REPLACEMENT")
        if current and tuple(map(int, current["version"].split("."))) >= tuple(
            map(int, candidate["version"].split("."))
        ):
            raise Refusal("NOT_AN_UPGRADE")
        return {"installed": candidate, "staged": current}

    def describe(self, spec, item):
        old = item["old"]["installed"]
        return {
            "product": self.product,
            "destination": "USER_APPLICATIONS",
            "reversible": True,
            "before": old["version"] if old else "ABSENT",
            "after": item["new"]["installed"]["version"],
            "recoverySlot": spec["slot"],
        }

    def write(self, spec, key, before, target, undo):
        self.preflight(spec)
        src, dst = self.paths(spec)
        if not journal.same(self.read(spec, key), before):
            raise Refusal("CANDIDATE_CHANGED")
        a, b = (src, dst) if undo else (dst, src)
        prev = before["installed" if undo else "staged"]
        other = before["staged" if undo else "installed"]
        fs.change(
            a,
            b,
            swap=bool(other),
            expected=prev["identity"]["object"],
            target_expected=other["identity"]["object"] if other else None,
        )
        return True


def prepare(product, manifest_file, artifact, *, upgrade=False, runner=checks.run, adapter=None):
    if product == "routeguard":
        raise Refusal("MANUAL_PUBLISHER_REVIEW")
    obj = safety.strict_json(safety.read_text(manifest_file))
    file = safety.path_for(artifact)
    cpu = platform.machine()
    verify_artifact(product, obj, file, cpu)
    adapter = adapter or UserApp(product, runner=runner)
    spec = {"product": product, "slot": secrets.token_hex(16), "manifest": obj, "upgrade": upgrade}
    if product in PRODUCTS:
        adapter.validate(spec)
        adapter.preflight(spec)
    root = safety.private_dir(adapter.base)
    for sub in ("install", spec["slot"]):
        root = safety.private_dir(root / sub)
    # Use a per-plan copy for every check and retain the original quarantine attribute.
    pinned = root / file.name
    trust.run_ok(
        runner,
        ["/usr/bin/ditto", "--rsrc", "--extattr", str(file), str(pinned)],
        "ARTIFACT_COPY_FAILED",
        timeout=90,
    )
    verify_artifact(product, obj, pinned, cpu)
    if product == "santa":
        santa_package(pinned, obj["version"], runner)
        verify_artifact(product, obj, pinned, cpu)
        return {
            "scope": "santa",
            "status": "VERIFIED_PACKAGE_ONLY",
            "installed": False,
            "slot": spec["slot"],
            "version": obj["version"],
            "action": "MANUAL_VENDOR_INSTALL",
        }
    _, stage = adapter.paths(spec)
    with mounted(pinned, root, runner) as volume:
        src = volume / stage.name
        trust.verify_app(product, src, runner, version=obj["version"], arch=cpu)
        trust.run_ok(
            runner,
            ["/usr/bin/ditto", "--rsrc", "--extattr", str(src), str(stage)],
            "STAGING_FAILED",
            timeout=120,
        )
        trust.verify_app(product, stage, runner, version=obj["version"], arch=cpu)
    verify_artifact(product, obj, pinned, cpu)
    return journal.preview(adapter, spec, persist=True, root=adapter.base)


def main(argv):
    p = safety.Parser(
        description="Use official release pages and independently pinned local files. Never run an installer as root."
    )
    p.add_argument("product", choices=sorted(trust.APPS))
    journal.action_flags(p)
    p.add_argument("--manifest", help="Private JSON with version, arch, sha256 and exact official URL")
    p.add_argument("--artifact", help="Exact downloaded filename, retaining quarantine attributes")
    p.add_argument("--upgrade-user-app", action="store_true")
    p.add_argument(
        "--open-release",
        action="store_true",
        help="Open only the pinned publisher page in the system browser",
    )
    p.add_argument("--assess-installed", action="store_true", help="Check installed identity and Gatekeeper")
    p.add_argument("--verify-package", action="store_true", help="Verify Santa PKG only. Never install it.")
    args = p.parse_args(argv)
    product = args.product
    fresh = (
        args.manifest is not None
        or args.artifact is not None
        or args.upgrade_user_app
        or args.open_release
        or args.assess_installed
        or args.verify_package
    )
    if any(x is not None for x in (args.apply, args.rollback, args.resume, args.verify)):
        if product not in PRODUCTS or fresh:
            raise Refusal("PLAN_IS_IMMUTABLE", 2)
        return journal.dispatch(UserApp(product), args, None)
    if (
        args.confirm is not None
        or (args.dry_run and fresh)
        or (args.open_release or args.assess_installed)
        and len(argv) != 2
    ):
        raise Refusal("INVALID_COMBINATION", 2)
    if args.open_release:
        trust.run_ok(checks.run, ["/usr/bin/open", trust.RELEASES[product]], "BROWSER_OPEN_FAILED")
        safety.emit({"scope": product, "status": "RELEASE_PAGE_OPENED", "installed": False})
        return 0
    existing = trust.installed(product)
    if args.assess_installed:
        if not existing:
            raise Refusal("NOT_INSTALLED")
        version = trust.verify_app(product, existing, checks.run, arch=platform.machine())
        safety.emit({"scope": product, "status": "VERIFIED_INSTALLED", "version": version})
        return 0
    if existing and (product not in PRODUCTS or not args.upgrade_user_app):
        # Crucially, no other file (including any legacy Downloads path) has been read.
        safety.emit({"scope": product, "status": "ALREADY_PRESENT", "verified": False, "writes": 0})
        return 0
    if args.dry_run or not fresh and not args.plan:
        safety.emit(
            {
                "scope": product,
                "status": "PREVIEW_ONLY",
                "present": bool(existing),
                "writes": 0,
                "automatic": product in PRODUCTS,
                "source": "OFFICIAL_RELEASE_PAGE",
            }
        )
        return 0
    if (
        not args.manifest
        or not args.artifact
        or product == "santa"
        and (not args.verify_package or args.plan or args.upgrade_user_app)
        or product in PRODUCTS
        and (not args.plan or args.verify_package)
    ):
        raise Refusal("SELECT_EXACT_VERIFICATION_SCOPE", 2)
    row = prepare(product, args.manifest, args.artifact, upgrade=args.upgrade_user_app, runner=checks.run)
    safety.emit(row)
    return 0
