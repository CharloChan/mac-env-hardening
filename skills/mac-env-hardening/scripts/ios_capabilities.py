"""Conservative serialization contracts. Device validation is always independent."""

import os
import re
import tempfile
from pathlib import Path

import controlled_fs
import safety
from safety import Refusal

# These are renderer targets, not declarations of universal device compatibility.
VERSIONS = {"singbox": {(1, 12), (1, 13)}, "stash": {(3, 3)}, "shadowrocket": {(2, 2)}}
UNSUPPORTED = {
    "singbox": {"hysteria2": {"up", "down", "client-fingerprint"}},
    "stash": {
        "hysteria2": {"up", "down", "client-fingerprint", "fingerprint"},
        "http": {"alpn", "client-fingerprint"},
        "socks5": {"alpn", "client-fingerprint"},
    },
    "shadowrocket": {
        "vmess": {"client-fingerprint", "alpn"},
        "http": {"servername", "sni", "alpn", "client-fingerprint"},
        "hysteria2": {"alpn", "client-fingerprint", "up", "down", "fingerprint"},
    },
}


def versions(client, arguments, preview):
    selected = list(VERSIONS) if client == "all" else [client]
    result = {}
    for raw in arguments:
        if "=" not in raw:
            if client == "all":
                raise Refusal("NAME_EACH_CLIENT_VERSION", 2)
            key, value = client, raw
        else:
            key, value = raw.split("=", 1)
        if key not in selected or key in result or not re.fullmatch(r"[1-9]\d?\.\d{1,3}\.\d{1,4}", value):
            raise Refusal("INVALID_CLIENT_VERSION", 2)
        if tuple(map(int, value.split(".")[:2])) not in VERSIONS[key]:
            raise Refusal("UNREVIEWED_CLIENT_SERIES")
        result[key] = value
    if set(result) != set(selected) and (result or not preview):
        raise Refusal("CLIENT_VERSION_REQUIRED", 2)
    return {key: result.get(key) for key in selected}


def check(node, client):
    kind = node["type"]
    for target in list(VERSIONS) if client == "all" else [client]:
        if kind == "socks5" and node.get("tls"):
            raise Refusal("UNREPRESENTED_SOCKS_TLS")
        if set(node) & UNSUPPORTED[target].get(kind, set()):
            raise Refusal("UNREPRESENTED_CLIENT_OPTION")
        if node.get("fingerprint") or "support-x25519mlkem768" in node.get("reality-opts", {}):
            raise Refusal("UNREPRESENTED_TLS_OPTIONS")
        if kind == "hysteria2" and node.get("obfs") not in (None, "salamander"):
            raise Refusal("UNREPRESENTED_HY2_OPTIONS")
        if (
            kind == "socks5"
            and target == "shadowrocket"
            and any(c in node.get(key, "") for key in ("username", "password") for c in (":", "@"))
        ):
            raise Refusal("AMBIGUOUS_SOCKS_CREDENTIALS")
        if target == "shadowrocket" and any("," in x for x in node.get("alpn", [])):
            raise Refusal("UNREPRESENTED_ALPN")
        if target == "singbox" and node.get("reality-opts") and not node.get("client-fingerprint"):
            raise Refusal("EXPLICIT_TLS_FINGERPRINT_REQUIRED")


def publish(output, artifacts):
    if len(artifacts) == 1:
        safety.atomic_write(output, next(iter(artifacts.values()))[0])
        return
    path = safety.path_for(output)
    with safety.parent_fd(path, create=True) as (fd, name):
        st = os.fstat(fd)
        if st.st_uid != os.getuid() or st.st_mode & 0o022:
            raise Refusal("UNSAFE_DESTINATION_DIRECTORY")
        try:
            os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise Refusal("DESTINATION_EXISTS")
    # One atomic publication. Any exception before rename leaves no partially delivered bundle.
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".mac-env-ios-") as d:
        stage = safety.private_dir(Path(d) / "bundle")
        for key, (data, _) in artifacts.items():
            safety.atomic_write(stage / key, data)
            if safety.read_bytes(stage / key) != data.encode():
                raise Refusal("ARTIFACT_READBACK_FAILED")
        identity = controlled_fs.identity(stage)
        controlled_fs.change(stage, path, expected=identity["object"])
