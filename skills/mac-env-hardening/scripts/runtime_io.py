"""Local controller GETs only. No token discovery, TCP discovery or mutation verbs."""

import http.client
import os
import socket
import stat
from pathlib import Path

import safety
from safety import Refusal

CONTROLLER = Path(f"/var/run/clash-verge-service/users/{os.getuid()}/verge-mihomo.sock")
LIMIT = 8 * 1024 * 1024
ALLOWED = {"/version", "/configs", "/rules", "/proxies", "/connections"}


class LocalController(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=3.0)
        self.path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.settimeout(self.timeout)
            s.connect(str(self.path))
            self.sock = s
        except BaseException:
            s.close()
            raise


def request(endpoint):
    if endpoint not in ALLOWED:
        raise Refusal("UNAPPROVED_ENDPOINT")
    with safety.parent_fd(CONTROLLER) as (fd, name):
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        parent = os.fstat(fd)
        if (
            not stat.S_ISSOCK(st.st_mode)
            or st.st_uid not in {0, os.getuid()}
            or parent.st_uid not in {0, os.getuid()}
            or parent.st_mode & 0o002
        ):
            raise Refusal("UNVERIFIED_CONTROLLER")
        conn = LocalController(CONTROLLER)
        try:
            conn.request("GET", endpoint, headers={"Host": "localhost", "Connection": "close"})
            result = conn.getresponse()
            if result.status != 200:
                raise Refusal("CONTROLLER_UNAVAILABLE")
            body = result.read(LIMIT + 1)
            if not body or len(body) > LIMIT:
                raise Refusal("INVALID_CONTROLLER_RESPONSE")
            data = safety.strict_json(body)
            if not isinstance(data, dict):
                raise Refusal("INVALID_CONTROLLER_RESPONSE")
            return data
        finally:
            conn.close()


def yaml_document(raw):
    """Optional runtime-only dependency. No unsafe constructors, merges or duplicate keys."""
    if not isinstance(raw, bytes) or not raw or len(raw) > LIMIT:
        raise Refusal("INVALID_CONFIGURATION_SIZE")
    try:
        import yaml
    except ImportError:
        raise Refusal("PY_YAML_REQUIRED") from None

    class Strict(yaml.SafeLoader):
        level = 0
        nodes = 0

        def compose_node(self, parent, index):
            self.level += 1
            self.nodes += 1
            if self.level > 48 or self.nodes > 50000 or self.check_event(yaml.AliasEvent):
                raise Refusal("EXCESSIVE_YAML_OR_ALIAS")
            try:
                return super().compose_node(parent, index)
            finally:
                self.level -= 1

        def construct_mapping(self, node, deep=False):
            result = {}
            for k, v in node.value:
                key = self.construct_object(k, deep=True)
                if not isinstance(key, str) or key in result or key == "<<":
                    raise Refusal("DUPLICATE_OR_INVALID_YAML_KEY")
                result[key] = self.construct_object(v, deep=True)
            return result

    try:
        doc = yaml.load(raw, Loader=Strict)
    except (ValueError, TypeError, yaml.YAMLError, RecursionError):
        raise Refusal("RUNTIME_YAML_UNSUPPORTED") from None
    if not isinstance(doc, dict):
        raise Refusal("INVALID_CONFIGURATION")
    return doc
