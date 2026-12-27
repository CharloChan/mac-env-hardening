"""Private, non-clobbering file IO and fixed-code errors for skill entry points."""

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import sys
from contextlib import contextmanager
from pathlib import Path


class Refusal(ValueError):
    def __init__(self, code, rc=1):
        self.code = code if re.fullmatch(r"[A-Z][A-Z0-9_]{1,70}", code) else "INVALID_INPUT"
        self.rc = rc
        super().__init__(self.code)


class _StoreOnce(argparse.Action):
    """Prevent an extra flag or alias from replacing the reviewed target."""

    def __call__(self, parser, namespace, values, option_string=None):
        if self.dest in parser.assigned:
            raise Refusal("DUPLICATE_OPTION", 2)
        parser.assigned.add(self.dest)
        setattr(namespace, self.dest, values)


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        kwargs["allow_abbrev"] = False
        super().__init__(*args, **kwargs)
        self.register("action", None, _StoreOnce)

    def parse_args(self, args=None, namespace=None):
        self.assigned = set()
        return super().parse_args(args, namespace)

    def error(self, message):
        # argparse's default error includes the offending argument, often a secret.
        raise Refusal("INVALID_ARGUMENTS_USE_HELP", 2)


def emit(value):
    print(json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False))


def cli(main):
    try:
        return main()
    except Refusal as err:
        emit({"status": "FAIL", "reason": err.code})
        return err.rc
    except KeyboardInterrupt:
        emit({"status": "UNKNOWN", "reason": "INTERRUPTED_RECHECK"})
        return 1
    except (ValueError, TypeError, KeyError, IndexError, UnicodeError, OverflowError):
        emit({"status": "FAIL", "reason": "INVALID_INPUT"})
        return 2
    except FileExistsError:
        emit({"status": "FAIL", "reason": "DESTINATION_EXISTS"})
    except OSError:
        emit({"status": "UNKNOWN", "reason": "IO_ERROR"})
    except Exception:
        # Do not serialize stack traces, URLs, process output or file contents.
        emit({"status": "UNKNOWN", "reason": "UNEXPECTED_ERROR"})
    return 1


def unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise Refusal("DUPLICATE_KEY", 2)
        obj[key] = value
    return obj


def strict_json(text):
    def bad_constant(_):
        raise Refusal("INVALID_NUMBER", 2)

    return json.loads(text, object_pairs_hook=unique_pairs, parse_constant=bad_constant)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def path_for(value):
    p = Path(value).expanduser().absolute()
    if ".." in p.parts or not p.name:
        raise Refusal("UNSAFE_PATH")
    # macOS standard symlink aliases. Do not silently follow other symlinks.
    if sys.platform == "darwin" and len(p.parts) > 1 and p.parts[1] in ("var", "tmp", "etc"):
        alias = Path("/", p.parts[1])
        if alias.is_symlink() and alias.resolve() == Path("/private", p.parts[1]):
            p = Path("/private", *p.parts[1:])
    return p


@contextmanager
def parent_fd(value, create=False):
    p = path_for(value)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for name in p.parts[1:-1]:
            try:
                child = os.open(name, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(name, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd, p.name
    finally:
        os.close(fd)


def private_dir(value):
    p = path_for(value)
    with parent_fd(p / ".check", create=True) as (fd, _):
        s = os.fstat(fd)
        if s.st_uid != os.getuid() or s.st_mode & 0o077:
            raise Refusal("DIRECTORY_NOT_PRIVATE")
    return p


def read_bytes(value, limit=2**20, private=True):
    with parent_fd(value) as (fd, name):
        raw = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(raw, "rb") as f:
            st = os.fstat(raw)
            if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
                raise Refusal("INVALID_INPUT_FILE")
            if private and (st.st_uid != os.getuid() or st.st_mode & 0o077 or st.st_nlink != 1):
                raise Refusal("INPUT_MUST_BE_PRIVATE")
            data = f.read(limit + 1)
            if len(data) > limit:
                raise Refusal("INPUT_TOO_LARGE")
            return data


def read_text(value, limit=2**20, private=True):
    if str(value) == "-":
        if sys.stdin.isatty():
            raise Refusal("USE_REDIRECTED_STDIN", 2)
        result = sys.stdin.read(limit + 1)
        if len(result.encode("utf-8")) > limit:
            raise Refusal("INPUT_TOO_LARGE")
        return result
    return read_bytes(value, limit, private).decode("utf-8")


def atomic_write(value, data, *, replace=False):
    """New files use a no-clobber link. Replacement is only for owned journal entries."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    with parent_fd(value, create=True) as (fd, name):
        parent = os.fstat(fd)
        if parent.st_uid != os.getuid() or parent.st_mode & 0o022:
            raise Refusal("UNSAFE_DESTINATION_DIRECTORY")
        tmp = ".mac-env-" + secrets.token_hex(16)
        raw = os.open(tmp, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
        try:
            with os.fdopen(raw, "wb") as f:
                os.fchmod(raw, 0o600)
                f.write(data)
                f.flush()
                os.fsync(raw)
            if replace:
                if parent.st_mode & 0o077:
                    raise Refusal("PRIVATE_DIRECTORY_REQUIRED")
                original = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if not (
                    stat.S_ISREG(original.st_mode)
                    and original.st_nlink == 1
                    and original.st_uid == os.getuid()
                    and not original.st_mode & 0o077
                ):
                    raise Refusal("UNSAFE_REPLACEMENT")
                os.replace(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
            else:
                os.link(tmp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                os.unlink(tmp, dir_fd=fd)
            os.fsync(fd)
        finally:
            try:
                os.unlink(tmp, dir_fd=fd)
            except FileNotFoundError:
                pass


def input_bundle(args, ios=False):
    """Paths are local, mode 0600. Inline data inside a JSON bundle is never a filename."""
    if getattr(args, "sub_url", None):
        raise Refusal("USE_PRIVATE_SUBSCRIPTION_FILE", 2)
    fields = ("front", "landing", "single")
    provided = {k: getattr(args, k) for k in fields if getattr(args, k)}
    subpath = getattr(args, "subscriptions_file", None)
    if args.input_json is not None:
        if provided or subpath:
            raise Refusal("AMBIGUOUS_INPUT", 2)
        data = strict_json(read_text(args.input_json))
        if not isinstance(data, dict) or set(data) - set(fields) - (set() if ios else {"subscriptions"}):
            raise Refusal("INVALID_INPUT_SCHEMA", 2)
        subs = data.pop("subscriptions", [])
    else:
        if list(provided.values()).count("-") + int(subpath == "-") > 1:
            raise Refusal("MULTIPLE_STDIN_INPUTS", 2)
        if any("://" in v or "\n" in v or v.strip().startswith("{") for v in provided.values()):
            raise Refusal("USE_PRIVATE_NODE_FILE", 2)
        data = {k: read_text(v).strip() for k, v in provided.items()}
        subs = [s.strip() for s in read_text(subpath).splitlines() if s.strip()] if subpath else []
    if set(data) not in ({"single"}, {"front", "landing"}):
        raise Refusal("EXPECTED_SINGLE_OR_PAIR", 2)
    if not isinstance(subs, list) or any(not isinstance(x, str) or not x for x in subs):
        raise Refusal("INVALID_SUBSCRIPTIONS", 2)
    for key in fields:
        val = data.get(key)
        if isinstance(val, dict):
            val = json.dumps(val, ensure_ascii=False, allow_nan=False)
        if key in data and (not isinstance(val, str) or not val.strip()):
            raise Refusal("INVALID_NODE", 2)
        setattr(args, key, val)
    return subs
