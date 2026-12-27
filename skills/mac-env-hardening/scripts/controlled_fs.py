"""macOS-only atomic rename primitives. Never fall back to clobber or delete."""

import ctypes
import hashlib
import os
import stat
import sys
from pathlib import Path

import safety
from safety import Refusal


def change(source, destination, *, swap=False, expected=None, target_expected=None):
    if sys.platform != "darwin":
        raise Refusal("MACOS_REQUIRED")
    handle = ctypes.CDLL(None, use_errno=True)
    operation = handle.renameatx_np
    operation.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    operation.restype = ctypes.c_int
    with safety.parent_fd(source) as (sfd, src), safety.parent_fd(destination) as (dfd, dst):
        for fd in (sfd, dfd):
            parent = os.fstat(fd)
            if parent.st_uid != os.getuid() or parent.st_mode & 0o022:
                raise Refusal("UNSAFE_DESTINATION_DIRECTORY")
        for fd, name, before in ((sfd, src, expected), (dfd, dst, target_expected)):
            if fd == dfd and not swap:
                continue
            item = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (
                item.st_uid != os.getuid()
                or stat.S_ISLNK(item.st_mode)
                or not (stat.S_ISREG(item.st_mode) or stat.S_ISDIR(item.st_mode))
            ):
                raise Refusal("UNSAFE_OBJECT")
            if before is not None and list(before) != [item.st_dev, item.st_ino]:
                raise Refusal("TARGET_REPLACED")
        flag = 0x00000002 if swap else 0x00000004  # RENAME_SWAP or RENAME_EXCL
        if operation(sfd, os.fsencode(src), dfd, os.fsencode(dst), flag) != 0:
            err = ctypes.get_errno()
            raise OSError(err, "ATOMIC_MOVE_REFUSED")
        os.fsync(sfd)
        os.fsync(dfd)


def identity(path):
    """Inspect without following path-component symlinks."""
    try:
        with safety.parent_fd(path) as (fd, name):
            parent = os.fstat(fd)
            if parent.st_uid != os.getuid() or parent.st_mode & 0o022:
                raise Refusal("UNSAFE_PARENT")
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if st.st_uid != os.getuid() or stat.S_ISLNK(st.st_mode) or st.st_mode & 0o022:
                raise Refusal("UNSAFE_OBJECT")
            if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode) and st.st_nlink == 1):
                raise Refusal("UNSAFE_OBJECT_TYPE")
            return {
                "object": [st.st_dev, st.st_ino],
                "mode": stat.S_IMODE(st.st_mode),
                "mtime": st.st_mtime_ns,
                "size": st.st_size,
                "directory": stat.S_ISDIR(st.st_mode),
            }
    except FileNotFoundError:
        return None


def tree_hash(path, *, allow_app_links=False, bytes_limit=1024 * 1024 * 1024):
    """Digest a bounded tree. No paths or contents are serialized into the journal."""
    total = 0
    count = 0
    digest = hashlib.sha256()

    def record(fd, name, prefix, depth):
        nonlocal total, count
        count += 1
        if count > 40000 or depth > 64:
            raise Refusal("TREE_LIMIT")
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if st.st_uid != os.getuid() or st.st_mode & 0o022 and not stat.S_ISLNK(st.st_mode):
            raise Refusal("UNSAFE_TREE")
        digest.update(
            os.fsencode(prefix) + b"\0" + str((st.st_mode, st.st_size, st.st_mtime_ns)).encode() + b"\0"
        )
        if stat.S_ISLNK(st.st_mode) and allow_app_links:
            value = os.readlink(name, dir_fd=fd)
            if os.path.isabs(value) or ".." in Path(value).parts:
                raise Refusal("UNSAFE_APP_LINK")
            digest.update(os.fsencode(value) + b"\0")
            return
        directory = stat.S_ISDIR(st.st_mode)
        if not directory and (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1):
            raise Refusal("UNSAFE_TREE")
        raw = os.open(
            name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_DIRECTORY if directory else 0),
            dir_fd=fd,
        )
        try:
            if not os.path.samestat(st, os.fstat(raw)):
                raise Refusal("TARGET_REPLACED")
            if directory:
                for child in sorted(os.listdir(raw)):
                    record(raw, child, prefix + "/" + child, depth + 1)
            else:
                total += st.st_size
                if total > bytes_limit:
                    raise Refusal("TREE_LIMIT")
                remaining = st.st_size
                while remaining:
                    data = os.read(raw, min(1024 * 1024, remaining))
                    if not data:
                        raise Refusal("FILE_CHANGED")
                    digest.update(data)
                    remaining -= len(data)
            end = os.fstat(raw)
            if (st.st_mtime_ns, st.st_size, st.st_mode) != (end.st_mtime_ns, end.st_size, end.st_mode):
                raise Refusal("FILE_CHANGED")
        finally:
            os.close(raw)

    with safety.parent_fd(path) as (fd, name):
        record(fd, name, ".", 0)
    return digest.hexdigest()
