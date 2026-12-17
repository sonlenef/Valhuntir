"""Tier-0 cross-platform OS primitives for POSIX and Windows portability.

Centralizes file locking (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows),
open flags (`O_NOFOLLOW`, `O_NONBLOCK`, `O_CLOEXEC`), descriptor mode setting,
parent-directory `fsync`, numeric UID/GID formatting, and symlink / Windows
reparse-point detection so no higher-tier module crashes at import or runtime
on `win32`.
"""

from __future__ import annotations

import errno
import os
import stat
import sys
from pathlib import Path
from typing import Any

IS_WINDOWS: bool = sys.platform == "win32"
O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
O_NONBLOCK: int = getattr(os, "O_NONBLOCK", 0)
O_CLOEXEC: int = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY: int = getattr(os, "O_DIRECTORY", 0)
_FILE_ATTRIBUTE_REPARSE_POINT: int = getattr(
    stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400
)

_DIR_FSYNC_IGNORED_ERRNOS = frozenset(
    {
        errno.EINVAL,
        errno.EBADF,
        errno.EROFS,
        errno.EPERM,
        getattr(errno, "ENOTSUP", errno.EINVAL),
        getattr(errno, "EACCES", errno.EPERM),
    }
)


def _lock_ex_msvcrt(fd: int, nonblocking: bool, msvcrt_mod: Any) -> None:
    """Acquire an exclusive 1-byte lock at offset 0 via Windows `msvcrt`."""
    pos = os.lseek(fd, 0, os.SEEK_CUR)
    os.lseek(fd, 0, os.SEEK_SET)
    try:
        mode = msvcrt_mod.LK_NBLCK if nonblocking else msvcrt_mod.LK_LOCK
        msvcrt_mod.locking(fd, mode, 1)
    finally:
        os.lseek(fd, pos, os.SEEK_SET)


def _unlock_msvcrt(fd: int, msvcrt_mod: Any) -> None:
    """Release the 1-byte lock at offset 0 via Windows `msvcrt`."""
    pos = os.lseek(fd, 0, os.SEEK_CUR)
    os.lseek(fd, 0, os.SEEK_SET)
    try:
        msvcrt_mod.locking(fd, msvcrt_mod.LK_UNLCK, 1)
    finally:
        os.lseek(fd, pos, os.SEEK_SET)


def lock_ex(fd: int, nonblocking: bool = False) -> None:
    """Acquire an exclusive advisory/mandatory file lock on open descriptor `fd`."""
    if sys.platform == "win32":
        import msvcrt

        _lock_ex_msvcrt(fd, nonblocking, msvcrt)
    else:
        import fcntl

        flags = fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0)
        fcntl.flock(fd, flags)


def unlock(fd: int) -> None:
    """Release a lock previously acquired on open descriptor `fd`."""
    if sys.platform == "win32":
        import msvcrt

        _unlock_msvcrt(fd, msvcrt)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)


def fchmod_safe(fd: int, mode: int, path: Path | None = None) -> None:
    """Set file mode via `os.fchmod` on POSIX, falling back to `os.chmod` when
    `os.fchmod` is unavailable (e.g. Windows)."""
    if not IS_WINDOWS and hasattr(os, "fchmod"):
        os.fchmod(fd, mode)
    elif path is not None:
        os.chmod(path, mode)


def fsync_dir(path: Path) -> None:
    """Flush directory entries for `path` to stable storage on POSIX.

    No-op on Windows or filesystems that do not support `fsync` on directories.
    """
    if IS_WINDOWS:
        return
    try:
        dfd = os.open(path, os.O_RDONLY | O_CLOEXEC | _O_DIRECTORY)
    except OSError as e:
        if e.errno in _DIR_FSYNC_IGNORED_ERRNOS or e.errno == errno.ENOENT:
            return
        raise
    try:
        os.fsync(dfd)
    except OSError as e:
        if e.errno not in _DIR_FSYNC_IGNORED_ERRNOS:
            raise
    finally:
        os.close(dfd)


def uid_gid_strings() -> tuple[str, str]:
    """Return numeric `(uid, gid)` strings for the current process (`("0", "0")`
    on platforms without POSIX UIDs)."""
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        return str(os.getuid()), str(os.getgid())
    return "0", "0"


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if `path` is a symbolic link or a Windows reparse point /
    directory junction (without following the link)."""
    p = Path(path)
    try:
        st = os.lstat(p)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if isinstance(attrs, int) and (attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
        return True
    is_junction = getattr(p, "is_junction", None)
    if callable(is_junction):
        try:
            return bool(is_junction())
        except OSError:
            return False
    return False


__all__ = [
    "IS_WINDOWS",
    "O_CLOEXEC",
    "O_NOFOLLOW",
    "O_NONBLOCK",
    "fchmod_safe",
    "fsync_dir",
    "is_reparse_or_symlink",
    "lock_ex",
    "uid_gid_strings",
    "unlock",
]
