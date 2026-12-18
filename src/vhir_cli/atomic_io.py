"""Tier-0 crash-safe atomic file writing, locked JSONL appending, and
non-following regular-file SHA-256 hashing.
"""

from __future__ import annotations

import errno
import hashlib
import os
import secrets
import stat
from pathlib import Path

from vhir_cli._platform import (
    IS_WINDOWS,
    O_CLOEXEC,
    O_NOFOLLOW,
    O_NONBLOCK,
    fchmod_safe,
    fsync_dir,
    is_reparse_or_symlink,
    lock_ex,
    unlock,
)

_HASH_CHUNK_BYTES = 1 << 20  # 1 MiB
_SYMLINK_ERRNOS = frozenset(
    {
        errno.ELOOP,
        getattr(errno, "EMLINK", errno.ELOOP),  # FreeBSD/NetBSD O_NOFOLLOW
        getattr(errno, "EFTYPE", errno.ELOOP),  # NetBSD O_NOFOLLOW
    }
)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short write")
        written += n


def atomic_write_bytes(
    path: Path,
    data: bytes,
    mode: int = 0o600,
    *,
    preserve_mode: bool = False,
) -> None:
    """Atomically write `data` to `path` with explicit permissions (`mode`, or
    the existing regular file's permissions when `preserve_mode=True`).

    Refuses symbolic links / reparse points, creates an exclusive `0o600`
    staging file in `path.parent`, flushes file bytes with `os.fsync`, commits
    via `os.replace`, and flushes the parent directory entry via `fsync_dir`.
    """
    target = Path(path)
    parent = target.parent
    if is_reparse_or_symlink(target):
        raise ValueError(f"Refusing to write through symbolic link: {target}")
    if parent.exists() and is_reparse_or_symlink(parent):
        raise ValueError(f"Refusing to write inside symbolic-link parent: {parent}")
    effective_mode = mode
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        st = None
    if st is not None:
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing to overwrite non-regular file: {target}")
        if preserve_mode:
            effective_mode = stat.S_IMODE(st.st_mode)

    parent.mkdir(parents=True, exist_ok=True)
    tmp_path = parent / f".{target.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW | O_CLOEXEC
    fd = os.open(tmp_path, flags, 0o600)
    closed = False
    try:
        _write_all(fd, data)
        fchmod_safe(fd, effective_mode, tmp_path)
        os.fsync(fd)
        os.close(fd)
        closed = True
        if IS_WINDOWS and st is not None:
            os.chmod(target, 0o600)
        os.replace(tmp_path, target)
        if IS_WINDOWS:
            fchmod_safe(-1, effective_mode, target)
        fsync_dir(parent)
    except BaseException:
        if not closed:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def atomic_write_text(
    path: Path,
    text: str,
    mode: int = 0o600,
    *,
    encoding: str = "utf-8",
    preserve_mode: bool = False,
) -> None:
    """Atomically encode `text` and write it to `path` with `mode`."""
    atomic_write_bytes(
        path,
        text.encode(encoding),
        mode=mode,
        preserve_mode=preserve_mode,
    )


def append_jsonl_line(path: Path, line: str, mode: int = 0o600) -> None:
    """Append one newline-terminated UTF-8 JSONL record to regular file `path`
    under an exclusive file lock.

    If an existing non-empty file does not end with `\\n` (e.g. after an
    unterminated crash write), a leading `\\n` is inserted first so the new
    JSONL line never merges onto a partial predecessor.
    """
    target = Path(path)
    cleaned = line.rstrip("\r\n")
    if "\n" in cleaned or "\r" in cleaned:
        raise ValueError("JSONL line must not contain embedded line breaks")
    if is_reparse_or_symlink(target):
        raise ValueError(f"Refusing to append to symbolic link: {target}")
    parent = target.parent
    if parent.exists() and is_reparse_or_symlink(parent):
        raise ValueError(f"Refusing to append inside symbolic-link parent: {parent}")
    parent.mkdir(parents=True, exist_ok=True)

    flags = os.O_RDWR | os.O_CREAT | O_NOFOLLOW | O_CLOEXEC
    try:
        fd = os.open(target, flags, mode)
    except OSError as e:
        if e.errno in _SYMLINK_ERRNOS:
            raise ValueError(f"Refusing to append to symbolic link: {target}") from e
        raise

    was_empty = False
    try:
        lock_ex(fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing to append to non-regular file: {target}")
            prefix = b""
            if st.st_size == 0:
                was_empty = True
                fchmod_safe(fd, mode, target)
            else:
                os.lseek(fd, st.st_size - 1, os.SEEK_SET)
                if os.read(fd, 1) != b"\n":
                    prefix = b"\n"
            os.lseek(fd, 0, os.SEEK_END)
            _write_all(fd, prefix + cleaned.encode("utf-8") + b"\n")
            os.fsync(fd)
        finally:
            unlock(fd)
    finally:
        os.close(fd)

    if was_empty:
        fsync_dir(parent)


def sha256_regular_file(
    path: Path,
    *,
    max_bytes: int | None = None,
) -> tuple[str, int]:
    """Stream-compute `(sha256_hex, byte_length)` of regular file `path`.

    Opens with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` and verifies `stat.S_ISREG`
    on the opened file descriptor, raising `ValueError` on symbolic links,
    reparse points, FIFOs, sockets, directories, or device nodes (and when
    `max_bytes` is exceeded).
    """
    target = Path(path)
    if is_reparse_or_symlink(target):
        raise ValueError(f"{target} is a symbolic link")
    flags = os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
    try:
        fd = os.open(target, flags)
    except OSError as e:
        if e.errno in _SYMLINK_ERRNOS:
            raise ValueError(f"{target} is a symbolic link") from e
        if e.errno == errno.EISDIR:
            raise ValueError(f"{target} is not a regular file") from e
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{target} is not a regular file")
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, _HASH_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise ValueError(f"{target} exceeds maximum size of {max_bytes} bytes")
            digest.update(chunk)
        return digest.hexdigest(), total
    finally:
        os.close(fd)


__all__ = [
    "append_jsonl_line",
    "atomic_write_bytes",
    "atomic_write_text",
    "sha256_regular_file",
]
