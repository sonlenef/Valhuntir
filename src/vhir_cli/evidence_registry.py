"""Tier-1 evidence registry primitives shared by core checks and CLI commands.

Eliminates upward core-to-command imports (`approval_checks` -> `commands.evidence`)
while enforcing strict path-containment on folder manifests (`M-MED-08` / `SEC-11`)
and non-blocking regular-file reads (`M-HIGH-20` / `REL-03`).
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from vhir_cli._platform import (
    O_CLOEXEC,
    O_NOFOLLOW,
    is_reparse_or_symlink,
    lock_ex,
    unlock,
)
from vhir_cli.case_io import CaseError, read_regular

JOB_ENDED = "its hash job ended without a result: register it again"
NO_RESULT = (
    "no result recorded for its job; if case-mcp has restarted since, register "
    "it again (vhir evidence register <path>) or verify through case-mcp"
)


def _file_identity() -> Any:
    """Return `sift_common.file_identity` when installed, else None."""
    if importlib.util.find_spec("sift_common") is None:
        return None
    try:
        from sift_common import file_identity
    except ImportError:
        return None
    return file_identity


@contextlib.contextmanager
def _registry_lock(case_dir: Path | str) -> Iterator[None]:
    """Acquire an exclusive cross-platform lock on `<case_dir>/evidence.json.lock`."""
    lock_path = Path(case_dir) / "evidence.json.lock"
    if is_reparse_or_symlink(lock_path):
        raise ValueError(f"Refusing to lock through symbolic link: {lock_path}")
    flags = os.O_RDWR | os.O_CREAT | O_NOFOLLOW | O_CLOEXEC
    fd = os.open(lock_path, flags, 0o644)
    try:
        lock_ex(fd)
        try:
            yield
        finally:
            unlock(fd)
    finally:
        os.close(fd)


def _read_registry(reg_file: Path) -> dict[str, Any]:
    """Read `<case_dir>/evidence.json` safely as a regular file."""
    registry: dict[str, Any] = {"files": []}
    try:
        text = read_regular(reg_file).decode("utf-8") if reg_file.exists() else ""
        if text.strip():
            parsed = json.loads(text)
            if not isinstance(parsed, dict):
                raise ValueError("evidence.json must contain a JSON object")
            raw_files = parsed.get("files", [])
            if not isinstance(raw_files, list) or not all(
                isinstance(e, dict) for e in raw_files
            ):
                raise ValueError("evidence.json 'files' must be a list of objects")
            parsed.setdefault("files", [])
            registry = parsed
    except CaseError as e:
        raise ValueError(f"{e} Nothing was registered.") from e
    except (OSError, ValueError) as e:
        raise ValueError(
            f"{reg_file} can't be read as JSON ({e}); nothing was registered. "
            "Fix or restore it, then register again."
        ) from e
    return registry


def _safe_manifest_file(case_dir: Path, manifest_rel: object) -> Path | None:
    """Validate that `manifest_rel` is a non-escaping relative regular path inside `case_dir`."""
    if not isinstance(manifest_rel, str) or not manifest_rel:
        return None
    rel = Path(manifest_rel)
    if rel.is_absolute() or ".." in rel.parts:
        return None
    base = case_dir.resolve()
    candidate = case_dir / rel
    if is_reparse_or_symlink(candidate):
        return None
    # Reject symlinked intermediate directories escaping `case_dir`
    cur = case_dir
    for part in rel.parts[:-1]:
        cur = cur / part
        if is_reparse_or_symlink(cur):
            return None
    try:
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return None
    if resolved == base or not resolved.is_relative_to(base):
        return None
    return candidate


def _row_within_allowed_roots(
    case_base: Path, folder_root: Path | None, row_path: object
) -> bool:
    """Verify a manifest row's `path` stays inside `case_base` or the registered `folder_root`."""
    if not isinstance(row_path, str) or not row_path:
        return False
    rel = Path(row_path)
    if rel.is_absolute():
        return False
    try:
        resolved = (case_base / rel).resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return False
    if resolved.is_relative_to(case_base):
        return True
    return folder_root is not None and (
        resolved == folder_root or resolved.is_relative_to(folder_root)
    )


def _manifest_rows(
    case_dir: Path, entry: dict[str, Any]
) -> list[dict[str, Any]] | None:
    """Return a folder root's verified manifest rows, or None on hash mismatch,
    missing file, non-regular file, or path traversal (`M-MED-08` / `SEC-11`)."""
    case_dir = Path(case_dir)
    manifest_file = _safe_manifest_file(case_dir, entry.get("manifest_path"))
    if manifest_file is None:
        return None
    try:
        data = read_regular(manifest_file)
        if hashlib.sha256(data).hexdigest() != entry.get("manifest_sha256"):
            return None
        parsed = json.loads(data.decode("utf-8"))
        if not isinstance(parsed, dict):
            return None
        rows = parsed.get("files")
        if not isinstance(rows, list):
            return None
        case_base = case_dir.resolve()
        folder_raw = entry.get("path")
        folder_root: Path | None = None
        if isinstance(folder_raw, str) and folder_raw:
            try:
                folder_root = (case_dir / folder_raw).resolve(strict=False)
            except (OSError, RuntimeError, ValueError):
                folder_root = None
        validated: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                return None
            if not _row_within_allowed_roots(case_base, folder_root, row.get("path")):
                return None
            rsha = row.get("sha256")
            if rsha is not None and not isinstance(rsha, str):
                return None
            validated.append(row)
        return validated
    except (CaseError, OSError, ValueError, KeyError, TypeError):
        return None


def registered_entry_for(
    case_dir: Path | str, path: Path | str
) -> dict[str, Any] | None:
    """Return the registry entry for `path` (by real path), or its folder root's
    verified manifest row; None when unregistered or untrusted."""
    cdir = Path(case_dir)
    reg_path = cdir / "evidence.json"
    if not reg_path.exists():
        return None
    try:
        registry = json.loads(read_regular(reg_path).decode("utf-8"))
    except (CaseError, OSError, ValueError):
        return None
    real = os.path.realpath(path)
    raw_entries = registry.get("files", []) if isinstance(registry, dict) else []
    entries = [
        e
        for e in (raw_entries if isinstance(raw_entries, list) else [])
        if isinstance(e, dict)
    ]
    for entry in entries:
        if entry.get("kind") != "folder" and entry.get("path") == real:
            return entry
    rel = os.path.relpath(real, cdir.resolve())
    for entry in entries:
        root = entry.get("path", "")
        if (
            entry.get("kind") == "folder"
            and isinstance(root, str)
            and real.startswith(root + os.sep)
        ):
            rows = _manifest_rows(cdir, entry) or []
            row = next((r for r in rows if r.get("path") == rel), None)
            if row is not None:
                return row
    return None


def sha256_evidence_file(path: Path | str) -> str:
    """Stream-compute SHA-256 of an evidence file (`O_RDONLY | O_NONBLOCK | O_CLOEXEC`
    + `stat.S_ISREG` verified on the open descriptor). Allows symlinked disk images
    while refusing FIFOs, sockets, device nodes, and directories without blocking."""
    import stat

    from vhir_cli._platform import O_NONBLOCK

    fd = os.open(Path(path), os.O_RDONLY | O_NONBLOCK | O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path} is not a regular file")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)


def _unfinished(
    case_dir: Path | str,
    path: str,
    job_id: str,
    *,
    file_identity_fn: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Query background hash job state for a pending evidence entry."""
    fn = file_identity_fn if file_identity_fn is not None else _file_identity
    fi = fn()
    states = getattr(fi, "hash_job_states", None)
    state = states(case_dir, [job_id]).get(job_id) if states else "undecided"
    done = fi.completed_hashes(case_dir, [path]) if fi is not None else {}
    if done:
        rec = done.get(path)
        if isinstance(rec, dict) and "error" in rec and "sha256" not in rec:
            return {"error": rec["error"]}
        return {}
    if state == "ended":
        return {"error": JOB_ENDED}
    return {} if state == "running" else {"hint": NO_RESULT}


def _listed(
    case_dir: Path,
    entry: Any,
    *,
    file_identity_fn: Callable[[], Any] | None = None,
) -> Any:
    """Return a copy of `entry` annotated with `hash_status` when pending."""
    if not isinstance(entry, dict) or entry.get("sha256") or not entry.get("job_id"):
        return entry
    known = _unfinished(
        case_dir,
        str(entry.get("path", "")),
        str(entry["job_id"]),
        file_identity_fn=file_identity_fn,
    )
    status = "ERROR" if "error" in known else "PENDING"
    return {**entry, "hash_status": status, **known}


def _log_evidence_action(
    case_dir: Path, action: str, detail: str, identity: dict[str, Any], **extra: Any
) -> None:
    """Write evidence action to `<case_dir>/evidence_access.jsonl` safely."""
    import sys
    from datetime import UTC, datetime

    from vhir_cli.atomic_io import append_jsonl_line

    try:
        log_file = Path(case_dir) / "evidence_access.jsonl"
        entry: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "action": action,
            "detail": detail,
            "examiner": identity.get("examiner", identity.get("analyst", "")),
            "os_user": identity["os_user"],
        }
        entry.update(extra)
        append_jsonl_line(log_file, json.dumps(entry), mode=0o644)
    except (OSError, ValueError) as e:
        print(f"WARNING: failed to write evidence access log: {e}", file=sys.stderr)


__all__ = [
    "JOB_ENDED",
    "NO_RESULT",
    "_file_identity",
    "_listed",
    "_log_evidence_action",
    "_manifest_rows",
    "_read_registry",
    "_registry_lock",
    "_unfinished",
    "registered_entry_for",
    "sha256_evidence_file",
]
