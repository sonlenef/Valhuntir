"""Evidence management commands: lock, unlock, register, list, verify, log.

Subcommand group:
  vhir evidence register <path> [--description] [--force-reregister]
  vhir evidence list
  vhir evidence verify
  vhir evidence log [--path <filter>]
  vhir evidence lock
  vhir evidence unlock

Legacy aliases (backward compat):
  vhir register-evidence <path>
  vhir lock-evidence
  vhir unlock-evidence
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vhir_cli._platform import O_NONBLOCK
from vhir_cli.approval_auth import require_tty_confirmation
from vhir_cli.atomic_io import append_jsonl_line
from vhir_cli.case_io import (
    KEPT,
    CaseError,
    case_lines,
    get_case_dir,
    open_regular,
    read_regular,
)
from vhir_cli.display import display_safe, one_line
from vhir_cli.display import lines as indent_lines
from vhir_cli.evidence_registry import (
    JOB_ENDED,
    NO_RESULT,
    _file_identity,
    _manifest_rows,
    _read_registry,
    _registry_lock,
    registered_entry_for,
)
from vhir_cli.evidence_registry import (
    _listed as _registry_listed,
)
from vhir_cli.evidence_registry import (
    _unfinished as _registry_unfinished,
)
from vhir_cli.provenance_view import registered_by_text

_MODE_FILE_LOCKED = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH  # 444
_MODE_DIR_LOCKED = (
    stat.S_IRUSR
    | stat.S_IXUSR
    | stat.S_IRGRP
    | stat.S_IXGRP
    | stat.S_IROTH
    | stat.S_IXOTH
)  # 555
_MODE_DIR_UNLOCKED = (
    stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH
)  # 755


def cmd_evidence(args, identity: dict) -> None:
    """Handle evidence subcommands."""
    action = getattr(args, "evidence_action", None)
    if action == "register":
        cmd_register_evidence(args, identity)
    elif action == "list":
        cmd_list_evidence(args, identity)
    elif action == "verify":
        cmd_verify_evidence(args, identity)
    elif action == "log":
        cmd_evidence_log(args, identity)
    elif action == "lock":
        cmd_lock_evidence(args, identity)
    elif action == "unlock":
        cmd_unlock_evidence(args, identity)
    else:
        print(
            "Usage: vhir evidence {register|list|verify|log|lock|unlock}",
            file=sys.stderr,
        )
        sys.exit(1)


def cmd_lock_evidence(args, identity: dict) -> None:
    """Lock evidence directory: regular files chmod 444, real directories chmod 555.
    Symbolic links are never followed or chmodded (`M-HIGH-02` / `SEC-03`)."""
    from vhir_cli._platform import is_reparse_or_symlink

    case_dir = get_case_dir(getattr(args, "case", None))
    evidence_dir = case_dir / "evidence"

    if not evidence_dir.exists() and not is_reparse_or_symlink(evidence_dir):
        print(f"Evidence directory not found: {evidence_dir}", file=sys.stderr)
        sys.exit(1)
    if is_reparse_or_symlink(evidence_dir):
        print(
            f"Refusing to lock symbolic-link evidence directory: {evidence_dir}",
            file=sys.stderr,
        )
        sys.exit(1)

    count = 0
    dir_count = 0
    errors = 0
    for root, dirs, files in os.walk(evidence_dir, topdown=False, followlinks=False):
        root_path = Path(root)
        for fname in sorted(files):
            fpath = root_path / fname
            if is_reparse_or_symlink(fpath):
                continue
            try:
                st = os.lstat(fpath)
                if stat.S_ISREG(st.st_mode):
                    os.chmod(fpath, _MODE_FILE_LOCKED)
                    count += 1
            except OSError as e:
                print(f"  Warning: could not chmod {fpath}: {e}", file=sys.stderr)
                errors += 1
        for dname in sorted(dirs):
            dpath = root_path / dname
            if is_reparse_or_symlink(dpath):
                continue
            try:
                st = os.lstat(dpath)
                if stat.S_ISDIR(st.st_mode):
                    os.chmod(dpath, _MODE_DIR_LOCKED)
                    dir_count += 1
            except OSError as e:
                print(f"  Warning: could not chmod {dpath}: {e}", file=sys.stderr)
                errors += 1

    try:
        os.chmod(evidence_dir, _MODE_DIR_LOCKED)
        dir_count += 1
    except OSError as e:
        print(f"  Warning: could not chmod evidence directory: {e}", file=sys.stderr)
        errors += 1

    _log_evidence_action(
        case_dir, "lock", f"Locked {count} files, {dir_count} directories", identity
    )
    print(f"Locked evidence directory: {count} file(s) set to read-only (444)")
    if errors:
        print(f"  {errors} path(s) could not be locked (see warnings above)")
    print(f"{dir_count} directory(ies) set to 555 (no writes)")


def cmd_unlock_evidence(args, identity: dict) -> None:
    """Unlock evidence directory for new files (never following symbolic links)."""
    from vhir_cli._platform import is_reparse_or_symlink

    case_dir = get_case_dir(getattr(args, "case", None))
    evidence_dir = case_dir / "evidence"

    if not evidence_dir.exists() and not is_reparse_or_symlink(evidence_dir):
        print(f"Evidence directory not found: {evidence_dir}", file=sys.stderr)
        sys.exit(1)
    if is_reparse_or_symlink(evidence_dir):
        print(
            f"Refusing to unlock symbolic-link evidence directory: {evidence_dir}",
            file=sys.stderr,
        )
        sys.exit(1)

    print("WARNING: Unlocking evidence directory allows writes.")
    print(f"  Path: {evidence_dir}")
    if not require_tty_confirmation("Unlock evidence directory? [y/N]: "):
        print("Cancelled.")
        return

    try:
        os.chmod(evidence_dir, _MODE_DIR_UNLOCKED)
    except OSError as e:
        print(f"Failed to unlock evidence directory: {e}", file=sys.stderr)
        sys.exit(1)

    for root, dirs, _files in os.walk(evidence_dir, topdown=True, followlinks=False):
        root_path = Path(root)
        kept_dirs: list[str] = []
        for dname in dirs:
            dpath = root_path / dname
            if is_reparse_or_symlink(dpath):
                continue
            kept_dirs.append(dname)
            try:
                st = os.lstat(dpath)
                if stat.S_ISDIR(st.st_mode):
                    os.chmod(dpath, _MODE_DIR_UNLOCKED)
            except OSError as e:
                print(f"  Warning: could not chmod {dpath}: {e}", file=sys.stderr)
        dirs[:] = kept_dirs

    _log_evidence_action(case_dir, "unlock", "Unlocked evidence directory", identity)
    print("Evidence directory unlocked (755). Files remain read-only.")
    print("Use 'vhir evidence register <path>' after adding new files.")


def register_evidence_data(
    case_dir,
    path: str,
    examiner: str,
    description: str = "",
    force_reregister: bool = False,
    registered_via: str | None = None,
    folder_hasher=None,
) -> dict:
    """Register an evidence file, or a folder as one root with a manifest of
    its files, and return structured data."""
    case_dir = Path(case_dir).absolute()
    evidence_path = Path(path)

    if not evidence_path.is_absolute():
        evidence_path = case_dir / evidence_path

    if not evidence_path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    resolved = evidence_path.resolve()
    case_resolved = case_dir.resolve()
    in_case = (
        str(resolved).startswith(str(case_resolved) + os.sep)
        or resolved == case_resolved
    )
    if not in_case:
        evidence_path_abs = (
            evidence_path if evidence_path.is_absolute() else case_dir / evidence_path
        )
        normalized = Path(os.path.normpath(evidence_path_abs))
        case_norm = Path(os.path.normpath(case_resolved))
        if not (
            str(normalized).startswith(str(case_norm) + os.sep)
            or normalized == case_norm
        ):
            raise ValueError(
                f"Evidence path must be within the case directory.\n"
                f"  Path:     {evidence_path}\n"
                f"  Resolved: {resolved}\n"
                f"  Case dir: {case_resolved}\n"
                f"Link it into the case evidence directory (recommended):\n"
                f"  ln -s {resolved} {case_dir / 'evidence' / evidence_path.name}\n"
                f"Or copy it there (this duplicates the bytes):\n"
                f"  cp {resolved} {case_dir / 'evidence'}/"
            )

    if evidence_path.is_dir():
        return _register_folder(
            case_dir, resolved, examiner, description, force_reregister,
            registered_via, folder_hasher or _hash_each,
        )  # fmt: skip

    if folder_hasher is None:
        file_hash, entry_fields = _hash_stable(evidence_path)
    else:
        file_hash, entry_fields, job_id, error = _hash_through(
            folder_hasher, case_dir, str(resolved)
        )
        if error:
            raise ValueError(f"{resolved} can't be hashed: {error}")
        if file_hash is None:
            return _record_pending(
                case_dir, resolved, job_id, examiner, description, registered_via
            )
    why, acquired = _not_an_original(case_dir, str(resolved), file_hash)
    if why:
        raise ValueError(why)
    entry_fields.update(acquired or {})
    with _registry_lock(case_dir):
        return _record_file(
            case_dir,
            resolved,
            file_hash,
            entry_fields,
            examiner,
            description,
            force_reregister,
            registered_via,
        )


def _record_file(
    case_dir: Path,
    resolved: Path,
    file_hash: str,
    entry_fields: dict,
    examiner: str,
    description: str,
    force_reregister: bool,
    registered_via: str | None,
) -> dict:
    """A hashed file's entry, read and written while the caller holds _registry_lock."""
    from vhir_cli.case_io import _atomic_write

    reg_file = case_dir / "evidence.json"
    registry = _read_registry(reg_file)

    for existing in registry.get("files", []):
        if existing.get("path") == str(resolved):
            if not existing.get("sha256"):
                _complete(existing, file_hash, entry_fields)
                if description:
                    existing["description"] = description
                _atomic_write(reg_file, json.dumps(registry, indent=2, default=str))
                return {**existing, "note": "registered (its hash job completed)"}
            if existing.get("sha256") == file_hash:
                if "size" in entry_fields and not any(
                    k in existing for k in _STAT_FIELDS
                ):
                    existing.update({k: entry_fields[k] for k in _STAT_FIELDS})
                    _atomic_write(reg_file, json.dumps(registry, indent=2, default=str))
                return {
                    **existing,
                    "note": "already registered (same path and hash)",
                }
            else:
                if not force_reregister:
                    raise ValueError(
                        f"Evidence already registered with a different hash — "
                        f"the file changed since registration.\n"
                        f"  Path:       {resolved}\n"
                        f"  Registered: {existing.get('sha256')}\n"
                        f"  Current:    {file_hash}\n"
                        f"The examiner reviews the case with 'vhir evidence "
                        f"verify' (the evidence_verify tool runs the same "
                        f"check), then re-registers with --force-reregister "
                        f"if the new content is the intended evidence."
                    )
                existing.setdefault("previous_hashes", []).append(
                    {
                        "sha256": existing.get("sha256"),
                        "registered_at": existing.get("registered_at"),
                        "registered_by": existing.get("registered_by"),
                        "superseded_at": datetime.now(UTC).isoformat(),
                        "superseded_by": examiner,
                    }
                )
                existing["sha256"] = file_hash
                for k in _REDERIVED:
                    existing.pop(k, None)
                existing.update(entry_fields)
                existing["registered_at"] = datetime.now(UTC).isoformat()
                existing["registered_by"] = examiner
                if registered_via:
                    existing["registered_via"] = registered_via
                else:
                    existing.pop("registered_via", None)
                if description:
                    existing["description"] = description
                _atomic_write(
                    reg_file,
                    json.dumps(registry, indent=2, default=str),
                )
                return {
                    **existing,
                    "note": "updated (same path, hash changed)",
                }

    entry = {
        "path": str(resolved),
        "sha256": file_hash,
        "description": description,
        "registered_at": datetime.now(UTC).isoformat(),
        "registered_by": examiner,
        **entry_fields,
    }
    if registered_via:
        entry["registered_via"] = registered_via
    registry["files"].append(entry)

    _atomic_write(reg_file, json.dumps(registry, indent=2, default=str))

    return entry


_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_STAT_FIELDS = ("size", "mtime_ns", "ctime_ns", "st_dev", "st_ino")
_REDERIVED = (*_STAT_FIELDS, "hash_note", "acquired_by", "acquisition_tool",
              "derivation_note")  # fmt: skip


def _stat_fields(st) -> dict:
    return {"size": st.st_size, "mtime_ns": st.st_mtime_ns,
            "ctime_ns": st.st_ctime_ns, "st_dev": st.st_dev, "st_ino": st.st_ino}  # fmt: skip


def _hash_stable(path, tries: int = 3) -> tuple[str, dict]:
    """A file's SHA-256 and the stat fields of those bytes, opened non-blocking
    and verified as a regular file before reading (`M-HIGH-20` / `REL-03`)."""
    for _ in range(tries):
        fd = os.open(path, os.O_RDONLY | O_NONBLOCK)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                raise ValueError(f"{path} is not a regular file")
            sha = hashlib.sha256()
            with os.fdopen(fd, "rb") as f:
                fd = -1
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    sha.update(chunk)
                after = os.fstat(f.fileno())
        finally:
            if fd >= 0:
                os.close(fd)
        fields = _stat_fields(before)
        if fields == _stat_fields(after):
            return sha.hexdigest(), fields
    return sha.hexdigest(), {"hash_note": "changed while hashing"}


def _hash_through(hasher, case_dir, path: str) -> tuple:
    before = _stat_fields(os.stat(path))
    hashes, job_id, *more = hasher(case_dir, [path])
    error = (more[0] if more else {}).get(path, "")
    if path not in hashes:
        why = error or ("" if job_id else "not readable as a regular file")
        return None, {}, job_id, why
    same = before == _stat_fields(os.stat(path))
    fields = before if same else {"hash_note": "changed while hashing"}
    return hashes[path], fields, "", ""


def _complete(entry: dict, sha256: str, fields: dict) -> None:
    entry["sha256"] = sha256
    entry.pop("job_id", None)
    entry.update(fields)


def _record_pending(
    case_dir: Path,
    resolved: Path,
    job_id: str,
    examiner: str,
    description: str,
    registered_via: str | None,
) -> dict:
    from vhir_cli.case_io import _atomic_write

    answer = {"status": "hashing", "job_id": job_id, "path": str(resolved)}
    reg_file = case_dir / "evidence.json"
    with _registry_lock(case_dir):
        registry = _read_registry(reg_file)
        files = registry.setdefault("files", [])
        existing = next((e for e in files if e.get("path") == str(resolved)), None)
        if existing and existing.get("sha256"):
            return answer
        if existing:
            existing["job_id"] = job_id
        else:
            entry = {
                "path": str(resolved),
                "description": description,
                "registered_at": datetime.now(UTC).isoformat(),
                "registered_by": examiner,
                "job_id": job_id,
            }
            if registered_via:
                entry["registered_via"] = registered_via
            files.append(entry)
        _atomic_write(reg_file, json.dumps(registry, indent=2, default=str))
    return answer


def _job_result(job_id: str):
    def hasher(case_dir, paths):
        fi = _file_identity()
        done = fi.completed_hashes(case_dir, paths) if fi is not None else {}
        hashes = {p: r["sha256"] for p, r in done.items() if "sha256" in r}
        errors = {p: r["error"] for p, r in done.items() if "error" in r}
        return hashes, "" if len(done) == len(paths) else job_id, errors

    return hasher


def _unfinished(case_dir, path: str, job_id: str) -> dict:
    return _registry_unfinished(case_dir, path, job_id, file_identity_fn=_file_identity)


def _verify_single(case_dir: Path, entry: dict, hasher) -> tuple[dict, bool]:
    p, expected = entry.get("path", ""), entry.get("sha256", "")
    result = {
        "path": p,
        "status": "ERROR",
        "expected_hash": expected,
        "actual_hash": None,
    }
    try:
        sha, fields, job_id, error = _hash_through(hasher, case_dir, p)
    except OSError as e:
        return {**result, "error": str(e)}, False
    if error:
        return {**result, "error": error}, False
    if sha is None:
        moved = not expected and bool(job_id) and entry.get("job_id") != job_id
        if moved:
            entry["job_id"] = job_id
        return {**result, "status": "PENDING", "job_id": job_id}, moved
    if expected:
        status = "OK" if sha == expected else "MODIFIED"
        return {**result, "status": status, "actual_hash": sha}, False
    why, acquired = _not_an_original(case_dir, os.path.realpath(p), sha)
    if why:
        return {**result, "actual_hash": sha, "error": why}, False
    _complete(entry, sha, {**fields, **(acquired or {})})
    return {**result, "status": "OK", "expected_hash": sha, "actual_hash": sha}, True


def _outputs_of(case_dir: Path, entry: dict) -> list[tuple[str, str]]:
    if not isinstance(entry, dict):
        raise TypeError("audit entry is not an object")
    raw_outputs = entry.get("outputs")
    if raw_outputs is not None and not isinstance(raw_outputs, list):
        raise TypeError("audit entry 'outputs' is not a list")
    out: list[tuple[Any, Any]] = []
    for o in raw_outputs if isinstance(raw_outputs, list) else []:
        if not isinstance(o, dict):
            continue
        s_path = o.get("sift_path")
        if s_path is not None and not isinstance(s_path, str):
            raise TypeError("audit output 'sift_path' is not text")
        out.append(
            (
                str(case_dir / s_path) if s_path else o.get("path"),
                o.get("sha256"),
            )
        )
    raw_rs = entry.get("result_summary")
    rs: dict[str, Any] = raw_rs if isinstance(raw_rs, dict) else {}
    raw_files = rs.get("output_files")
    if raw_files is not None and not isinstance(raw_files, list):
        raise TypeError("audit result_summary 'output_files' is not a list")
    raw_shas = rs.get("output_sha256s")
    if raw_shas is not None and not isinstance(raw_shas, list):
        raise TypeError("audit result_summary 'output_sha256s' is not a list")
    out += list(
        zip(
            raw_files if isinstance(raw_files, list) else [],
            raw_shas if isinstance(raw_shas, list) else [],
            strict=False,
        )
    )
    out.append((rs.get("output_file"), rs.get("output_sha256")))
    return [
        (os.path.realpath(p), h)
        for p, h in out
        if isinstance(p, str) and os.path.isabs(p) and isinstance(h, str)
    ]


def _absolute(path):
    if not os.path.isabs(path):
        raise ValueError(f"a closing row with a path that isn't absolute: {path!r}")
    return path


_CLOSINGS = ("hash_complete", "hash_failed")


def _closing_rows(e: dict) -> list[tuple]:
    return [(os.path.realpath(_absolute(row["path"])), row.get("sha256"),
             e.get("tool") == "hash_failed" or "error" in row, row.get("error"))
            for row in e.get("files") or [e]]  # fmt: skip


def _closed_hashes(entries: list[dict], open_jobs=()) -> tuple[dict, dict]:
    closed: dict[tuple[str, str], list] = {}
    failed: dict[tuple[str, str], str] = {}
    unread: set[str] = set()
    for e in entries:
        if e.get("tool") not in _CLOSINGS:
            continue
        job = str(e.get("job_id", ""))
        try:
            rows = _closing_rows(e)
        except Exception:  # noqa: BLE001
            unread.add(job)
            continue
        for p, h, failure, error in rows:
            closed.setdefault((job, p), []).append(h)
            if failure:
                failed.setdefault((job, p), str(error or "no error recorded"))
    return {k: v + [None] if k[0] in unread or k[0] in open_jobs else v
            for k, v in closed.items()}, failed  # fmt: skip


def _names_any(case_dir: Path, entry: dict, wanted: set, open_jobs: set) -> bool:
    named = any(p in wanted for p, _ in _outputs_of(case_dir, entry))
    if entry.get("tool") in _CLOSINGS:
        try:
            rows = _closing_rows(entry)
        except Exception:  # noqa: BLE001
            open_jobs.add(str(entry.get("job_id", "")))
            return named
        named = named or any(p in wanted for p, *_ in rows)
    return named


def _recorded_outputs(case_dir: Path, wanted: set) -> tuple[dict, list[str], dict]:
    index: dict[str, list[tuple[str, dict]]] = {}
    unread: list[str] = []
    entries: list[dict] = []
    open_jobs: set[str] = set()
    try:
        logs = sorted(p for p in (case_dir / "audit").iterdir() if p.suffix == ".jsonl")
    except FileNotFoundError:
        logs = []
    except OSError as e:
        logs, unread = [], [f"audit/ can't be listed ({type(e).__name__})"]
    for log in logs:
        got: list[dict] = []
        jobs: set[str] = set()
        error: Exception | None = None
        try:
            for raw in case_lines(log):
                for line in raw.decode("utf-8", errors="replace").splitlines():
                    try:
                        entry = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(entry, dict) or error is not None:
                        continue
                    try:
                        if _names_any(case_dir, entry, wanted, jobs):
                            got.append(entry)
                    except Exception as e:  # noqa: BLE001
                        error = e
        except CaseError as e:
            why = getattr(e, "why", type(e).__name__)
            unread.append(f"audit/{log.name} can't be read ({why})")
            continue
        except OSError as e:
            unread.append(f"audit/{log.name} can't be read ({type(e).__name__})")
            continue
        if error is not None:
            raise error
        entries.extend(got)
        open_jobs |= jobs
    closed, failed = _closed_hashes(entries, open_jobs)
    for entry in entries:
        for p, h in _outputs_of(case_dir, entry):
            items = closed.get(
                (h.removepix("pending:") if False else h.removeprefix("pending:"), p),
                [],
            )
            if (
                h.startswith("pending:")
                and len(items) == 1
                and isinstance(items[0], str)
                and items[0]
            ):
                h = items[0]
            index.setdefault(p, []).append((h, entry))
    return index, unread, failed


def _made_here(index: dict, real: str, sha256: str) -> list[dict]:
    if sha256 == _EMPTY_SHA256:
        return []
    return [
        e for h, e in index.get(real, []) if h == sha256 or h.startswith("pending:")
    ]


_WAYS_OUT = (
    "Ways out, in this order: (1) re-make it with run_command from registered "
    "evidence or a recorded output, the only route an ingest accepts; (2) for a "
    "finding only, declare how it was made with log_external_action, naming the "
    "inputs (registered evidence or recorded outputs) in input_files and this "
    "file in output_files. Declare first: reads made before the declaration don't "
    "link, so re-run them after it or cite the declaration's audit_id. For a "
    "folder, name each file."
)


def _not_an_original(case_dir: Path, real: str, sha256: str, recorded=None) -> tuple:
    index, unread, failed = (
        _recorded_outputs(case_dir, {real}) if recorded is None else recorded
    )
    ops = _made_here(index, real, sha256)
    note = (
        {"derivation_note": "derivation unchecked: " + "; ".join(unread)}
        if unread
        else {}
    )
    if ops and all(e.get("acquisition") is True for e in ops):
        pending = [(h, e) for h, e in index.get(real, []) if h.startswith("pending:")]
        if pending:
            h, e = pending[0]
            job = h.removeprefix("pending:")
            said = f"{real} is an output of acquisition {e.get('audit_id', '?')}, whose hash job"
            error = failed.get((job, real))
            if error is not None:
                error = display_safe(error)
                error = error if len(error) <= 200 else error[:200] + "..."
                return (f"{said} {job} failed and hasn't recorded one hash for it ({error}): "
                        "acquire it again to a new path and register that file."), None  # fmt: skip
            return (f"{said} {job} hasn't recorded one hash for it: register it after "
                    "that job completes."), None  # fmt: skip
        first = ops[0]
        return None, {"acquired_by": first.get("audit_id", ""),
                      "acquisition_tool": first.get("acquisition_tool") or first.get("tool", ""),
                      **note}  # fmt: skip
    if ops:
        ids = ", ".join(str(e.get("audit_id", "?")) for e in ops)
        return (
            f"{real} is an output this case recorded ({ids}): register the original "
            "evidence it was made from."
        ), None
    extractions = os.path.realpath(case_dir / "extractions") + os.sep
    if not real.startswith(extractions):
        return None, note or None
    where = f"{real} is under this case's extractions/"
    if sha256 == _EMPTY_SHA256:
        return (
            f"{where} and is empty: no record or declaration can link an empty "
            "file, so it can't be registered or ingested."
        ), None
    read = (
        f"in the audit it could read names it as an output with these bytes ({note['derivation_note']})"
        if unread
        else "in this case names it as an output with these bytes"
    )
    return (
        f"{where}, where files are never registered as originals, and no record "
        f"{read}. {_WAYS_OUT}"
    ), None


def _sha256_of(path: str) -> str:
    """The SHA-256 of a regular file. Opened non-blocking and checked before
    any read, so a FIFO is refused (ValueError) instead of blocking."""
    fi = _file_identity()
    if fi is not None:
        return str(fi.hash_file(path).sha256)
    fd = os.open(path, os.O_RDONLY | O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError(f"{path} is not a regular file")
    sha = hashlib.sha256()
    with os.fdopen(fd, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            sha.update(chunk)
    return sha.hexdigest()


def _hash_each(
    case_dir, paths: list[str]
) -> tuple[dict[str, str], str, dict[str, str]]:
    hashes: dict[str, str] = {}
    errors: dict[str, str] = {}
    for p in paths:
        try:
            hashes[p] = _sha256_of(p)
        except (OSError, ValueError) as e:
            errors[p] = str(e)
    return hashes, "", errors


def _walk_folder(folder: Path) -> tuple[list[str], list[str], dict[str, str]]:
    regular: list[str] = []
    skipped: list[str] = []
    unreadable: dict[str, str] = {}
    walk = os.walk(
        folder, onerror=lambda e: unreadable.__setitem__(str(e.filename), str(e))
    )
    for root, dirs, files in walk:
        dirs.sort()
        links = sorted(d for d in dirs if os.path.islink(os.path.join(root, d)))
        for name in sorted(files) + links:
            p = os.path.join(root, name)
            try:
                is_reg = stat.S_ISREG(os.lstat(p).st_mode)
            except OSError as e:
                unreadable[p] = str(e)
                continue
            (regular if is_reg else skipped).append(p)
    return regular, skipped, unreadable


def _register_folder(
    case_dir: Path, folder: Path, examiner: str, description: str,
    force_reregister: bool, registered_via: str | None, hasher,
) -> dict:  # fmt: skip
    from vhir_cli.case_io import _atomic_write

    regular, skipped, unreadable = _walk_folder(folder)
    hashes, job_id, *more = hasher(case_dir, regular)
    unreadable.update(more[0] if more else {})
    if job_id:
        return {"status": "hashing", "job_id": job_id, "path": str(folder),
                "files_hashing": sum(p not in hashes for p in regular)}  # fmt: skip
    base = case_dir.resolve()
    rows = []
    recorded = _recorded_outputs(case_dir, {os.path.realpath(p) for p in regular})
    for p in regular:
        if p not in hashes:
            unreadable.setdefault(p, "not readable as a regular file")
            continue
        why, acquired = _not_an_original(
            case_dir, os.path.realpath(p), hashes[p], recorded
        )
        if why:
            raise ValueError(f"{folder} holds a file that isn't an original: {why}")
        st = os.lstat(p)
        rows.append({"path": os.path.relpath(p, base), "sha256": hashes[p],
                     "size": st.st_size, "mtime_ns": st.st_mtime_ns,
                     "ctime_ns": st.st_ctime_ns, "st_dev": st.st_dev,
                     "st_ino": st.st_ino})  # fmt: skip
        rows[-1].update(acquired or {})
    doc = {"folder": str(folder), "files": rows,
           "skipped": sorted(os.path.relpath(p, base) for p in skipped)}  # fmt: skip
    if unreadable:
        doc["unreadable"] = [{"path": os.path.relpath(p, base), "error": why}
                             for p, why in sorted(unreadable.items())]  # fmt: skip
    manifest = json.dumps(doc, indent=2, sort_keys=True).encode()
    manifest_sha = hashlib.sha256(manifest).hexdigest()

    reg_file = case_dir / "evidence.json"
    with _registry_lock(case_dir):
        registry = _read_registry(reg_file)
        existing = next((e for e in registry.get("files", [])
                         if e.get("path") == str(folder)), None)  # fmt: skip
        if existing and existing.get("manifest_sha256") == manifest_sha:
            return {**existing, "note": "already registered (same path and manifest)"}
        if existing and not force_reregister:
            raise ValueError(
                f"Folder already registered with a different manifest: its files "
                f"changed since registration.\n  Path: {folder}\nThe examiner reviews "
                f"the case with 'vhir evidence verify' (the evidence_verify tool runs "
                f"the same check), then re-registers with --force-reregister if the "
                f"new content is the intended evidence."
            )
        manifests = case_dir / "evidence-manifests"
        manifests.mkdir(exist_ok=True)
        taken = [int(m.stem) for m in manifests.glob("*.json") if m.stem.isdigit()]
        manifest_file = manifests / f"{max(taken, default=0) + 1}.json"
        _atomic_write(manifest_file, manifest.decode())
        entry: dict[str, Any] = {
            "kind": "folder",
            "path": str(folder),
            "manifest_path": str(manifest_file.relative_to(case_dir)),
            "manifest_sha256": manifest_sha,
            "file_count": len(rows),
            "description": description,
            "registered_at": datetime.now(UTC).isoformat(),
            "registered_by": examiner,
        }
        if registered_via:
            entry["registered_via"] = registered_via
        if recorded[1]:
            entry["derivation_note"] = "derivation unchecked: " + "; ".join(recorded[1])
        if existing:
            previous = {k: existing.get(k) for k in
                        ("manifest_path", "manifest_sha256", "registered_at", "registered_by")}  # fmt: skip
            entry["previous_manifests"] = existing.get("previous_manifests", []) + [
                previous
            ]
            registry["files"][registry["files"].index(existing)] = entry
        else:
            registry.setdefault("files", []).append(entry)
        _atomic_write(reg_file, json.dumps(registry, indent=2, default=str))
    return entry


def cmd_register_evidence(args, identity: dict) -> None:
    """CLI wrapper — registers evidence and prints summary."""
    case_dir = get_case_dir(getattr(args, "case", None))
    force = getattr(args, "force_reregister", False)
    verb = "Re-register (replacing its baseline hash)" if force else "Register"
    if not require_tty_confirmation(f"{verb} {args.path} as evidence? [y/N]: "):
        print("Not registered.", file=sys.stderr)
        sys.exit(1)

    try:
        data = register_evidence_data(
            case_dir=case_dir,
            path=args.path,
            examiner=identity.get("examiner", identity.get("analyst", "")),
            description=args.description,
            force_reregister=force,
            registered_via="cli",
        )
    except FileNotFoundError as e:
        print(indent_lines(str(e), "  "), file=sys.stderr)
        sys.exit(1)
    except ValueError as e:
        print(f"Error: {indent_lines(str(e), '  ')}", file=sys.stderr)
        sys.exit(1)
    except TypeError as e:
        print(
            f"Error: Audit trail contains malformed output records ({one_line(e)}); "
            f"nothing was registered. {KEPT}",
            file=sys.stderr,
        )
        sys.exit(1)
    except OSError as e:
        print(f"Failed to write evidence registry: {indent_lines(str(e), '  ')}",
              file=sys.stderr)  # fmt: skip
        sys.exit(1)

    sha256 = data.get("sha256") or data.get("manifest_sha256", "")
    _log_evidence_action(case_dir, "register", data["path"], identity, sha256=sha256)

    print(f"Registered: {data['path']}")
    if data.get("kind") == "folder":
        print(
            f"  Folder: {data['file_count']} file(s), manifest {data['manifest_path']}"
        )
        print(f"  Manifest SHA256: {sha256}")
        if data.get("derivation_note"):
            print(f"  WARNING: {display_safe(data['derivation_note'])}")
        return
    if data.get("note") == "updated (same path, hash changed)":
        prior = data["previous_hashes"][-1]["sha256"]
        print(f"  WARNING: hash changed since registration (was {prior})")
    print(f"  SHA256: {data['sha256']}")
    if data.get("hash_note"):
        print(f"  WARNING: the file {display_safe(data['hash_note'])}: no stat fields vouch for "
              "this hash, so every check hashes it in full")  # fmt: skip
    else:
        print("  Integrity: SHA-256 hash recorded")
    if data.get("derivation_note"):
        print(f"  WARNING: {display_safe(data['derivation_note'])}")


def _log_evidence_action(
    case_dir: Path, action: str, detail: str, identity: dict, **extra
) -> None:
    """Write evidence action to access log safely."""
    try:
        log_file = case_dir / "evidence_access.jsonl"
        entry = {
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


def list_evidence_data(case_dir) -> dict:
    """Return registered evidence as structured data."""
    case_dir = Path(case_dir)
    reg_file = case_dir / "evidence.json"

    if not reg_file.exists():
        return {"evidence": [], "registry_exists": False}

    raw_text = read_regular(reg_file).decode("utf-8")
    if not raw_text.strip():
        return {"evidence": [], "registry_exists": True}
    registry = json.loads(raw_text)
    if not isinstance(registry, dict):
        raise ValueError("evidence.json must contain a JSON object")
    raw_files = registry.get("files", [])
    if not isinstance(raw_files, list) or not all(
        isinstance(e, dict) for e in raw_files
    ):
        raise ValueError("evidence.json 'files' must be a list of objects")
    files = [_listed(case_dir, e) for e in raw_files]
    return {"evidence": files, "registry_exists": True}


def _listed(case_dir: Path, entry):
    return _registry_listed(case_dir, entry, file_identity_fn=_file_identity)


def cmd_list_evidence(args, identity: dict) -> None:
    """CLI wrapper — prints formatted evidence list."""
    case_dir = get_case_dir(getattr(args, "case", None))

    try:
        data = list_evidence_data(case_dir)
    except (CaseError, ValueError, OSError, UnicodeDecodeError) as e:
        print(f"Failed to read evidence registry: {e}", file=sys.stderr)
        sys.exit(1)

    if not data["registry_exists"]:
        print("No evidence registry found.")
        return

    files = data["evidence"]
    if not files:
        print("No evidence files registered.")
        return

    shown = [display_safe(raw) for raw in files]  # for printing inline
    by_texts = [one_line(registered_by_text(entry)) for entry in shown]
    width = max(15, *map(len, by_texts))
    print(f"{'#':<4} {'SHA256':<20} {'Registered By':<{width}} Path")
    print("-" * (width + 65))
    for i, (raw, entry, by) in enumerate(zip(files, shown, by_texts, strict=True), 1):
        state = raw.get("hash_status")
        if state:
            sha = "ERROR" if state == "ERROR" else "hashing"
        else:
            raw_sha = entry.get("sha256")
            sha_s = one_line(raw_sha if raw_sha is not None else "?")
            sha = (sha_s[:16] + "...") if raw_sha is not None else "?"
        raw_path = entry.get("path")
        path = one_line(raw_path if raw_path is not None else "?")
        print(f"{i:<4} {sha:<20} {by:<{width}} {path}")
        if entry.get("description"):
            print(
                f"     Description: {indent_lines(raw.get('description', ''), ' ' * 18)}"
            )
        if state and entry.get("error"):
            print(f"     Error: {one_line(entry['error'])}")
        if state and entry.get("hint"):
            print(f"     Note: {one_line(entry['hint'])}")

    print(f"\n{len(files)} evidence file(s) registered")


def verify_evidence_data(case_dir, folder_hasher=None) -> dict:
    """Verify evidence integrity and return structured results."""
    case_dir = Path(case_dir)
    reg_file = case_dir / "evidence.json"

    if not reg_file.exists():
        return {"results": [], "verified": 0, "modified": 0, "missing": 0, "errors": 0}

    raw_text = read_regular(reg_file).decode("utf-8")
    if not raw_text.strip():
        return {"results": [], "verified": 0, "modified": 0, "missing": 0, "errors": 0}
    registry = json.loads(raw_text)
    if not isinstance(registry, dict):
        raise ValueError("evidence.json must contain a JSON object")
    files = registry.get("files", [])
    if not isinstance(files, list) or not all(isinstance(e, dict) for e in files):
        raise ValueError("evidence.json 'files' must be a list of objects")
    if not files:
        return {"results": [], "verified": 0, "modified": 0, "missing": 0, "errors": 0}

    results: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    completing: list[dict[str, Any]] = []

    for entry in files:
        notes = [
            one_line(entry[k]) for k in ("hash_note", "derivation_note") if entry.get(k)
        ]
        mark = len(results)
        if entry.get("kind") == "folder":
            folder = _verify_folder(case_dir, entry, folder_hasher or _hash_each)
            results.extend(folder)
            for r in results[mark:] if notes else []:
                r["notes"] = list(notes)
            continue
        raw_exp = entry.get("sha256")
        expected_hash = (
            raw_exp
            if isinstance(raw_exp, str)
            else ("" if raw_exp is None else one_line(raw_exp))
        )
        raw_path = entry.get("path")
        if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
            results.append(
                {
                    "path": "?" if raw_path is None else one_line(raw_path),
                    "status": "ERROR",
                    "expected_hash": expected_hash,
                    "actual_hash": None,
                    "error": "invalid or missing evidence path in registry",
                }
            )
            continue
        path = Path(raw_path)

        if not path.exists():
            results.append(
                {
                    "path": str(path),
                    "status": "MISSING",
                    "expected_hash": expected_hash,
                    "actual_hash": None,
                }
            )
            continue

        pending_job = "" if expected_hash else str(entry.get("job_id") or "")
        if folder_hasher is not None or pending_job:
            known = {}
            if folder_hasher is None:
                known = _unfinished(case_dir, raw_path, pending_job)
            result, done = _verify_single(
                case_dir, entry, folder_hasher or _job_result(pending_job)
            )
            if result["status"] == "PENDING" and "error" in known:
                result = {**result, "status": "ERROR", **known}
            elif result["status"] == "PENDING":
                result.update(known)
            results.append(result)
            if done:
                changed.append(entry)
                completing.append(result)
            continue

        try:
            import builtins

            fd = os.open(path, os.O_RDONLY | O_NONBLOCK)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError(f"{path} is not a regular file")
                sha = hashlib.sha256()
                if open is builtins.open:
                    with os.fdopen(fd, "rb") as f:
                        fd = -1
                        for chunk in iter(lambda: f.read(65536), b""):
                            sha.update(chunk)
                else:
                    os.close(fd)
                    fd = -1
                    with open(path, "rb") as f:
                        for chunk in iter(lambda: f.read(65536), b""):
                            sha.update(chunk)
                actual_hash = sha.hexdigest()
            finally:
                if fd >= 0:
                    os.close(fd)
        except (OSError, ValueError) as e:
            results.append(
                {
                    "path": str(path),
                    "status": "ERROR",
                    "expected_hash": expected_hash,
                    "actual_hash": None,
                    "error": str(e),
                }
            )
            continue

        results.append(
            {
                "path": str(path),
                "status": "OK" if actual_hash == expected_hash else "MODIFIED",
                "expected_hash": expected_hash,
                "actual_hash": actual_hash,
            }
        )

    if changed:
        stored = _write_changed(case_dir, changed)
        for r in completing:
            kept_sha = stored.get(r["path"])
            if r["status"] == "OK" and kept_sha and kept_sha != r["actual_hash"]:
                r.update(status="MODIFIED", expected_hash=kept_sha)
                r["notes"] = [f"another verify completed it first with {kept_sha}; "
                              f"these bytes hash to {r['actual_hash']}"]  # fmt: skip
    file_notes = {
        str(Path(p)): [
            one_line(e[k]) for k in ("hash_note", "derivation_note") if e.get(k)
        ]
        for e in files
        if e.get("kind") != "folder"
        and isinstance(p := e.get("path"), str)
        and p
        and "\x00" not in p
    }
    for r in results:
        for note in file_notes.get(r["path"], []):
            if note not in r.setdefault("notes", []):
                r["notes"].append(note)
        if not r.get("notes"):
            r.pop("notes", None)
    n = Counter(r["status"] for r in results)
    summary: dict[str, Any] = {
        "results": results,
        "verified": n["OK"],
        "modified": n["MODIFIED"],
        "missing": n["MISSING"],
        "errors": n["ERROR"],
    }
    if n["PENDING"]:
        summary["pending"] = n["PENDING"]
    return summary


def _write_changed(case_dir: Path, changed: list[dict]) -> dict[str, str]:
    from vhir_cli.case_io import _atomic_write

    reg_file = case_dir / "evidence.json"
    ours = {e.get("path"): e for e in changed}
    stored: dict[str, str] = {}
    with _registry_lock(case_dir):
        registry = json.loads(read_regular(reg_file).decode("utf-8"))
        raw_files = registry.get("files") if isinstance(registry, dict) else None
        files = raw_files if isinstance(raw_files, list) else []
        for i, e in enumerate(files):
            if not isinstance(e, dict):
                continue
            mine = ours.get(e.get("path"))
            if mine is None or e.get("kind") == "folder":
                continue
            if not e.get("sha256"):
                files[i] = mine
            elif mine.get("sha256"):
                stored[e["path"]] = e["sha256"]
        _atomic_write(reg_file, json.dumps(registry, indent=2, default=str))
    return stored


def _verify_folder(case_dir: Path, entry: dict, hasher) -> list[dict]:
    rows = _manifest_rows(case_dir, entry)
    if rows is None:
        raw_p = entry.get("path")
        folder_p = (
            raw_p
            if isinstance(raw_p, str)
            else ("?" if raw_p is None else one_line(raw_p))
        )
        return [{"path": folder_p, "status": "ERROR", "expected_hash": "",
                 "actual_hash": None,
                 "error": "its manifest is missing or changed since registration"}]  # fmt: skip
    base = case_dir.resolve()
    paths = {r["path"]: str(base / r["path"]) for r in rows}
    hashes, job_id, *more = hasher(
        case_dir, [p for p in paths.values() if os.path.exists(p)]
    )
    errors = more[0] if more else {}
    results = []
    for r in rows:
        p = paths[r["path"]]
        actual = hashes.get(p)
        status = ("MISSING" if not os.path.exists(p) else
                  "ERROR" if p in errors else
                  "PENDING" if actual is None and job_id else
                  "ERROR" if actual is None else
                  "OK" if actual == r["sha256"] else "MODIFIED")  # fmt: skip
        result: dict[str, Any] = {"path": p, "status": status, "expected_hash": r["sha256"],
                  "actual_hash": actual}  # fmt: skip
        if status == "PENDING":
            result["job_id"] = job_id
        elif status == "ERROR":
            result["error"] = errors.get(p, "not readable as a regular file")
        results.append(result)
    return results


def cmd_verify_evidence(args, identity: dict) -> None:
    """CLI wrapper — prints formatted verification results."""
    case_dir = get_case_dir(getattr(args, "case", None))

    try:
        data = verify_evidence_data(case_dir)
    except (CaseError, ValueError, OSError, UnicodeDecodeError) as e:
        print(f"Failed to read evidence registry: {e}", file=sys.stderr)
        sys.exit(1)
    except TypeError as e:
        print(
            f"Error: Audit trail contains malformed output records ({one_line(e)}). {KEPT}",
            file=sys.stderr,
        )
        sys.exit(1)

    results = data["results"]
    if not results:
        print("No evidence files registered.")
        return

    print(f"{'Status':<12} {'Path'}")
    print("-" * 70)

    for raw in results:
        r = display_safe(raw)  # for printing inline
        print(f"{one_line(r.get('status', '?')):<12} {one_line(r.get('path', '?'))}")
        if raw["status"] == "MODIFIED":
            print(f"             Expected: {one_line(r.get('expected_hash') or '?')}")
            print(f"             Actual:   {one_line(r.get('actual_hash') or '?')}")
        elif raw["status"] == "ERROR" and raw.get("error"):
            print(f"             Error: {one_line(r['error'])}")
        elif raw["status"] == "PENDING" and raw.get("hint"):
            print(f"             Note: {one_line(r['hint'])}")
        raw_notes = r.get("notes")
        for note in raw_notes if isinstance(raw_notes, list) else []:
            print(f"             WARNING: {one_line(note)}")

    print(
        f"\n{data['verified']} verified, {data['modified']} MODIFIED, {data['missing']} missing, {data['errors']} errors"
    )
    if data.get("pending"):
        print(f"{data['pending']} still hashing: verify again once its job completes")
    if data["modified"]:
        print("ALERT: Evidence files have been modified since registration.")
        sys.exit(2)
    pending = data.get("pending", 0)
    if data["missing"] or data["errors"] or pending:
        hashing = f", {pending} still hashing" if pending else ""
        print(
            f"ALERT: {data['missing']} evidence file(s) missing and "
            f"{data['errors']} that couldn't be read{hashing}: not verified."
        )
        sys.exit(1)


def cmd_evidence_log(args, identity: dict) -> None:
    """Show evidence access log entries."""
    case_dir = get_case_dir(getattr(args, "case", None))
    log_file = case_dir / "evidence_access.jsonl"

    if not log_file.exists():
        print("No evidence access log found.")
        return

    path_filter = getattr(args, "path_filter", None)

    entries: list[dict[str, Any]] = []
    try:
        with open_regular(log_file) as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(entry, dict):
                    entries.append(entry)
    except (CaseError, OSError, UnicodeDecodeError) as err:
        print(f"Failed to read evidence access log: {one_line(err)}", file=sys.stderr)
        sys.exit(1)

    if path_filter:
        entries = [
            x
            for x in entries
            if path_filter
            in str(x.get("detail") if x.get("detail") is not None else "")
        ]

    if not entries:
        print("No evidence access log entries found.")
        return

    print(f"{'Timestamp':<22} {'Action':<10} {'Examiner':<12} Detail")
    print("-" * 80)
    for raw_item in entries:
        shown_item = display_safe(raw_item)
        ts = one_line(
            shown_item.get("ts") if shown_item.get("ts") is not None else "?"
        )[:19]
        action = one_line(
            shown_item.get("action") if shown_item.get("action") is not None else "?"
        )
        examiner = one_line(
            shown_item.get("examiner")
            if shown_item.get("examiner") is not None
            else "?"
        )
        detail = one_line(
            shown_item.get("detail") if shown_item.get("detail") is not None else ""
        )
        if len(detail) > 80:
            detail = detail[:77] + "..."
        print(f"{ts:<22} {action:<10} {examiner:<12} {detail}")

    print(f"\n{len(entries)} entries")


import types as _types  # noqa: E402

from vhir_cli import evidence_registry as _evidence_registry  # noqa: E402


class _EvidenceModule(_types.ModuleType):
    """Forward `evidence._file_identity` and `evidence._read_registry` monkeypatches
    to Tier-1 `vhir_cli.evidence_registry`."""

    def __setattr__(self, name: str, value: object) -> None:
        super().__setattr__(name, value)
        if name in ("_file_identity", "_read_registry"):
            setattr(_evidence_registry, name, value)


sys.modules[__name__].__class__ = _EvidenceModule

__all__ = [
    "JOB_ENDED",
    "NO_RESULT",
    "cmd_evidence",
    "cmd_evidence_log",
    "cmd_list_evidence",
    "cmd_lock_evidence",
    "cmd_register_evidence",
    "cmd_unlock_evidence",
    "cmd_verify_evidence",
    "list_evidence_data",
    "register_evidence_data",
    "registered_entry_for",
    "verify_evidence_data",
]
