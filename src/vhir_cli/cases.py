"""Case lifecycle domain logic (`vhir case` Tier-2 operations).

Provides case initialization, activation, status/listing, identity re-minting,
courtroom-sealed closure (`--full-hash`, RFC 3161 `--tsa-url` / `--anchor-out`),
reopening, and POSIX share group permission helpers with zero upward imports
into `vhir_cli.commands.*` or `vhir_cli.main`.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from vhir_cli import (
    case_copies,
    case_identity,
    case_io,
    ledger,
    ledger_verify,
    rfc3161,
    verification,
)
from vhir_cli._platform import IS_WINDOWS, O_NOFOLLOW, O_NONBLOCK
from vhir_cli.case_io import DEFAULT_CASES_DIR, CaseError
from vhir_cli.display import one_line
from vhir_cli.environment_meta import collect_case_environment
from vhir_cli.share_helper import SHARE_NAME

# Said at intake while a case has no host list (case-mcp's case_init says the same)
HOST_LIST_HINT = (
    "No host list yet. A list of the machines in scope, uploaded before ingesting,\n"
    "confirms matching hosts automatically. Paste or upload one in the Hosts tab\n"
    "(vhir portal): one name per line with an optional FQDN, or a CSV or TSV export\n"
    "with a header row. Or give the AI any inventory (a PDF, spreadsheet or email)\n"
    "to prepare as a draft there, then review and upload it."
)

_CASE_ID_INIT_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$")


def validate_case_id_for_case_op(case_id: str) -> None:
    """Validate `case_id` for `activate` / `new-identity` / `init` (`SEC-11`).

    Preserves `"Case ID cannot be empty"` and `"path traversal characters"`
    error substrings while rejecting `"."`, `".."`, path separators, leading
    `.` or `-`, control characters, and `< 2`-character IDs.
    """
    if not case_id:
        raise ValueError("Case ID cannot be empty")
    if (
        case_id == "."
        or ".." in case_id
        or "/" in case_id
        or "\\" in case_id
        or any(ord(c) < 32 or ord(c) == 127 for c in case_id)
    ):
        raise ValueError(f"Invalid case ID (path traversal characters): {case_id}")
    if case_id[0] in (".", "-") or len(case_id) < 2:
        raise ValueError(f"Invalid case ID: {case_id}")


def _validate_case_id_for_close_reopen(case_id: str) -> None:
    """Validate `case_id` for `close` and `reopen`, raising `CaseError`."""
    case_io._validate_case_id(case_id)
    if case_id[0] in (".", "-") or len(case_id) < 2:
        raise CaseError(f"Invalid case ID: {case_id}")


def share_settings() -> dict[str, Any]:
    """Read `~/.vhir/samba.yaml`, or `{}` when Samba sharing isn't set up."""
    try:
        doc = yaml.safe_load(
            (Path.home() / ".vhir" / "samba.yaml").read_text(encoding="utf-8")
        )
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return {}
    return doc if isinstance(doc, dict) else {}


def wintools_configured() -> bool:
    """Check if Samba sharing is set up (`samba.yaml` exists with `share_name`)."""
    p = Path.home() / ".vhir" / "samba.yaml"
    if not p.is_file():
        return False
    try:
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        return bool(isinstance(doc, dict) and doc.get("share_name"))
    except Exception:
        return False


def gateway_has_wintools() -> bool:
    """Check if `gateway.yaml` has a `wintools-mcp` backend."""
    p = Path.home() / ".vhir" / "gateway.yaml"
    if not p.is_file():
        return False
    try:
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            return False
        backends = doc.get("backends")
        return bool(isinstance(backends, dict) and backends.get("wintools-mcp"))
    except Exception:
        return False


def _read_case_yaml_strict(meta_file: Path) -> dict[str, Any]:
    """Read and parse `CASE.yaml` strictly, raising `CaseError` on non-UTF-8,
    invalid YAML syntax, or non-mapping content."""
    try:
        raw = case_io.read_regular(meta_file).decode("utf-8")
    except UnicodeDecodeError:
        raise case_io.not_text(meta_file) from None
    except FileNotFoundError:
        raise CaseError(f"Not a Valhuntir case directory: {meta_file.parent}") from None
    try:
        loaded = yaml.safe_load(raw)
    except yaml.YAMLError as e:
        problem = one_line(getattr(e, "problem", None) or "YAML syntax error")
        raise CaseError(f"{meta_file} contains invalid YAML ({problem}).") from None
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise CaseError(f"{meta_file} is not a YAML mapping.")
    return loaded


def case_status_data(case_dir: Path | str) -> dict[str, Any]:
    """Return case status as structured data.

    Raises:
        ValueError: If `case_dir` is not a valid case directory.
    """
    cdir = Path(case_dir)
    meta_file = cdir / "CASE.yaml"
    if not meta_file.exists():
        raise ValueError(f"Not a Valhuntir case directory: {cdir}")

    meta = _read_case_yaml_strict(meta_file)

    findings = case_io.load_findings(cdir)
    timeline = case_io.load_timeline(cdir)
    todos = case_io.load_todos_strict(cdir)

    draft_f = sum(1 for item in findings if item.get("status") == "DRAFT")
    approved_f = sum(1 for item in findings if item.get("status") == "APPROVED")
    rejected_f = sum(1 for item in findings if item.get("status") == "REJECTED")
    draft_t = sum(1 for item in timeline if item.get("status") == "DRAFT")
    approved_t = sum(1 for item in timeline if item.get("status") == "APPROVED")
    rejected_t = sum(1 for item in timeline if item.get("status") == "REJECTED")
    open_todos = sum(1 for item in todos if item.get("status") == "open")

    return {
        "case_id": meta.get("case_id", cdir.name),
        "name": meta.get("name", "(unnamed)"),
        "status": meta.get("status", "unknown"),
        "examiner": meta.get("examiner", "unknown"),
        "path": str(cdir),
        "finding_count": len(findings),
        "finding_draft": draft_f,
        "finding_approved": approved_f,
        "finding_rejected": rejected_f,
        "timeline_count": len(timeline),
        "timeline_draft": draft_t,
        "timeline_approved": approved_t,
        "timeline_rejected": rejected_t,
        "todo_open": open_todos,
        "todo_total": len(todos),
    }


def case_status(args: Any, identity: dict[str, Any]) -> None:
    """CLI wrapper — prints formatted case status."""
    case_dir = case_io.get_case_dir(getattr(args, "case", None))

    try:
        data = case_status_data(case_dir)
    except CaseError:
        raise
    except ValueError as e:
        print(f"Error: {one_line(str(e))}", file=sys.stderr)
        sys.exit(1)

    print(f"Case: {one_line(data['case_id'])}")
    print(f"  Name:     {one_line(data['name'])}")
    print(f"  Status:   {one_line(data['status'])}")
    print(f"  Examiner: {one_line(data['examiner'])}")
    print(f"  Path:     {data['path']}")
    print(
        f"  Findings: {data['finding_count']} ({data['finding_draft']} draft, "
        f"{data['finding_approved']} approved, {data['finding_rejected']} rejected)"
    )
    print(
        f"  Timeline: {data['timeline_count']} ({data['timeline_draft']} draft, "
        f"{data['timeline_approved']} approved, {data['timeline_rejected']} rejected)"
    )
    print(f"  TODOs:    {data['todo_open']} open / {data['todo_total']} total")

    pending = int(data["finding_draft"]) + int(data["timeline_draft"])
    if pending:
        print(f"\n  {pending} item(s) awaiting approval — run: vhir approve")


def case_list_data(
    cases_dir: Path | str | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Return list of cases as structured data."""
    root_dir = (
        Path(os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR))
        if cases_dir is None
        else Path(cases_dir)
    )

    if not root_dir.is_dir():
        return {"cases": []}

    active_case_dir_name: str | None = None
    active_file = Path.home() / ".vhir" / "active_case"
    if active_file.exists():
        try:
            content = active_file.read_text(encoding="utf-8").strip()
            if os.path.isabs(content):
                active_case_dir_name = Path(content).name
            else:
                active_case_dir_name = content
        except (OSError, UnicodeDecodeError):
            pass

    cases: list[dict[str, Any]] = []
    for entry in sorted(root_dir.iterdir()):
        if not entry.is_dir():
            continue
        meta_file = entry / "CASE.yaml"
        if not meta_file.exists():
            continue
        meta: dict[str, Any] = {}
        try:
            with open(meta_file, encoding="utf-8") as f:
                loaded = yaml.safe_load(f)
                if isinstance(loaded, dict):
                    meta = loaded
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            meta = {}
        cases.append(
            {
                "id": meta.get("case_id", entry.name),
                "name": meta.get("name", ""),
                "status": meta.get("status", "unknown"),
                "active": entry.name == active_case_dir_name,
            }
        )

    return {"cases": cases}


def case_list(args: Any, identity: dict[str, Any]) -> None:
    """CLI wrapper — prints formatted case list."""
    cases_dir = Path(os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR))
    if not cases_dir.is_dir():
        print(f"No cases directory found: {cases_dir}")
        return

    data = case_list_data(cases_dir)
    cases = data["cases"]
    if not cases:
        print("No cases found.")
        return

    print(f"{'Case ID':<25} {'Status':<10} Name")
    print("-" * 65)
    for c in cases:
        marker = " (active)" if c["active"] else ""
        print(
            f"{one_line(c['id']):<25} {one_line(c['status']):<10} "
            f"{one_line(c['name'])}{marker}"
        )


def case_init_data(
    name: str,
    examiner: str,
    description: str = "",
    cases_dir: Path | str | None = None,
    case_id: str | None = None,
    *,
    path_cls: type[Path] = Path,
) -> dict[str, Any]:
    """Create a new case and return structured data."""
    root_dir = (
        path_cls(os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR))
        if cases_dir is None
        else path_cls(cases_dir)
    )

    if not examiner:
        raise ValueError("Cannot initialize case: examiner identity is empty.")

    ts = datetime.now(UTC)
    if not case_id:
        resolved_id = f"INC-{ts.strftime('%Y')}-{ts.strftime('%m%d%H%M%S')}"
    else:
        validate_case_id_for_case_op(case_id)
        if not _CASE_ID_INIT_RE.match(case_id):
            raise ValueError(
                "case_id must be alphanumeric with hyphens/underscores, "
                "start with letter/digit, 2-64 chars"
            )
        resolved_id = case_id

    case_dir = root_dir / resolved_id
    if case_dir.exists():
        raise ValueError(f"Case directory already exists: {case_dir}")

    # A box ledger already under this id belongs to another case: a new case
    # would chain onto (or freeze) that history.
    for held in (
        ledger.chain_path(resolved_id),
        verification.VERIFICATION_DIR / f"{resolved_id}.jsonl",
    ):
        if held.exists():
            raise ValueError(
                f"This box already holds a ledger for case id {resolved_id} ({held}). "
                "Choose another case id, or restore the case it belongs to."
            )

    case_dir.mkdir(parents=True)
    for subdir in ("evidence", "extractions", "reports", "audit"):
        (case_dir / subdir).mkdir()

    case_meta: dict[str, Any] = {
        "case_id": resolved_id,
        "name": name,
        "description": description,
        "status": "open",
        "examiner": examiner,
        "created": ts.isoformat(),
    }

    case_io._atomic_write(
        case_dir / "CASE.yaml", yaml.dump(case_meta, default_flow_style=False)
    )

    for fname in ("findings.json", "timeline.json", "todos.json"):
        with open(case_dir / fname, "w", encoding="utf-8") as f:
            f.write("[]")
            f.flush()
            os.fsync(f.fileno())
    with open(case_dir / "evidence.json", "w", encoding="utf-8") as f:
        json.dump({"files": []}, f)
        f.flush()
        os.fsync(f.fileno())

    # Portable chmod 0o444 enforcement check (`XP-12` / `M-MED-34`, `REL-04`):
    # avoids GNU-only `stat -f -c %T` subprocess failing silently on BSD/macOS.
    fs_warning = ""
    for fname in ("findings.json", "timeline.json"):
        try:
            os.chmod(case_dir / fname, 0o444)
        except OSError:
            pass
    if not IS_WINDOWS:
        try:
            if (os.stat(case_dir / "findings.json").st_mode & 0o222) != 0:
                fs_warning = (
                    "Filesystem does not support POSIX permissions. "
                    "chmod 444 protection will not be enforced."
                )
        except OSError:
            pass

    activation: dict[str, str | None] | None = None
    case_identity.ensure_identity(case_dir, naming_version=2)
    case_identity.record_case_path(case_dir)

    try:
        vhir_dir = path_cls.home() / ".vhir"
        vhir_dir.mkdir(exist_ok=True)
        pointer = vhir_dir / "active_case"
        try:
            previous = pointer.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):
            previous = ""
        case_io._atomic_write(pointer, str(case_dir.resolve()))
        activation = {
            "active": resolved_id,
            "previous": path_cls(previous).name if previous else None,
        }
    except OSError:
        pass

    init_info: dict[str, Any] = {
        "case_id": resolved_id,
        "case_dir": str(case_dir),
        "examiner": examiner,
        "created": ts.isoformat(),
    }
    if fs_warning:
        init_info["fs_warning"] = fs_warning
    if activation:
        init_info["activation"] = activation
    return init_info


def open_case_folders(case_dir: Path) -> str | None:
    """On a box joined with vhir's own share, open `extractions/` and `audit/`
    to `0o775` by the owner's own `chmod`, only when their group matches the
    installer's private group (`force_group`)."""
    if IS_WINDOWS:
        return None
    import grp

    share = share_settings()
    group = share.get("force_group")
    if share.get("share_name") != SHARE_NAME or not group:
        return None
    try:
        gid = grp.getgrnam(str(group)).gr_gid
    except KeyError:
        return f"extractions/ and audit/ left as they are: group {group!r} not found"
    root = os.path.realpath(case_dir)
    notes: list[str] = []
    dir_flag = getattr(os, "O_DIRECTORY", 0)
    fchmod_fn = getattr(os, "fchmod", None)
    for name in ("extractions", "audit"):
        path = case_dir / name
        try:
            path.mkdir(exist_ok=True)
            if os.path.commonpath([os.path.realpath(path), root]) != root:
                notes.append(f"{path} left as it is: it leads outside the case")
                continue
            flags = os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | dir_flag
            fd = os.open(path, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISDIR(st.st_mode) or st.st_gid != gid:
                    notes.append(f"{path} left as it is: its group isn't {group}")
                    continue
                if fchmod_fn is not None:
                    fchmod_fn(fd, 0o775)
            finally:
                os.close(fd)
        except OSError as e:
            notes.append(f"{path} left as it is: {e.strerror or e}")
    return "; ".join(notes) or None


def set_case_wintools_permissions(case_dir: Path) -> str | None:
    """Open the case's folders to the share (`open_case_folders`), then set
    group-based permissions for wintools access (`force_group` or `sift`)."""
    if IS_WINDOWS:
        return None
    import grp

    opened = open_case_folders(case_dir)
    share = share_settings()
    own_share = bool(share.get("share_name") == SHARE_NAME and share.get("force_group"))
    group = str(share["force_group"]) if own_share else "sift"
    try:
        sift_gid = grp.getgrnam(group).gr_gid
    except KeyError:
        if own_share:
            raise RuntimeError(
                f"Group {group!r}, which the share writes as, not found. "
                "The examiner re-joins with 'vhir setup join-code' to set the share "
                "up again."
            ) from None
        raise RuntimeError(
            "Group 'sift' not found. The examiner runs 'vhir setup join-code' to set "
            "up wintools integration."
        ) from None

    remedy = (
        "This box still uses the old [cases] share, whose group 'sift' this "
        "process doesn't have until the box reboots. The examiner runs 'vhir setup "
        "join-code' and the Windows installer with the new code: vhir's own share "
        "needs no group, re-login or restart."
    )
    geteuid_fn = getattr(os, "geteuid", None)
    getegid_fn = getattr(os, "getegid", None)
    getgroups_fn = getattr(os, "getgroups", None)
    if (
        not own_share
        and geteuid_fn is not None
        and getegid_fn is not None
        and getgroups_fn is not None
        and geteuid_fn() != 0
        and sift_gid != getegid_fn()
        and sift_gid not in getgroups_fn()
    ):
        wintools_dir = case_dir / "extractions" / "wintools"
        missing = f"Group permissions not applied to {wintools_dir}: {remedy}"
        return "; ".join(w for w in (opened, missing) if w)

    root = os.path.realpath(case_dir)
    dir_flag = getattr(os, "O_DIRECTORY", 0)
    fchown_fn = getattr(os, "fchown", None)
    fchmod_fn = getattr(os, "fchmod", None)

    def inside(path: Path) -> bool:
        real = os.path.realpath(path)
        return os.path.commonpath([real, root]) == root

    def share_with_group(path: Path, mode: int, directory: bool = False) -> str | None:
        kind = stat.S_ISDIR if directory else stat.S_ISREG
        refused = (
            f"Group permissions not applied: {path} is not a "
            f"{'folder' if directory else 'regular file'} inside the case."
        )
        if not kind(os.lstat(path).st_mode) or not inside(path):
            return refused
        flags = os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK
        try:
            fd = os.open(path, flags | (dir_flag if directory else 0))
            try:
                if not kind(os.fstat(fd).st_mode):
                    return refused
                if fchown_fn is not None:
                    fchown_fn(fd, -1, sift_gid)
                if fchmod_fn is not None:
                    fchmod_fn(fd, mode)
            finally:
                os.close(fd)
        except OSError as e:
            e.filename = str(path)
            raise
        return None

    def group_step() -> str | None:
        try:
            wintools_dir = case_dir / "extractions" / "wintools"
            if not inside(wintools_dir):
                return (
                    f"Group permissions not applied: {wintools_dir} leads outside "
                    "the case."
                )
            wintools_dir.mkdir(parents=True, exist_ok=True)
            warning = share_with_group(wintools_dir, 0o2775, directory=True)
            if warning:
                return warning

            audit_file = case_dir / "audit" / "wintools-mcp.jsonl"
            if not inside(audit_file):
                return (
                    f"Group permissions not applied: {audit_file} leads outside "
                    "the case."
                )
            if not audit_file.exists() and not audit_file.is_symlink():
                audit_file.parent.mkdir(parents=True, exist_ok=True)
                audit_file.touch()
            return share_with_group(audit_file, 0o664)
        except OSError as e:
            return (
                f"Group permissions not applied to {e.filename or case_dir}: "
                f"{e.strerror or e}." + ("" if own_share else f" {remedy}")
            )

    return "; ".join(w for w in (opened, group_step()) if w) or None


def case_init(
    args: Any,
    identity: dict[str, Any],
    *,
    init_data_fn: Callable[..., dict[str, Any]] = case_init_data,
    wintools_configured_fn: Callable[[], bool] = wintools_configured,
    gateway_has_wintools_fn: Callable[[], bool] = gateway_has_wintools,
    share_active_case_fn: Callable[[Path, str], None] | None = None,
) -> None:
    """CLI wrapper — creates case and prints summary."""
    name = getattr(args, "name", None)
    case_id = getattr(args, "case_id", None)
    description = getattr(args, "description", "")
    cases_dir = getattr(args, "cases_dir", None)

    if case_id == "":
        print("Error: Case ID cannot be empty", file=sys.stderr)
        sys.exit(1)

    if name is None:
        if not sys.stdin.isatty():
            print(
                "Error: case name required. Usage: vhir case init <name>",
                file=sys.stderr,
            )
            sys.exit(1)
        try:
            name = input("Case name: ").strip()
            while not name:
                name = input("Case name (required): ").strip()

            ts = datetime.now(UTC)
            default_id = f"INC-{ts.strftime('%Y')}-{ts.strftime('%m%d%H%M%S')}"
            id_input = input(f"Case ID [{default_id}]: ").strip()
            case_id = id_input if id_input else default_id

            default_dir = os.environ.get("VHIR_CASES_DIR", str(Path.home() / "cases"))
            dir_input = input(f"Cases directory [{default_dir}]: ").strip()
            cases_dir = dir_input if dir_input else default_dir

            description = input("Description (optional): ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nAborted.", file=sys.stderr)
            sys.exit(1)

    try:
        data = init_data_fn(
            name=name,
            examiner=identity["examiner"],
            description=description,
            cases_dir=cases_dir,
            case_id=case_id,
        )
    except (ValueError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"Case initialized: {data['case_id']}")
    print(f"  Name: {name}")
    print(f"  Examiner: {data['examiner']}")
    print(f"  Path: {data['case_dir']}")
    activation = data.get("activation")
    if activation:
        was = f" (was {activation['previous']})" if activation["previous"] else ""
        print(f"Active case is now {activation['active']}{was}")
        override = os.environ.get("VHIR_CASE_DIR")
        try:
            elsewhere = bool(
                override
                and Path(override).resolve() != Path(data["case_dir"]).resolve()
            )
        except (OSError, RuntimeError):
            elsewhere = True
        if elsewhere:
            print(
                f"  VHIR_CASE_DIR={override} is set and still overrides it in this shell"
            )
    else:
        print("Warning: the new case could not be made the active case")
    if data.get("fs_warning"):
        print(f"  WARNING: {data['fs_warning']}")
    print(HOST_LIST_HINT)

    if wintools_configured_fn():
        if activation and share_active_case_fn is not None:
            share_active_case_fn(Path(data["case_dir"]), str(data["case_id"]))
    elif gateway_has_wintools_fn():
        print("Tip: Run 'vhir setup join-code' to set up file sharing with wintools")

    print()
    print("Next steps:")
    print(f"  1. Copy evidence into: {data['case_dir']}/evidence/")
    print("  2. Register each file:  vhir evidence register <file>")
    print("  3. If using Claude Code, launch from the case directory")
    print("     to ensure proper sandbox scope:")
    print(f"       cd {data['case_dir']}")


def case_activate_data(
    case_id: str, cases_dir: Path | str | None = None
) -> dict[str, str]:
    """Activate a case and return structured data."""
    root_dir = (
        Path(os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR))
        if cases_dir is None
        else Path(cases_dir)
    )

    validate_case_id_for_case_op(case_id)

    case_dir = root_dir / case_id
    if not case_dir.exists():
        raise ValueError(f"Case not found: {case_id}")

    case_identity.ensure_identity(case_dir)
    case_identity.record_case_path(case_dir)

    vhir_dir = Path.home() / ".vhir"
    vhir_dir.mkdir(exist_ok=True)
    case_io._atomic_write(vhir_dir / "active_case", str(case_dir.resolve()))

    return {"case_id": case_id, "case_dir": str(case_dir)}


def case_new_identity(args: Any) -> None:
    """CLI: give a copied case (`cp -r` of another) its own identity."""
    cases_dir = Path(
        getattr(args, "cases_dir", None)
        or os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR)
    )
    case_id = str(getattr(args, "case_id", "") or "")
    try:
        validate_case_id_for_case_op(case_id)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    case_dir = cases_dir / case_id
    if not (case_dir / "CASE.yaml").is_file():
        print(f"Error: Case not found: {case_id}", file=sys.stderr)
        sys.exit(1)
    try:
        new = case_identity.new_identity(case_dir)
    except (ValueError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    print(f"{case_dir} now has its own identity: {new}")
    print("Its records will be stored under it; the original's are unchanged.")

    signed_as = case_io.case_id_of(case_dir)
    if ledger.chain_path(signed_as).exists():
        print(
            "It can be read and verified, but can't sign: this box's signed chain "
            f"for {signed_as} belongs to the original folder."
        )


def case_activate(
    args: Any,
    identity: dict[str, Any],
    *,
    activate_data_fn: Callable[..., dict[str, str]] = case_activate_data,
    wintools_configured_fn: Callable[[], bool] = wintools_configured,
    share_active_case_fn: Callable[[Path, str], None] | None = None,
) -> None:
    """CLI wrapper — activates case and prints confirmation."""
    try:
        data = activate_data_fn(
            args.case_id,
            cases_dir=getattr(args, "cases_dir", None),
        )
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"Failed to set active case: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"Active case: {data['case_id']}")

    if wintools_configured_fn() and share_active_case_fn is not None:
        share_active_case_fn(Path(data["case_dir"]), args.case_id)


def case_close(
    args: Any,
    identity: dict[str, Any],
    *,
    wintools_configured_fn: Callable[[], bool] = wintools_configured,
    clear_share_fn: Callable[[Path, Path, str, str, str, bool], None] | None = None,
) -> None:
    """Close a case, writing ledger copies, optional `--full-hash` verification,
    and optional RFC 3161 / detached head-anchor receipts."""
    case_id = str(getattr(args, "case_id", "") or "")
    _validate_case_id_for_close_reopen(case_id)
    cases_dir = Path(os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR))
    case_dir = cases_dir / case_id

    if not case_dir.exists():
        print(f"Case not found: {case_id}", file=sys.stderr)
        sys.exit(1)

    meta_file = case_dir / "CASE.yaml"
    _read_case_yaml_strict(meta_file)

    try:
        confirm = input(f"Close case {case_id}? [y/N] ")
    except EOFError:
        print()
        print(
            "Not closed: `vhir case close` asks for confirmation; run it in a terminal.",
            file=sys.stderr,
        )
        sys.exit(1)
    if confirm.lower() != "y":
        print("Cancelled.")
        return

    meta = _read_case_yaml_strict(meta_file)

    # The case's copies of its signed history first: a case is marked closed
    # only once it can be verified on another box.
    try:
        copied = case_copies.write_case_copies(case_id, case_dir)
    except case_copies.CopyFailed as e:
        print(f"Error: {e}. The case was not closed.", file=sys.stderr)
        sys.exit(1)
    for what, path in copied["copies"]:
        if what == "moved beside":
            print(
                "  A different file was where this box's copy goes; "
                f"it was moved beside it: {path}"
            )
    for line in case_copies.summary_lines(case_id, copied):
        print(line)

    if getattr(args, "full_hash", False):
        ver_res = ledger_verify.verify_case(case_dir, full_hash=True)
        if ver_res.exit_code == 2:
            print(ledger_verify.render(ver_res), file=sys.stderr)
            sys.exit(2)

    tsa_url = getattr(args, "tsa_url", None)
    anchor_out = getattr(args, "anchor_out", None)
    if tsa_url or anchor_out:
        try:
            rfc3161.create_head_anchor_receipt(
                case_dir,
                tsa_url=tsa_url,
                tsa_ca_cert=getattr(args, "tsa_ca_cert", None),
                anchor_out=anchor_out,
            )
        except (rfc3161.TimestampError, OSError, ValueError) as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)

    already = meta.get("status") == "closed"
    if already:
        print(f"Case {case_id} is already closed; its ledger copies are up to date.")
    else:
        meta["status"] = "closed"
        meta["closed"] = datetime.now(UTC).isoformat()
        summary = getattr(args, "summary", "")
        if summary:
            meta["close_summary"] = summary
        try:
            meta["close_environment"] = collect_case_environment(case_dir)
        except Exception:
            pass

        case_io._atomic_write(meta_file, yaml.dump(meta, default_flow_style=False))

    active_file = Path.home() / ".vhir" / "active_case"
    try:
        current = active_file.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        current = ""
    current_id = Path(current).name if os.path.isabs(current) else current
    was_active = current_id == case_id

    if wintools_configured_fn() and clear_share_fn is not None:
        clear_share_fn(case_dir, cases_dir, case_id, current, current_id, was_active)

    if was_active:
        try:
            now = active_file.read_text(encoding="utf-8").strip()
            if (Path(now).name if os.path.isabs(now) else now) == case_id:
                active_file.unlink()
        except (OSError, UnicodeDecodeError):
            pass

    if not already:
        print(f"Case {case_id} closed.")


def case_reopen(
    args: Any,
    identity: dict[str, Any],
    *,
    wintools_configured_fn: Callable[[], bool] = wintools_configured,
    share_active_case_fn: Callable[[Path, str], None] | None = None,
) -> None:
    """Reopen a closed case."""
    case_id = str(getattr(args, "case_id", "") or "")
    _validate_case_id_for_close_reopen(case_id)
    cases_dir = Path(os.environ.get("VHIR_CASES_DIR", DEFAULT_CASES_DIR))
    case_dir = cases_dir / case_id

    if not case_dir.exists():
        print(f"Case not found: {case_id}", file=sys.stderr)
        sys.exit(1)

    meta_file = case_dir / "CASE.yaml"
    meta = _read_case_yaml_strict(meta_file)

    if meta.get("status") != "closed":
        print(
            f"Case {case_id} is not closed (status: {meta.get('status', 'unknown')})."
        )
        return

    try:
        case_identity.ensure_identity(case_dir)
        case_identity.record_case_path(case_dir)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    meta = _read_case_yaml_strict(meta_file)

    meta["status"] = "open"
    meta.pop("closed", None)
    meta.pop("close_summary", None)
    meta.pop("close_environment", None)

    case_io._atomic_write(meta_file, yaml.dump(meta, default_flow_style=False))

    vhir_dir = Path.home() / ".vhir"
    vhir_dir.mkdir(exist_ok=True)
    case_io._atomic_write(vhir_dir / "active_case", str(case_dir.resolve()))

    print(f"Case {case_id} reopened and set as active.")

    if wintools_configured_fn() and share_active_case_fn is not None:
        share_active_case_fn(case_dir, case_id)
