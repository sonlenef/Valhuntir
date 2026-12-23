"""Tier-1 canonical audit trail reader shared by `case_io`, `audit_cmd`, and `review`.

Eliminates upward core-to-command imports (`case_io` -> `commands.audit_cmd`) and
unifies audit trail reading (`M-MED-25` / `F-12`) across all callers.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from vhir_cli.case_io import CORRUPT_LINE, iter_jsonl_entries
from vhir_cli.display import one_line


def _backend_audit_file() -> Callable[[str], bool] | None:
    """Return `sift_common.provenance.is_backend_audit_file` when installed, else None."""
    try:
        from sift_common import provenance
    except ImportError:
        return None
    fn = getattr(provenance, "is_backend_audit_file", None)
    return fn if callable(fn) else None


def _check_ts(entry: dict[str, Any]) -> None:
    """Verify `entry['ts']` is a string when present, matching full-trail sort rules."""
    if not isinstance(entry.get("ts", ""), str):
        raise TypeError(f"an audit entry's ts isn't text: {entry.get('ts')!r}")


def _why(e: OSError) -> str:
    """Describe why an audit log could not be read."""
    return str(getattr(e, "why", None) or e.strerror or e)


def _make_keep(
    mcp_filter: str | None,
    tool_filter: str | None,
    mcp_default: str,
    tool_default: str,
) -> Callable[[dict[str, Any]], bool] | None:
    """Build tail-read predicate matching `--mcp` and `--tool` filters."""
    if not mcp_filter and not tool_filter:
        return None

    def keep(entry: dict[str, Any]) -> bool:
        _check_ts(entry)
        if mcp_filter and entry.get("mcp", mcp_default) != mcp_filter:
            return False
        if tool_filter:
            return bool(entry.get("tool", tool_default) == tool_filter)
        return True

    return keep


def load_audit_entries(
    case_dir: Path,
    limit: int | None = None,
    mcp_filter: str | None = None,
    tool_filter: str | None = None,
    keep: Callable[[dict[str, Any]], bool] | None = None,
    unread: list[str] | None = None,
    *,
    per_file_corrupt_warnings: bool = False,
) -> list[dict[str, Any]]:
    """Load audit entries from `audit/*.jsonl` and `approvals.jsonl`."""
    entries: list[dict[str, Any]] = []
    corrupt_lines = 0

    audit_dir = Path(case_dir) / "audit"
    if audit_dir.is_dir():
        for jsonl_file in sorted(audit_dir.glob("*.jsonl")):
            stem = jsonl_file.stem
            file_keep = _make_keep(mcp_filter, tool_filter, stem, "")
            try:
                for entry in iter_jsonl_entries(jsonl_file, limit, file_keep):
                    if entry is CORRUPT_LINE:
                        corrupt_lines += 1
                        if per_file_corrupt_warnings:
                            print(
                                f"  Warning: skipping corrupt audit line in {one_line(jsonl_file.name)}",
                                file=sys.stderr,
                            )
                        continue
                    if "mcp" not in entry:
                        entry["mcp"] = stem
                    _check_ts(entry)
                    if keep is None or keep(entry):
                        entries.append(entry)
            except OSError as e:
                print(
                    f"  Warning: could not read {one_line(f'{jsonl_file}: {e}')}",
                    file=sys.stderr,
                )
                if unread is not None:
                    unread.append(one_line(f"audit/{jsonl_file.name} ({_why(e)})"))

    approvals_file = Path(case_dir) / "approvals.jsonl"
    if approvals_file.exists():
        file_keep = _make_keep(mcp_filter, tool_filter, "vhir-cli", "approval")
        try:
            for entry in iter_jsonl_entries(approvals_file, limit, file_keep):
                if entry is CORRUPT_LINE:
                    corrupt_lines += 1
                    if per_file_corrupt_warnings:
                        print(
                            "  Warning: skipping corrupt approval line",
                            file=sys.stderr,
                        )
                    continue
                entry.setdefault("tool", "approval")
                entry.setdefault("mcp", "vhir-cli")
                _check_ts(entry)
                if keep is None or keep(entry):
                    entries.append(entry)
        except OSError as e:
            print(
                f"  Warning: could not read {one_line(f'{approvals_file}: {e}')}",
                file=sys.stderr,
            )
            if unread is not None:
                unread.append(one_line(f"approvals.jsonl ({_why(e)})"))

    if corrupt_lines and not per_file_corrupt_warnings:
        print(
            f"  Warning: {corrupt_lines} corrupt JSONL line(s) skipped in audit trail",
            file=sys.stderr,
        )

    entries.sort(key=lambda item: str(item.get("ts", "")))
    return entries


_load_audit_entries = load_audit_entries

__all__ = [
    "_backend_audit_file",
    "_check_ts",
    "_load_audit_entries",
    "_make_keep",
    "_why",
    "load_audit_entries",
]
