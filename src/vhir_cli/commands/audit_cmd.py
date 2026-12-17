"""Audit trail commands.

Read and summarize audit entries from the case directory:
  vhir audit log [--limit N] [--mcp <name>] [--tool <name>]
  vhir audit summary
"""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path

from vhir_cli import audit_log
from vhir_cli.audit_log import (
    _load_audit_entries,
)
from vhir_cli.case_io import KEPT, get_case_dir, iter_jsonl_entries
from vhir_cli.display import display_safe, one_line


def cmd_audit(args, identity: dict) -> None:
    """Handle audit subcommands."""
    action = getattr(args, "audit_action", None)
    if action == "log":
        _audit_log(args)
    elif action == "summary":
        _audit_summary(args)
    else:
        print("Usage: vhir audit {log|summary}", file=sys.stderr)
        sys.exit(1)


def _audit_log(args) -> None:
    """Show audit log entries with optional filters."""
    case_dir = get_case_dir(getattr(args, "case", None))

    mcp_filter = getattr(args, "mcp", None)
    tool_filter = getattr(args, "tool", None)
    limit = getattr(args, "limit", 50) or 50
    if limit < 1:
        print("Error: --limit must be a positive integer.", file=sys.stderr)
        sys.exit(1)

    try:
        entries = _load_audit_entries(case_dir, limit, mcp_filter, tool_filter)
    except (TypeError, UnicodeDecodeError) as err:
        print(
            f"Error: Audit trail contains malformed data ({one_line(err)}). {KEPT}",
            file=sys.stderr,
        )
        sys.exit(1)
    entries = entries[-limit:]

    if not entries:
        print("No audit entries found.")
        return

    print(f"{'Timestamp':<22} {'Examiner':<12} {'MCP':<20} {'Tool':<25} Audit ID")
    print("-" * 100)
    for e in entries:
        e = display_safe(e)  # for printing inline
        ts = one_line(e.get("ts") if e.get("ts") is not None else "?")[:19]
        examiner = one_line(e.get("examiner") if e.get("examiner") is not None else "?")
        mcp = one_line(e.get("mcp") if e.get("mcp") is not None else "?")
        tool = one_line(e.get("tool") if e.get("tool") is not None else "?")
        eid = one_line(e.get("audit_id") if e.get("audit_id") is not None else "")
        print(f"{ts:<22} {examiner:<12} {mcp:<20} {tool:<25} {eid}")

    print(f"\nShowing {len(entries)} entries")


def audit_summary_data(case_dir) -> dict:
    """Return audit summary as structured data."""
    from collections import Counter

    case_dir = Path(case_dir)
    is_backend = audit_log._backend_audit_file()

    mcp_counts: dict[str, int] = {}
    tool_counts: dict[str, dict[str, int]] = {}
    audit_ids: set[str] = set()
    requested = 0
    client_calls: Counter = Counter()  # bare tool -> client lines for MCP calls
    served_calls: Counter = Counter()  # bare tool -> backends' own lines

    def count(e) -> bool:
        nonlocal requested
        raw_mcp = e.get("mcp", "unknown")
        mcp = (
            raw_mcp
            if isinstance(raw_mcp, str)
            else ("?" if raw_mcp is None else one_line(raw_mcp))
        )
        hook = e.get("source") == "claude-code-hook"  # a call a client hook logged
        asked = hook and e.get("event") == "requested"
        if hook:
            raw_client = e.get("tool")
            client = (
                raw_client
                if isinstance(raw_client, str) and raw_client
                else ("Bash" if not raw_client else one_line(raw_client))
            )
            client = "Codex" if e.get("client") == "codex" else client
            tool = f"{client} (hook, requested)" if asked else f"{client} (hook)"
        else:
            raw_tool = e.get("tool", "unknown")
            tool = (
                raw_tool
                if isinstance(raw_tool, str)
                else ("?" if raw_tool is None else one_line(raw_tool))
            )
        raw_eid = e.get("audit_id", "")
        eid = (
            raw_eid
            if isinstance(raw_eid, str)
            else ("" if raw_eid is None else one_line(raw_eid))
        )
        name = str(e.get("tool") or "").split("__", 2)

        if asked:
            requested += 1
        elif hook and e.get("mcp_server") and len(name) == 3 and name[0] == "mcp":
            client_calls[name[2]] += 1  # matched against the backends' lines below
        else:
            mcp_counts[mcp] = mcp_counts.get(mcp, 0) + 1
            backend = is_backend and is_backend(f"{mcp}.jsonl")
            if backend and not hook and mcp != "sift-gateway":
                served_calls[str(e.get("tool") or "")] += 1

        if mcp not in tool_counts:
            tool_counts[mcp] = {}
        tool_counts[mcp][tool] = tool_counts[mcp].get(tool, 0) + 1

        if eid:
            audit_ids.add(eid)
        return False  # counted, not kept

    _load_audit_entries(case_dir, keep=count)

    looked_up, unrecorded = (
        _case_lookups(case_dir.name) if client_calls else (Counter(), Counter())
    )
    client_mcp = lookups = not_recorded = 0
    for t, n in client_calls.items():
        served = min(n, served_calls[t])
        client_mcp += served
        looked = min(n - served, looked_up[t])
        lookups += looked
        not_recorded += min(n - served - looked, unrecorded[t])
    client_only = sum(client_calls.values()) - client_mcp - lookups - not_recorded
    if lookups + not_recorded + client_only:  # the client line is their only case line
        mcp_counts["claude-code"] = (
            mcp_counts.get("claude-code", 0) + lookups + not_recorded + client_only
        )

    def by_name(counts: dict) -> dict:
        return dict(sorted(counts.items(), key=lambda kv: str(kv[0])))

    return {
        "total_entries": sum(mcp_counts.values()),
        "audit_ids": len(audit_ids),
        "by_mcp": by_name(mcp_counts),
        "by_tool": {m: by_name(t) for m, t in by_name(tool_counts).items()},
        "requested_entries": requested,
        "client_mcp_entries": client_mcp,
        "lookup_entries": lookups,
        "not_recorded_entries": not_recorded,
        "client_only_entries": client_only,
        "mcp_matching": is_backend is not None,
    }


# Where forensic-mcp's and sift-mcp's lookups go (sift-common's oplog.log_lookup)
_LOOKUPS_LOG = Path(".vhir") / "logs" / "lookups.jsonl"
# Where a server's line goes for a call no case recorded (also the hook's)
_NO_CASE_LOG = Path(".vhir") / "logs" / "no-case-audit.jsonl"


def _case_lookups(case_name: str):
    """Two counts of bare tool -> the servers' lines, read as they come: the
    lookup lines naming this case (lookups.jsonl), and the lines of calls
    made while this case was active that no case recorded (no-case-audit.jsonl:
    case null, a "not_recorded" kind, "active_case" this case). The tool is
    "lookup" in the first, "tool" in the second. The client's own lines (the
    audit hook's: source "claude-code" in lookups.jsonl, a hook source in the
    no-case log) aren't a server's record. Unreadable: none."""
    from collections import Counter

    from vhir_cli.no_case_audit import is_hook_line

    def servers_lines(log: Path, key: str):
        try:
            with open(Path.home() / log, encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    if (
                        isinstance(e, dict)
                        and e.get("source") != "claude-code"
                        and not is_hook_line(e)
                        and isinstance(e.get(key), str)
                    ):
                        yield e
        except OSError:
            return

    found: Counter = Counter()
    for e in servers_lines(_LOOKUPS_LOG, "lookup"):
        if e.get("case") == case_name:
            found[e["lookup"]] += 1
    unrecorded: Counter = Counter()
    for e in servers_lines(_NO_CASE_LOG, "tool"):
        if (
            e.get("case") is None
            and e.get("not_recorded")
            and e.get("active_case") == case_name
        ):
            unrecorded[e["tool"]] += 1
    return found, unrecorded


def _audit_summary(args) -> None:
    """CLI wrapper — prints formatted audit summary."""
    case_dir = get_case_dir(getattr(args, "case", None))
    try:
        data = audit_summary_data(case_dir)
    except (TypeError, UnicodeDecodeError) as err:
        print(
            f"Error: Audit trail contains malformed data ({one_line(err)}). {KEPT}",
            file=sys.stderr,
        )
        sys.exit(1)

    if data["total_entries"] == 0:
        print("No audit entries found.")
        return

    print("AUDIT SUMMARY")
    print("=" * 50)
    print(f"Total entries: {data['total_entries']}")
    print(f"Audit IDs:     {data['audit_ids']}")
    if data.get("lookup_entries"):
        n = data["lookup_entries"]
        print(f"Lookups (recorded outside the case by design): {n}")
    if data.get("not_recorded_entries"):
        n = data["not_recorded_entries"]
        print(
            f"Not recorded in the case: {n} MCP call(s) the server refused or "
            "could not record (each line in ~/.vhir/logs/no-case-audit.jsonl says why)"
        )
    if data.get("client_only_entries") and not data.get("mcp_matching", True):
        print(
            "Client/server line matching unavailable (needs sift-common 0.6.6.3+): "
            f"{data['client_only_entries']} MCP call line(s) from the AI client "
            "counted on their own; a call a server also recorded counts twice"
        )
    elif data.get("client_only_entries"):
        print(
            f"Client-side only: {data['client_only_entries']} MCP call(s) with no "
            "server or lookup line (e.g. refused before reaching a server)"
        )
    print()

    print("By MCP:")
    for mcp, count in sorted(data["by_mcp"].items()):
        print(f"  {one_line(mcp):<25} {count}")

    print()
    print("By Tool:")
    for mcp in sorted(data["by_tool"]):
        for tool, count in sorted(data["by_tool"][mcp].items()):
            print(f"  {one_line(mcp):<20} {one_line(tool):<25} {count}")


__all__ = ["audit_summary_data", "cmd_audit", "iter_jsonl_entries"]


class _AuditCmdModule(types.ModuleType):
    """Keep monkeypatches on `audit_cmd` synchronized with Tier-1 `vhir_cli.audit_log`."""

    def __setattr__(self, name: str, value: object) -> None:
        super().__setattr__(name, value)
        if name in ("_load_audit_entries", "_backend_audit_file", "iter_jsonl_entries"):
            setattr(audit_log, name, value)


sys.modules[__name__].__class__ = _AuditCmdModule
