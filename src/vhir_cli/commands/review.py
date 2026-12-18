"""Review case status, audit trail, evidence integrity, and findings.

Supports multiple view modes:
  vhir review                        — case summary
  vhir review --findings             — finding summary table
  vhir review --findings --detail    — full findings with all fields
  vhir review --findings --verify    — verify every signed decision (no password)
  vhir review --iocs                 — IOC records grouped by status
  vhir review --timeline             — timeline summary
  vhir review --timeline --detail    — full timeline with evidence refs
  vhir review --evidence             — evidence registry
  vhir review --audit                — audit trail
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from vhir_cli.audit_log import _backend_audit_file, load_audit_entries
from vhir_cli.case_io import (
    KEPT,
    CaseError,
    _at_or_after,
    _at_or_before,
    display_instant,
    get_case_dir,
    load_audit_index,
    load_case_meta,
    load_findings,
    load_iocs,
    load_timeline,
    load_todos_strict,
    load_withdrawals,
    no_terminal_line,
    open_regular,
    read_regular,
    text_of,
)
from vhir_cli.display import cited as _cited
from vhir_cli.display import display_safe, ioc_text, list_text, one_line
from vhir_cli.display import lines as indent_lines
from vhir_cli.evidence_registry import _listed
from vhir_cli.ioc_groups import (
    TEXT_ONLY,
    not_recorded,
    record_groups,
    record_status,
)
from vhir_cli.ioc_scope import SCOPE_NOTES, scope_iocs
from vhir_cli.provenance_view import finding_lines, grade_label, registered_by_text

_EM_DASH = "\u2014"


def cmd_review(args, identity: dict) -> None:
    """Review case information."""
    case_dir = get_case_dir(getattr(args, "case", None))

    if getattr(args, "verify", False):
        mine_only = getattr(args, "mine", False)
        _show_findings_verify(
            case_dir, identity=identity, mine_only=mine_only, args=args
        )
    elif getattr(args, "todos", False):
        _show_todos(case_dir, open_only=getattr(args, "open", False))
    elif getattr(args, "withdrawn", False):
        _show_withdrawn(case_dir)
    elif getattr(args, "iocs", False):
        _show_iocs(case_dir)
    elif getattr(args, "timeline", False):
        detail = getattr(args, "detail", False)
        _show_timeline(
            case_dir,
            detail,
            status=getattr(args, "status", None),
            start=getattr(args, "start", None),
            end=getattr(args, "end", None),
            event_type=getattr(args, "type", None),
        )
    elif getattr(args, "audit", False):
        _show_audit(case_dir, getattr(args, "limit", 50))
    elif getattr(args, "evidence", False):
        _show_evidence(case_dir)
    elif getattr(args, "findings", False):
        detail = getattr(args, "detail", False)
        if detail:
            _show_findings_detail(case_dir)
        else:
            _show_findings_table(case_dir)
    else:
        _show_summary(case_dir)


def _show_summary(case_dir: Path) -> None:
    """Show case overview with status counts."""
    meta = load_case_meta(case_dir)
    findings = load_findings(case_dir)
    timeline = load_timeline(case_dir)
    evidence = _load_evidence(case_dir)

    print(f"Case: {one_line(meta.get('case_id', '?'))}")
    print(f"Name: {one_line(meta.get('name', ''))}")
    print(f"Status: {one_line(meta.get('status', 'unknown'))}")
    print(f"Examiner: {one_line(meta.get('examiner', '?'))}")
    print(f"Created: {one_line(meta.get('created', '?'))}")
    print()

    draft_f = sum(1 for f in findings if f.get("status") == "DRAFT")
    approved_f = sum(1 for f in findings if f.get("status") == "APPROVED")
    rejected_f = sum(1 for f in findings if f.get("status") == "REJECTED")
    print(
        f"Findings: {len(findings)} total ({draft_f} draft, {approved_f} approved, {rejected_f} rejected)"
    )

    draft_t = sum(1 for t in timeline if t.get("status") == "DRAFT")
    approved_t = sum(1 for t in timeline if t.get("status") == "APPROVED")
    rejected_t = sum(1 for t in timeline if t.get("status") == "REJECTED")
    print(
        f"Timeline: {len(timeline)} events ({draft_t} draft, {approved_t} approved, {rejected_t} rejected)"
    )

    print(f"Evidence: {len(evidence)} registered files")

    todos = load_todos_strict(case_dir)
    open_t = sum(1 for t in todos if t.get("status") == "open")
    completed_t = sum(1 for t in todos if t.get("status") == "completed")
    print(f"TODOs: {len(todos)} total ({open_t} open, {completed_t} completed)")
    refused = no_terminal_line(case_dir)
    if refused:
        print(refused)


def _show_todos(case_dir: Path, open_only: bool = False) -> None:
    """Show TODO items in a table."""
    todos = load_todos_strict(case_dir)
    if open_only:
        todos = [t for t in todos if t.get("status") == "open"]

    if not todos:
        print("No TODOs found.")
        return

    print(f"{'ID':<16} {'Status':<11} {'Priority':<9} {'Assignee':<12} Description")
    print("-" * 90)
    for t in todos:
        t = display_safe(t)  # for printing inline
        todo_id = one_line(
            t.get("todo_id") if t.get("todo_id") is not None else "(invalid)"
        )
        status = one_line(t.get("status") if t.get("status") is not None else "open")
        priority = one_line(
            t.get("priority") if t.get("priority") is not None else "medium"
        )
        assignee = one_line(t.get("assignee") or "-")
        desc = one_line(
            t.get("description") if t.get("description") is not None else ""
        )[:40]  # one row per todo
        print(f"{todo_id:<16} {status:<11} {priority:<9} {assignee:<12} {desc}")

    if any(isinstance(t.get("notes"), list) and t.get("notes") for t in todos):
        print()
        for t in todos:
            t = display_safe(t)
            tid_safe = one_line(
                t.get("todo_id") if t.get("todo_id") is not None else "(invalid)"
            )
            notes = t.get("notes")
            for note in notes if isinstance(notes, list) else []:
                if isinstance(note, dict):
                    by_safe = one_line(
                        note.get("by") if note.get("by") is not None else "?"
                    )
                    note_safe = one_line(
                        note.get("note") if note.get("note") is not None else ""
                    )
                    print(f"  {tid_safe}: [{by_safe}] {note_safe}")


def _show_findings_table(case_dir: Path) -> None:
    """Show findings as a summary table."""
    findings = load_findings(case_dir)
    if not findings:
        print("No findings recorded.")
        return

    print(f"{'Title':<40} {'Confidence':<12} {'Provenance':<12} {'Status':<10}")
    print("-" * 76)
    for f in findings:
        f = display_safe(f)  # for printing inline
        title = one_line(
            f.get("title") if f.get("title") is not None else "Untitled"
        )  # any type, as text
        if len(title) > 37:
            title = title[:37] + "..."
        confidence = one_line(
            f.get("confidence") if f.get("confidence") is not None else "?"
        )
        provenance = one_line(grade_label(f, reason=False))
        status = one_line(f.get("status") if f.get("status") is not None else "?")
        print(f"{title:<40} {confidence:<12} {provenance:<12} {status:<10}")


def _print_evidence_chain(audit_ids: list, audit_index: dict) -> None:
    """One line per audit id: where it came from, and the tool or command."""
    check = _backend_audit_file()
    for raw_eid in audit_ids:
        entry = audit_index.get(raw_eid) if isinstance(raw_eid, str) else None
        eid = one_line(raw_eid)
        if entry:
            name = entry.get("_source_file", "")
            fid = name == "file-identity.jsonl" and raw_eid.startswith("fileidentity-")
            entry = display_safe(entry)  # for printing inline
            source_file = one_line(entry.get("_source_file") or "")
            ts = one_line(entry.get("ts") if entry.get("ts") is not None else "")[:19]
            if source_file == "claude-code.jsonl":
                cmd = entry.get("command", "?") if "command" in entry else None
                if cmd is None:
                    keys = ("path", "pattern", "url", "query", "skill", "description")
                    on = next((entry[k] for k in keys if entry.get(k)), "")
                    cmd = f"{entry.get('tool', '?')} {on}".strip()
                print(f'    [HOOK]  {eid} {_EM_DASH} "{one_line(cmd)}" @ {ts}')
            elif raw_eid.startswith("hook-"):
                where = f"recorded in audit/{source_file}, not the hook's file"
                print(f"    [SHELL] {eid} {_EM_DASH} {where}")
            elif raw_eid.startswith("shell-"):
                raw_params = entry.get("params")
                params_d = raw_params if isinstance(raw_params, dict) else {}
                cmd = one_line(params_d.get("command", "?"))
                print(f'    [SHELL] {eid} {_EM_DASH} "{cmd}"')
            elif check is None:
                print(f"    [LOG]   {eid} {_EM_DASH} audit/{source_file}")
            elif not (check(name) or fid):
                where = f"recorded in audit/{source_file}, not a backend's audit file"
                print(f"    [SHELL] {eid} {_EM_DASH} {where}")
            else:
                tool = one_line(
                    entry.get("tool") if entry.get("tool") is not None else "?"
                )
                raw_params = entry.get("params")
                params = raw_params if isinstance(raw_params, dict) else {}
                params_summary = ", ".join(
                    f"{one_line(k)}={one_line(v)}" for k, v in list(params.items())[:3]
                )
                print(f"    [MCP]   {eid} {_EM_DASH} {tool}({params_summary}) @ {ts}")
        else:
            print(f"    [NONE]  {eid} {_EM_DASH} no audit record")


def _show_withdrawn(case_dir: Path) -> None:
    """Candidate findings withdrawn after challenge, with the skeptic's evidence."""
    unread: list[str] = []
    try:
        withdrawals = load_withdrawals(case_dir, unread)
    except Exception as e:
        print(f"Withdrawn candidates couldn't be read: {e}")
        sys.exit(1)
    if unread:
        _print_withdrawn(case_dir, withdrawals)
        for log in unread:
            print(f"Couldn't read {log}: a candidate withdrawn there isn't shown.")
        sys.exit(1)
    if not withdrawals:
        print("No candidate findings withdrawn after challenge.")
        return
    _print_withdrawn(case_dir, withdrawals)


def _print_withdrawn(case_dir: Path, withdrawals: list[dict]) -> None:
    if not withdrawals:
        return
    wanted = {
        eid
        for raw in withdrawals
        for eid in _cited(raw["result_summary"].get("skeptic_audit_ids"))
        if isinstance(eid, str)
    }
    audit_index = load_audit_index(case_dir, wanted)
    print(f"{len(withdrawals)} candidate finding(s) withdrawn after challenge")
    for raw in withdrawals:
        skeptic_ids = _cited(raw["result_summary"].get("skeptic_audit_ids"))
        entry = display_safe(raw)  # for printing inline
        result = entry["result_summary"]
        print(f"\n{'=' * 60}")
        print(
            f"  {one_line(entry.get('ts') or '')[:19]}  {one_line(entry.get('examiner') or '')}"
            f"  {one_line(entry.get('audit_id') or '')}"
        )
        print(f"  Title:         {one_line(result.get('title') or '')}")
        print(
            f"  Observation:   {indent_lines(raw['result_summary'].get('observation', ''), ' ' * 17)}"
        )
        print(f"  Contradiction: {one_line(result.get('contradiction') or '')}")
        if skeptic_ids:
            print("\n  Skeptic's tool calls:")
            _print_evidence_chain(skeptic_ids, audit_index)


def _show_findings_detail(case_dir: Path) -> None:
    """Show full findings with all fields."""
    findings = load_findings(case_dir)
    if not findings:
        print("No findings recorded.")
        return

    wanted = {
        eid
        for f in findings
        for eid in _cited(f.get("audit_ids"))
        if isinstance(eid, str)
    }
    audit_index = load_audit_index(case_dir, wanted)

    for raw in findings:
        f = display_safe(raw)  # for printing inline
        fid = one_line(f.get("id") if f.get("id") is not None else "?")
        title_d = one_line(f.get("title") if f.get("title") is not None else "Untitled")
        print(f"\n{'=' * 60}")
        print(f"  [{fid}] {title_d}")
        print(f"{'=' * 60}")
        ex_d = one_line(f.get("examiner") if f.get("examiner") is not None else "?")
        st_d = one_line(f.get("status") if f.get("status") is not None else "?")
        cf_d = one_line(f.get("confidence") if f.get("confidence") is not None else "?")
        print(f"  ID: {fid} | Examiner: {ex_d}")
        print(f"  Status:       {st_d}")
        print(f"  Confidence:   {cf_d}")
        if f.get("confidence_justification"):
            print(f"  Justification: {one_line(f['confidence_justification'])}")
        print("\n".join(finding_lines(f)))
        audit_ids = _cited(raw.get("audit_ids"))
        print(f"  Evidence:     {', '.join(one_line(eid) for eid in audit_ids)}")
        print(f"  Observation:  {indent_lines(raw.get('observation', ''), ' ' * 16)}")
        print(
            f"  Interpretation: {indent_lines(raw.get('interpretation', ''), ' ' * 18)}"
        )
        if f.get("iocs"):
            print(f"  IOCs:         {one_line(ioc_text(raw['iocs']))}")
        if mitre := raw.get("mitre_ids") or raw.get("mitre_techniques"):
            print(f"  MITRE:        {one_line(list_text(mitre))}")
        if f.get("approved_at"):
            print(f"  Approved:     {one_line(f['approved_at'])}")
        if f.get("rejected_at"):
            print(f"  Rejected:     {one_line(f['rejected_at'])}")
            rr = f.get("rejection_reason")
            print(f"  Reason:       {one_line(rr if rr is not None else '?')}")

        if audit_ids:
            print("\n  Evidence Chain:")
            _print_evidence_chain(audit_ids, audit_index)

        artifacts = f.get("artifacts")
        raw_arts = raw.get("artifacts")
        if isinstance(artifacts, list) and isinstance(raw_arts, list) and artifacts:
            print("\n  Artifacts:")
            for i, (art, raw_art) in enumerate(
                zip(artifacts, raw_arts, strict=True), 1
            ):
                if not isinstance(art, dict) or not isinstance(raw_art, dict):
                    continue
                source = one_line(
                    art.get("source") if art.get("source") is not None else "?"
                )
                extraction = (
                    one_line(art.get("extraction")) if art.get("extraction") else ""
                )
                content = str(raw_art.get("content") or "")
                content_type = (
                    one_line(art.get("content_type")) if art.get("content_type") else ""
                )
                badge = f" [{content_type}]" if content_type else ""
                print(f"    [{i}]{badge} {source}")
                if extraction:
                    print(f"        $ {extraction}")
                if content:
                    body, cut = _split_cut(content)
                    display = body[:200]
                    if len(body) > 200:
                        display += "..."
                    print(f"        {indent_lines(display, ' ' * 8)}")
                    if cut:
                        print(f"        {one_line(cut)}")

        supporting = f.get("supporting_commands")
        if isinstance(supporting, list) and supporting:
            print("\n  Supporting Commands:")
            for i, cmd in enumerate(supporting, 1):
                if not isinstance(cmd, dict):
                    continue
                cmd_s = one_line(
                    cmd.get("command") if cmd.get("command") is not None else "?"
                )
                purp_s = one_line(
                    cmd.get("purpose") if cmd.get("purpose") is not None else "?"
                )
                print(f"    {i}. {cmd_s}")
                print(f"       Purpose: {purp_s}")
                raw_exc = cmd.get("output_excerpt")
                excerpt = one_line(raw_exc) if raw_exc else ""
                if excerpt:
                    display = excerpt[:120]
                    if len(excerpt) > 120:
                        display += "..."
                    print(f"       Output:  {display}")


def _show_findings_verify(
    case_dir: Path,
    identity: dict | None = None,
    mine_only: bool = False,
    args=None,
) -> None:
    """Verify every signed decision of the case (ledger_verify.verify_case)."""
    from vhir_cli.ledger_verify import (
        UsageError,
        parse_head,
        parse_pin,
        render,
        verify_case,
    )

    try:
        pins = [parse_pin(p) for p in getattr(args, "expect_key", None) or []]
        heads = [parse_head(h) for h in getattr(args, "expect_head", None) or []]
    except UsageError as e:
        print(f"vhir review: error: {e}", file=sys.stderr)
        sys.exit(5)
    ledgers = [Path(p) for p in getattr(args, "ledger", None) or []] or None
    full_hash = bool(getattr(args, "full_hash", False))
    result = verify_case(
        case_dir,
        ledgers,
        heads,
        pins,
        full_hash=full_hash,
        tsa_ca_cert=getattr(args, "tsa_ca_cert", None),
    )
    if mine_only and identity:
        me = identity.get("examiner")
        mine = {
            str(i.get("id"))
            for i in load_findings(case_dir)
            + load_timeline(case_dir)
            + load_iocs(case_dir)
            if isinstance(i, dict)
            and me in (i.get("approved_by"), i.get("rejected_by"))
        }
        code = result.exit_code
        total = len(result.items)
        result.items = [v for v in result.items if v.item_id in mine]
        shown = f"{len(result.items)} of {total} item{'' if total == 1 else 's'}"
        print(render(result).rsplit("\n", 1)[0])
        print(
            f"Exit {code} (the whole case; --mine only filters what's shown: {shown})"
        )
        sys.exit(code)
    print(render(result))
    sys.exit(result.exit_code)


def _show_iocs(case_dir: Path) -> None:
    """The case's IOC records, grouped by each record's own status."""
    records = [r for r in load_iocs(case_dir) if isinstance(r, dict)]
    by_status: dict[str, list] = {}
    for r in records:
        by_status.setdefault(record_status(r), []).append(r)
    labels = {
        "APPROVED": "Approved IOCs",
        "DRAFT": "Draft IOCs (unverified)",
        "REJECTED": "Rejected IOCs",
    }
    order = [s for s in labels if s in by_status]
    order += sorted(s for s in by_status if s not in labels)
    shown = False
    for status in order:
        groups = record_groups(by_status[status])
        if not groups:
            continue
        shown = True
        scoped = scope_iocs(groups)
        print(f"\n=== {one_line(labels.get(status, status + ' IOCs'))} ===")
        for ioc_type, values in scoped.routable.items():
            print(
                f"  {one_line(ioc_type) + ':':<10} {', '.join(one_line(v) for v in values)}"
            )
        for ioc_type, entries in scoped.non_routable.items():
            listed = ", ".join(f"{one_line(v)} ({SCOPE_NOTES[s]})" for v, s in entries)
            print(f"  {one_line(ioc_type) + ' (non-routable):':<10} {listed}")
    if not shown:
        print("IOC records: none")
    if rest := not_recorded(load_findings(case_dir), records):
        scoped = scope_iocs({TEXT_ONLY: rest})
        print(f"\n=== {TEXT_ONLY} ===")
        if text_values := scoped.routable.get(TEXT_ONLY):
            print(f"  {', '.join(one_line(v) for v in text_values)}")
        if text_entries := scoped.non_routable.get(TEXT_ONLY):
            listed = ", ".join(
                f"{one_line(v)} ({SCOPE_NOTES[s]})" for v, s in text_entries
            )
            print(f"  {'(non-routable):':<10} {listed}")


_CUT_LINE = re.compile(r"\n(\[cut: [0-9]+ of [0-9]+ chars stored\])\Z")


def _split_cut(content: str) -> tuple[str, str]:
    """The content, and the cut line it ends with ("" if none)."""
    m = _CUT_LINE.search(content)
    return (content[: m.start()], m.group(1)) if m else (content, "")


def _show_timeline(
    case_dir: Path,
    detail: bool,
    status: str | None = None,
    start: str | None = None,
    end: str | None = None,
    event_type: str | None = None,
) -> None:
    """Show timeline events with optional filters."""
    timeline = load_timeline(case_dir)
    timeline.sort(
        key=lambda t: (display_instant(t.get("timestamp")), text_of(t.get("timestamp")))
    )
    if status:
        timeline = [t for t in timeline if t.get("status") == status.upper()]
    if start:
        timeline = [t for t in timeline if _at_or_after(t.get("timestamp", ""), start)]
    if end:
        timeline = [t for t in timeline if _at_or_before(t.get("timestamp", ""), end)]
    if event_type:
        timeline = [t for t in timeline if t.get("event_type", "") == event_type]
    if not timeline:
        print("No timeline events recorded.")
        return

    if detail:
        for raw in timeline:
            t = display_safe(raw)  # for printing inline
            tid_d = one_line(t.get("id") if t.get("id") is not None else "?")
            ts_d = one_line(t["timestamp"]) if raw.get("timestamp") else "?"
            st_d = one_line(t.get("status") if t.get("status") is not None else "?")
            print(f"\n{'=' * 60}")
            print(f"  [{tid_d}] {ts_d}")
            print(f"{'=' * 60}")
            print(f"  Status:      {st_d}")
            print(
                f"  Description: {indent_lines(raw.get('description', ''), ' ' * 15)}"
            )
            if audit_ids := _cited(raw.get("audit_ids")):
                print(f"  Evidence:    {', '.join(one_line(e) for e in audit_ids)}")
            if t.get("source"):
                print(f"  Source:      {one_line(t['source'])}")
            if t.get("approved_at"):
                print(f"  Approved:    {one_line(t['approved_at'])}")
    else:
        print(f"{'ID':<20} {'Status':<10} {'Timestamp':<22} Description")
        print("-" * 80)
        for t in timeline:
            tid = one_line(t.get("id") if t.get("id") is not None else "?")
            item_status = one_line(
                t.get("status") if t.get("status") is not None else "?"
            )
            ts = one_line(display_instant(t.get("timestamp")))
            desc = one_line(text_of(t.get("description")))  # one row per event
            if len(desc) > 40:
                desc = desc[:37] + "..."
            print(f"{tid:<20} {item_status:<10} {ts:<22} {desc}")


def _hash_shown(case_dir: Path, raw) -> str:
    """An entry's hash as shown."""
    if not isinstance(raw, dict):
        return "?"
    e = display_safe(_listed(case_dir, raw))
    if not e.get("sha256") and e.get("job_id"):
        if e.get("hash_status") == "ERROR" and e.get("error"):
            return str(e["error"])
        return f"hashing (job {e['job_id']})"
    return str(e.get("sha256", "?"))


def _show_evidence(case_dir: Path) -> None:
    """Show evidence registry and integrity status."""
    evidence = _load_evidence(case_dir)
    if not evidence:
        print("No evidence registered.")
        return

    print(f"{'=' * 60}")
    print(f"  Registered Evidence ({len(evidence)} files)")
    print(f"{'=' * 60}")

    for raw in evidence:
        e = display_safe(raw)  # for printing inline
        path_s = one_line(e.get("path") if e.get("path") is not None else "?")
        desc_raw = raw.get("description") if raw.get("description") is not None else ""
        reg_at = one_line(
            e.get("registered_at") if e.get("registered_at") is not None else "?"
        )
        print(f"\n  {path_s}")
        print(f"    SHA256: {one_line(_hash_shown(case_dir, raw))}")
        print(f"    Description: {indent_lines(desc_raw, ' ' * 17)}")
        print(f"    Registered: {reg_at} by {one_line(registered_by_text(e))}")

    access_log = case_dir / "evidence_access.jsonl"
    if access_log.exists():
        print(f"\n{'=' * 60}")
        print("  Evidence Access Log")
        print(f"{'=' * 60}")
        try:
            with open_regular(access_log) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        print("  Warning: skipping corrupt log line", file=sys.stderr)
                        continue
                    entry = display_safe(entry)  # for printing inline
                    if isinstance(entry, dict):
                        ts_s = one_line(
                            entry.get("ts") if entry.get("ts") is not None else "?"
                        )
                        act_s = one_line(
                            entry.get("action")
                            if entry.get("action") is not None
                            else "?"
                        )
                        p_s = one_line(
                            entry.get("path") if entry.get("path") is not None else "?"
                        )
                        ex_s = one_line(
                            entry.get("examiner")
                            if entry.get("examiner") is not None
                            else "?"
                        )
                        print(f"  {ts_s} | {act_s} | {p_s} | {ex_s}")
        except (CaseError, OSError, UnicodeDecodeError) as e:
            print(
                f"  Warning: could not read evidence access log: {one_line(e)}",
                file=sys.stderr,
            )


def _show_audit(case_dir: Path, limit: int) -> None:
    """Show audit trail entries from audit/ using unified Tier-1 audit_log reader."""
    want = limit if limit >= 1 else None
    try:
        entries = load_audit_entries(case_dir, want, per_file_corrupt_warnings=True)
    except (TypeError, UnicodeDecodeError) as err:
        print(
            f"Error: Audit trail contains malformed data ({one_line(err)}). {KEPT}",
            file=sys.stderr,
        )
        sys.exit(1)
    entries = entries[-limit:] if limit >= 1 else entries

    if not entries:
        print("No audit entries.")
        return

    print(f"{'=' * 60}")
    print(f"  Audit Trail (last {len(entries)} entries)")
    print(f"{'=' * 60}")

    for e in entries:
        e = display_safe(e)  # for printing inline
        ts = one_line(e.get("ts") if e.get("ts") is not None else "?")[:19]
        mcp = one_line(e.get("mcp") if e.get("mcp") is not None else "?")
        tool = one_line(e.get("tool") if e.get("tool") is not None else "?")
        eid = one_line(e.get("audit_id") if e.get("audit_id") is not None else "")
        examiner = one_line(e.get("examiner") if e.get("examiner") is not None else "?")
        print(f"  {ts} | {examiner:10s} | {mcp:20s} | {tool:25s} | {eid}")


def _load_evidence(case_dir: Path) -> list[dict]:
    reg_file = case_dir / "evidence.json"
    if not reg_file.exists():
        return []
    try:
        raw_text = read_regular(reg_file).decode("utf-8")
        if not raw_text.strip():
            return []
        data = json.loads(raw_text)
    except json.JSONDecodeError as e:
        print(f"Warning: evidence registry is corrupt: {e}", file=sys.stderr)
        return []
    except (CaseError, OSError, UnicodeDecodeError) as e:
        print(f"Warning: could not read evidence registry: {e}", file=sys.stderr)
        return []
    if not isinstance(data, dict):
        print(
            "Warning: evidence registry is malformed (expected JSON object)",
            file=sys.stderr,
        )
        return []
    raw_files = data.get("files", [])
    if not isinstance(raw_files, list):
        print(
            "Warning: evidence registry is malformed (expected 'files' list)",
            file=sys.stderr,
        )
        return []
    valid = [e for e in raw_files if isinstance(e, dict)]
    if len(valid) != len(raw_files):
        print(
            "Warning: skipping malformed entries in evidence registry",
            file=sys.stderr,
        )
    return valid


import types as _types  # noqa: E402

from vhir_cli import audit_log as _audit_log  # noqa: E402


class _ReviewModule(_types.ModuleType):
    """Forward `review._backend_audit_file` monkeypatches to `vhir_cli.audit_log`."""

    def __setattr__(self, name: str, value: object) -> None:
        super().__setattr__(name, value)
        if name in ("_backend_audit_file",):
            setattr(_audit_log, name, value)


sys.modules[__name__].__class__ = _ReviewModule
