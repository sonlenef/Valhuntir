"""TODO management commands.

Operates on todos.json in the active case directory.
"""

from __future__ import annotations

import contextlib
import sys
from datetime import UTC, datetime

from vhir_cli import ledger
from vhir_cli.case_io import (
    CaseError,
    case_id_of,
    get_case_dir,
    load_todos_for_mutation,
    load_todos_strict,
    save_todos,
)
from vhir_cli.display import display_safe, one_line


@contextlib.contextmanager
def _todo_lock(case_dir):
    try:
        lock = ledger.case_lock(case_id_of(case_dir)).acquire()
    except ledger.LockDirMissing:
        lock = None
    try:
        yield
    finally:
        if lock is not None:
            lock.release()


def cmd_todo(args, identity: dict) -> None:
    """Route to the appropriate todo subcommand."""
    case_dir = get_case_dir(getattr(args, "case", None))
    action = getattr(args, "todo_action", None)

    if action == "add":
        _todo_add(case_dir, args, identity)
    elif action == "complete":
        _todo_complete(case_dir, args, identity)
    elif action == "update":
        _todo_update(case_dir, args, identity)
    else:
        _todo_list(case_dir, args)


def _todo_list(case_dir, args) -> None:
    """List TODOs, optionally filtered."""
    todos = load_todos_strict(case_dir)
    show_all = getattr(args, "all", False)
    assignee_filter = getattr(args, "assignee", "")

    if not show_all:
        todos = [t for t in todos if t.get("status") == "open"]
    if assignee_filter:
        todos = [t for t in todos if t.get("assignee") == assignee_filter]

    if not todos:
        print("No TODOs found.")
        return

    # Table header
    print(f"{'ID':<16} {'Status':<11} {'Priority':<9} {'Assignee':<12} Description")
    print("-" * 80)
    for t in todos:
        t = display_safe(t)  # for printing inline
        # every cell as one line of text: a non-string value (a list, say)
        # never reaches a format spec it can't take
        todo_id = one_line(t.get("todo_id", "(invalid)"))
        status = one_line(t.get("status", "open"))
        priority = one_line(t.get("priority", "medium"))
        assignee = one_line(t.get("assignee", "") or "-")
        desc = one_line(t.get("description", ""))[:40]  # one row per todo
        print(f"{todo_id:<16} {status:<11} {priority:<9} {assignee:<12} {desc}")


def _load_or_exit(case_dir) -> list[dict]:
    try:
        return load_todos_for_mutation(case_dir)
    except CaseError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


def _todo_add(case_dir, args, identity: dict) -> None:
    """Add a new TODO."""
    with _todo_lock(case_dir):
        todos = _load_or_exit(case_dir)
        examiner = identity["examiner"]
        prefix = f"TODO-{examiner}-"
        max_seq = 0
        for t in todos:
            tid = t.get("todo_id", "")
            if tid.startswith(prefix):
                try:
                    seq = int(tid[len(prefix) :])
                    max_seq = max(max_seq, seq)
                except ValueError:
                    pass
        todo_id = f"{prefix}{max_seq + 1:03d}"

        todo = {
            "todo_id": todo_id,
            "description": args.description,
            "status": "open",
            "priority": getattr(args, "priority", "medium") or "medium",
            "assignee": getattr(args, "assignee", "") or "",
            "related_findings": [],
            "created_by": identity["examiner"],
            "created_at": datetime.now(UTC).isoformat(),
            "notes": [],
            "completed_at": None,
        }

        finding = getattr(args, "finding", None)
        if finding:
            todo["related_findings"] = (
                finding if isinstance(finding, list) else [finding]
            )

        todos.append(todo)
        save_todos(case_dir, todos)
    print(f"Created {todo_id}: {args.description}")


def _todo_complete(case_dir, args, identity: dict) -> None:
    """Mark a TODO as completed."""
    with _todo_lock(case_dir):
        todos = _load_or_exit(case_dir)
        for t in todos:
            if t.get("todo_id") == args.todo_id:
                if t.get("status") == "completed":
                    print(f"{args.todo_id} is already completed.", file=sys.stderr)
                    return
                t["status"] = "completed"
                t["completed_at"] = datetime.now(UTC).isoformat()
                save_todos(case_dir, todos)
                print(f"Completed {args.todo_id}")
                return
    print(f"TODO not found: {args.todo_id}", file=sys.stderr)
    sys.exit(1)


def _todo_update(case_dir, args, identity: dict) -> None:
    """Update a TODO (add note, reassign, reprioritize)."""
    with _todo_lock(case_dir):
        todos = _load_or_exit(case_dir)
        for t in todos:
            if t.get("todo_id") == args.todo_id:
                changed = []
                if getattr(args, "note", None):
                    t.setdefault("notes", []).append(
                        {
                            "note": args.note,
                            "by": identity["examiner"],
                            "at": datetime.now(UTC).isoformat(),
                        }
                    )
                    changed.append("note added")
                if getattr(args, "assignee", None):
                    t["assignee"] = args.assignee
                    changed.append(f"assigned to {args.assignee}")
                if getattr(args, "priority", None):
                    t["priority"] = args.priority
                    changed.append(f"priority={args.priority}")
                if not changed:
                    print(
                        "Nothing to update. Use --note, --assignee, or --priority.",
                        file=sys.stderr,
                    )
                    return
                save_todos(case_dir, todos)
                print(f"Updated {args.todo_id}: {', '.join(changed)}")
                return
    print(f"TODO not found: {args.todo_id}", file=sys.stderr)
    sys.exit(1)
