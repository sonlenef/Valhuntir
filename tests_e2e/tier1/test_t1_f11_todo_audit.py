"""Tier 1 (F11): Investigation TODOs & Audit Trail (`vhir todo` & `vhir audit`)."""

from __future__ import annotations

import json

from tests_e2e.helpers import VhirEnv, make_draft_finding, stage_case_records


def test_todo_add_with_priority_assignee_and_related_finding(
    vhir_env: VhirEnv,
) -> None:
    """`vhir todo add` persists structured TODO entry with priority, assignee & finding."""
    case_dir = vhir_env.init_case("INC-2026-1111")
    res = vhir_env.run_cli(
        "todo",
        "add",
        "Analyze USBSTOR registry artifacts",
        "--priority",
        "high",
        "--assignee",
        "bob",
        "--finding",
        "F-alice-001",
    )
    assert res.returncode == 0, res.combined
    assert "Created TODO-alice-001" in res.stdout

    todos = json.loads((case_dir / "todos.json").read_text(encoding="utf-8"))
    assert len(todos) == 1
    assert todos[0]["todo_id"] == "TODO-alice-001"
    assert todos[0]["priority"] == "high"
    assert todos[0]["assignee"] == "bob"
    assert todos[0]["related_findings"] == ["F-alice-001"]
    assert todos[0]["status"] == "open"


def test_todo_list_open_all_and_assignee_filtering(vhir_env: VhirEnv) -> None:
    """`vhir todo`, `--all`, and `--assignee` filter open vs completed tasks."""
    vhir_env.init_case("INC-2026-1112")
    assert (
        vhir_env.run_cli("todo", "add", "Task for Bob", "--assignee", "bob").returncode
        == 0
    )
    assert (
        vhir_env.run_cli(
            "todo", "add", "Task for Carol", "--assignee", "carol"
        ).returncode
        == 0
    )
    assert vhir_env.run_cli("todo", "complete", "TODO-alice-001").returncode == 0

    open_only = vhir_env.run_cli("todo")
    assert open_only.returncode == 0, open_only.combined
    assert "TODO-alice-002" in open_only.stdout
    assert "TODO-alice-001" not in open_only.stdout

    all_items = vhir_env.run_cli("todo", "--all")
    assert all_items.returncode == 0, all_items.combined
    assert "TODO-alice-001" in all_items.stdout
    assert "TODO-alice-002" in all_items.stdout

    bob_all = vhir_env.run_cli("todo", "--all", "--assignee", "bob")
    assert bob_all.returncode == 0, bob_all.combined
    assert "TODO-alice-001" in bob_all.stdout
    assert "TODO-alice-002" not in bob_all.stdout


def test_todo_update_note_priority_assignee_and_complete_lifecycle(
    vhir_env: VhirEnv,
) -> None:
    """`vhir todo update` modifies note, priority & assignee, then `complete` closes it."""
    case_dir = vhir_env.init_case("INC-2026-1113")
    assert vhir_env.run_cli("todo", "add", "Review VPN logs").returncode == 0

    upd = vhir_env.run_cli(
        "todo",
        "update",
        "TODO-alice-001",
        "--note",
        "Extracted 14 anomalous sessions",
        "--priority",
        "high",
        "--assignee",
        "carol",
    )
    assert upd.returncode == 0, upd.combined
    assert "Updated TODO-alice-001" in upd.stdout

    comp = vhir_env.run_cli("todo", "complete", "TODO-alice-001")
    assert comp.returncode == 0, comp.combined
    assert "Completed TODO-alice-001" in comp.stdout

    todos = json.loads((case_dir / "todos.json").read_text(encoding="utf-8"))
    assert todos[0]["status"] == "completed"
    assert todos[0]["priority"] == "high"
    assert todos[0]["assignee"] == "carol"
    assert todos[0]["notes"][0]["note"] == "Extracted 14 anomalous sessions"


def test_audit_log_filters_by_mcp_tool_and_limit(vhir_env: VhirEnv) -> None:
    """`vhir audit log` filters entries accurately by `--mcp`, `--tool`, and `--limit`."""
    case_dir = vhir_env.init_case("INC-2026-1114")
    (case_dir / "audit" / "forensic-mcp.jsonl").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "ts": "2026-12-16T08:00:00Z",
                        "tool": "record_finding",
                        "examiner": "alice",
                        "audit_id": "forensic-alice-001",
                    }
                ),
                json.dumps(
                    {
                        "ts": "2026-12-16T08:05:00Z",
                        "tool": "record_timeline_event",
                        "examiner": "alice",
                        "audit_id": "forensic-alice-002",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (case_dir / "audit" / "sift-mcp.jsonl").write_text(
        json.dumps(
            {
                "ts": "2026-12-16T08:10:00Z",
                "tool": "run_command",
                "examiner": "alice",
                "audit_id": "sift-alice-001",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    by_mcp = vhir_env.run_cli("audit", "log", "--mcp", "forensic-mcp")
    assert by_mcp.returncode == 0, by_mcp.combined
    assert "forensic-alice-001" in by_mcp.stdout
    assert "forensic-alice-002" in by_mcp.stdout
    assert "sift-alice-001" not in by_mcp.stdout

    by_tool = vhir_env.run_cli("audit", "log", "--tool", "run_command")
    assert by_tool.returncode == 0, by_tool.combined
    assert "sift-alice-001" in by_tool.stdout
    assert "forensic-alice-001" not in by_tool.stdout

    limited = vhir_env.run_cli("audit", "log", "--limit", "1")
    assert limited.returncode == 0, limited.combined
    assert "Showing 1 entries" in limited.stdout
    assert "sift-alice-001" in limited.stdout


def test_audit_summary_aggregates_counts_across_audit_files_and_approvals(
    vhir_env: VhirEnv,
) -> None:
    """`vhir audit summary` reports per-MCP and per-tool totals including approvals."""
    case_dir = vhir_env.init_case("INC-2026-1115")
    vhir_env.enrol_examiner("alice")
    (case_dir / "audit" / "forensic-mcp.jsonl").write_text(
        json.dumps(
            {
                "ts": "2026-12-16T09:00:00Z",
                "tool": "record_finding",
                "examiner": "alice",
                "audit_id": "forensic-alice-001",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    summ = vhir_env.run_cli("audit", "summary")
    assert summ.returncode == 0, summ.combined
    assert "forensic-mcp" in summ.stdout
    assert "record_finding" in summ.stdout
