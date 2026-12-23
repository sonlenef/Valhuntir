"""Tier 1 (F05): Case Review & Cryptographic Ledger Verification (`vhir review`)."""

from __future__ import annotations

import json

from tests_e2e.helpers import (
    VhirEnv,
    extract_expect_head,
    make_draft_finding,
    make_draft_ioc,
    make_draft_timeline,
    stage_case_records,
)


def test_review_summary_and_findings_detail_rendering(vhir_env: VhirEnv) -> None:
    """`vhir review`, `--findings`, and `--findings --detail` display staged & approved items."""
    case_dir = vhir_env.init_case("INC-2026-0511", name="Review Coverage Case")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                title="Credential Dumping via LSASS",
                observation="svchost accessed lsass.exe with PROCESS_VM_READ",
                audit_ids=["forensic-alice-20261216-001"],
            )
        ],
    )
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    summary = vhir_env.run_cli("review")
    assert summary.returncode == 0, summary.combined
    assert "INC-2026-0511" in summary.stdout

    table = vhir_env.run_cli("review", "--findings")
    assert table.returncode == 0, table.combined
    assert "Credential Dumping via LSASS" in table.stdout
    assert "APPROVED" in table.stdout

    detail = vhir_env.run_cli("review", "--findings", "--detail")
    assert detail.returncode == 0, detail.combined
    assert "F-alice-001" in detail.stdout
    assert "Credential Dumping via LSASS" in detail.stdout
    assert "PROCESS_VM_READ" in detail.stdout


def test_review_timeline_filtering_by_status_type_and_date_window(
    vhir_env: VhirEnv,
) -> None:
    """`vhir review --timeline` filters accurately by `--status`, `--type`, `--start`, `--end`."""
    case_dir = vhir_env.init_case("INC-2026-0512")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        timeline=[
            make_draft_timeline(
                "T-alice-001",
                timestamp="2026-12-10T08:00:00Z",
                description="Initial Phishing Delivery",
                event_type="initial-access",
            ),
            make_draft_timeline(
                "T-alice-002",
                timestamp="2026-12-12T14:30:00Z",
                description="SMB Lateral Pivot",
                event_type="lateral",
            ),
        ],
    )
    assert vhir_env.approve_ids("T-alice-001").returncode == 0

    by_status = vhir_env.run_cli("review", "--timeline", "--status", "APPROVED")
    assert by_status.returncode == 0, by_status.combined
    assert "T-alice-001" in by_status.stdout
    assert "T-alice-002" not in by_status.stdout

    by_type = vhir_env.run_cli("review", "--timeline", "--type", "lateral")
    assert by_type.returncode == 0, by_type.combined
    assert "T-alice-002" in by_type.stdout
    assert "T-alice-001" not in by_type.stdout

    by_window = vhir_env.run_cli(
        "review",
        "--timeline",
        "--start",
        "2026-12-11",
        "--end",
        "2026-12-13",
    )
    assert by_window.returncode == 0, by_window.combined
    assert "T-alice-002" in by_window.stdout
    assert "T-alice-001" not in by_window.stdout


def test_review_iocs_and_todos_views(vhir_env: VhirEnv) -> None:
    """`vhir review --iocs` and `vhir review --todos [--open]` display grouped items."""
    case_dir = vhir_env.init_case("INC-2026-0513")
    stage_case_records(
        case_dir,
        findings=[make_draft_finding("F-alice-001")],
        iocs=[make_draft_ioc("IOC-alice-001", value="203.0.113.77")],
    )
    assert vhir_env.run_cli("todo", "add", "Inspect firewall logs").returncode == 0
    assert vhir_env.run_cli("todo", "add", "Archive DNS capture").returncode == 0
    assert vhir_env.run_cli("todo", "complete", "TODO-alice-001").returncode == 0

    ioc_view = vhir_env.run_cli("review", "--iocs")
    assert ioc_view.returncode == 0, ioc_view.combined
    assert "Draft IOCs" in ioc_view.stdout
    assert "203.0.113.77" in ioc_view.stdout

    open_todos = vhir_env.run_cli("review", "--todos", "--open")
    assert open_todos.returncode == 0, open_todos.combined
    assert "TODO-alice-002" in open_todos.stdout
    assert "TODO-alice-001" not in open_todos.stdout


def test_review_audit_trail_view_sorted_with_mcp_attribution(
    vhir_env: VhirEnv,
) -> None:
    """`vhir review --audit` merges `audit/*.jsonl` entries chronologically with stem MCP."""
    case_dir = vhir_env.init_case("INC-2026-0514")
    (case_dir / "audit" / "forensic-mcp.jsonl").write_text(
        json.dumps(
            {
                "ts": "2026-12-16T09:00:00Z",
                "tool": "record_finding",
                "examiner": "alice",
                "audit_id": "forensic-alice-20261216-001",
                "result_summary": "recorded F-alice-001",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (case_dir / "audit" / "sift-mcp.jsonl").write_text(
        json.dumps(
            {
                "ts": "2026-12-16T09:05:00Z",
                "tool": "run_command",
                "examiner": "alice",
                "audit_id": "sift-alice-20261216-001",
                "result_summary": "mftdump ok",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    aud = vhir_env.run_cli("review", "--audit", "--limit", "10")
    assert aud.returncode == 0, aud.combined
    assert "forensic-mcp" in aud.stdout
    assert "sift-mcp" in aud.stdout
    assert aud.stdout.index("record_finding") < aud.stdout.index("run_command")


def test_review_verify_anchored_with_expect_key_and_expect_head(
    vhir_env: VhirEnv,
) -> None:
    """`vhir review --verify` with `--expect-key` & `--expect-head` prints `anchored` and exits `0`."""
    case_dir = vhir_env.init_case("INC-2026-0515")
    fp = vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])

    app = vhir_env.approve_ids("F-alice-001")
    assert app.returncode == 0, app.combined
    head_tok = extract_expect_head(app.combined)

    ver = vhir_env.run_cli(
        "review",
        "--verify",
        "--expect-key",
        f"alice={fp}",
        "--expect-head",
        head_tok,
    )
    assert ver.returncode == 0, ver.combined
    assert "anchored" in ver.stdout.lower()
    assert "Not anchored" not in ver.stdout


def test_review_verify_full_hash_rehashes_registered_evidence(
    vhir_env: VhirEnv,
) -> None:
    """`vhir review --verify --full-hash` forces full SHA-256 evidence verification."""
    case_dir = vhir_env.init_case("INC-2026-0516")
    fp = vhir_env.enrol_examiner("alice")

    ev_file = case_dir / "evidence" / "Security.evtx"
    ev_file.write_bytes(b"ElfFile\x00" + b"A" * 4096)
    reg = vhir_env.register_evidence(ev_file, description="DC01 Security log")
    assert reg.returncode == 0, reg.combined

    stage_case_records(
        case_dir,
        findings=[make_draft_finding("F-alice-001", evidence_path=ev_file)],
    )
    app = vhir_env.approve_ids("F-alice-001")
    assert app.returncode == 0, app.combined
    head_tok = extract_expect_head(app.combined)

    ver = vhir_env.run_cli(
        "review",
        "--verify",
        "--full-hash",
        "--expect-key",
        f"alice={fp}",
        "--expect-head",
        head_tok,
    )
    assert ver.returncode == 0, ver.combined
