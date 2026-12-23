"""Tier 1 (F04): HITL Signed Approvals & Rejections (`vhir approve` & `vhir reject`) over PTY."""

from __future__ import annotations

import json

from tests_e2e.helpers import (
    DEFAULT_PASSPHRASE,
    VhirEnv,
    compute_item_content_hash,
    make_draft_finding,
    make_draft_ioc,
    make_draft_timeline,
    stage_case_records,
    write_protected_json,
)


def test_approve_specific_finding_over_pty_signs_ledger_v5_entry(
    vhir_env: VhirEnv,
) -> None:
    """`vhir approve F-alice-001` signs a Ledger v5 (`view == 3`, 32-hex `chain_id`) line."""
    case_dir = vhir_env.init_case("INC-2026-0411")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])

    res = vhir_env.approve_ids("F-alice-001")
    assert res.returncode == 0, res.combined
    assert "Signed approve: F-alice-001" in res.combined

    findings = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    assert findings[0]["status"] == "APPROVED"
    assert findings[0]["approved_by"] == "alice"

    chain_file = vhir_env.var_lib / "ledger" / "INC-2026-0411.jsonl"
    assert chain_file.is_file()
    lines = [
        json.loads(ln)
        for ln in chain_file.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assert len(lines) == 1
    entry = lines[0]
    assert entry["v"] == 5
    assert entry["view"] == 3
    assert entry["seq"] == 1
    assert entry["decision"] == "approve"
    assert entry["item_id"] == "F-alice-001"
    assert len(entry["sig"]) == 88


def test_approve_with_note_and_interpretation_signs_examiner_notes_view3(
    vhir_env: VhirEnv,
) -> None:
    """`vhir approve --note --interpretation` records and signs `examiner_notes` in `VIEW=3`."""
    case_dir = vhir_env.init_case("INC-2026-0412")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])

    res = vhir_env.approve_ids(
        "F-alice-001",
        extra_flags=(
            "--note",
            "Cross-checked against MFT entry 4821",
            "--interpretation",
            "Confirmed interactive PsExec lateral movement",
        ),
    )
    assert res.returncode == 0, res.combined

    findings = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    assert (
        findings[0]["interpretation"] == "Confirmed interactive PsExec lateral movement"
    )
    assert any(
        "Cross-checked against MFT entry 4821" in str(n)
        for n in findings[0].get("examiner_notes", [])
    )

    chain_file = vhir_env.var_lib / "ledger" / "INC-2026-0412.jsonl"
    line = json.loads(chain_file.read_text(encoding="utf-8").splitlines()[0])
    snapshot = json.loads(line["content_snapshot"])
    assert "examiner_notes" in snapshot
    assert snapshot["interpretation"] == "Confirmed interactive PsExec lateral movement"


def test_approve_finding_cascades_to_cited_ioc_in_same_commit(
    vhir_env: VhirEnv,
) -> None:
    """Approving a finding automatically cascades approval to its cited `IOC-*` record."""
    case_dir = vhir_env.init_case("INC-2026-0413")
    vhir_env.enrol_examiner("alice")
    finding = make_draft_finding(
        "F-alice-001",
        iocs=[{"type": "ipv4-addr", "value": "198.51.100.42"}],
    )
    ioc = make_draft_ioc(
        "IOC-alice-001",
        ioc_type="ipv4-addr",
        value="198.51.100.42",
        source_findings=["F-alice-001"],
    )
    stage_case_records(case_dir, findings=[finding], iocs=[ioc])

    res = vhir_env.approve_ids("F-alice-001")
    assert res.returncode == 0, res.combined
    assert "cascade from F-alice-001" in res.combined

    iocs = json.loads((case_dir / "iocs.json").read_text(encoding="utf-8"))
    assert iocs[0]["status"] == "APPROVED"
    assert iocs[0]["approved_by"] == "alice"


def test_interactive_approve_workflow_over_pty(vhir_env: VhirEnv) -> None:
    """Interactive `vhir approve` (no IDs) walks `DRAFT` items and signs decisions."""
    case_dir = vhir_env.init_case("INC-2026-0414")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[make_draft_finding("F-alice-001")],
        timeline=[make_draft_timeline("T-alice-001")],
    )

    res = vhir_env.run_pty(
        "approve",
        examiner="alice",
        steps=[
            ("[a]pprove", "a\n"),
            ("[a]pprove", "a\n"),
            ("Passphrase to sign", DEFAULT_PASSPHRASE + "\n"),
        ],
    )
    assert res.returncode == 0, res.combined
    assert "Signed approve:" in res.combined

    findings = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    timeline = json.loads((case_dir / "timeline.json").read_text(encoding="utf-8"))
    assert findings[0]["status"] == "APPROVED"
    assert timeline[0]["status"] == "APPROVED"


def test_reject_finding_and_timeline_with_reason_over_pty(vhir_env: VhirEnv) -> None:
    """`vhir reject <ids> --reason ...` signs rejections into ledger and updates JSON."""
    case_dir = vhir_env.init_case("INC-2026-0415")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[make_draft_finding("F-alice-001")],
        timeline=[make_draft_timeline("T-alice-001")],
    )

    res = vhir_env.reject_ids(
        "F-alice-001",
        "T-alice-001",
        reason="Authorized IT maintenance window",
    )
    assert res.returncode == 0, res.combined
    assert "Signed reject:" in res.combined

    findings = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    timeline = json.loads((case_dir / "timeline.json").read_text(encoding="utf-8"))
    assert findings[0]["status"] == "REJECTED"
    assert findings[0]["rejection_reason"] == "Authorized IT maintenance window"
    assert timeline[0]["status"] == "REJECTED"


def test_approve_portal_staged_pending_reviews_via_review_flag(
    vhir_env: VhirEnv,
) -> None:
    """`vhir approve --review` commits staged decisions from `pending-reviews.json`."""
    case_dir = vhir_env.init_case("INC-2026-0416")
    vhir_env.enrol_examiner("alice")
    finding = make_draft_finding("F-alice-001")
    stage_case_records(case_dir, findings=[finding])

    pending = {
        "case_id": "INC-2026-0416",
        "items": [
            {
                "id": "F-alice-001",
                "type": "finding",
                "action": "approve",
                "modifications": {},
                "content_hash_at_review": compute_item_content_hash(finding),
                "staged_by": "alice",
            }
        ],
    }
    write_protected_json(case_dir / "pending-reviews.json", pending, mode=0o600)

    res = vhir_env.run_pty(
        "approve",
        "--review",
        examiner="alice",
        steps=[("Passphrase to sign", DEFAULT_PASSPHRASE + "\n")],
    )
    assert res.returncode == 0, res.combined
    findings = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    assert findings[0]["status"] == "APPROVED"
