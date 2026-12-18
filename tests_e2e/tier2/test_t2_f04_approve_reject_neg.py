"""Tier 2 (F04): HITL Approval Security Regressions (`pending-reviews.json` Spoofing, `--reattest` & Provenance Bypass)."""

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


def test_approve_and_reject_without_tty_refuse_and_save_nothing(
    vhir_env: VhirEnv,
) -> None:
    """Detached non-TTY `vhir approve` and `vhir reject` save nothing and log notice."""
    case_dir = vhir_env.init_case("INC-2026-2401")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    before_bytes = (case_dir / "findings.json").read_bytes()

    app = vhir_env.run_cli(
        "approve", "F-alice-001", stdin_text=DEFAULT_PASSPHRASE + "\n"
    )
    assert app.returncode == 1
    assert "/dev/tty" in app.stderr
    assert (case_dir / "findings.json").read_bytes() == before_bytes
    assert not (case_dir / "pending-reviews.json").exists()

    rej = vhir_env.run_cli("reject", "F-alice-001", "--reason", "AI bypass")
    assert rej.returncode == 1
    assert (case_dir / "findings.json").read_bytes() == before_bytes
    assert (case_dir / "audit" / "cli-approve.jsonl").is_file()


def test_pending_reviews_timeline_title_spoofing_rejected(vhir_env: VhirEnv) -> None:
    """`M-HIGH-08` (`LEDG-03`): Cross-type `"title"` modification on timeline `T-alice-001` is rejected."""
    case_dir = vhir_env.init_case("INC-2026-2402")
    vhir_env.enrol_examiner("alice")
    tl_event = make_draft_timeline(
        "T-alice-001",
        description="Attacker cleared Security.evtx via wevtutil cl Security",
    )
    stage_case_records(case_dir, timeline=[tl_event])

    spoofed_pending = {
        "case_id": "INC-2026-2402",
        "items": [
            {
                "id": "T-alice-001",
                "type": "timeline",
                "action": "approve",
                "modifications": {
                    "title": {
                        "original": "",
                        "modified": "Benign Windows Update Routine",
                    }
                },
                "content_hash_at_review": compute_item_content_hash(tl_event),
                "staged_by": "alice",
            }
        ],
    }
    write_protected_json(case_dir / "pending-reviews.json", spoofed_pending, mode=0o600)

    # Run `vhir approve --review`: either refuses immediately with nothing to sign or rejects cross-type `title`
    vhir_env.run_cli("approve", "--review")
    # Even on a real PTY, `T-alice-001` must NEVER be approved with a spoofed `"title"` field!
    res = vhir_env.run_pty(
        "approve",
        "--review",
        examiner="alice",
        steps=[],
    )
    assert "Traceback" not in res.combined
    stored_tl = json.loads((case_dir / "timeline.json").read_text(encoding="utf-8"))
    assert "title" not in stored_tl[0]
    assert stored_tl[0]["status"] == "DRAFT"


def test_pending_reviews_malformed_non_dict_modification_no_crash(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-08`: Malformed non-dict `modifications` in `pending-reviews.json` does not raise `AttributeError`."""
    case_dir = vhir_env.init_case("INC-2026-2403")
    vhir_env.enrol_examiner("alice")
    finding = make_draft_finding("F-alice-001")
    stage_case_records(case_dir, findings=[finding])

    malformed_pending = {
        "case_id": "INC-2026-2403",
        "items": [
            {
                "id": "F-alice-001",
                "type": "finding",
                "action": "approve",
                "modifications": {"title": "not-a-dict-value"},
                "content_hash_at_review": compute_item_content_hash(finding),
                "staged_by": "alice",
            }
        ],
    }
    write_protected_json(
        case_dir / "pending-reviews.json", malformed_pending, mode=0o600
    )

    res = vhir_env.run_pty("approve", "--review", examiner="alice", steps=[])
    assert "Traceback" not in res.combined
    assert "AttributeError" not in res.combined
    stored = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    assert stored[0]["status"] == "DRAFT"


def test_reattest_refuses_unsigned_approved_no_line_laundering(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-17` (`LEDG-02`): `--reattest` refuses unsigned `APPROVED_NO_LINE` items with zero 0.6 history."""
    case_dir = vhir_env.init_case("INC-2026-2404")
    vhir_env.enrol_examiner("alice")

    # Forge `"status": "APPROVED"` directly in `findings.json` with zero ledger or 0.6 record
    forged = make_draft_finding("F-alice-001")
    forged["status"] = "APPROVED"
    forged["approved_by"] = "alice"
    forged["approved_at"] = "2026-12-16T10:00:00Z"
    stage_case_records(case_dir, findings=[forged])

    res = vhir_env.run_pty(
        "approve",
        "--reattest",
        "F-alice-001",
        examiner="alice",
        steps=[("Re-attest", "n\n")],
    )
    assert "not re-attestable" in res.combined or res.returncode != 0
    assert "Re-attest F-alice-001?" not in res.combined
    assert "Signed reattest" not in res.combined
    # Verification must continue flagging the unsigned APPROVED item as a failure (exit 2)
    ver = vhir_env.run_cli("review", "--verify")
    assert ver.returncode == 2, ver.combined


def test_review_edit_enforces_provenance_root_checks_before_signing(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-17` (`LEDG-02`): `vhir approve --review` `action: 'edit'` runs `approval_checks` (`ROOT_CHANGED`)."""
    case_dir = vhir_env.init_case("INC-2026-2405")
    vhir_env.enrol_examiner("alice")

    ev = case_dir / "evidence" / "Security.evtx"
    ev.write_bytes(b"ElfFile\x00original-intact-bytes")
    assert vhir_env.register_evidence(ev).returncode == 0

    finding = make_draft_finding("F-alice-001", evidence_path=ev)
    stage_case_records(case_dir, findings=[finding])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    approved_finding = json.loads((case_dir / "findings.json").read_text())[0]

    # Tamper registered evidence on disk!
    ev.write_bytes(b"ElfFile\x00TAMPERED-EVIDENCE-BYTES-DIFFERENT-SIZE")

    # Stage an `"edit"` review on the already-APPROVED finding in `pending-reviews.json`
    edit_pending = {
        "case_id": "INC-2026-2405",
        "items": [
            {
                "id": "F-alice-001",
                "type": "finding",
                "action": "edit",
                "modifications": {
                    "interpretation": {
                        "original": approved_finding["interpretation"],
                        "modified": "Edited interpretation while evidence is tampered",
                    }
                },
                "content_hash_at_review": compute_item_content_hash(approved_finding),
                "staged_by": "alice",
            }
        ],
    }
    write_protected_json(case_dir / "pending-reviews.json", edit_pending, mode=0o600)

    # Press Enter (empty override reason) when `A check failed` prompts on `/dev/tty`
    res = vhir_env.run_pty(
        "approve",
        "--review",
        examiner="alice",
        steps=[("A check failed", "\n")],
        timeout=6.0,
    )
    assert "ROOT_CHANGED" in res.combined
    after_finding = json.loads((case_dir / "findings.json").read_text())[0]
    assert (
        after_finding["interpretation"]
        != "Edited interpretation while evidence is tampered"
    )


def test_approve_note_flag_on_ioc_is_refused(vhir_env: VhirEnv) -> None:
    """`vhir approve IOC-... --note ...` refuses `--note` on an IOC record (`exit 1`)."""
    case_dir = vhir_env.init_case("INC-2026-2406")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, iocs=[make_draft_ioc("IOC-alice-001")])

    res = vhir_env.run_pty(
        "approve",
        "IOC-alice-001",
        "--note",
        "IOCs do not take examiner notes",
        examiner="alice",
        steps=[],
    )
    assert res.returncode == 1
    assert "cannot be used on an IOC" in res.combined
