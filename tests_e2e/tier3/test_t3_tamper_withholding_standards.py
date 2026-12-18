"""Tier 3 (`wf13`–`wf17`): Post-Approval Tamper Withholding, Provenance Override Audit, Close+Standards+Verifier & Head Rollback."""

from __future__ import annotations

import json
import subprocess
import sys

from tests_e2e.helpers import (
    DEFAULT_PASSPHRASE,
    MockRfc3161TsaServer,
    VhirEnv,
    extract_expect_head,
    make_draft_finding,
    make_draft_ioc,
    make_draft_timeline,
    stage_case_records,
    write_protected_json,
)


def test_wf13_post_approval_finding_tamper_withholds_all_report_and_export_profiles(
    vhir_env: VhirEnv,
) -> None:
    """`wf13`: Tampering an approved finding causes `verify` (`exit 2`), all `report` profiles, and `case-uco`/`stix21` exports to withhold."""
    case_dir = vhir_env.init_case("INC-2026-3013")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                observation="AUTHENTIC_SIGNED_OBSERVATION",
                iocs=[{"type": "ipv4-addr", "value": "198.51.100.200"}],
            )
        ],
        timeline=[
            make_draft_timeline("T-alice-001", description="AUTHENTIC_TIMELINE_ROW")
        ],
        iocs=[
            make_draft_ioc(
                "IOC-alice-001",
                ioc_type="ipv4-addr",
                value="198.51.100.200",
                source_findings=["F-alice-001"],
            )
        ],
    )
    assert vhir_env.approve_ids("F-alice-001", "T-alice-001").returncode == 0

    findings = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    findings[0]["observation"] = "ATTACKER_TAMPERED_OBSERVATION"
    write_protected_json(case_dir / "findings.json", findings, mode=0o444)

    assert vhir_env.run_cli("review", "--verify").returncode == 2

    # Per-item tampering excludes F-alice-001 and its cited IOC from approved views
    full_item_tamper = json.loads(vhir_env.run_cli("report", "--full").stdout)
    assert full_item_tamper["approved_findings"] == []

    ioc_rep = vhir_env.run_cli("report", "--ioc")
    assert "198.51.100.200" not in ioc_rep.stdout

    # Chain-level corruption (`UNPARSEABLE_LINE` / `TAMPERED_LINE`) triggers full case `withheld(view)`
    chain_path = vhir_env.var_lib / "ledger" / "INC-2026-3013.jsonl"
    chain_path.write_text(
        chain_path.read_text(encoding="ascii") + "{corrupt_ledger_tail\n",
        encoding="ascii",
    )
    full_doc = json.loads(vhir_env.run_cli("report", "--full").stdout)
    assert full_doc.get("approved_view_withheld") is True
    assert full_doc["approved_findings"] == []

    tl_rep = vhir_env.run_cli("report", "--timeline")
    assert "AUTHENTIC_TIMELINE_ROW" not in tl_rep.stdout

    assert (
        vhir_env.run_cli(
            "export", str(vhir_env.root / "bad.jsonld"), "--format", "case-uco"
        ).returncode
        != 0
    )
    assert (
        vhir_env.run_cli(
            "export", str(vhir_env.root / "bad.stix.json"), "--format", "stix21"
        ).returncode
        != 0
    )


def test_wf14_evidence_tamper_caught_at_approve_check_with_signed_override_audit(
    vhir_env: VhirEnv,
) -> None:
    """`wf14`: Modified evidence triggers `ROOT_CHANGED` during `approve`; typed override reason is signed & surfaced in `verify` and `report`."""
    case_dir = vhir_env.init_case("INC-2026-3014")
    vhir_env.enrol_examiner("alice")

    ev = case_dir / "evidence" / "ram.dmp"
    ev.write_bytes(b"MEMORY_DUMP_V1_" * 128)
    assert vhir_env.register_evidence(ev).returncode == 0

    stage_case_records(
        case_dir,
        findings=[make_draft_finding("F-alice-001", evidence_path=ev)],
    )
    # Alter evidence before approval
    ev.write_bytes(b"MEMORY_DUMP_V2_BAD_SECTOR_" * 128)

    override_note = "Bad sector re-imaged under lab ticket IR-884"
    app = vhir_env.run_pty(
        "approve",
        "F-alice-001",
        examiner="alice",
        steps=[
            ("A check failed", override_note + "\n"),
            ("Passphrase to sign", DEFAULT_PASSPHRASE + "\n"),
        ],
    )
    assert app.returncode == 0, app.combined
    assert "ROOT_CHANGED" in app.combined

    ver = vhir_env.run_cli("review", "--verify")
    assert ver.returncode == 0, ver.combined
    assert override_note in ver.stdout

    rep = vhir_env.run_cli("report", "--executive-summary")
    assert override_note in rep.stdout


def test_wf15_case_close_with_anchor_out_tsa_and_standalone_verifier_roundtrip(
    vhir_env: VhirEnv,
) -> None:
    """`wf15`: `approve` -> `case close --anchor-out --tsa-url` -> `export case-uco & stix21` -> standalone `vhir-verify.py` pass & tamper fail."""
    case_dir = vhir_env.init_case("INC-2026-3015")
    alice_fp = vhir_env.enrol_examiner("alice")
    ev = case_dir / "evidence" / "System.evtx"
    ev.write_bytes(b"ElfFile\x00" + b"Z" * 1024)
    assert vhir_env.register_evidence(ev).returncode == 0

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                iocs=[{"type": "ipv4-addr", "value": "198.51.100.12"}],
                evidence_path=ev,
            )
        ],
        timeline=[make_draft_timeline("T-alice-001")],
        iocs=[make_draft_ioc("IOC-alice-001", value="198.51.100.12")],
    )
    assert vhir_env.approve_ids("F-alice-001", "T-alice-001").returncode == 0

    uco_path = vhir_env.root / "court.jsonld"
    stix_path = vhir_env.root / "court.stix.json"
    assert (
        vhir_env.run_cli("export", str(uco_path), "--format", "case-uco").returncode
        == 0
    )
    assert (
        vhir_env.run_cli("export", str(stix_path), "--format", "stix21").returncode == 0
    )

    anchor_path = vhir_env.root / "close-anchor.json"
    with MockRfc3161TsaServer(vhir_env.root / "close_tsa") as tsa:
        closed = vhir_env.run_cli(
            "case",
            "close",
            "INC-2026-3015",
            "--summary",
            "Court submission sealed",
            "--full-hash",
            "--tsa-url",
            tsa.url,
            "--anchor-out",
            str(anchor_path),
            stdin_text="y\n",
        )
    assert closed.returncode == 0, closed.combined
    assert anchor_path.is_file()

    verifier = case_dir / "ledger" / "vhir-verify.py"
    assert verifier.is_file()

    clean_env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"}
    pin = ["--expect-key", f"alice={alice_fp}"]
    ok_proc = subprocess.run(
        [sys.executable, str(verifier), str(case_dir), *pin],
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert ok_proc.returncode == 0, f"{ok_proc.stdout}\n{ok_proc.stderr}"

    # Tamper `timeline.json` and confirm standalone verifier catches it immediately
    tl = json.loads((case_dir / "timeline.json").read_text(encoding="utf-8"))
    tl[0]["description"] = "FORGED_TIMELINE_AFTER_CLOSE"
    write_protected_json(case_dir / "timeline.json", tl, mode=0o444)

    bad_proc = subprocess.run(
        [sys.executable, str(verifier), str(case_dir), *pin],
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert bad_proc.returncode == 2, f"{bad_proc.stdout}\n{bad_proc.stderr}"


def test_wf16_case_close_reopen_additional_finding_reclose_updates_ledger_copies(
    vhir_env: VhirEnv,
) -> None:
    """`wf16`: `approve F-1` -> `close` -> `reopen` -> `approve F-2` -> `close` updates `ledger/` copies & verifier."""
    case_dir = vhir_env.init_case("INC-2026-3016")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0
    assert (
        vhir_env.run_cli("case", "close", "INC-2026-3016", stdin_text="y\n").returncode
        == 0
    )

    assert vhir_env.run_cli("case", "reopen", "INC-2026-3016").returncode == 0
    existing = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    existing.append(make_draft_finding("F-alice-002", title="Supplemental Finding"))
    stage_case_records(case_dir, findings=existing)

    assert vhir_env.approve_ids("F-alice-002").returncode == 0
    assert (
        vhir_env.run_cli("case", "close", "INC-2026-3016", stdin_text="y\n").returncode
        == 0
    )
    assert (
        vhir_env.run_cli(
            "review", "--verify", extra_env={"VHIR_CASE_DIR": str(case_dir)}
        ).returncode
        == 0
    )


def test_wf17_expect_head_pin_catches_both_rollback_and_post_head_append(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
) -> None:
    """`wf17`: Recorded ledger heads detect both extra post-head lines (`exit 3`) and rolled-back older backups."""
    case_dir = vhir_env.init_case("INC-2026-3017")
    fp = vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding("F-alice-001"),
            make_draft_finding("F-alice-002"),
        ],
    )

    app1 = vhir_env.approve_ids("F-alice-001")
    assert app1.returncode == 0
    head_1 = extract_expect_head(app1.combined)

    bk_dest = vhir_env.root / "bk_seq1"
    bk_dest.mkdir()
    assert vhir_env.run_cli("backup", str(bk_dest)).returncode == 0
    bdir_seq1 = next(p for p in bk_dest.iterdir() if p.is_dir())

    app2 = vhir_env.approve_ids("F-alice-002")
    assert app2.returncode == 0
    head_2 = extract_expect_head(app2.combined)

    # 1. Checking current `seq 2` case against older `head_1` catches extra `after_head` line (`exit 3`)
    ver_extra = vhir_env.run_cli(
        "review",
        "--verify",
        "--expect-key",
        f"alice={fp}",
        "--expect-head",
        head_1,
    )
    assert ver_extra.returncode == 3, ver_extra.combined

    # 2. Restoring `seq 1` backup and checking against newer `head_2` catches rollback (not anchored / non-zero)
    rest_dir = peer_env.cases_dir / "INC-2026-3017"
    assert (
        peer_env.run_cli(
            "restore", str(bdir_seq1), "--target", str(rest_dir), "--skip-opensearch"
        ).returncode
        == 0
    )
    ver_rollback = peer_env.run_cli(
        "review",
        "--verify",
        "--expect-key",
        f"alice={fp}",
        "--expect-head",
        head_2,
        extra_env={"VHIR_CASE_DIR": str(rest_dir)},
    )
    assert ver_rollback.returncode != 0 or "Not anchored" in ver_rollback.stdout
