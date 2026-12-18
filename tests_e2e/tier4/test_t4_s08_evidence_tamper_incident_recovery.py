"""Tier 4 (Scenario 08): Mid-Investigation Evidence Tamper Detection, Override Governance & Clean Backup Recovery."""

from __future__ import annotations

import json
import os

from tests_e2e.helpers import (
    DEFAULT_PASSPHRASE,
    VhirEnv,
    make_draft_finding,
    make_draft_timeline,
    stage_case_records,
    write_protected_json,
)


def test_scenario_08_mid_investigation_tamper_detection_and_override_governance(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
) -> None:
    """Detect timestomped evidence corruption, enforce non-empty HITL override, withhold post-approval JSON tampering & recover from backup."""
    case_dir = vhir_env.init_case(
        "INC-2026-GOVERNANCE-08",
        name="Forensic Lab Storage Integrity Incident",
        examiner="alice",
    )
    alice_fp = vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)

    disk_img = case_dir / "evidence" / "SRV09_C_Drive.raw"
    mem_img = case_dir / "evidence" / "SRV09_RAM.raw"
    disk_img.write_bytes(b"NTFS_SECTOR_STREAM_CLEAN_" * 200)
    mem_img.write_bytes(b"WIN64_KDBG_MEMORY_CLEAN__" * 200)

    assert vhir_env.register_evidence(disk_img).returncode == 0
    assert vhir_env.register_evidence(mem_img).returncode == 0

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                title="NTFS $UsnJrnl Wiper Execution",
                evidence_path=disk_img,
            ),
            make_draft_finding(
                "F-alice-002",
                title="In-Memory Reflective DLL Beacon",
                evidence_path=mem_img,
            ),
        ],
        timeline=[
            make_draft_timeline(
                "T-alice-001",
                timestamp="2026-12-16T05:00:00Z",
                description="Reflective loader mapped into svchost.exe",
            )
        ],
    )

    # 1. Approve clean disk finding F-alice-001 & T-alice-001 and take golden backup #1
    assert vhir_env.approve_ids("F-alice-001", "T-alice-001").returncode == 0
    bk_dir_root = vhir_env.root / "golden_backups"
    bk_dir_root.mkdir()
    assert (
        vhir_env.run_cli("backup", str(bk_dir_root), "--include-evidence").returncode
        == 0
    )
    golden_bdir = next(p for p in bk_dir_root.iterdir() if p.is_dir())

    # 2. Simulate subtle storage bit-rot / timestomped tampering on `mem_img` (same length + restored mtime!)
    orig_st = mem_img.stat()
    mem_img.write_bytes(b"WIN64_KDBG_MEMORY_CORRUPT" * 200)
    os.utime(mem_img, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))

    # `vhir evidence verify` reads every byte and catches the timestomped corruption (`exit 2`)!
    ev_ver = vhir_env.run_cli("evidence", "verify")
    assert ev_ver.returncode == 2, ev_ver.combined
    assert "SRV09_RAM.raw" in ev_ver.combined

    # 3. Attempting `vhir approve --full-hash F-alice-002` catches `ROOT_CHANGED`:
    #    - First, pressing Enter (empty reason) refuses to sign and keeps F-alice-002 `DRAFT`!
    refused_app = vhir_env.run_pty(
        "approve",
        "--full-hash",
        "F-alice-002",
        examiner="alice",
        steps=[("A check failed", "\n")],
    )
    assert "ROOT_CHANGED" in refused_app.combined
    assert json.loads((case_dir / "findings.json").read_text())[1]["status"] == "DRAFT"

    #    - Next, lab director authorizes documented override reason -> signed into ledger & shown in reports!
    director_reason = "SAN block parity error on SRV09_RAM.raw documented in QA-2026-19"
    override_app = vhir_env.run_pty(
        "approve",
        "--full-hash",
        "F-alice-002",
        examiner="alice",
        steps=[
            ("A check failed", director_reason + "\n"),
            ("Passphrase to sign", DEFAULT_PASSPHRASE + "\n"),
        ],
    )
    assert override_app.returncode == 0, override_app.combined

    # 4. Now simulate unauthorized post-approval tampering of `findings.json` on disk
    tampered_findings = json.loads((case_dir / "findings.json").read_text())
    tampered_findings[0]["title"] = "FORGED_CLEAN_SYSTEM_VERDICT"
    write_protected_json(case_dir / "findings.json", tampered_findings, mode=0o444)

    assert vhir_env.run_cli("review", "--verify").returncode == 2
    full_rep = json.loads(vhir_env.run_cli("report", "--full").stdout)
    approved_ids = [f["id"] for f in full_rep["approved_findings"]]
    assert "F-alice-001" not in approved_ids

    # 5. Disaster recovery: Restore golden backup onto clean workstation (`peer_env`), confirm key, verify `0`!
    recovered_case = peer_env.cases_dir / "INC-2026-GOVERNANCE-08"
    assert (
        peer_env.run_cli(
            "restore",
            str(golden_bdir),
            "--target",
            str(recovered_case),
            "--skip-opensearch",
        ).returncode
        == 0
    )
    assert (
        peer_env.run_cli("case", "activate", "INC-2026-GOVERNANCE-08").returncode == 0
    )
    peer_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)
    assert (
        peer_env.run_pty(
            "config",
            "--confirm-key",
            examiner="alice",
            steps=[
                ("Fingerprint (SHA256:...):", alice_fp + "\n"),
                ("Your passphrase:", DEFAULT_PASSPHRASE + "\n"),
            ],
        ).returncode
        == 0
    )
    assert peer_env.run_cli("evidence", "verify").returncode == 0
    assert peer_env.run_cli("review", "--verify", "--full-hash").returncode == 0
