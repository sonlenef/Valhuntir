"""Tier 4 (Scenario 06): Air-Gapped Head-Anchored Daubert Courtroom Submission & Opposing-Counsel Standalone Verification."""

from __future__ import annotations

import json
import shutil
import stat
import subprocess
import sys

from tests_e2e.helpers import (
    MockRfc3161TsaServer,
    VhirEnv,
    extract_expect_head,
    make_draft_finding,
    make_draft_ioc,
    make_draft_timeline,
    stage_case_records,
    write_protected_json,
)


def test_scenario_06_airgapped_head_anchored_courtroom_submission(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
) -> None:
    """Seal an admissibility package with RFC 3161 TSA, CASE/UCO 1.5.0, STIX 2.1, and verify air-gapped via `vhir-verify.py`."""
    case_dir = vhir_env.init_case(
        "INC-2026-COURT-06",
        name="United States v. Intrusion Actor — Exhibit Package",
        description="Daubert / FRE 702 / ISO 27042 forensic exhibit submission",
        examiner="alice",
    )
    alice_fp = vhir_env.enrol_examiner("alice")

    # 1. Register & lock primary forensic exhibit
    exhibit_a = case_dir / "evidence" / "ExhibitA_DC01_SAM_SYSTEM.tar"
    exhibit_a.write_bytes(b"USTAR_EXHIBIT_A_FORENSIC_IMAGE_" * 128)
    assert (
        vhir_env.register_evidence(
            exhibit_a,
            description="Exhibit A — Sealed SAM/SYSTEM hives",
        ).returncode
        == 0
    )
    assert vhir_env.run_cli("evidence", "lock").returncode == 0

    # 2. Stage & sign finding (with VIEW=3 signed examiner note), timeline, and IOCs + RFC 3161 timestamp
    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                title="Local Administrator RID 500 Account Takeover",
                observation="SAM hive F-value reset and anomalous NTLM hash change at 04:12:09 UTC",
                interpretation="Direct interactive SAM modification via reg.exe save/restore",
                mitre_ids=["T1098", "T1003.002"],
                iocs=[{"type": "ipv4-addr", "value": "198.51.100.144"}],
                evidence_path=exhibit_a,
            )
        ],
        timeline=[
            make_draft_timeline(
                "T-alice-001",
                timestamp="2026-12-16T04:12:09Z",
                description="RID 500 SAM registry modification recorded",
            )
        ],
        iocs=[
            make_draft_ioc(
                "IOC-alice-001",
                ioc_type="ipv4-addr",
                value="198.51.100.144",
                source_findings=["F-alice-001"],
            )
        ],
    )

    approve_anchor = vhir_env.root / "approve-receipt.json"
    close_anchor = vhir_env.root / "close-receipt.json"

    with MockRfc3161TsaServer(vhir_env.root / "court_tsa") as tsa:
        app = vhir_env.approve_ids(
            "F-alice-001",
            "T-alice-001",
            extra_flags=(
                "--note",
                "Sworn examiner note: verified against write-blocker SHA-256 log #441",
                "--tsa-url",
                tsa.url,
                "--anchor-out",
                str(approve_anchor),
            ),
        )
        assert app.returncode == 0, app.combined
        head_tok = extract_expect_head(app.combined)

        # 3. Export CASE 1.5.0 / UCO 1.5.0 JSON-LD, OASIS STIX 2.1, and standalone verifier
        court_pkg = vhir_env.root / "court_deliverables"
        court_pkg.mkdir()
        uco_file = court_pkg / "exhibit-graph.case-uco.jsonld"
        stix_file = court_pkg / "exhibit-indicators.stix21.json"

        r_uco = vhir_env.run_cli(
            "export",
            str(uco_file),
            "--format",
            "case-uco",
            "--include-verifier",
        )
        assert r_uco.returncode == 0, r_uco.combined
        r_stix = vhir_env.run_cli("export", str(stix_file), "--format", "stix21")
        assert r_stix.returncode == 0, r_stix.combined

        assert stat.S_IMODE(uco_file.stat().st_mode) == 0o600
        assert stat.S_IMODE(stix_file.stat().st_mode) == 0o600
        assert (court_pkg / "vhir-verify.py").is_file()

        # 4. Close & seal case with `--full-hash`, `--tsa-url`, `--anchor-out`
        closed = vhir_env.run_cli(
            "case",
            "close",
            "INC-2026-COURT-06",
            "--summary",
            "Sealed for federal court discovery",
            "--full-hash",
            "--tsa-url",
            tsa.url,
            "--anchor-out",
            str(close_anchor),
            stdin_text="y\n",
        )
        assert closed.returncode == 0, closed.combined

    assert approve_anchor.is_file()
    assert close_anchor.is_file()
    assert (case_dir / "ledger" / "vhir-verify.py").is_file()

    # 5. Transfer closed case folder to an isolated "Opposing Counsel Air-Gapped Laptop"
    counsel_dir = vhir_env.root / "opposing_counsel_machine" / "INC-2026-COURT-06"
    shutil.copytree(case_dir, counsel_dir)
    standalone_script = counsel_dir / "ledger" / "vhir-verify.py"

    airgapped_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(vhir_env.root / "opposing_counsel_machine"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    # Opposing counsel has alice's fingerprint from the examiner's sworn
    # statement, not from the case folder: without it nothing proves who signed.
    unpinned_proc = subprocess.run(
        [sys.executable, str(standalone_script), str(counsel_dir)],
        env=airgapped_env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert unpinned_proc.returncode == 3, (
        f"{unpinned_proc.stdout}\n{unpinned_proc.stderr}"
    )
    counsel_pin = ["--expect-key", f"alice={alice_fp}"]
    pass_proc = subprocess.run(
        [sys.executable, str(standalone_script), str(counsel_dir), *counsel_pin],
        env=airgapped_env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert pass_proc.returncode == 0, (
        f"Standalone opposing-counsel verifier failed on intact sealed case:\n"
        f"{pass_proc.stdout}\n{pass_proc.stderr}"
    )

    # Also verify via `vhir review --verify` on off-machine `peer_env` with `--expect-key` & `--expect-head`
    vhir_ver = peer_env.run_cli(
        "review",
        "--verify",
        "--full-hash",
        "--expect-key",
        f"alice={alice_fp}",
        "--expect-head",
        head_tok,
        extra_env={"VHIR_CASE_DIR": str(counsel_dir)},
    )
    assert vhir_ver.returncode == 0, vhir_ver.combined
    assert "anchored" in vhir_ver.stdout.lower()

    # 6. Prove tamper-evidence: altering a single word in `examiner_notes` (`VIEW=3`) fails standalone verifier!
    f_list = json.loads((counsel_dir / "findings.json").read_text(encoding="utf-8"))
    f_list[0]["examiner_notes"] = [{"note": "Altered sworn note", "by": "alice"}]
    write_protected_json(counsel_dir / "findings.json", f_list, mode=0o444)

    tamper_proc = subprocess.run(
        [sys.executable, str(standalone_script), str(counsel_dir), *counsel_pin],
        env=airgapped_env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert tamper_proc.returncode == 2, (
        f"Standalone verifier missed VIEW=3 examiner_notes tampering!\n"
        f"{tamper_proc.stdout}\n{tamper_proc.stderr}"
    )
