"""Tier 4 (Scenario 01): Enterprise Ransomware Lateral Movement & DC Compromise Investigation."""

from __future__ import annotations

import hashlib
import json
import stat
import sys

from tests_e2e.helpers import (
    VhirEnv,
    extract_expect_head,
    make_draft_finding,
    make_draft_ioc,
    make_draft_timeline,
    stage_case_records,
)


def test_scenario_01_ransomware_lateral_movement_investigation(
    vhir_env: VhirEnv,
) -> None:
    """Full enterprise ransomware IR lifecycle from intake & custody lock to defanged report & anchored verification."""
    # 1. Case Intake & Examiner Enrolment
    case_dir = vhir_env.init_case(
        "INC-2026-RANSOM-01",
        name="BlackBasta Enterprise Finance Encryption",
        description="Domain-wide SMB lateral movement and volume encryption on DC01/FIN-SRV02",
        examiner="alice",
    )
    alice_fp = vhir_env.enrol_examiner("alice")

    # 2. Evidence Intake, SHA-256 Registration & Read-Only Custody Lock
    dc_evtx = case_dir / "evidence" / "DC01_Security.evtx"
    fin_mft = case_dir / "evidence" / "FIN_SRV02_MFT.bin"
    smb_pcap = case_dir / "evidence" / "VLAN20_SMB_Capture.pcap"

    dc_evtx.write_bytes(
        b"ElfFile\x00" + b"4624_PSEXECSVC_10.20.4.15_185.220.101.33" * 64
    )
    fin_mft.write_bytes(b"FILE0" + b"svchost_ransom_payload.exe_vssadmin_delete" * 64)
    smb_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"SMB2_TREE_CONNECT_ADMIN$" * 64)

    for artifact, desc in (
        (dc_evtx, "DC01 Security Event Log"),
        (fin_mft, "FIN-SRV02 Master File Table"),
        (smb_pcap, "East-West SMB Span Capture"),
    ):
        r = vhir_env.register_evidence(artifact, description=desc)
        assert r.returncode == 0, r.combined

    assert vhir_env.run_cli("evidence", "lock").returncode == 0
    assert stat.S_IMODE(dc_evtx.stat().st_mode) == 0o444
    assert stat.S_IMODE((case_dir / "evidence").stat().st_mode) == 0o555

    # 3. Audited Forensic Tool Execution (`vhir exec`) Carving Indicators into `extractions/`
    carve_out = case_dir / "extractions" / "psexec_timeline.csv"
    carve_cmd = (
        f"import pathlib; "
        f"data = pathlib.Path({str(dc_evtx)!r}).read_bytes(); "
        f"pathlib.Path({str(carve_out)!r}).write_text('ts,src,dst\\n2026-12-16T02:14:00Z,10.20.4.15,DC01\\n'); "
        f"print('carved_bytes=' + str(len(data)))"
    )
    ex = vhir_env.run_pty(
        "exec",
        "--purpose",
        "Carve PsExec lateral logon timestamps from DC01_Security.evtx",
        "--",
        sys.executable,
        "-c",
        carve_cmd,
        steps=[("Execute? [y/N]:", "y\n")],
    )
    assert ex.returncode == 0, ex.combined
    assert carve_out.is_file()

    exec_raw = (
        (case_dir / "audit" / "cli-exec.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()[0]
    )
    exec_obj = json.loads(exec_raw)
    assert exec_obj["case_id"] == "INC-2026-RANSOM-01"
    exec_sha = hashlib.sha256(exec_raw.encode("utf-8")).hexdigest()

    # 4. Stage 3 True-Positive MITRE Findings + 1 False-Positive Candidate, Timeline & IOCs
    payload_hash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    c2_ip = "198.51.100.211"
    c2_url = "https://negotiate.black-leak-portal.example/tor-gate"
    internal_cidr = "10.20.0.0/16"

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                title="PsExec SMB Lateral Movement to DC01",
                observation=f"PSEXECSVC service installed via ADMIN$ from 10.20.4.15 ({internal_cidr})",
                mitre_ids=["T1021.002", "T1569.002"],
                iocs=[{"type": "ipv4-addr", "value": internal_cidr}],
                evidence_path=dc_evtx,
                audit_entry_sha256=(exec_obj["audit_id"], exec_sha),
            ),
            make_draft_finding(
                "F-alice-002",
                title="LSASS Memory Credential Harvesting",
                observation=f"comsvcs.dll MiniDump executed prior to C2 callback {c2_ip}",
                mitre_ids=["T1003.001"],
                iocs=[{"type": "ipv4-addr", "value": c2_ip}],
                evidence_path=fin_mft,
            ),
            make_draft_finding(
                "F-alice-003",
                title="Shadow Copy Deletion & Ransomware Deployment",
                observation=f"Binary {payload_hash} dropped ransom note pointing to {c2_url}",
                mitre_ids=["T1490", "T1486"],
                iocs=[
                    {"type": "file:hash:sha256", "value": payload_hash},
                    {"type": "url", "value": c2_url},
                ],
                evidence_path=fin_mft,
            ),
            make_draft_finding(
                "F-alice-004",
                title="Suspected Backup Agent Activity",
                observation="Veeam nightly snapshot service ran at 01:00 UTC",
                confidence="LOW",
                mitre_ids=["T1053.005"],
            ),
        ],
        timeline=[
            make_draft_timeline(
                "T-alice-001",
                timestamp="2026-12-16T02:14:00Z",
                description="ADMIN$ SMB connection and PSEXECSVC service creation on DC01",
                event_type="lateral",
            ),
            make_draft_timeline(
                "T-alice-002",
                timestamp="2026-12-16T02:19:30Z",
                description=f"Outbound C2 exfiltration handshake to {c2_ip}",
                event_type="c2",
            ),
            make_draft_timeline(
                "T-alice-003",
                timestamp="2026-12-16T02:35:10Z",
                description=f"vssadmin delete shadows /all /quiet & ransom note {c2_url}",
                event_type="impact",
            ),
            make_draft_timeline(
                "T-alice-004",
                timestamp="2026-12-16T01:00:00Z",
                description="Benign scheduled Veeam backup",
                event_type="benign",
            ),
        ],
        iocs=[
            make_draft_ioc(
                "IOC-alice-001",
                ioc_type="ipv4-addr",
                value=c2_ip,
                source_findings=["F-alice-002"],
            ),
            make_draft_ioc(
                "IOC-alice-002",
                ioc_type="ipv4-addr",
                value=internal_cidr,
                source_findings=["F-alice-001"],
            ),
            make_draft_ioc(
                "IOC-alice-003",
                ioc_type="url",
                value=c2_url,
                source_findings=["F-alice-003"],
            ),
            make_draft_ioc(
                "IOC-alice-004",
                ioc_type="file:hash:sha256",
                value=payload_hash,
                source_findings=["F-alice-003"],
            ),
        ],
    )

    # 5. HITL Signing: Approve 3 Findings + 3 Timeline Events, Reject False Positive
    app = vhir_env.approve_ids(
        "F-alice-001",
        "F-alice-002",
        "F-alice-003",
        "T-alice-001",
        "T-alice-002",
        "T-alice-003",
    )
    assert app.returncode == 0, app.combined

    rej = vhir_env.reject_ids(
        "F-alice-004",
        "T-alice-004",
        reason="Verified authorized Veeam backup service",
    )
    assert rej.returncode == 0, rej.combined
    final_head = extract_expect_head(rej.combined)

    # 6. Reporting: Verify Routable vs RFC 1918 CIDR Separation & Defanged Disk Output
    ioc_rep = vhir_env.run_cli("report", "--ioc", "--save", "ransomware-iocs.txt")
    assert ioc_rep.returncode == 0, ioc_rep.combined
    routable_top, _, non_routable_bottom = ioc_rep.stdout.partition("\nTotal:")
    assert c2_ip in routable_top
    assert internal_cidr not in routable_top
    assert internal_cidr in non_routable_bottom

    saved_ioc_txt = (case_dir / "reports" / "ransomware-iocs.txt").read_text(
        encoding="utf-8"
    )
    assert c2_ip not in saved_ioc_txt
    assert c2_url not in saved_ioc_txt
    assert payload_hash in saved_ioc_txt  # SHA-256 hashes remain readable

    tl_rep = vhir_env.run_cli(
        "report", "--timeline", "--save", "ransomware-timeline.txt"
    )
    assert tl_rep.returncode == 0, tl_rep.combined
    assert "T-alice-001" in tl_rep.stdout
    assert "T-alice-004" not in tl_rep.stdout

    # 7. Final Full-Hash Evidence & Head-Anchored Ledger Verification
    assert vhir_env.run_cli("evidence", "verify").returncode == 0
    ver = vhir_env.run_cli(
        "review",
        "--verify",
        "--full-hash",
        "--expect-key",
        f"alice={alice_fp}",
        "--expect-head",
        final_head,
    )
    assert ver.returncode == 0, ver.combined
    assert "anchored" in ver.stdout.lower()
