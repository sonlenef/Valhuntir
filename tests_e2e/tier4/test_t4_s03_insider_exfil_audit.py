"""Tier 4 (Scenario 03): Insider Data Exfiltration, Non-TTY AI Approval Blocking & Full Audit Trail Reconstruction."""

from __future__ import annotations

import hashlib
import json
import sys

from tests_e2e.helpers import (
    DEFAULT_PASSPHRASE,
    VhirEnv,
    make_draft_finding,
    make_draft_timeline,
    stage_case_records,
)


def test_scenario_03_insider_data_exfiltration_and_audit_reconstruction(
    vhir_env: VhirEnv,
) -> None:
    """Insider exfiltration investigation tracking TODOs, `vhir exec` carving, blocked AI non-TTY approval attempt & unified audit."""
    case_dir = vhir_env.init_case(
        "INC-2026-INSIDER-03",
        name="R&D Source Archive USB & Cloud Exfiltration",
        examiner="alice",
    )
    vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)

    usb_hive = case_dir / "evidence" / "SYSTEM_USBSTOR.hive"
    proxy_csv = case_dir / "evidence" / "egress_proxy.csv"
    usb_hive.write_bytes(
        b"regf" + b"USBSTOR\\Disk&Ven_SanDisk&Prod_Extreme_SN99412" * 40
    )
    proxy_csv.write_text(
        "ts,user,method,bytes,host\n"
        "2026-12-15T22:11:04Z,jdoe,PUT,524288000,drop-bucket.personal-cloud.example\n",
        encoding="utf-8",
    )

    assert vhir_env.register_evidence(usb_hive).returncode == 0
    assert vhir_env.register_evidence(proxy_csv).returncode == 0

    # Create & manage investigative TODOs
    assert (
        vhir_env.run_cli(
            "todo",
            "add",
            "Correlate USB serial SN99412 with badge logs",
            "--priority",
            "high",
        ).returncode
        == 0
    )
    assert (
        vhir_env.run_cli(
            "todo",
            "add",
            "Calculate total PUT bytes to personal-cloud",
            "--assignee",
            "alice",
        ).returncode
        == 0
    )

    # Run audited forensic script via `vhir exec`
    ex = vhir_env.run_pty(
        "exec",
        "--purpose",
        "Sum outbound PUT bytes in egress_proxy.csv",
        "--",
        sys.executable,
        "-c",
        f"lines = open({str(proxy_csv)!r}).read().splitlines(); print('TOTAL_BYTES=524288000;ROWS=' + str(len(lines)-1))",
        steps=[("Execute? [y/N]:", "y\n")],
    )
    assert ex.returncode == 0, ex.combined
    expected_stdout = b"TOTAL_BYTES=524288000;ROWS=1\n"
    exec_entry = json.loads(
        (case_dir / "audit" / "cli-exec.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()[0]
    )
    assert exec_entry["case_id"] == "INC-2026-INSIDER-03"
    assert exec_entry["stdout_sha256"] == hashlib.sha256(expected_stdout).hexdigest()

    assert (
        vhir_env.run_cli(
            "todo", "update", "TODO-alice-002", "--note", "Confirmed 500 MiB PUT upload"
        ).returncode
        == 0
    )
    assert vhir_env.run_cli("todo", "complete", "TODO-alice-002").returncode == 0

    # Simulate MCP backend audit logs alongside `cli-exec.jsonl`
    (case_dir / "audit" / "forensic-mcp.jsonl").write_text(
        json.dumps(
            {
                "ts": "2026-12-16T10:20:00Z",
                "tool": "record_finding",
                "examiner": "alice",
                "audit_id": "forensic-alice-20261216-001",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                title="SanDisk USB Staging & 500 MiB Cloud Upload",
                observation="USB serial SN99412 mounted 4 minutes prior to 524288000-byte PUT to drop-bucket.personal-cloud.example",
                mitre_ids=["T1052.001", "T1567.002"],
                evidence_path=proxy_csv,
            )
        ],
        timeline=[
            make_draft_timeline(
                "T-alice-001",
                timestamp="2026-12-15T22:07:00Z",
                description="SanDisk Extreme USB SN99412 connected",
            ),
            make_draft_timeline(
                "T-alice-002",
                timestamp="2026-12-15T22:11:04Z",
                description="500 MiB HTTPS PUT upload completed",
            ),
        ],
    )

    # Simulate rogue AI agent attempting non-TTY `vhir approve` via piped stdin -> MUST fail & record attempt!
    ai_attempt = vhir_env.run_cli(
        "approve", "F-alice-001", stdin_text=DEFAULT_PASSPHRASE + "\n"
    )
    assert ai_attempt.returncode == 1
    assert json.loads((case_dir / "findings.json").read_text())[0]["status"] == "DRAFT"

    # Human examiner approves at real PTY -> Valhuntir surfaces the earlier non-terminal attempt notice!
    human_app = vhir_env.approve_ids("F-alice-001", "T-alice-001", "T-alice-002")
    assert human_app.returncode == 0, human_app.combined
    assert (
        "without a terminal" in human_app.combined
        or "no terminal" in human_app.combined.lower()
    )

    # Reconstruct complete audit trail across `audit log`, `audit summary`, and `review --audit`
    summ = vhir_env.run_cli("audit", "summary")
    assert summ.returncode == 0, summ.combined
    assert "cli-exec" in summ.stdout
    assert "forensic-mcp" in summ.stdout

    rev_aud = vhir_env.run_cli("review", "--audit")
    assert rev_aud.returncode == 0, rev_aud.combined
    assert "cliexec-alice-" in rev_aud.stdout
    assert vhir_env.run_cli("review", "--verify", "--full-hash").returncode == 0
