"""Tier 4 (Scenario 04): Multi-Examiner Shift Handover, Collaboration Merge, Peer Co-Signing & Key Rotation."""

from __future__ import annotations

import json
import re
import stat

from tests_e2e.helpers import (
    ALT_PASSPHRASE,
    DEFAULT_PASSPHRASE,
    PEER_PASSPHRASE,
    VhirEnv,
    extract_all_fingerprints,
    make_draft_finding,
    make_draft_timeline,
    stage_case_records,
)


def test_scenario_04_multi_examiner_shift_handover_merge_and_peer_attestation(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
) -> None:
    """Follow-the-sun handover: Alice signs Shift 1 & exports -> Bob merges on Box B -> shared SIFT co-signing & key rotation."""
    # Shift 1 (Day Shift — Alice on Box A): Initialize, register evidence, approve Initial Access
    alice_case = vhir_env.init_case(
        "INC-2026-SHIFT-04",
        name="Follow-the-Sun Webshell Intrusion",
        examiner="alice",
    )
    alice_fp1 = vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)

    access_ev = alice_case / "evidence" / "nginx_access.txt"
    access_ev.write_text(
        '198.51.100.61 - - [16/Dec/2026:03:00:01 +0000] "POST /upload.jsp HTTP/1.1" 200\n',
        encoding="utf-8",
    )
    assert vhir_env.register_evidence(access_ev).returncode == 0

    stage_case_records(
        alice_case,
        findings=[
            make_draft_finding(
                "F-alice-001",
                title="JSP Webshell Upload via /upload.jsp",
                examiner="alice",
                evidence_path=access_ev,
            )
        ],
        timeline=[
            make_draft_timeline(
                "T-alice-001",
                timestamp="2026-12-16T03:00:01Z",
                description="POST /upload.jsp from 198.51.100.61",
                examiner="alice",
            )
        ],
    )
    assert (
        vhir_env.approve_ids("F-alice-001", "T-alice-001", examiner="alice").returncode
        == 0
    )

    # Export collaboration bundle (`0o600`) for remote Shift-2 analyst Bob
    handover_bundle = vhir_env.root / "shift1-alice-bundle.json"
    assert vhir_env.run_cli("export", "--file", str(handover_bundle)).returncode == 0
    assert stat.S_IMODE(handover_bundle.stat().st_mode) == 0o600

    # Remote Box B (Bob) merges Alice's bundle (arrives as DRAFT), stages persistence finding, exports back
    bob_remote_case = peer_env.init_case("INC-2026-SHIFT-04", examiner="bob")
    assert (
        peer_env.run_cli(
            "merge", "--file", str(handover_bundle), examiner="bob"
        ).returncode
        == 0
    )
    remote_findings = json.loads((bob_remote_case / "findings.json").read_text())
    assert remote_findings[0]["status"] == "DRAFT"
    remote_findings.append(
        make_draft_finding(
            "F-bob-001",
            title="Cron Persistence Installed by tomcat User",
            observation="/etc/cron.d/tomcat_health executes reverse shell",
            examiner="bob",
        )
    )
    stage_case_records(bob_remote_case, findings=remote_findings)
    bob_bundle = peer_env.root / "shift2-bob-bundle.json"
    assert (
        peer_env.run_cli("export", "--file", str(bob_bundle), examiner="bob").returncode
        == 0
    )

    # Back on primary SIFT workstation (`vhir_env`): Merge Bob's bundle (Alice's APPROVED F-alice-001 stays untouched!)
    assert vhir_env.run_cli("merge", "--file", str(bob_bundle)).returncode == 0
    sift_findings = json.loads((alice_case / "findings.json").read_text())
    by_id = {f["id"]: f for f in sift_findings}
    assert by_id["F-alice-001"]["status"] == "APPROVED"
    assert by_id["F-bob-001"]["status"] == "DRAFT"

    # Bob enrols on the primary SIFT workstation, co-signs Alice's finding (`attest-peer`), and approves `F-bob-001`
    vhir_env.enrol_examiner("bob", passphrase=PEER_PASSPHRASE)
    att = vhir_env.run_pty(
        "attest-peer",
        "--item",
        "F-alice-001",
        "--reason",
        "Shift-2 lead independently verified upload.jsp payload hash",
        examiner="bob",
        steps=[(re.compile(r"passphrase", re.IGNORECASE), PEER_PASSPHRASE + "\n")],
    )
    assert att.returncode == 0, att.combined
    assert (
        vhir_env.approve_ids(
            "F-bob-001", examiner="bob", passphrase=PEER_PASSPHRASE
        ).returncode
        == 0
    )

    # Shift 3 (Alice returns, rotates her key after suspected shoulder-surfing, signs final remediation finding)
    rot = vhir_env.run_pty(
        "config",
        "--forgot-password",
        examiner="alice",
        steps=[
            ("Type NEW KEY to continue:", "NEW KEY\n"),
            ("New passphrase:", ALT_PASSPHRASE + "\n"),
            ("Confirm new passphrase:", ALT_PASSPHRASE + "\n"),
        ],
    )
    assert rot.returncode == 0, rot.combined
    fps = extract_all_fingerprints(rot.combined)
    alice_fp2 = [f for f in fps if f != alice_fp1][-1]
    assert alice_fp2 != alice_fp1

    sift_findings = json.loads((alice_case / "findings.json").read_text())
    sift_findings.append(
        make_draft_finding(
            "F-alice-002",
            title="Webshell & Cron Entry Eradicated",
            examiner="alice",
        )
    )
    stage_case_records(alice_case, findings=sift_findings)
    assert (
        vhir_env.approve_ids(
            "F-alice-002", examiner="alice", passphrase=ALT_PASSPHRASE
        ).returncode
        == 0
    )

    # Full multi-examiner verification passes with both examiners & rotated key history intact
    ver = vhir_env.run_cli("review", "--verify")
    assert ver.returncode == 0, ver.combined
    assert "alice" in ver.stdout
    assert "bob" in ver.stdout
