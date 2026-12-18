"""Tier 3 (`wf01`–`wf06`): Custody, Audited Execution, HITL Approval, Cascade Demotion & Backup/Restore Chains."""

from __future__ import annotations

import hashlib
import json
import shutil
import stat
import sys
from pathlib import Path

from tests_e2e.helpers import (
    DEFAULT_PASSPHRASE,
    VhirEnv,
    extract_expect_head,
    make_draft_finding,
    make_draft_ioc,
    make_draft_timeline,
    stage_case_records,
)


def test_wf01_init_enrol_register_lock_exec_approve_report_save_verify(
    vhir_env: VhirEnv,
) -> None:
    """`wf01`: `case init` -> `enrol` -> `evidence register+lock` -> `exec` -> `approve` -> `report --save` -> `verify --full-hash`."""
    case_dir = vhir_env.init_case("INC-2026-3001", name="End-to-End Custody Workflow")
    fp = vhir_env.enrol_examiner("alice")

    ev = case_dir / "evidence" / "DC01_Security.evtx"
    ev.write_bytes(b"ElfFile\x00" + b"\x42" * 4096)
    ev_sha = hashlib.sha256(ev.read_bytes()).hexdigest()

    assert vhir_env.register_evidence(ev).returncode == 0
    assert vhir_env.run_cli("evidence", "lock").returncode == 0
    assert stat.S_IMODE(ev.stat().st_mode) == 0o444

    exec_res = vhir_env.run_pty(
        "exec",
        "--purpose",
        "Extract Event ID 4624 logons from locked EVTX",
        "--",
        sys.executable,
        "-c",
        "print('4624|198.51.100.88|DC01')",
        steps=[("Execute? [y/N]:", "y\n")],
    )
    assert exec_res.returncode == 0, exec_res.combined

    exec_line_raw = (
        (case_dir / "audit" / "cli-exec.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()[0]
    )
    exec_entry = json.loads(exec_line_raw)
    assert exec_entry["case_id"] == "INC-2026-3001"
    exec_line_sha = hashlib.sha256(exec_line_raw.encode("utf-8")).hexdigest()

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                title="Remote Logon from 198.51.100.88",
                observation="Logon event extracted from DC01_Security.evtx for 198.51.100.88",
                iocs=[{"type": "ipv4-addr", "value": "198.51.100.88"}],
                evidence_path=ev,
                evidence_sha256=ev_sha,
                audit_entry_sha256=(exec_entry["audit_id"], exec_line_sha),
            )
        ],
        iocs=[
            make_draft_ioc(
                "IOC-alice-001",
                ioc_type="ipv4-addr",
                value="198.51.100.88",
                source_findings=["F-alice-001"],
            )
        ],
    )

    app = vhir_env.approve_ids("F-alice-001")
    assert app.returncode == 0, app.combined
    head_tok = extract_expect_head(app.combined)

    rep = vhir_env.run_cli(
        "report", "--executive-summary", "--save", "exec-summary.txt"
    )
    assert rep.returncode == 0, rep.combined
    saved_text = (case_dir / "reports" / "exec-summary.txt").read_text(encoding="utf-8")
    assert "198.51.100.88" not in saved_text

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
    assert "anchored" in ver.stdout.lower()


def test_wf02_approve_backup_restore_new_box_unanchored_then_confirm_key(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
) -> None:
    """`wf02`: `approve` -> `backup` -> `backup --verify` -> `restore` on clean box -> `UNANCHORED` (`3`) -> `--confirm-key` -> `VALID` (`0`)."""
    case_dir = vhir_env.init_case("INC-2026-3002")
    fp = vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)

    ev = case_dir / "evidence" / "MFT.bin"
    ev.write_bytes(b"FILE0" * 512)
    assert vhir_env.register_evidence(ev).returncode == 0
    stage_case_records(
        case_dir,
        findings=[make_draft_finding("F-alice-001", evidence_path=ev)],
        timeline=[make_draft_timeline("T-alice-001")],
    )
    assert vhir_env.approve_ids("F-alice-001", "T-alice-001").returncode == 0

    bk_root = vhir_env.root / "archives"
    bk_root.mkdir()
    assert (
        vhir_env.run_cli("backup", str(bk_root), "--include-evidence").returncode == 0
    )
    bdir = next(p for p in bk_root.iterdir() if p.is_dir())
    assert vhir_env.run_cli("backup", "--verify", str(bdir)).returncode == 0

    restored_dir = peer_env.cases_dir / "INC-2026-3002"
    assert (
        peer_env.run_cli(
            "restore",
            str(bdir),
            "--target",
            str(restored_dir),
            "--skip-opensearch",
        ).returncode
        == 0
    )
    assert peer_env.run_cli("case", "activate", "INC-2026-3002").returncode == 0
    assert peer_env.run_cli("evidence", "verify").returncode == 0

    # Unconfirmed restored key -> exit 3
    assert peer_env.run_cli("review", "--verify").returncode == 3

    # Enrol alice on rebuilt box & explicitly confirm restored fingerprint
    peer_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)
    conf = peer_env.run_pty(
        "config",
        "--confirm-key",
        examiner="alice",
        steps=[
            ("Fingerprint (SHA256:...):", fp + "\n"),
            ("Your passphrase:", DEFAULT_PASSPHRASE + "\n"),
        ],
    )
    assert conf.returncode == 0, conf.combined
    assert peer_env.run_cli("review", "--verify").returncode == 0


def test_wf03_evidence_unlock_add_second_artifact_relock_and_approve_chained_finding(
    vhir_env: VhirEnv,
) -> None:
    """`wf03`: `evidence lock` -> `unlock` (PTY) -> add & register 2nd artifact -> `lock` -> `approve` -> `verify`."""
    case_dir = vhir_env.init_case("INC-2026-3003")
    vhir_env.enrol_examiner("alice")

    ev1 = case_dir / "evidence" / "part1.bin"
    ev1.write_bytes(b"evidence-part-1")
    assert vhir_env.register_evidence(ev1).returncode == 0
    assert vhir_env.run_cli("evidence", "lock").returncode == 0

    unlocked = vhir_env.run_pty(
        "evidence",
        "unlock",
        steps=[("Unlock evidence directory? [y/N]:", "y\n")],
    )
    assert unlocked.returncode == 0, unlocked.combined

    ev2 = case_dir / "evidence" / "part2.bin"
    ev2.write_bytes(b"evidence-part-2")
    assert vhir_env.register_evidence(ev2).returncode == 0
    assert vhir_env.run_cli("evidence", "lock").returncode == 0

    assert stat.S_IMODE(ev1.stat().st_mode) == 0o444
    assert stat.S_IMODE(ev2.stat().st_mode) == 0o444

    stage_case_records(
        case_dir,
        findings=[make_draft_finding("F-alice-001", evidence_path=ev2)],
    )
    assert vhir_env.approve_ids("F-alice-001").returncode == 0
    assert vhir_env.run_cli("evidence", "verify").returncode == 0
    assert vhir_env.run_cli("review", "--verify", "--full-hash").returncode == 0


def test_wf04_approve_then_reject_supersedes_finding_and_cascades_ioc_demotion(
    vhir_env: VhirEnv,
) -> None:
    """`wf04`: Approving `F-1` cascades `IOC-1` to `APPROVED`; later rejecting `F-1` cascades `IOC-1` to `REJECTED`."""
    case_dir = vhir_env.init_case("INC-2026-3004")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                iocs=[{"type": "ipv4-addr", "value": "203.0.113.55"}],
            )
        ],
        iocs=[
            make_draft_ioc(
                "IOC-alice-001",
                ioc_type="ipv4-addr",
                value="203.0.113.55",
                source_findings=["F-alice-001"],
            )
        ],
    )

    assert vhir_env.approve_ids("F-alice-001").returncode == 0
    rep1 = vhir_env.run_cli("report", "--ioc")
    assert "203.0.113.55" in rep1.stdout

    rej = vhir_env.reject_ids("F-alice-001", reason="CDN shared IP false positive")
    assert rej.returncode == 0, rej.combined

    iocs = json.loads((case_dir / "iocs.json").read_text(encoding="utf-8"))
    assert iocs[0]["status"] == "REJECTED"

    rep2 = vhir_env.run_cli("report", "--ioc")
    assert "203.0.113.55" not in rep2.stdout
    assert vhir_env.run_cli("review", "--verify").returncode == 0


def test_wf05_copied_case_refused_for_signing_until_new_identity_keeps_original_intact(
    vhir_env: VhirEnv,
) -> None:
    """`wf05`: Raw `cp -r` copy of a signed case cannot extend original's chain (`CaseCopy`); original continues cleanly."""
    import yaml

    orig_dir = vhir_env.init_case("INC-2026-3005")
    meta = yaml.safe_load((orig_dir / "CASE.yaml").read_text(encoding="utf-8"))
    meta.setdefault("case_uuid", "11111111-2222-4333-8444-555555555555")
    (orig_dir / "CASE.yaml").write_text(
        yaml.safe_dump(meta, default_flow_style=False), encoding="utf-8"
    )

    vhir_env.enrol_examiner("alice")
    stage_case_records(
        orig_dir,
        findings=[
            make_draft_finding("F-alice-001"),
            make_draft_finding("F-alice-002"),
        ],
    )
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    copy_dir = Path(str(orig_dir) + "-clone")
    shutil.copytree(orig_dir, copy_dir)

    # Attempt to sign inside raw copy must be refused because seq 1 bound case_uuid to orig_dir!
    copy_attempt = vhir_env.approve_ids(
        "F-alice-002",
        extra_env={"VHIR_CASE_DIR": str(copy_dir)},
    )
    assert copy_attempt.returncode != 0
    assert (
        "copy" in copy_attempt.combined.lower()
        or "signed first" in copy_attempt.combined.lower()
    )

    new_id_res = vhir_env.run_cli("case", "new-identity", copy_dir.name)
    if "sift-common" not in new_id_res.stderr:
        assert new_id_res.returncode == 0
    orig_sign2 = vhir_env.approve_ids("F-alice-002")
    assert orig_sign2.returncode == 0, orig_sign2.combined
    assert vhir_env.run_cli("review", "--verify").returncode == 0


def test_wf06_interactive_approve_creates_todo_skips_draft_and_commits_subset(
    vhir_env: VhirEnv,
) -> None:
    """`wf06`: Interactive `vhir approve` approves `F-1`, creates TODO on `F-2`, rejects `T-1` in one session."""
    case_dir = vhir_env.init_case("INC-2026-3006")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding("F-alice-001", title="Confirmed Persistence"),
            make_draft_finding("F-alice-002", title="Needs Memory Dump Check"),
        ],
        timeline=[make_draft_timeline("T-alice-001", description="Unverified clock")],
    )

    res = vhir_env.run_pty(
        "approve",
        examiner="alice",
        steps=[
            ("[a]pprove", "a\n"),
            ("[a]pprove", "t\n"),
            ("TODO description:", "Corroborate F-alice-002 with Volatility malfind\n"),
            ("Assign to [unassigned]:", "bob\n"),
            ("Priority [medium]:", "high\n"),
            ("[a]pprove", "r\n"),
            ("Rejection reason (optional):", "NTP drift unverified\n"),
            ("Passphrase to sign", DEFAULT_PASSPHRASE + "\n"),
        ],
    )
    assert res.returncode == 0, res.combined

    findings = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    assert findings[0]["status"] == "APPROVED"
    assert findings[1]["status"] == "DRAFT"

    timeline = json.loads((case_dir / "timeline.json").read_text(encoding="utf-8"))
    assert timeline[0]["status"] == "REJECTED"

    todo_out = vhir_env.run_cli("todo", "--assignee", "bob")
    assert todo_out.returncode == 0
    assert "Corroborate F-alice-002" in todo_out.stdout
    todos_stored = json.loads((case_dir / "todos.json").read_text(encoding="utf-8"))
    assert (
        todos_stored[0]["description"]
        == "Corroborate F-alice-002 with Volatility malfind"
    )
    assert vhir_env.run_cli("review", "--verify").returncode == 0
