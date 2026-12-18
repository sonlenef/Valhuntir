"""Tier 3 (`wf07`–`wf12`): Key Rotation, Multi-Examiner Collaboration, `attest-peer`, Lockout Recovery & Schema-3 Migration."""

from __future__ import annotations

import json
import re

from tests_e2e.helpers import (
    ALT_PASSPHRASE,
    DEFAULT_PASSPHRASE,
    PEER_PASSPHRASE,
    VhirEnv,
    extract_all_fingerprints,
    extract_expect_head,
    make_draft_finding,
    make_schema3_pbkdf2_keyfile,
    stage_case_records,
)


def test_wf07_reset_password_preserves_key_and_continues_same_ledger_chain(
    vhir_env: VhirEnv,
) -> None:
    """`wf07`: `enrol` -> `approve F-1` -> `--reset-password` -> `approve F-2` verifies under single fingerprint."""
    case_dir = vhir_env.init_case("INC-2026-3007")
    fp = vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)
    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding("F-alice-001"),
            make_draft_finding("F-alice-002"),
        ],
    )
    assert (
        vhir_env.approve_ids("F-alice-001", passphrase=DEFAULT_PASSPHRASE).returncode
        == 0
    )

    reset = vhir_env.run_pty(
        "config",
        "--reset-password",
        examiner="alice",
        steps=[
            ("Current passphrase:", DEFAULT_PASSPHRASE + "\n"),
            ("New passphrase:", ALT_PASSPHRASE + "\n"),
            ("Confirm new passphrase:", ALT_PASSPHRASE + "\n"),
        ],
    )
    assert reset.returncode == 0, reset.combined

    app2 = vhir_env.approve_ids("F-alice-002", passphrase=ALT_PASSPHRASE)
    assert app2.returncode == 0, app2.combined
    head_tok = extract_expect_head(app2.combined)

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


def test_wf08_forgot_password_key_rotation_emits_supersedes_and_key_changed_notice(
    vhir_env: VhirEnv,
) -> None:
    """`wf08`: `approve F-1` (`K1`) -> `--forgot-password` (`K2`) -> `approve F-2` emits `supersedes` and `KEY_CHANGED` notice."""
    case_dir = vhir_env.init_case("INC-2026-3008")
    fp1 = vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)
    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding("F-alice-001"),
            make_draft_finding("F-alice-002"),
        ],
    )
    assert (
        vhir_env.approve_ids("F-alice-001", passphrase=DEFAULT_PASSPHRASE).returncode
        == 0
    )

    forgot = vhir_env.run_pty(
        "config",
        "--forgot-password",
        examiner="alice",
        steps=[
            ("Type NEW KEY to continue:", "NEW KEY\n"),
            ("New passphrase:", ALT_PASSPHRASE + "\n"),
            ("Confirm new passphrase:", ALT_PASSPHRASE + "\n"),
        ],
    )
    assert forgot.returncode == 0, forgot.combined
    fps = extract_all_fingerprints(forgot.combined)
    fp2 = [f for f in fps if f != fp1][-1]
    assert fp2.startswith("SHA256:") and fp2 != fp1

    app2 = vhir_env.approve_ids("F-alice-002", passphrase=ALT_PASSPHRASE)
    assert app2.returncode == 0, app2.combined

    chain_lines = [
        json.loads(ln)
        for ln in (vhir_env.var_lib / "ledger" / "INC-2026-3008.jsonl")
        .read_text(encoding="ascii")
        .splitlines()
        if ln.strip()
    ]
    assert len(chain_lines) == 2
    assert fp1 in (chain_lines[1].get("supersedes") or [])

    # Local unpinned verify succeeds (exit 0) AND surfaces `KEY_CHANGED` notice (`M-MED-12`)
    local_ver = vhir_env.run_cli("review", "--verify")
    assert local_ver.returncode == 0, local_ver.combined
    assert "KEY_CHANGED" in local_ver.combined or "2 keys" in local_ver.combined


def test_wf09_two_examiners_export_merge_and_local_reapproval(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
) -> None:
    """`wf09`: `alice` exports signed case bundle -> `bob` merges on Box B (as `DRAFT`), adds `F-bob-001`, and approves both."""
    alice_case = vhir_env.init_case("INC-2026-3009", examiner="alice")
    vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)
    stage_case_records(
        alice_case,
        findings=[make_draft_finding("F-alice-001", examiner="alice")],
    )
    assert vhir_env.approve_ids("F-alice-001", examiner="alice").returncode == 0

    bundle_path = vhir_env.root / "alice-handover.json"
    assert vhir_env.run_cli("export", "--file", str(bundle_path)).returncode == 0

    bob_case = peer_env.init_case("INC-2026-3009", examiner="bob")
    bob_fp = peer_env.enrol_examiner("bob", passphrase=PEER_PASSPHRASE)
    assert (
        peer_env.run_cli("merge", "--file", str(bundle_path), examiner="bob").returncode
        == 0
    )

    merged_findings = json.loads(
        (bob_case / "findings.json").read_text(encoding="utf-8")
    )
    assert merged_findings[0]["status"] == "DRAFT"
    merged_findings.append(make_draft_finding("F-bob-001", examiner="bob"))
    stage_case_records(bob_case, findings=merged_findings)

    app_bob = peer_env.approve_ids(
        "F-alice-001", "F-bob-001", examiner="bob", passphrase=PEER_PASSPHRASE
    )
    assert app_bob.returncode == 0, app_bob.combined
    head_bob = extract_expect_head(app_bob.combined)

    ver_bob = peer_env.run_cli(
        "review",
        "--verify",
        "--expect-key",
        f"bob={bob_fp}",
        "--expect-head",
        head_bob,
        examiner="bob",
    )
    assert ver_bob.returncode == 0, ver_bob.combined


def test_wf10_multi_examiner_shared_case_causal_prior_chains_and_attest_peer(
    vhir_env: VhirEnv,
) -> None:
    """`wf10`: `alice` approves `F-alice-001`; `bob` co-signs via `vhir attest-peer` and approves `F-bob-001`."""
    case_dir = vhir_env.init_case("INC-2026-3010", examiner="alice")
    vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)
    vhir_env.enrol_examiner("bob", passphrase=PEER_PASSPHRASE)

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding("F-alice-001", examiner="alice"),
            make_draft_finding("F-bob-001", examiner="bob"),
        ],
    )
    assert (
        vhir_env.approve_ids(
            "F-alice-001", examiner="alice", passphrase=DEFAULT_PASSPHRASE
        ).returncode
        == 0
    )

    att = vhir_env.run_pty(
        "attest-peer",
        "--item",
        "F-alice-001",
        "--reason",
        "Peer-reviewed raw EVTX and PCAP evidence",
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
    ver = vhir_env.run_cli("review", "--verify")
    assert ver.returncode == 0, ver.combined


def test_wf11_unsigned_save_on_failed_passphrase_recovered_by_approve_review(
    vhir_env: VhirEnv,
) -> None:
    """`wf11`: Exhausting passphrase attempts saves decision unsigned to `pending-reviews.json`, recoverable via `approve --review`."""
    case_dir = vhir_env.init_case("INC-2026-3011")
    vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])

    failed = vhir_env.run_pty(
        "approve",
        "F-alice-001",
        examiner="alice",
        steps=[
            ("Passphrase to sign", "wrong-attempt-alpha!\n"),
            ("Passphrase to sign", "wrong-attempt-beta!\n"),
            ("Passphrase to sign", "wrong-attempt-gamma!\n"),
        ],
    )
    assert failed.returncode == 1
    assert (case_dir / "pending-reviews.json").is_file()
    assert json.loads((case_dir / "findings.json").read_text())[0]["status"] == "DRAFT"

    # Simulate expiry of 15-minute lockout window
    lockout_file = vhir_env.home_dir / ".vhir" / ".password_lockout"
    if lockout_file.exists():
        lockout_file.unlink()

    recovered = vhir_env.run_pty(
        "approve",
        "--review",
        examiner="alice",
        steps=[("Passphrase to sign", DEFAULT_PASSPHRASE + "\n")],
    )
    assert recovered.returncode == 0, recovered.combined
    assert (
        json.loads((case_dir / "findings.json").read_text())[0]["status"] == "APPROVED"
    )
    assert vhir_env.run_cli("review", "--verify").returncode == 0


def test_wf12_schema3_legacy_pbkdf2_keyfile_signs_and_upgrades_to_schema4_on_reset(
    vhir_env: VhirEnv,
) -> None:
    """`wf12`: Legacy Schema-3 (`pbkdf2-sha256`) keyfile signs seamlessly and upgrades to Schema-4 (`argon2id`) on `--reset-password`."""
    case_dir = vhir_env.init_case("INC-2026-3012")
    s3_doc, s3_fp = make_schema3_pbkdf2_keyfile("alice", DEFAULT_PASSPHRASE)
    key_path = vhir_env.var_lib / "keys" / "alice.json"
    key_path.write_text(json.dumps(s3_doc), encoding="utf-8")
    key_path.chmod(0o600)

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding("F-alice-001"),
            make_draft_finding("F-alice-002"),
        ],
    )

    # Sign F-alice-001 directly using Schema-3 PBKDF2 keyfile
    app1 = vhir_env.approve_ids("F-alice-001", passphrase=DEFAULT_PASSPHRASE)
    assert app1.returncode == 0, app1.combined

    # Reset passphrase -> upgrades wrapper in-place from Schema-3 to Schema-4 keeping identical fingerprint
    reset = vhir_env.run_pty(
        "config",
        "--reset-password",
        examiner="alice",
        steps=[
            ("Current passphrase:", DEFAULT_PASSPHRASE + "\n"),
            ("New passphrase:", ALT_PASSPHRASE + "\n"),
            ("Confirm new passphrase:", ALT_PASSPHRASE + "\n"),
        ],
    )
    assert reset.returncode == 0, reset.combined

    upgraded_doc = json.loads(key_path.read_text(encoding="utf-8"))
    assert upgraded_doc["schema"] == 4
    assert upgraded_doc["kdf"]["alg"] == "argon2id"

    app2 = vhir_env.approve_ids("F-alice-002", passphrase=ALT_PASSPHRASE)
    assert app2.returncode == 0, app2.combined
    head_tok = extract_expect_head(app2.combined)

    ver = vhir_env.run_cli(
        "review",
        "--verify",
        "--expect-key",
        f"alice={s3_fp}",
        "--expect-head",
        head_tok,
    )
    assert ver.returncode == 0, ver.combined
