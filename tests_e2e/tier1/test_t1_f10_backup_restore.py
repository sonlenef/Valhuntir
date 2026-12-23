"""Tier 1 (F10): Case Archival & Recovery (`vhir backup` & `vhir restore`)."""

from __future__ import annotations

import json
import os
from pathlib import Path

from tests_e2e.helpers import (
    DEFAULT_PASSPHRASE,
    VhirEnv,
    make_draft_finding,
    stage_case_records,
)


def _find_created_backup_dir(dest: Path) -> Path:
    subdirs = [p for p in dest.iterdir() if p.is_dir()]
    assert len(subdirs) == 1, f"Expected 1 backup dir in {dest}, found {subdirs}"
    return subdirs[0]


def test_backup_creates_timestamped_archive_with_manifest_and_ledger_copies(
    vhir_env: VhirEnv,
) -> None:
    """`vhir backup --include-evidence --include-extractions` archives case & public ledger."""
    case_dir = vhir_env.init_case("INC-2026-1011")
    vhir_env.enrol_examiner("alice")
    ev = case_dir / "evidence" / "disk.raw"
    ev.write_bytes(b"evidence-bytes-" * 256)
    ext = case_dir / "extractions" / "carved.txt"
    ext.write_text("carved-artifact", encoding="utf-8")
    assert vhir_env.register_evidence(ev).returncode == 0

    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    dest = vhir_env.root / "backups"
    dest.mkdir()
    res = vhir_env.run_cli(
        "backup",
        str(dest),
        "--include-evidence",
        "--include-extractions",
    )
    assert res.returncode == 0, res.combined
    assert "Backup complete:" in res.stdout

    bdir = _find_created_backup_dir(dest)
    manifest = json.loads((bdir / "backup-manifest.json").read_text(encoding="utf-8"))
    assert manifest["case_id"] == "INC-2026-1011"
    assert (bdir / "ledger").is_dir()
    assert (bdir / "evidence" / "disk.raw").is_file()
    assert (bdir / "extractions" / "carved.txt").is_file()
    # Private key material is never copied into a backup
    assert not any(
        "wrapped_private" in p.read_text(errors="ignore") for p in bdir.rglob("*.json")
    )


def test_backup_verify_validates_intact_backup_archive(vhir_env: VhirEnv) -> None:
    """`vhir backup --verify <backup_dir>` re-hashes archived files and exits `0`."""
    case_dir = vhir_env.init_case("INC-2026-1012")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    dest = vhir_env.root / "backups"
    dest.mkdir()
    assert vhir_env.run_cli("backup", str(dest)).returncode == 0
    bdir = _find_created_backup_dir(dest)

    ver = vhir_env.run_cli("backup", "--verify", str(bdir))
    assert ver.returncode == 0, ver.combined


def test_restore_to_target_reconstructs_case_and_merges_retired_public_keys(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
) -> None:
    """`vhir restore --target` restores case onto another box with retired public keys."""
    case_dir = vhir_env.init_case("INC-2026-1013")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    dest = vhir_env.root / "backups"
    dest.mkdir()
    assert vhir_env.run_cli("backup", str(dest)).returncode == 0
    bdir = _find_created_backup_dir(dest)

    restored_target = peer_env.cases_dir / "INC-2026-1013"
    rest = peer_env.run_cli(
        "restore",
        str(bdir),
        "--target",
        str(restored_target),
        "--skip-opensearch",
    )
    assert rest.returncode == 0, rest.combined
    assert (restored_target / "CASE.yaml").is_file()
    assert (restored_target / "findings.json").is_file()

    # On the peer box, alice's public key is recorded as retired/unconfirmed -> exit 3 UNANCHORED
    ver = peer_env.run_cli(
        "review",
        "--verify",
        extra_env={"VHIR_CASE_DIR": str(restored_target)},
    )
    assert ver.returncode == 3, ver.combined
    assert "UNANCHORED" in ver.stdout


def test_backup_skip_unreadable_records_fifo_in_manifest_skipped(
    vhir_env: VhirEnv,
) -> None:
    """`vhir backup --skip-unreadable` skips named pipe FIFOs and lists them in manifest."""
    case_dir = vhir_env.init_case("INC-2026-1014")
    fifo_path = case_dir / "extractions" / "live_pipe.fifo"
    os.mkfifo(fifo_path)

    dest = vhir_env.root / "backups"
    dest.mkdir()
    res = vhir_env.run_cli(
        "backup",
        str(dest),
        "--include-extractions",
        "--skip-unreadable",
    )
    assert res.returncode == 0, res.combined

    bdir = _find_created_backup_dir(dest)
    manifest = json.loads((bdir / "backup-manifest.json").read_text(encoding="utf-8"))
    skipped_paths = [s["path"] for s in manifest.get("skipped", [])]
    assert any("live_pipe.fifo" in p for p in skipped_paths)


def test_confirm_key_over_pty_anchors_restored_public_key(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
) -> None:
    """`vhir config --confirm-key` confirms a restored signing key on a rebuilt workstation."""
    case_dir = vhir_env.init_case("INC-2026-1015")
    orig_fp = vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    dest = vhir_env.root / "backups"
    dest.mkdir()
    assert vhir_env.run_cli("backup", str(dest)).returncode == 0
    bdir = _find_created_backup_dir(dest)

    restored_target = peer_env.cases_dir / "INC-2026-1015"
    assert (
        peer_env.run_cli(
            "restore",
            str(bdir),
            "--target",
            str(restored_target),
            "--skip-opensearch",
        ).returncode
        == 0
    )

    # Enrol alice on rebuilt box (`peer_env`); restored key must STILL require `--confirm-key`
    peer_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)
    pre_ver = peer_env.run_cli(
        "review",
        "--verify",
        extra_env={"VHIR_CASE_DIR": str(restored_target)},
    )
    assert pre_ver.returncode == 3, pre_ver.combined

    conf = peer_env.run_pty(
        "config",
        "--confirm-key",
        examiner="alice",
        steps=[
            ("Fingerprint (SHA256:...):", orig_fp + "\n"),
            ("Your passphrase:", DEFAULT_PASSPHRASE + "\n"),
        ],
    )
    assert conf.returncode == 0, conf.combined

    post_ver = peer_env.run_cli(
        "review",
        "--verify",
        extra_env={"VHIR_CASE_DIR": str(restored_target)},
    )
    assert post_ver.returncode == 0, post_ver.combined
