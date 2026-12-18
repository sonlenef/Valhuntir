"""Tier 2 (F10): Backup & Restore Symlink Exfiltration (`SEC-02`), FIFO Hang & Failed-Restore Target Cleanup."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from tests_e2e.helpers import VhirEnv, make_draft_finding, stage_case_records


def _create_clean_backup(vhir_env: VhirEnv, case_id: str) -> Path:
    case_dir = vhir_env.init_case(case_id)
    vhir_env.enrol_examiner("alice")
    ev = case_dir / "evidence" / "note.txt"
    ev.write_text("clean-evidence-payload", encoding="utf-8")
    assert vhir_env.register_evidence(ev).returncode == 0
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    dest = vhir_env.root / f"bk_{case_id}"
    dest.mkdir()
    res = vhir_env.run_cli("backup", str(dest), "--include-evidence")
    assert res.returncode == 0, res.combined
    subdirs = [p for p in dest.iterdir() if p.is_dir()]
    assert len(subdirs) == 1
    return subdirs[0]


def test_restore_blocks_symlink_exfiltration_and_cleans_up_failed_target_dir(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
) -> None:
    """`M-HIGH-01` (`SEC-02`): Poisoned symlink in backup never leaks host secrets & failed `target_dir` is deleted."""
    bdir = _create_clean_backup(vhir_env, "INC-2026-21001")

    host_secret = peer_env.root / "host_0600_secret.json"
    secret_bytes = b'{"private_gateway_secret": "DO_NOT_EXFILTRATE"}'
    host_secret.write_bytes(secret_bytes)
    host_secret.chmod(0o600)

    # Replace `evidence/note.txt` inside the backup with a symlink to `host_secret`
    # AND update `backup-manifest.json` with `host_secret`'s SHA-256 to simulate a clever attacker!
    poisoned_file = bdir / "evidence" / "note.txt"
    poisoned_file.unlink()
    poisoned_file.symlink_to(host_secret)

    manifest_path = bdir / "backup-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    secret_sha = hashlib.sha256(secret_bytes).hexdigest()
    for entry in manifest.get("files", []):
        if isinstance(entry, dict) and entry.get("path") == "evidence/note.txt":
            entry["sha256"] = secret_sha
            entry["size"] = len(secret_bytes)
    if (
        isinstance(manifest.get("files"), dict)
        and "evidence/note.txt" in manifest["files"]
    ):
        val = manifest["files"]["evidence/note.txt"]
        if isinstance(val, dict):
            val["sha256"] = secret_sha
        else:
            manifest["files"]["evidence/note.txt"] = secret_sha
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    # `backup --verify` must reject symlink inside archive
    ver = peer_env.run_cli("backup", "--verify", str(bdir))
    assert ver.returncode != 0, ver.combined

    # `restore` must reject symlink, never write secret bytes, and remove `target_dir`!
    target_dir = peer_env.cases_dir / "INC-2026-21001-restored"
    rest = peer_env.run_cli(
        "restore",
        str(bdir),
        "--target",
        str(target_dir),
        "--skip-opensearch",
    )
    assert rest.returncode != 0, rest.combined
    assert not target_dir.exists(), (
        f"Failed/malicious restore left residue directory behind: {list(target_dir.rglob('*'))}"
    )


def test_restore_and_backup_verify_reject_fifo_inside_archive_without_hanging(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
) -> None:
    """`M-HIGH-01` & `REL-03`: Named pipe (FIFO) planted inside backup is rejected without blocking."""
    bdir = _create_clean_backup(vhir_env, "INC-2026-21002")
    poisoned = bdir / "evidence" / "note.txt"
    poisoned.unlink()
    os.mkfifo(poisoned)

    ver = peer_env.run_cli("backup", "--verify", str(bdir), timeout=8.0)
    assert ver.returncode != 0, ver.combined

    target_dir = peer_env.cases_dir / "INC-2026-21002-restored"
    rest = peer_env.run_cli(
        "restore",
        str(bdir),
        "--target",
        str(target_dir),
        "--skip-opensearch",
        timeout=8.0,
    )
    assert rest.returncode != 0, rest.combined
    assert not target_dir.exists()


def test_restore_blocks_path_traversal_entries_in_backup_manifest(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
) -> None:
    """Manifest entries containing `../../` path traversal are rejected and write nothing outside."""
    bdir = _create_clean_backup(vhir_env, "INC-2026-21003")
    escape_dest = peer_env.root / "escaped_from_backup.txt"

    manifest_path = bdir / "backup-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if isinstance(manifest.get("files"), list):
        manifest["files"].append(
            {"path": "../../escaped_from_backup.txt", "sha256": "0" * 64, "size": 5}
        )
    elif isinstance(manifest.get("files"), dict):
        manifest["files"]["../../escaped_from_backup.txt"] = "0" * 64
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    target_dir = peer_env.cases_dir / "INC-2026-21003-restored"
    rest = peer_env.run_cli(
        "restore",
        str(bdir),
        "--target",
        str(target_dir),
        "--skip-opensearch",
    )
    assert rest.returncode != 0, rest.combined
    assert not escape_dest.exists()


def test_backup_verify_detects_corrupted_file_bytes_in_archive(
    vhir_env: VhirEnv,
) -> None:
    """`vhir backup --verify` exits non-zero when an archived file's bytes are altered."""
    bdir = _create_clean_backup(vhir_env, "INC-2026-21004")
    ev_copy = bdir / "evidence" / "note.txt"
    ev_copy.chmod(0o600)
    ev_copy.write_text("CORRUPTED_BYTES_IN_ARCHIVE", encoding="utf-8")

    ver = vhir_env.run_cli("backup", "--verify", str(bdir))
    assert ver.returncode != 0, ver.combined


def test_restore_refuses_existing_target_directory_and_no_tty_without_target(
    vhir_env: VhirEnv,
) -> None:
    """`vhir restore` refuses overwriting existing directories and requires `--target` without TTY."""
    bdir = _create_clean_backup(vhir_env, "INC-2026-21005")
    existing = vhir_env.cases_dir / "INC-2026-21005"
    before_meta = (existing / "CASE.yaml").read_bytes()

    r_exists = vhir_env.run_cli(
        "restore", str(bdir), "--target", str(existing), "--skip-opensearch"
    )
    assert r_exists.returncode != 0
    assert (existing / "CASE.yaml").read_bytes() == before_meta

    r_no_target = vhir_env.run_cli("restore", str(bdir), "--skip-opensearch")
    assert r_no_target.returncode != 0


def test_backup_without_skip_unreadable_fails_on_fifo_and_cleans_incomplete_dir(
    vhir_env: VhirEnv,
) -> None:
    """`M-MED-27` (`REL-07`): Backup stopped by FIFO without `--skip-unreadable` leaves zero `.incomplete` dirs."""
    case_dir = vhir_env.init_case("INC-2026-21006")
    os.mkfifo(case_dir / "extractions" / "unexpected.fifo")

    dest = vhir_env.root / "clean_dest"
    dest.mkdir()
    res = vhir_env.run_cli("backup", str(dest), "--include-extractions", timeout=10.0)
    assert res.returncode != 0
    assert list(dest.iterdir()) == []
