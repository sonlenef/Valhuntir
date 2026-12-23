"""Tier 1 (F06): Evidence Custody (`vhir evidence register/list/verify/log/lock/unlock`)."""

from __future__ import annotations

import hashlib
import json
import stat

from tests_e2e.helpers import VhirEnv


def test_evidence_register_computes_sha256_and_records_cli_provenance(
    vhir_env: VhirEnv,
) -> None:
    """`vhir evidence register` hashes regular file and records `registered_via: 'cli'`."""
    case_dir = vhir_env.init_case("INC-2026-0611")
    artifact = case_dir / "evidence" / "NTUSER.DAT"
    payload = b"regf" + b"\x11\x22\x33\x44" * 1024
    artifact.write_bytes(payload)
    expected_sha = hashlib.sha256(payload).hexdigest()

    res = vhir_env.register_evidence(
        artifact,
        description="Domain user registry hive",
    )
    assert res.returncode == 0, res.combined
    assert expected_sha in res.combined

    reg = json.loads((case_dir / "evidence.json").read_text(encoding="utf-8"))
    assert len(reg["files"]) == 1
    entry = reg["files"][0]
    assert entry["sha256"] == expected_sha
    assert entry["registered_via"] == "cli"
    assert entry["registered_by"] == "alice"
    assert entry["description"] == "Domain user registry hive"


def test_evidence_list_displays_hash_description_and_examiner(
    vhir_env: VhirEnv,
) -> None:
    """`vhir evidence list` prints registered evidence hash, path, and examiner."""
    case_dir = vhir_env.init_case("INC-2026-0612")
    artifact = case_dir / "evidence" / "Amcache.hve"
    artifact.write_bytes(b"amcache-binary-evidence-content")
    expected_sha = hashlib.sha256(artifact.read_bytes()).hexdigest()

    assert (
        vhir_env.register_evidence(artifact, description="Amcache hive").returncode == 0
    )

    listed = vhir_env.run_cli("evidence", "list")
    assert listed.returncode == 0, listed.combined
    assert "Amcache.hve" in listed.stdout
    assert expected_sha[:16] in listed.stdout
    assert "alice" in listed.stdout


def test_evidence_verify_exits_zero_when_registered_files_intact(
    vhir_env: VhirEnv,
) -> None:
    """`vhir evidence verify` re-hashes registered files and exits `0` when intact."""
    case_dir = vhir_env.init_case("INC-2026-0613")
    ev1 = case_dir / "evidence" / "System.evtx"
    ev2 = case_dir / "evidence" / "PowerShell.evtx"
    ev1.write_bytes(b"evtx-1-" * 500)
    ev2.write_bytes(b"evtx-2-" * 500)

    assert vhir_env.register_evidence(ev1).returncode == 0
    assert vhir_env.register_evidence(ev2).returncode == 0

    ver = vhir_env.run_cli("evidence", "verify")
    assert ver.returncode == 0, ver.combined


def test_evidence_lock_sets_files_0444_and_directories_0555(
    vhir_env: VhirEnv,
) -> None:
    """`vhir evidence lock` locks nested evidence files (`0o444`) and dirs (`0o555`)."""
    case_dir = vhir_env.init_case("INC-2026-0614")
    sub = case_dir / "evidence" / "DC01"
    sub.mkdir(parents=True)
    ev = sub / "Security.evtx"
    ev.write_bytes(b"ElfFile\x00locked")

    locked = vhir_env.run_cli("evidence", "lock")
    assert locked.returncode == 0, locked.combined
    assert stat.S_IMODE(ev.stat().st_mode) == 0o444
    assert stat.S_IMODE(sub.stat().st_mode) == 0o555
    assert stat.S_IMODE((case_dir / "evidence").stat().st_mode) == 0o555


def test_evidence_unlock_over_pty_restores_dirs_0755_keeping_files_0444(
    vhir_env: VhirEnv,
) -> None:
    """`vhir evidence unlock` over `/dev/tty` unlocks folders (`0o755`), keeping files `0o444`."""
    case_dir = vhir_env.init_case("INC-2026-0615")
    sub = case_dir / "evidence" / "WKSTN01"
    sub.mkdir(parents=True)
    ev = sub / "MFT.bin"
    ev.write_bytes(b"FILE0" * 128)

    assert vhir_env.run_cli("evidence", "lock").returncode == 0
    assert stat.S_IMODE(sub.stat().st_mode) == 0o555

    unlocked = vhir_env.run_pty(
        "evidence",
        "unlock",
        steps=[("Unlock evidence directory? [y/N]:", "y\n")],
    )
    assert unlocked.returncode == 0, unlocked.combined
    assert stat.S_IMODE((case_dir / "evidence").stat().st_mode) == 0o755
    assert stat.S_IMODE(sub.stat().st_mode) == 0o755
    assert stat.S_IMODE(ev.stat().st_mode) == 0o444


def test_evidence_log_records_register_lock_unlock_with_path_filter(
    vhir_env: VhirEnv,
) -> None:
    """`vhir evidence log` displays custody operations and supports `--path` filtering."""
    case_dir = vhir_env.init_case("INC-2026-0616")
    ev1 = case_dir / "evidence" / "diskA.raw"
    ev2 = case_dir / "evidence" / "memB.dmp"
    ev1.write_bytes(b"disk-a-data")
    ev2.write_bytes(b"mem-b-data")

    assert vhir_env.register_evidence(ev1).returncode == 0
    assert vhir_env.register_evidence(ev2).returncode == 0
    assert vhir_env.run_cli("evidence", "lock").returncode == 0

    full_log = vhir_env.run_cli("evidence", "log")
    assert full_log.returncode == 0, full_log.combined
    assert "register" in full_log.stdout
    assert "lock" in full_log.stdout
    assert "3 entries" in full_log.stdout

    filtered = vhir_env.run_cli("evidence", "log", "--path", "memB.dmp")
    assert filtered.returncode == 0, filtered.combined
    assert "1 entries" in filtered.stdout
    assert "lock" not in filtered.stdout
