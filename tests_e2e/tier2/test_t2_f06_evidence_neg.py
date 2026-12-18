"""Tier 2 (F06): Evidence Symlink `0o444` Escape, FIFO DoS & Manifest Traversal Regressions."""

from __future__ import annotations

import json
import os
import stat

from tests_e2e.helpers import VhirEnv


def test_evidence_lock_does_not_chmod_external_secret_via_symlink(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-02` (`SEC-03`): `vhir evidence lock` never follows a symlink to `chmod 0o444` outside secrets."""
    case_dir = vhir_env.init_case("INC-2026-2601")
    external_secret = vhir_env.root / "outside_private_secret.key"
    external_secret.write_text("TOP_SECRET_PRIVATE_MATERIAL", encoding="utf-8")
    external_secret.chmod(0o600)

    legit_ev = case_dir / "evidence" / "legit.bin"
    legit_ev.write_bytes(b"legit-evidence")
    symlink_ev = case_dir / "evidence" / "escape_link.key"
    symlink_ev.symlink_to(external_secret)

    res = vhir_env.run_cli("evidence", "lock")
    assert res.returncode == 0, res.combined
    assert stat.S_IMODE(legit_ev.stat().st_mode) == 0o444
    assert stat.S_IMODE(external_secret.stat().st_mode) == 0o600, (
        "Vulnerability M-HIGH-02: `vhir evidence lock` followed symlink and altered external 0o600 secret!"
    )


def test_evidence_register_refuses_named_pipe_fifo_without_hanging(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-20` (`REL-03`): `vhir evidence register` over `/dev/tty` refuses a named pipe (FIFO) immediately without blocking."""
    case_dir = vhir_env.init_case("INC-2026-2602")
    fifo_path = case_dir / "evidence" / "blocking_pipe.fifo"
    os.mkfifo(fifo_path)

    res = vhir_env.register_evidence(fifo_path, timeout=8.0)
    assert res.returncode != 0, res.combined
    assert "Traceback" not in res.combined


def test_evidence_verify_detects_modified_exit_2_missing_exit_1_and_fifo_no_hang(
    vhir_env: VhirEnv,
) -> None:
    """`vhir evidence verify` exits `2` on modified bytes, `1` on missing, and never hangs on FIFO replacement."""
    case_dir = vhir_env.init_case("INC-2026-2603")
    ev = case_dir / "evidence" / "image.raw"
    ev.write_bytes(b"original-forensic-disk-sector")
    assert vhir_env.register_evidence(ev).returncode == 0

    # 1. Modified content -> exit 2
    ev.write_bytes(b"tampered-forensic-disk-sector")
    mod_res = vhir_env.run_cli("evidence", "verify")
    assert mod_res.returncode == 2, mod_res.combined

    # 2. Replaced with FIFO -> returns non-zero quickly without blocking
    ev.unlink()
    os.mkfifo(ev)
    fifo_res = vhir_env.run_cli("evidence", "verify", timeout=8.0)
    assert fifo_res.returncode != 0, fifo_res.combined

    # 3. Missing file -> exit 1
    ev.unlink()
    miss_res = vhir_env.run_cli("evidence", "verify")
    assert miss_res.returncode == 1, miss_res.combined


def test_evidence_verify_blocks_manifest_path_traversal_outside_case(
    vhir_env: VhirEnv,
) -> None:
    """`M-MED-08` (`SEC-11`): `evidence.json` folder entry with `../../` `manifest_path` is rejected."""
    case_dir = vhir_env.init_case("INC-2026-2604")
    outside_manifest = vhir_env.root / "outside_manifest.json"
    outside_target = vhir_env.root / "outside_secret.txt"
    outside_target.write_text("secret", encoding="utf-8")
    outside_manifest.write_text(
        json.dumps({"files": [{"path": "../outside_secret.txt", "sha256": "0" * 64}]}),
        encoding="utf-8",
    )

    folder_dir = case_dir / "evidence" / "mounted_folder"
    folder_dir.mkdir(parents=True)
    forged_registry = {
        "files": [
            {
                "kind": "folder",
                "path": str(folder_dir.resolve()),
                "manifest_path": "../../outside_manifest.json",
                "manifest_sha256": "a" * 64,
                "registered_by": "alice",
                "registered_via": "cli",
            }
        ]
    }
    (case_dir / "evidence.json").write_text(
        json.dumps(forged_registry), encoding="utf-8"
    )

    res = vhir_env.run_cli("evidence", "verify")
    assert res.returncode != 0, res.combined
    assert "Traceback" not in res.combined


def test_evidence_unlock_without_tty_or_declined_keeps_directory_0555(
    vhir_env: VhirEnv,
) -> None:
    """`vhir evidence unlock` without `/dev/tty` or when declined leaves `evidence/` locked (`0o555`)."""
    case_dir = vhir_env.init_case("INC-2026-2605")
    ev = case_dir / "evidence" / "artifact.bin"
    ev.write_bytes(b"locked-data")
    assert vhir_env.run_cli("evidence", "lock").returncode == 0

    no_tty = vhir_env.run_cli("evidence", "unlock", stdin_text="y\n")
    assert stat.S_IMODE((case_dir / "evidence").stat().st_mode) == 0o555
    assert no_tty.returncode != 0 or "Cancelled" in no_tty.combined

    declined = vhir_env.run_pty(
        "evidence",
        "unlock",
        steps=[("Unlock evidence directory? [y/N]:", "n\n")],
    )
    assert "Cancelled." in declined.combined
    assert stat.S_IMODE((case_dir / "evidence").stat().st_mode) == 0o555


def test_evidence_reregister_modified_file_refused_without_force_reregister(
    vhir_env: VhirEnv,
) -> None:
    """Re-registering an altered evidence file fails unless `--force-reregister` is explicit."""
    case_dir = vhir_env.init_case("INC-2026-2606")
    ev = case_dir / "evidence" / "pcap.bin"
    ev.write_bytes(b"pcap-v1")
    assert vhir_env.register_evidence(ev).returncode == 0

    ev.write_bytes(b"pcap-v2-modified")
    refused = vhir_env.register_evidence(ev)
    assert refused.returncode != 0

    forced = vhir_env.register_evidence(ev, force_reregister=True)
    assert forced.returncode == 0, forced.combined
