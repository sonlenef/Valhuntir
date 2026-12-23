"""Tier 4 (Scenario 05): Compromised Third-Party Backup & Hostile Filesystem Containment Forensics."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import stat

from tests_e2e.helpers import (
    DEFAULT_PASSPHRASE,
    VhirEnv,
    make_draft_finding,
    stage_case_records,
)


def test_scenario_05_compromised_backup_and_hostile_filesystem_containment(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
) -> None:
    """Blue-team defense against a poisoned backup archive, symlink/FIFO traps, $E[8]$ torsion forgery, and `0o444` overwrite."""
    # 1. Produce an authentic baseline backup on `vhir_env`
    case_dir = vhir_env.init_case("INC-2026-HOSTILE-05", name="Supply-Chain Audit")
    orig_fp = vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)

    ev = case_dir / "evidence" / "firmware.bin"
    ev.write_bytes(b"AUTHENTIC_FIRMWARE_IMAGE_V1" * 64)
    assert vhir_env.register_evidence(ev).returncode == 0
    stage_case_records(
        case_dir, findings=[make_draft_finding("F-alice-001", evidence_path=ev)]
    )
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    clean_bk_root = vhir_env.root / "clean_bk"
    clean_bk_root.mkdir()
    assert (
        vhir_env.run_cli("backup", str(clean_bk_root), "--include-evidence").returncode
        == 0
    )
    clean_bdir = next(p for p in clean_bk_root.iterdir() if p.is_dir())

    # 2. Attacker clones the backup and injects 3 distinct exploits:
    #    (a) Symlink targeting `peer_env`'s `0o600` secret file
    poison_symlink_bdir = vhir_env.root / "poison_symlink_bk"
    shutil.copytree(clean_bdir, poison_symlink_bdir)

    host_secret = peer_env.root / "examiner_ssh_key"
    secret_data = b"-----BEGIN OPENSSH PRIVATE KEY-----\nSUPER_SECRET\n"
    host_secret.write_bytes(secret_data)
    host_secret.chmod(0o600)

    sym_target = poison_symlink_bdir / "evidence" / "firmware.bin"
    sym_target.chmod(0o600)
    sym_target.unlink()
    sym_target.symlink_to(host_secret)

    # Attempt restore of symlink-poisoned archive -> rejected & target cleaned up!
    bad_target_1 = peer_env.cases_dir / "INC-2026-HOSTILE-05-sym"
    r_sym = peer_env.run_cli(
        "restore",
        str(poison_symlink_bdir),
        "--target",
        str(bad_target_1),
        "--skip-opensearch",
    )
    assert r_sym.returncode != 0
    assert not bad_target_1.exists()

    #    (b) Named pipe (FIFO) DoS inside backup archive -> rejected without hanging!
    poison_fifo_bdir = vhir_env.root / "poison_fifo_bk"
    shutil.copytree(clean_bdir, poison_fifo_bdir)
    fifo_target = poison_fifo_bdir / "evidence" / "firmware.bin"
    fifo_target.chmod(0o600)
    fifo_target.unlink()
    os.mkfifo(fifo_target)

    bad_target_2 = peer_env.cases_dir / "INC-2026-HOSTILE-05-fifo"
    r_fifo = peer_env.run_cli(
        "restore",
        str(poison_fifo_bdir),
        "--target",
        str(bad_target_2),
        "--skip-opensearch",
        timeout=8.0,
    )
    assert r_fifo.returncode != 0
    assert not bad_target_2.exists()

    #    (c) Curve25519 E[8] low-order torsion key + zero signature planted in backup's `ledger/` chain!
    poison_torsion_bdir = vhir_env.root / "poison_torsion_bk"
    shutil.copytree(clean_bdir, poison_torsion_bdir)
    chain_files = list((poison_torsion_bdir / "ledger").rglob("*.jsonl"))
    assert len(chain_files) >= 1
    for cf in chain_files:
        cf.chmod(0o600)
        obj = json.loads(cf.read_text(encoding="ascii").splitlines()[0])
        body = {k: v for k, v in obj.items() if k != "sig"}
        body["public_key"] = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        zero_sig = base64.b64encode(b"\x01" + b"\x00" * 63).decode("ascii")
        raw = (
            json.dumps(
                {**body, "sig": zero_sig},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            )
            + "\n"
        ).encode("ascii")
        cf.write_bytes(raw)
        # Update manifest hash for tampered chain so restore's file-hash check sees what happens at chain check!
        rel = cf.relative_to(poison_torsion_bdir).as_posix()
        mp = poison_torsion_bdir / "backup-manifest.json"
        mdoc = json.loads(mp.read_text(encoding="utf-8"))
        for fentry in mdoc.get("files", []):
            if isinstance(fentry, dict) and fentry.get("path") == rel:
                fentry["sha256"] = hashlib.sha256(raw).hexdigest()
                fentry["size"] = len(raw)
        mp.write_text(json.dumps(mdoc, indent=2), encoding="utf-8")

    bad_target_3 = peer_env.cases_dir / "INC-2026-HOSTILE-05-torsion"
    r_tor = peer_env.run_cli(
        "restore",
        str(poison_torsion_bdir),
        "--target",
        str(bad_target_3),
        "--skip-opensearch",
    )
    # Either `restorable_chain` rejects the torsion chain during `restore`, OR `review --verify` fails with exit 2!
    if r_tor.returncode == 0:
        v_tor = peer_env.run_cli(
            "review", "--verify", extra_env={"VHIR_CASE_DIR": str(bad_target_3)}
        )
        assert v_tor.returncode == 2

    # 3. Clean recovery from authentic `clean_bdir` & hostile workspace defense checks
    good_target = peer_env.cases_dir / "INC-2026-HOSTILE-05"
    assert (
        peer_env.run_cli(
            "restore",
            str(clean_bdir),
            "--target",
            str(good_target),
            "--skip-opensearch",
        ).returncode
        == 0
    )
    assert peer_env.run_cli("case", "activate", "INC-2026-HOSTILE-05").returncode == 0

    # Hostile symlink inside `evidence/` + `evidence lock` must NOT touch `host_secret` (`0o600`)
    (good_target / "evidence" / "trap.lnk").symlink_to(host_secret)
    assert peer_env.run_cli("evidence", "lock").returncode == 0
    assert stat.S_IMODE(host_secret.stat().st_mode) == 0o600

    # Hostile `report --save ../findings.json` must NOT overwrite `0o444` `findings.json`
    orig_findings_bytes = (good_target / "findings.json").read_bytes()
    assert (
        peer_env.run_cli(
            "report", "--status-brief", "--save", "../findings.json"
        ).returncode
        != 0
    )
    assert (good_target / "findings.json").read_bytes() == orig_findings_bytes

    # Anchor & confirm authentic restored case verifies `0`!
    ver_ok = peer_env.run_cli(
        "review", "--verify", "--full-hash", "--expect-key", f"alice={orig_fp}"
    )
    assert ver_ok.returncode == 0, ver_ok.combined
