"""Tier 2 (F03): Passphrase Policy, Corrupt Lockout Fail-Closed, Corrupt Config & Pre-Enrol Anchor Attacks."""

from __future__ import annotations

import base64
import hashlib
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from tests_e2e.helpers import (
    DEFAULT_PASSPHRASE,
    VhirEnv,
    make_draft_finding,
    stage_case_records,
)


def test_weak_common_and_repeated_passphrases_refused_during_enrol(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-07`: Weak/common/repeated passphrases (`passwordpassword`, `aaaaaaaa`) are hard-refused."""
    res = vhir_env.run_pty(
        "enrol",
        "--name",
        "alice",
        steps=[
            ("New passphrase:", "passwordpassword\n"),
            ("New passphrase:", "aaaaaaaaaaaaaaaa\n"),
            ("New passphrase:", "12345678\n"),
        ],
    )
    assert res.returncode != 0, res.combined
    assert not (vhir_env.var_lib / "keys" / "alice.json").exists()


def test_corrupt_password_lockout_file_fails_closed(vhir_env: VhirEnv) -> None:
    """`M-MED-03`: Corrupt `~/.vhir/.password_lockout` locks out (fails closed), never resets to `0`."""
    case_dir = vhir_env.init_case("INC-2026-2302")
    vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])

    lockout_file = vhir_env.home_dir / ".vhir" / ".password_lockout"
    lockout_file.write_text("{corrupt-json-attacker-truncation", encoding="utf-8")

    # Attempt to reset password or approve must fail closed without accepting passphrase
    res = vhir_env.run_cli("config", "--reset-password")
    assert res.returncode != 0, res.combined
    assert "Traceback" not in res.combined

    findings = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    assert findings[0]["status"] == "DRAFT"


def test_corrupt_config_yaml_not_wiped_by_config_examiner(vhir_env: VhirEnv) -> None:
    """`M-HIGH-09`: Malformed `~/.vhir/config.yaml` is NOT overwritten/wiped by `vhir config --examiner`."""
    cfg_path = vhir_env.home_dir / ".vhir" / "config.yaml"
    original_corrupt = (
        "gateway_token: vhir_gw_precious_token_do_not_lose\n"
        "broken_yaml: [unclosed_list\n"
    )
    cfg_path.write_text(original_corrupt, encoding="utf-8")

    res = vhir_env.run_cli("config", "--examiner", "bob")
    assert res.returncode != 0, res.combined
    assert cfg_path.read_text(encoding="utf-8") == original_corrupt


def test_pre_enrolment_unauthenticated_key_not_auto_confirmed(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-15` (`CRYP-03`): Pre-planted retired key before `enrol()` is NEVER trusted without `--confirm-key`."""
    case_dir = vhir_env.init_case("INC-2026-2304", examiner="carol")

    # Attacker plants a `public_only` keys/carol.json carrying forged `confirmed_by` /
    # `retired_reason: forgotten-passphrase reset` before Carol ever enrols on this box.
    rogue_priv = ed25519.Ed25519PrivateKey.generate()
    rogue_pub = rogue_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    rogue_pub_b64 = base64.b64encode(rogue_pub).decode("ascii")
    rogue_fp = "SHA256:" + base64.b64encode(hashlib.sha256(rogue_pub).digest()).decode(
        "ascii"
    ).rstrip("=")

    planted = {
        "schema": 3,
        "kdf": {"alg": "pbkdf2-sha256", "iterations": 600000},
        "salt_auth": "",
        "salt_ledger": "",
        "auth_hash": "",
        "keys": [
            {
                "public_key": rogue_pub_b64,
                "wrapped_private": None,
                "created_at": "2026-12-15T00:00:00+00:00",
                "status": "retired",
                "retired_at": "2026-12-15T01:00:00+00:00",
                "retired_reason": "restored from a backup",
                "confirmed_by": "carol",
                "confirmed_at": "2026-12-15T01:05:00+00:00",
            }
        ],
    }
    key_path = vhir_env.var_lib / "keys" / "carol.json"
    key_path.write_text(json.dumps(planted), encoding="utf-8")
    key_path.chmod(0o600)

    # Forge a signed finding by `rogue_priv` for `INC-2026-2304`
    finding = make_draft_finding("F-carol-001", examiner="carol")
    snap_dict = {
        k: v
        for k, v in finding.items()
        if k
        not in {
            "status",
            "approved_at",
            "approved_by",
            "rejected_at",
            "rejected_by",
            "rejection_reason",
            "examiner_notes",
            "content_hash",
            "verification",
            "modified_at",
            "reattested_at",
            "reattested_by",
        }
    }
    snap_text = json.dumps(snap_dict, sort_keys=True, default=str)
    prev = hashlib.sha256(b"vhir-ledger-genesis|INC-2026-2304").hexdigest()
    body = {
        "at": "2026-12-15T02:00:00+00:00",
        "case_id": "INC-2026-2304",
        "content_sha256": hashlib.sha256(snap_text.encode("utf-8")).hexdigest(),
        "content_snapshot": snap_text,
        "coupled_from": None,
        "decision": "approve",
        "examiner": "carol",
        "item_id": "F-carol-001",
        "legacy": {"length": 0, "sha256": hashlib.sha256(b"").hexdigest()},
        "mode": "cli",
        "prev": prev,
        "public_key": rogue_pub_b64,
        "seq": 1,
        "status_after": "APPROVED",
        "type": "finding",
        "v": 4,
        "view": 2,
    }
    canon_body = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    sig_b64 = base64.b64encode(rogue_priv.sign(canon_body)).decode("ascii")
    signed_line = json.dumps(
        {**body, "sig": sig_b64},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    (vhir_env.var_lib / "ledger" / "INC-2026-2304.jsonl").write_text(
        signed_line + "\n", encoding="ascii"
    )
    finding["status"] = "APPROVED"
    finding["approved_by"] = "carol"
    finding["approved_at"] = "2026-12-15T02:00:00+00:00"
    stage_case_records(case_dir, findings=[finding])

    # Now Carol genuinely enrols on this box for the first time
    carol_fp = vhir_env.enrol_examiner("carol")
    assert carol_fp != rogue_fp

    # Without `vhir config --confirm-key`, the pre-planted rogue key MUST remain UNANCHORED (exit 3)!
    ver = vhir_env.run_cli("review", "--verify", examiner="carol")
    assert ver.returncode == 3, (
        f"Expected rogue pre-enrolment key to remain UNANCHORED (exit 3), got {ver.returncode}:\n{ver.combined}"
    )
    assert "UNANCHORED" in ver.stdout


def test_invalid_examiner_slug_rejected_by_enrol_and_config(vhir_env: VhirEnv) -> None:
    """`vhir enrol` and `vhir config --examiner` reject uppercase, traversal, and overlong names."""
    for bad_name in ("../root", "AliceUpper", "bad space", "a" * 25, "-leading"):
        r1 = vhir_env.run_cli("enrol", "--name", bad_name)
        assert r1.returncode != 0
        r2 = vhir_env.run_cli("config", "--examiner", bad_name)
        assert r2.returncode != 0


def test_three_wrong_passphrases_trigger_lockout_on_fourth_attempt(
    vhir_env: VhirEnv,
) -> None:
    """Three failed passphrase checks trigger `.password_lockout`, blocking subsequent unlocks."""
    case_dir = vhir_env.init_case("INC-2026-2306")
    vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])

    exhaust = vhir_env.run_pty(
        "approve",
        "F-alice-001",
        examiner="alice",
        steps=[
            ("Passphrase to sign", "wrong-passphrase-one-1!\n"),
            ("Passphrase to sign", "wrong-passphrase-two-2!\n"),
            ("Passphrase to sign", "wrong-passphrase-three-3!\n"),
        ],
    )
    assert exhaust.returncode != 0

    # Fourth attempt immediately afterward must be refused by lockout even before signing
    fourth = vhir_env.run_cli("config", "--reset-password", examiner="alice")
    assert fourth.returncode != 0


def test_enrol_without_controlling_tty_refuses_cleanly(vhir_env: VhirEnv) -> None:
    """`vhir enrol --name dave` without `/dev/tty` exits `1` and writes no keyfile."""
    res = vhir_env.run_cli("enrol", "--name", "dave")
    assert res.returncode != 0
    assert "Traceback" not in res.combined
    assert not (vhir_env.var_lib / "keys" / "dave.json").exists()
