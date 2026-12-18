"""Tier 1 (F03): `vhir enrol` & `vhir config` Key Wrapping (Schema-4 Argon2id) & Redaction."""

from __future__ import annotations

import json
import stat

import yaml

from tests_e2e.helpers import (
    ALT_PASSPHRASE,
    DEFAULT_PASSPHRASE,
    PEER_PASSPHRASE,
    VhirEnv,
    extract_all_fingerprints,
    extract_fingerprint,
)


def test_config_set_examiner_and_show_displays_configured_identity(
    vhir_env: VhirEnv,
) -> None:
    """`vhir config --examiner` persists identity to `~/.vhir/config.yaml`."""
    res = vhir_env.run_cli("config", "--examiner", "alice", examiner=None)
    assert res.returncode == 0, res.combined
    assert "Examiner identity set to: alice" in res.stdout

    cfg_path = vhir_env.home_dir / ".vhir" / "config.yaml"
    assert cfg_path.is_file()
    doc = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    assert doc["examiner"] == "alice"

    shown = vhir_env.run_cli("config", "--show", examiner=None)
    assert shown.returncode == 0, shown.combined
    assert "examiner: alice" in shown.stdout


def test_config_setup_password_creates_schema4_argon2id_keyfile_0600(
    vhir_env: VhirEnv,
) -> None:
    """`vhir config --setup-password` wraps Ed25519 key under Schema-4 `argon2id` (`0o600`)."""
    fp = vhir_env.enrol_examiner("alice", via_config=True)
    assert fp.startswith("SHA256:")

    key_file = vhir_env.var_lib / "keys" / "alice.json"
    assert key_file.is_file()
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600

    key_doc = json.loads(key_file.read_text(encoding="utf-8"))
    assert key_doc["schema"] == 4
    assert key_doc["kdf"]["alg"] == "argon2id"
    active_keys = [k for k in key_doc["keys"] if k.get("status") == "active"]
    assert len(active_keys) == 1
    assert len(active_keys[0]["public_key"]) == 44
    assert isinstance(active_keys[0]["wrapped_private"], str)


def test_enrol_by_name_creates_peer_examiner_signing_credential(
    vhir_env: VhirEnv,
) -> None:
    """`vhir enrol --name bob` enrols a named peer examiner over `/dev/tty`."""
    fp = vhir_env.enrol_examiner("bob", passphrase=PEER_PASSPHRASE, via_config=False)
    assert fp.startswith("SHA256:")

    key_file = vhir_env.var_lib / "keys" / "bob.json"
    assert key_file.is_file()
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    doc = json.loads(key_file.read_text(encoding="utf-8"))
    assert doc["schema"] == 4
    assert any(k.get("status") == "active" for k in doc["keys"])


def test_config_reset_password_preserves_signing_key_fingerprint(
    vhir_env: VhirEnv,
) -> None:
    """`vhir config --reset-password` rewraps the same Ed25519 key under a new passphrase."""
    orig_fp = vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)

    reset_res = vhir_env.run_pty(
        "config",
        "--reset-password",
        examiner="alice",
        steps=[
            ("Current passphrase:", DEFAULT_PASSPHRASE + "\n"),
            ("New passphrase:", ALT_PASSPHRASE + "\n"),
            ("Confirm new passphrase:", ALT_PASSPHRASE + "\n"),
        ],
    )
    assert reset_res.returncode == 0, reset_res.combined
    assert "signing key is unchanged" in reset_res.combined
    assert extract_fingerprint(reset_res.combined) == orig_fp


def test_config_forgot_password_rotates_key_and_retires_prior_key(
    vhir_env: VhirEnv,
) -> None:
    """`vhir config --forgot-password` retires the old key and mints a new active key."""
    old_fp = vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)

    forgot_res = vhir_env.run_pty(
        "config",
        "--forgot-password",
        examiner="alice",
        steps=[
            ("Type NEW KEY to continue:", "NEW KEY\n"),
            ("New passphrase:", ALT_PASSPHRASE + "\n"),
            ("Confirm new passphrase:", ALT_PASSPHRASE + "\n"),
        ],
    )
    assert forgot_res.returncode == 0, forgot_res.combined
    fps = extract_all_fingerprints(forgot_res.combined)
    assert old_fp in fps
    assert len(fps) >= 2
    new_fp = fps[-1]
    assert new_fp != old_fp

    doc = json.loads((vhir_env.var_lib / "keys" / "alice.json").read_text())
    statuses = [k["status"] for k in doc["keys"]]
    assert statuses.count("active") == 1
    assert statuses.count("retired") == 1


def test_config_show_redacts_gateway_token_and_secret_fields(
    vhir_env: VhirEnv,
) -> None:
    """`vhir config --show` redacts `gateway_token` and any secret/token/api_key fields."""
    raw_token = "vhir_gw_998877665544332211secret"
    raw_api_key = "opencti_secret_key_abcdef123456"
    cfg_path = vhir_env.home_dir / ".vhir" / "config.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "examiner": "alice",
                "gateway_url": "https://10.0.0.5:4508",
                "gateway_token": raw_token,
                "opencti_api_key": raw_api_key,
            }
        ),
        encoding="utf-8",
    )

    shown = vhir_env.run_cli("config", "--show")
    assert shown.returncode == 0, shown.combined
    assert raw_token not in shown.combined
    assert raw_api_key not in shown.combined
    assert "REDACTED" in shown.stdout
    assert "https://10.0.0.5:4508" in shown.stdout
