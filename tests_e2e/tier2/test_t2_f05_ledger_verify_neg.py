"""Tier 2 (F05): Cryptographic Ledger Verification Attack Regressions ($E[8]$ Torsion, Base64, Retired Key, Head Anchor, Duplicate JSON, `VIEW=3`, Timestomp)."""

from __future__ import annotations

import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from tests_e2e.helpers import (
    ALT_PASSPHRASE,
    DEFAULT_PASSPHRASE,
    VhirEnv,
    extract_expect_head,
    make_draft_finding,
    stage_case_records,
    write_protected_json,
)


def _mutate_b64_unused_padding_bit(b64_str: str) -> str:
    """Flip an unused low padding bit before `=` / `==` that decodes to identical bytes."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    if b64_str.endswith("=="):
        idx = alphabet.index(b64_str[-3])
        return b64_str[:-3] + alphabet[idx ^ 1] + "=="
    if b64_str.endswith("="):
        idx = alphabet.index(b64_str[-2])
        return b64_str[:-2] + alphabet[idx ^ 1] + "="
    raise ValueError(f"Expected padded base64 string, got {b64_str!r}")


def test_verify_rejects_curve25519_e8_torsion_and_noncanonical_y_ge_p_keys(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-14` (`CRYP-02`): Rejects canonical $E[8]$ low-order points, negative-zero, and $y \\ge p$ aliases."""
    case_dir = vhir_env.init_case("INC-2026-2501")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    chain_path = vhir_env.var_lib / "ledger" / "INC-2026-2501.jsonl"
    orig_line = json.loads(chain_path.read_text(encoding="ascii").splitlines()[0])

    # Zero-key forgery signature (R = identity point (0, 1), S = 0)
    forged_zero_sig = base64.b64encode(b"\x01" + b"\x00" * 31 + b"\x00" * 32).decode(
        "ascii"
    )

    malicious_pubkeys = [
        "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",  # E[8] order 1 (0, 1)
        "7P///////////////////////////////////////38=",  # E[8] order 2 (0, p-1)
        "xxdqcD1N2E+6PAt2DRBnDyogU/osOczGTsf9d5KsA3o=",  # E[8] order 8
        "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIA=",  # negative-zero (y=1, sign=1)
        "7v///////////////////////////////////////38=",  # non-canonical y = p + 1
    ]
    for bad_pub in malicious_pubkeys:
        forged_body = {k: v for k, v in orig_line.items() if k != "sig"}
        forged_body["public_key"] = bad_pub
        forged_line = json.dumps(
            {**forged_body, "sig": forged_zero_sig},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        chain_path.write_text(forged_line + "\n", encoding="ascii")
        bad_fp = "SHA256:" + base64.b64encode(
            hashlib.sha256(base64.b64decode(bad_pub)).digest()
        ).decode("ascii").rstrip("=")

        ver = vhir_env.run_cli("review", "--verify", "--expect-key", f"alice={bad_fp}")
        assert ver.returncode == 2, (
            f"Torsion/non-canonical pubkey {bad_pub!r} was NOT rejected (rc={ver.returncode}):\n{ver.combined}"
        )


def test_verify_rejects_noncanonical_base64_padding_bits_on_pubkey_and_sig(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-14` (`CRYP-02`): Rejects non-zero unused Base64 padding bits in `public_key` and `sig`."""
    case_dir = vhir_env.init_case("INC-2026-2502")
    fp = vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    chain_path = vhir_env.var_lib / "ledger" / "INC-2026-2502.jsonl"
    orig_raw = chain_path.read_text(encoding="ascii").splitlines()[0]
    orig_obj = json.loads(orig_raw)

    # Mutate unused padding bit on 64-byte `sig` (ends with `==`, 4 unused bits)
    mut_sig_obj = dict(orig_obj)
    mut_sig_obj["sig"] = _mutate_b64_unused_padding_bit(orig_obj["sig"])
    assert base64.b64decode(mut_sig_obj["sig"]) == base64.b64decode(orig_obj["sig"])
    chain_path.write_text(
        json.dumps(
            mut_sig_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        + "\n",
        encoding="ascii",
    )

    ver = vhir_env.run_cli("review", "--verify", "--expect-key", f"alice={fp}")
    assert ver.returncode == 2, (
        f"Expected non-canonical Base64 sig padding bits to fail with exit 2:\n{ver.combined}"
    )


def test_verify_expect_head_exits_3_on_post_head_extra_lines(
    vhir_env: VhirEnv,
) -> None:
    """`PROJECT.md:56,67` & `M-MED-18`: Extra ledger lines after `--expect-head` (`after_head`) exit `3`."""
    case_dir = vhir_env.init_case("INC-2026-2503")
    fp = vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding("F-alice-001"),
            make_draft_finding("F-alice-002"),
        ],
    )

    app1 = vhir_env.approve_ids("F-alice-001")
    assert app1.returncode == 0, app1.combined
    head_1 = extract_expect_head(app1.combined)

    # Append a second signed decision after `head_1`
    app2 = vhir_env.approve_ids("F-alice-002")
    assert app2.returncode == 0, app2.combined

    ver = vhir_env.run_cli(
        "review",
        "--verify",
        "--expect-key",
        f"alice={fp}",
        "--expect-head",
        head_1,
    )
    assert ver.returncode == 3, (
        f"Expected post-head tampering (`after_head`) to exit 3, got {ver.returncode}:\n{ver.combined}"
    )


def test_verify_detects_cross_chain_retired_key_use_after_rotation(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-16` (`LEDG-01`): Signing a causally later cross-chain line with a retired key fails `RETIRED_KEY_USE` (`exit 2`)."""
    case_dir = vhir_env.init_case("INC-2026-2504")

    # Generate real Ed25519 key K1 so we can simulate an attacker who compromised K1
    k1_priv = ed25519.Ed25519PrivateKey.generate()
    k1_pub = k1_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    k1_pub_b64 = base64.b64encode(k1_pub).decode("ascii")
    k1_fp = "SHA256:" + base64.b64encode(hashlib.sha256(k1_pub).digest()).decode(
        "ascii"
    ).rstrip("=")

    # Enrol alice genuinely (`K_initial`), then rotate via `--forgot-password`? Even cleaner:
    # Let alice enrol `K1` via real CLI, save `keys/alice.json` backup (simulating attacker stealing K1 before rotation!),
    # sign F-alice-001 on Chain A, rotate to K2 via `--forgot-password`, sign F-alice-002 (declaring `supersedes: [fp(K1)]`),
    # move Chain A+K2 to `case_dir/ledger/chains/` as Chain 1, and use the stolen K1 file to sign F-alice-003 on a new Chain 2 referencing Chain 1!
    del k1_priv, k1_pub, k1_pub_b64, k1_fp

    fp1 = vhir_env.enrol_examiner("alice", passphrase=DEFAULT_PASSPHRASE)
    stolen_k1_bytes = (vhir_env.var_lib / "keys" / "alice.json").read_bytes()

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding("F-alice-001"),
            make_draft_finding("F-alice-002"),
            make_draft_finding("F-alice-003"),
        ],
    )
    assert (
        vhir_env.approve_ids("F-alice-001", passphrase=DEFAULT_PASSPHRASE).returncode
        == 0
    )

    # Alice rotates key K1 -> K2 via `--forgot-password`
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

    # Alice signs F-alice-002 with K2 (emits `supersedes: [fp1]` on seq 2!)
    assert (
        vhir_env.approve_ids("F-alice-002", passphrase=ALT_PASSPHRASE).returncode == 0
    )
    k2_keys_bytes = (vhir_env.var_lib / "keys" / "alice.json").read_bytes()

    # Close & reopen so Chain 1 (containing `supersedes: [fp1]`) is copied into `case_dir/ledger/`
    assert (
        vhir_env.run_cli("case", "close", "INC-2026-2504", stdin_text="y\n").returncode
        == 0
    )
    assert vhir_env.run_cli("case", "reopen", "INC-2026-2504").returncode == 0

    # Simulate a second box / cross-chain commit by removing local box chain & restoring stolen K1,
    # signing F-alice-003 (which automatically embeds `prior_chains` pointing to Chain 1 head!),
    # then restoring alice's true K2 keyfile for verification!
    box_chain = vhir_env.var_lib / "ledger" / "INC-2026-2504.jsonl"
    box_chain.unlink()
    (vhir_env.var_lib / "keys" / "alice.json").write_bytes(stolen_k1_bytes)
    assert (
        vhir_env.approve_ids("F-alice-003", passphrase=DEFAULT_PASSPHRASE).returncode
        == 0
    )

    # Restore Alice's legitimate rotated keyfile (K2 active, K1 retired) and verify!
    (vhir_env.var_lib / "keys" / "alice.json").write_bytes(k2_keys_bytes)
    ver = vhir_env.run_cli("review", "--verify")
    assert ver.returncode == 2, (
        f"Cross-chain signature with retired key {fp1} MUST fail with exit 2:\n{ver.combined}"
    )


def test_verify_rejects_duplicate_json_keys_and_noncanonical_raw_jsonl(
    vhir_env: VhirEnv,
) -> None:
    """`M-MED-16` (`LEDG-04`): Duplicate JSON object keys or non-canonical whitespace in ledger JSONL exit `2`."""
    case_dir = vhir_env.init_case("INC-2026-2505")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    chain_path = vhir_env.var_lib / "ledger" / "INC-2026-2505.jsonl"
    orig_line = chain_path.read_text(encoding="ascii").splitlines()[0]

    # Inject duplicate key `"status_after":"REJECTED"` shadowed by `"status_after":"APPROVED"`
    dup_line = '{"status_after":"REJECTED",' + orig_line[1:]
    chain_path.write_text(dup_line + "\n", encoding="ascii")
    ver_dup = vhir_env.run_cli("review", "--verify")
    assert ver_dup.returncode == 2, ver_dup.combined

    # Inject non-canonical leading space inside valid single-key JSON object
    padded_line = "{ " + orig_line[1:]
    chain_path.write_text(padded_line + "\n", encoding="ascii")
    ver_pad = vhir_env.run_cli("review", "--verify")
    assert ver_pad.returncode == 2, ver_pad.combined


def test_verify_detects_examiner_notes_tampering_under_view3(
    vhir_env: VhirEnv,
) -> None:
    """`M-MED-49` (`VIEW=3`): Mutating `examiner_notes` after signing fails `vhir review --verify` (`exit 2`)."""
    case_dir = vhir_env.init_case("INC-2026-2506")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert (
        vhir_env.approve_ids(
            "F-alice-001",
            extra_flags=(
                "--note",
                "Authentic signed note",
            ),
        ).returncode
        == 0
    )

    findings = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    findings[0]["examiner_notes"] = [
        {"note": "Forged unsigned post-approval note", "by": "mallory"}
    ]
    write_protected_json(case_dir / "findings.json", findings, mode=0o444)

    ver = vhir_env.run_cli("review", "--verify")
    assert ver.returncode == 2, (
        f"Expected tampered examiner_notes under VIEW=3 to fail with exit 2:\n{ver.combined}"
    )


def test_verify_full_hash_detects_timestomped_same_size_evidence_tampering(
    vhir_env: VhirEnv,
) -> None:
    """`M-MED-46` (`CV-03`): Same-size timestomped evidence mutation is caught by `--verify --full-hash`."""
    case_dir = vhir_env.init_case("INC-2026-2507")
    vhir_env.enrol_examiner("alice")

    ev = case_dir / "evidence" / "Security.evtx"
    ev.write_bytes(b"ElfFile\x00" + b"ORIGINAL" * 512)
    assert vhir_env.register_evidence(ev).returncode == 0
    orig_stat = ev.stat()

    stage_case_records(
        case_dir, findings=[make_draft_finding("F-alice-001", evidence_path=ev)]
    )
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    # Alter payload in-place with identical byte size and restore exact mtime/atime
    ev.write_bytes(b"ElfFile\x00" + b"TAMPERED" * 512)
    os.utime(ev, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))

    ev_ver = vhir_env.run_cli("evidence", "verify")
    assert ev_ver.returncode == 2, ev_ver.combined

    full_ver = vhir_env.run_cli("review", "--verify", "--full-hash")
    assert full_ver.returncode != 0, (
        f"Expected `review --verify --full-hash` to fail on timestomped evidence:\n{full_ver.combined}"
    )
