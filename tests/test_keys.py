"""The schema-3 signing credential: what opens the key, and what can't.

The login verifier and the key-encryption key come from one passphrase with
different salts and prefixes, so the stored verifier can't stand in for the
key; the wrapped key is bound to its examiner and public key; a file weaker
than this release writes is refused; and a key is never dropped.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import stat

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vhir_cli import keys

PW = "four unrelated words here"


@pytest.fixture
def cred():
    return keys.new_credential("steve", PW)


def test_a_new_credential_opens_with_its_passphrase_only(cred):
    assert cred["schema"] == 4 and cred["kdf"] == {
        "alg": "argon2id",
        "memory_kib": 65536,
        "iterations": 3,
        "lanes": 4,
    }
    assert keys.check_password(cred, PW) and not keys.check_password(cred, PW + "x")
    private = keys.open_key(cred, "steve", PW)
    assert keys.b64(keys.public_raw(private)) == keys.active(cred)["public_key"]
    ok, unlocked = keys.unlock_active(cred, "steve", PW)
    assert ok and unlocked is not None
    assert keys.public_raw(unlocked) == keys.public_raw(private)
    assert keys.unlock_active(cred, "steve", PW + "x") == (False, None)
    with pytest.raises(keys.KeyUnwrapFailed):
        keys.open_key(cred, "steve", PW + "x")


def test_the_fingerprint_is_recomputed_from_the_key_bytes(cred):
    fp = keys.key_fingerprint(keys.active(cred))
    assert re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fp)
    raw = keys.unb64(keys.active(cred)["public_key"])
    assert fp == "SHA256:" + __import__("base64").b64encode(
        hashlib.sha256(raw).digest()
    ).decode().rstrip("=")
    assert "key_id" not in keys.active(cred)  # never stored


def test_the_stored_verifier_opens_nothing(cred):
    """The verifier used as the KEK, as an Ed25519 seed or as an HMAC key."""
    stored = bytes.fromhex(cred["auth_hash"])
    with pytest.raises(keys.KeyUnwrapFailed):
        keys.unwrap(keys.active(cred), stored, "steve")
    seed_key = Ed25519PrivateKey.from_private_bytes(stored)
    assert keys.b64(keys.public_raw(seed_key)) != keys.active(cred)["public_key"]
    _, v4_kek = keys.derive_v4_pair(PW, cred["salt_auth"], cred["salt_ledger"])
    assert hmac.new(stored, b"x", hashlib.sha256).digest() != v4_kek


def test_the_two_derivations_differ_even_with_equal_salts():
    salt = "ab" * 32
    assert keys.derive_auth(PW, salt) != keys.derive_kek(PW, salt).hex()
    auth_v4, kek_v4 = keys.derive_v4_pair(PW, salt, "cd" * 32)
    assert auth_v4 != kek_v4.hex()


def test_a_swapped_public_key_doesn_t_open(cred):
    other = keys.new_credential("steve", PW)
    keys.active(cred)["public_key"] = keys.active(other)["public_key"]
    with pytest.raises(keys.KeyUnwrapFailed, match="--forgot-password"):
        keys.open_key(cred, "steve", PW)


def test_a_wrapped_key_bound_to_another_examiner_doesn_t_open(cred):
    with pytest.raises(keys.KeyUnwrapFailed):
        keys.open_key(cred, "eve", PW)


def test_a_replaced_wrapped_key_doesn_t_open(cred):
    keys.active(cred)["wrapped_private"] = keys.active(
        keys.new_credential("steve", "x" * 20)
    )["wrapped_private"]
    assert keys.check_password(cred, PW)  # the passphrase is right; the key file isn't
    with pytest.raises(keys.KeyUnwrapFailed) as e:
        keys.open_key(cred, "steve", PW)
    assert "Your passphrase is correct, but your signing-key file doesn't open" in str(
        e.value
    )


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["kdf"].update(memory_kib=1024),
        lambda d: d["kdf"].update(iterations=1),
        lambda d: d["kdf"].update(lanes=0),
        lambda d: d["kdf"].update(alg="pbkdf2-sha256"),
        lambda d: d.update(schema=2),
        lambda d: d.update(salt_auth="zz"),
        lambda d: d.update(salt_auth="ab" * 8),  # < 16 bytes
        lambda d: d.update(salt_ledger=d["salt_auth"]),  # non-independent salts
        lambda d: d["keys"][0].update(public_key="AAAA"),
        lambda d: d["keys"][0].update(
            public_key="AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ),  # E[8] identity torsion point
        lambda d: d["keys"].append(dict(d["keys"][0])),  # two active keys
    ],
    ids=[
        "memory_kib",
        "iterations",
        "lanes",
        "alg",
        "schema",
        "salt_hex",
        "salt_short",
        "salt_equal",
        "public_key_len",
        "public_key_torsion",
        "two_active",
    ],
)
def test_a_weaker_or_malformed_file_is_refused(cred, change):
    change(cred)
    keys.KEYS_DIR.mkdir(parents=True, exist_ok=True)
    (keys.KEYS_DIR / "steve.json").write_text(json.dumps(cred))
    with pytest.raises(keys.KeysFileInvalid):
        keys.load("steve")


def test_anchor_a_saved_credential_loads_and_is_owner_only(cred):
    keys.save("steve", cred)
    path = keys.KEYS_DIR / "steve.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert keys.load("steve") == cred
    assert keys.load("eve") is None


def test_a_password_change_rewraps_the_same_key(cred):
    new = keys.rewrap(cred, "steve", PW, "a different long passphrase")
    assert keys.active(new)["public_key"] == keys.active(cred)["public_key"]
    for field in ("salt_auth", "salt_ledger", "auth_hash"):
        assert new[field] != cred[field]
    assert keys.active(new)["wrapped_private"] != keys.active(cred)["wrapped_private"]
    assert keys.check_password(new, "a different long passphrase")
    keys.open_key(new, "steve", "a different long passphrase")
    with pytest.raises(keys.KeyUnwrapFailed):
        keys.open_key(new, "steve", PW)


def test_schema3_credential_still_loads_and_upgrades_in_place_on_rewrap():
    v3 = keys.new_credential("steve", PW, schema=3)
    assert v3["schema"] == 3 and v3["kdf"]["alg"] == "pbkdf2-sha256"
    keys.save("steve", v3)
    loaded = keys.load("steve")
    assert loaded == v3
    assert keys.check_password(loaded, PW)
    orig_pub = keys.active(loaded)["public_key"]
    orig_fp = keys.key_fingerprint(keys.active(loaded))
    upgraded = keys.rewrap(loaded, "steve", PW, "upgraded to argon2id phrase")
    assert upgraded["schema"] == 4 and upgraded["kdf"]["alg"] == "argon2id"
    assert keys.active(upgraded)["public_key"] == orig_pub
    assert keys.key_fingerprint(keys.active(upgraded)) == orig_fp
    assert keys.check_password(upgraded, "upgraded to argon2id phrase")
    assert keys.public_raw(
        keys.open_key(upgraded, "steve", "upgraded to argon2id phrase")
    ) == keys.unb64(orig_pub)


def test_a_replaced_key_keeps_the_old_one_as_retired(cred):
    old_fp = keys.key_fingerprint(keys.active(cred))
    new = keys.replace_key(
        cred, "steve", "a new long passphrase here", "forgotten-password reset"
    )
    retired, current = new["keys"]
    assert keys.key_fingerprint(retired) == old_fp
    assert retired["status"] == "retired" and retired["wrapped_private"] is None
    assert retired["retired_reason"] == "forgotten-password reset"
    assert retired["superseded_by"] == keys.key_fingerprint(current) != old_fp
    assert current["status"] == "active"
    keys.open_key(new, "steve", "a new long passphrase here")


def test_a_write_never_drops_a_key(cred):
    keys.save(
        "steve", keys.replace_key(cred, "steve", "a new long passphrase", "reset")
    )
    fresh = keys.new_credential("steve", "yet another passphrase")
    with pytest.raises(ValueError, match="may not drop a key"):
        keys.save("steve", fresh)


def test_a_retired_record_is_added_once(cred):
    other = keys.active(keys.new_credential("steve", PW))["public_key"]
    assert keys.add_retired(cred, other, "found in ledger, not confirmed")
    assert not keys.add_retired(cred, other, "found in ledger, not confirmed")
    assert [k["status"] for k in cred["keys"]] == ["active", "retired"]


@pytest.mark.parametrize(
    ("reason", "waits"),
    [
        ("found in ledger, not confirmed", True),
        ("found in ledger, not confirmed; set aside: the keys file was invalid", True),
        ("restored from a backup", True),
        ("restored from a backup; set aside at upgrade", True),
        ("set aside: the keys file was invalid", True),
        ("set aside at upgrade", True),
        ("forgotten-passphrase reset", False),
        ("not found in ledger, not confirmed", False),
    ],
)
def test_a_key_only_found_restored_or_set_aside_is_held_once_confirmed(
    cred, reason, waits
):
    other = keys.active(keys.new_credential("steve", PW))["public_key"]
    keys.add_retired(cred, other, reason)
    entry = cred["keys"][-1]
    assert keys.held_once_confirmed(entry) is waits
    assert keys.held_here(entry) is not waits
    entry["confirmed_by"] = "steve"
    assert keys.held_here(entry)


def test_every_wrap_uses_a_fresh_nonce(cred):
    """AES-GCM under one key must never reuse a nonce: wrapping the same key
    under the same KEK twice gives two different nonces."""
    private = keys.open_key(cred, "steve", PW)
    _, kek = keys.derive_v4_pair(PW, cred["salt_auth"], cred["salt_ledger"])
    blobs = [keys.unb64(keys.wrap(private, kek, "steve")[1]) for _ in range(3)]
    assert len({b[:12] for b in blobs}) == 3


@pytest.mark.parametrize(
    "on_disk",
    [b'{"schema": 3, "kdf"', b"\xff\xfe not utf-8", b'{"schema": 3, "keys": ["x"]}'],
    ids=["truncated", "not utf-8", "keys not entries"],
)
def test_a_keys_file_that_doesn_t_load_is_never_overwritten(cred, on_disk):
    keys.KEYS_DIR.mkdir(parents=True, exist_ok=True)
    path = keys.KEYS_DIR / "steve.json"
    path.write_bytes(on_disk)
    with pytest.raises(keys.KeysFileInvalid):
        keys.load("steve")
    with pytest.raises(keys.KeysFileInvalid, match="isn't overwritten"):
        keys.save("steve", cred)
    assert path.read_bytes() == on_disk
