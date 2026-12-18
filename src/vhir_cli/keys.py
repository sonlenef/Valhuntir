"""Signing keys: Schema-4 (Argon2id + HKDFExpand) and legacy Schema-3 (PBKDF2)
credentials in /var/lib/vhir/keys/{examiner}.json.

Each examiner has an Ed25519 key pair. The private key is stored only
AES-GCM-wrapped under a key-encryption key derived from the NFC-normalized
passphrase; the login verifier is domain-separated from the KEK so neither
value can stand in for the other. The public key is stored in the clear in
canonical Base64, validated against non-canonical field elements and all 8
Curve25519 low-order torsion points E[8], and its fingerprint is always
recomputed from its raw 32 bytes.

Schema 4 (default):
    master    = Argon2id(pw_nfc, salt_auth || salt_ledger, m=65536 KiB, t=3, p=4)
    auth_hash = HKDF-Expand-SHA256(master, "vhir-auth\\0v4", 32)
    KEK       = HKDF-Expand-SHA256(master, "vhir-kek\\0v4",  32)
    AAD       = "vhir-ledger-key|4|" + examiner + "|" + fingerprint(public_key)

Schema 3 (backward-compatible read/verify/sign; upgraded in-place on rewrap):
    auth_hash = PBKDF2-SHA256(pw_nfc, "vhir-auth\\0" + salt_auth,   iterations)
    KEK       = PBKDF2-SHA256(pw_nfc, "vhir-kek\\0"  + salt_ledger, iterations)
    AAD       = "vhir-ledger-key|3|" + examiner + "|" + fingerprint(public_key)

The key list is append-only: a write may add a key or retire one, and never
drops an entry.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import tempfile
import unicodedata
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeGuard

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from vhir_cli._platform import fchmod_safe, fsync_dir
from vhir_cli.identity import valid_name

KEYS_DIR = Path("/var/lib/vhir/keys")

SCHEMA_V3 = 3
SCHEMA_V4 = 4
SCHEMA = SCHEMA_V4
SUPPORTED_SCHEMAS = (SCHEMA_V3, SCHEMA_V4)

# Schema-3 PBKDF2 parameters and bounds
ITERATIONS = 600_000
MAX_PBKDF2_ITERATIONS = 10_000_000
KDF_ALG_V3 = "pbkdf2-sha256"
_AUTH_PREFIX = b"vhir-auth\x00"
_KEK_PREFIX = b"vhir-kek\x00"

# Schema-4 Argon2id + HKDFExpand parameters and bounds
KDF_ALG_V4 = "argon2id"
KDF_ALG = KDF_ALG_V4
ARGON2_MEMORY_KIB = 65_536  # 64 MiB
MIN_ARGON2_MEMORY_KIB = 19_456  # 19 MiB OWASP floor
MAX_ARGON2_MEMORY_KIB = 1_048_576  # 1 GiB DoS ceiling
ARGON2_ITERATIONS = 3
MIN_ARGON2_ITERATIONS = 2
MAX_ARGON2_ITERATIONS = 32
ARGON2_LANES = 4
MIN_ARGON2_LANES = 1
MAX_ARGON2_LANES = 16
_AUTH_INFO_V4 = b"vhir-auth\x00v4"
_KEK_INFO_V4 = b"vhir-kek\x00v4"

MIN_SALT_BYTES = 16
_MIN_WRAPPED_PRIVATE_BYTES = 12 + 32 + 16  # 12B GCM nonce + >=32B key DER + 16B tag

# Edwards25519 prime p = 2^255 - 19 and subgroup order L
_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493

# All 8 canonical 32-byte encodings of low-order torsion subgroup E[8] (y < p):
_ED25519_LOW_ORDER_E8 = frozenset(
    {
        bytes.fromhex(
            "0100000000000000000000000000000000000000000000000000000000000000"
        ),  # order 1: (0, 1)
        bytes.fromhex(
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        ),  # order 2: (0, p - 1)
        bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000000"
        ),  # order 4: (+sqrt(-1), 0)
        bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000080"
        ),  # order 4: (-sqrt(-1), 0)
        bytes.fromhex(
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
        ),  # order 8 (k=1)
        bytes.fromhex(
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"
        ),  # order 8 (k=3)
        bytes.fromhex(
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"
        ),  # order 8 (k=5)
        bytes.fromhex(
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"
        ),  # order 8 (k=7)
    }
)

# Negative-zero x encodings (x == 0 with sign bit x_0 == 1, RFC 8032 §5.1.3):
_ED25519_NEG_ZERO_X = frozenset(
    {
        bytes.fromhex(
            "0100000000000000000000000000000000000000000000000000000000000080"
        ),  # y = 1, sign = 1
        bytes.fromhex(
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        ),  # y = p - 1, sign = 1
    }
)


class KeysFileInvalid(ValueError):
    """The keys file doesn't parse, or its parameters are weaker than this
    release accepts (KEYS_FILE_INVALID)."""


class KeyUnwrapFailed(Exception):
    """The passphrase is accepted, but the signing key doesn't open with it
    (KEY_UNWRAP_FAILED)."""

    MESSAGE = (
        "Your passphrase is correct, but your signing-key file doesn't open with it; "
        "it may have been replaced. Run `vhir config --forgot-password`."
    )


def _is_int(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def strict_unb64(text: str, *, expected_len: int | None = None) -> bytes:
    """RFC 4648 §3.5 canonical Base64 decode: rejects non-ASCII, whitespace,
    non-zero padding bits, and unexpected decoded byte lengths."""
    if not isinstance(text, str):
        raise ValueError("base64 value must be a string")
    try:
        encoded = text.encode("ascii")
    except UnicodeEncodeError as e:
        raise ValueError("non-ASCII base64") from e
    raw = base64.b64decode(encoded, validate=True)
    if base64.b64encode(raw).decode("ascii") != text:
        raise ValueError("non-canonical base64 padding bits")
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"expected {expected_len} bytes, got {len(raw)}")
    return raw


def unb64(text: str) -> bytes:
    return strict_unb64(text)


def validate_ed25519_public_bytes(raw: bytes) -> Ed25519PublicKey:
    """Validate a 32-byte Ed25519 public key, rejecting all 38 non-canonical
    field encodings (y >= 2^255 - 19), negative-zero x encodings (0100..80,
    ecff..ff), all 8 low-order torsion points E[8], and off-curve points."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    raw_bytes = bytes(raw)
    y = int.from_bytes(raw_bytes, "little") & ((1 << 255) - 1)
    if y >= _ED25519_P:
        raise ValueError("non-canonical Ed25519 public key (y >= p)")
    if raw_bytes in _ED25519_NEG_ZERO_X or raw_bytes in _ED25519_LOW_ORDER_E8:
        raise ValueError("low-order or negative-zero Ed25519 public key")
    return Ed25519PublicKey.from_public_bytes(raw_bytes)


def validate_ed25519_signature_bytes(raw: bytes) -> bytes:
    """Validate canonical 64-byte Ed25519 signature (R canonical y < p and not
    negative-zero x; scalar S < L)."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 64:
        raise ValueError("Ed25519 signature must be 64 bytes")
    sig_bytes = bytes(raw)
    r_bytes, s_bytes = sig_bytes[:32], sig_bytes[32:]
    y_r = int.from_bytes(r_bytes, "little") & ((1 << 255) - 1)
    if y_r >= _ED25519_P or r_bytes in _ED25519_NEG_ZERO_X:
        raise ValueError("non-canonical Ed25519 signature R")
    if int.from_bytes(s_bytes, "little") >= _ED25519_L:
        raise ValueError("non-canonical Ed25519 signature S >= L")
    return sig_bytes


def fingerprint(public_raw_bytes: bytes) -> str:
    """`SHA256:` and the unpadded base64 of the SHA-256 of the raw public key."""
    digest = hashlib.sha256(public_raw_bytes).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def public_raw(key: Ed25519PrivateKey | Ed25519PublicKey) -> bytes:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def derive_auth(
    password: str,
    salt_auth: str,
    iterations: int = ITERATIONS,
    *,
    normalize_nfc: bool = True,
) -> str:
    """Schema-3 login verifier: hex PBKDF2-SHA256 over prefixed `salt_auth`."""
    pw = _nfc(password) if normalize_nfc else password
    salt = _AUTH_PREFIX + bytes.fromhex(salt_auth)
    return hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, iterations).hex()


def derive_kek(
    password: str,
    salt_ledger: str,
    iterations: int = ITERATIONS,
    *,
    normalize_nfc: bool = True,
) -> bytes:
    """Schema-3 key-encryption key: PBKDF2-SHA256 over prefixed `salt_ledger`."""
    pw = _nfc(password) if normalize_nfc else password
    salt = _KEK_PREFIX + bytes.fromhex(salt_ledger)
    return hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, iterations)


def derive_v4_pair(
    password: str,
    salt_auth: str,
    salt_ledger: str,
    *,
    memory_kib: int = ARGON2_MEMORY_KIB,
    iterations: int = ARGON2_ITERATIONS,
    lanes: int = ARGON2_LANES,
) -> tuple[str, bytes]:
    """Single-pass Schema-4 master derivation via Argon2id followed by one-way
    HKDF-Expand-SHA256 domain separation into `(auth_hash_hex, kek_bytes)`."""
    pw_bytes = _nfc(password).encode("utf-8")
    combined_salt = bytes.fromhex(salt_auth) + bytes.fromhex(salt_ledger)
    master = Argon2id(
        salt=combined_salt,
        length=32,
        iterations=iterations,
        lanes=lanes,
        memory_cost=memory_kib,
    ).derive(pw_bytes)
    auth_hash = (
        HKDFExpand(
            algorithm=hashes.SHA256(),
            length=32,
            info=_AUTH_INFO_V4,
        )
        .derive(master)
        .hex()
    )
    kek = HKDFExpand(
        algorithm=hashes.SHA256(),
        length=32,
        info=_KEK_INFO_V4,
    ).derive(master)
    return auth_hash, kek


def _aad(examiner: str, public_b64: str, schema: int = SCHEMA) -> bytes:
    fp = fingerprint(strict_unb64(public_b64, expected_len=32))
    return f"vhir-ledger-key|{schema}|{examiner}|{fp}".encode("ascii")


def wrap(
    private: Ed25519PrivateKey,
    kek: bytes,
    examiner: str,
    *,
    schema: int = SCHEMA,
) -> tuple[str, str]:
    """`(public_key, wrapped_private)`, both canonical base64: the PKCS#8
    private key under AES-256-GCM with a fresh nonce, bound to schema, examiner
    and public key fingerprint."""
    public_b64 = b64(public_raw(private))
    der = private.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    nonce = secrets.token_bytes(12)
    blob = nonce + AESGCM(kek).encrypt(
        nonce, der, _aad(examiner, public_b64, schema=schema)
    )
    return public_b64, b64(blob)


def unwrap(
    entry: dict[str, Any],
    kek: bytes,
    examiner: str,
    *,
    schema: int = SCHEMA,
) -> Ed25519PrivateKey:
    """Unwrap the private key of `entry`, verifying both AES-GCM AAD integrity
    and that the unwrapped Ed25519 private key's public key matches
    `entry["public_key"]`."""
    try:
        expected_pub = strict_unb64(entry["public_key"], expected_len=32)
        validate_ed25519_public_bytes(expected_pub)
        blob = strict_unb64(entry["wrapped_private"])
        if len(blob) < _MIN_WRAPPED_PRIVATE_BYTES:
            raise ValueError("wrapped key too short")
        der = AESGCM(kek).decrypt(
            blob[:12],
            blob[12:],
            _aad(examiner, entry["public_key"], schema=schema),
        )
    except (InvalidTag, KeyError, TypeError, ValueError) as e:
        raise KeyUnwrapFailed(KeyUnwrapFailed.MESSAGE) from e
    try:
        key = serialization.load_der_private_key(der, password=None)
    except ValueError as e:
        raise KeyUnwrapFailed(KeyUnwrapFailed.MESSAGE) from e
    if not isinstance(key, Ed25519PrivateKey):
        raise KeyUnwrapFailed(KeyUnwrapFailed.MESSAGE)
    if not secrets.compare_digest(public_raw(key), expected_pub):
        raise KeyUnwrapFailed(KeyUnwrapFailed.MESSAGE)
    return key


# --- The file -----------------------------------------------------------------


_TEXT = ("retired_reason", "confirmed_by", "confirmed_at")  # absent or non-empty


def keys_path(examiner: str, keys_dir: Path | None = None) -> Path:
    if not valid_name(examiner):
        raise ValueError(f"Invalid examiner name: {examiner!r}")
    return (keys_dir or KEYS_DIR) / f"{examiner}.json"


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _validate(data: object) -> dict[str, Any]:
    """Validate a parsed keys structure (Schema 3 or Schema 4), raising
    `KeysFileInvalid` on malformed fields, weak/excessive KDF parameters,
    short/duplicate salts, non-canonical Base64, or invalid/torsion public keys."""
    if not isinstance(data, dict):
        raise KeysFileInvalid("not a valid keys file")
    schema = data.get("schema")
    if not _is_int(schema) or schema not in SUPPORTED_SCHEMAS:
        raise KeysFileInvalid("unsupported keys file schema")
    kdf = data.get("kdf")
    if not isinstance(kdf, dict):
        raise KeysFileInvalid("unknown key derivation")
    if schema == SCHEMA_V3:
        if kdf.get("alg") != KDF_ALG_V3:
            raise KeysFileInvalid("unknown key derivation")
        iters = kdf.get("iterations")
        if not _is_int(iters) or iters < ITERATIONS:
            raise KeysFileInvalid(f"iterations below {ITERATIONS}")
        if iters > MAX_PBKDF2_ITERATIONS:
            raise KeysFileInvalid(f"iterations above {MAX_PBKDF2_ITERATIONS}")
    else:
        if kdf.get("alg") != KDF_ALG_V4:
            raise KeysFileInvalid("unknown key derivation")
        mem = kdf.get("memory_kib")
        iters = kdf.get("iterations")
        lanes = kdf.get("lanes")
        if (
            not _is_int(mem)
            or not (MIN_ARGON2_MEMORY_KIB <= mem <= MAX_ARGON2_MEMORY_KIB)
            or not _is_int(iters)
            or not (MIN_ARGON2_ITERATIONS <= iters <= MAX_ARGON2_ITERATIONS)
            or not _is_int(lanes)
            or not (MIN_ARGON2_LANES <= lanes <= MAX_ARGON2_LANES)
            or mem < 8 * lanes
        ):
            raise KeysFileInvalid("invalid argon2id parameters")

    try:
        sa_raw = data["salt_auth"]
        sl_raw = data["salt_ledger"]
        ah_raw = data["auth_hash"]
        if (
            not isinstance(sa_raw, str)
            or not isinstance(sl_raw, str)
            or not isinstance(ah_raw, str)
        ):
            raise TypeError("salts and verifier must be hex strings")
        sa_bytes = bytes.fromhex(sa_raw)
        sl_bytes = bytes.fromhex(sl_raw)
        ah_bytes = bytes.fromhex(ah_raw)

        key_entries = data["keys"]
        if not isinstance(key_entries, list):
            raise TypeError("keys must be a list")
        for k in key_entries:
            if not isinstance(k, dict):
                raise TypeError("key entry must be an object")
            pub_bytes = strict_unb64(k["public_key"], expected_len=32)
            validate_ed25519_public_bytes(pub_bytes)
            status = k.get("status")
            if status not in ("active", "retired"):
                raise ValueError("invalid key status")
            if any(not (isinstance(k[f], str) and k[f]) for f in _TEXT if f in k):
                raise ValueError("invalid text metadata on key entry")
            sup = k.get("superseded_by")
            if sup is not None and (not isinstance(sup, str) or not sup):
                raise ValueError("invalid superseded_by")
    except (AttributeError, KeyError, TypeError, ValueError) as e:
        raise KeysFileInvalid("malformed keys file") from e

    active_keys = [k for k in key_entries if k["status"] == "active"]
    if len(active_keys) > 1:
        raise KeysFileInvalid("more than one active key")

    if not active_keys and sa_raw == "" and sl_raw == "" and ah_raw == "":
        # public_only() retired-key container on an unenrolled machine
        if any(k.get("wrapped_private") is not None for k in key_entries):
            raise KeysFileInvalid("retired-only keys file carries wrapped private key")
        return data

    if (
        len(sa_bytes) < MIN_SALT_BYTES
        or len(sl_bytes) < MIN_SALT_BYTES
        or len(ah_bytes) != 32
    ):
        raise KeysFileInvalid("salts or verifier shorter than minimum length")
    if secrets.compare_digest(sa_bytes, sl_bytes):
        raise KeysFileInvalid("salt_auth and salt_ledger must be independent")

    for k in key_entries:
        if k["status"] == "active":
            wp = k.get("wrapped_private")
            if not isinstance(wp, str):
                raise KeysFileInvalid("active key missing wrapped_private")
            try:
                wp_bytes = strict_unb64(wp)
            except ValueError as e:
                raise KeysFileInvalid("malformed wrapped_private") from e
            if len(wp_bytes) < _MIN_WRAPPED_PRIVATE_BYTES:
                raise KeysFileInvalid("wrapped_private shorter than minimum length")
        elif k.get("wrapped_private") is not None:
            raise KeysFileInvalid("retired key must not carry wrapped_private")

    return data


def parse(raw: bytes) -> dict[str, Any]:
    """A keys file's bytes as its data (UTF-8, no byte-order mark, no duplicate
    keys), or KeysFileInvalid: the one parser of a keys file."""
    if raw.startswith(b"\xef\xbb\xbf"):
        raise KeysFileInvalid("malformed keys file")
    try:
        parsed = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicate_pairs,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as e:
        raise KeysFileInvalid("malformed keys file") from e
    return _validate(parsed)


def load(examiner: str, keys_dir: Path | None = None) -> dict[str, Any] | None:
    """The examiner's keys file, None when there is none, or KeysFileInvalid."""
    try:
        return parse(keys_path(examiner, keys_dir).read_bytes())
    except FileNotFoundError:
        return None


def save(
    examiner: str,
    data: dict[str, Any],
    keys_dir: Path | None = None,
    set_aside: Path | None = None,
) -> None:
    """Write atomically (0600 in a 0700 folder). Append-only: every key the
    file on disk holds must still be in `data`, by fingerprint. A file on
    disk that doesn't load is never overwritten, unless `set_aside` is a
    byte-identical copy of it just made (its keys are then recorded by the
    caller as retired)."""
    _validate(data)
    path = keys_path(examiner, keys_dir)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        on_disk = load(examiner, keys_dir)
    except KeysFileInvalid as e:
        if not (set_aside is not None and _same_bytes(set_aside, path)):
            raise KeysFileInvalid(
                f"{path} doesn't load ({e}); it isn't overwritten (set it aside first)"
            ) from e
        on_disk = None
    kept = {key_fingerprint(k) for k in data["keys"]}
    dropped = [
        k for k in (on_disk or {}).get("keys", []) if key_fingerprint(k) not in kept
    ]
    if dropped:
        raise ValueError("a keys file write may not drop a key")
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        fchmod_safe(fd, 0o600, Path(tmp))
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, str(path))
        fsync_dir(path.parent)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _same_bytes(a: Path, b: Path) -> bool:
    try:
        return Path(a).read_bytes() == Path(b).read_bytes()
    except OSError:
        return False


def active(data: dict[str, Any]) -> dict[str, Any] | None:
    return next((k for k in data["keys"] if k["status"] == "active"), None)


def key_fingerprint(entry: dict[str, Any]) -> str:
    """An entry's fingerprint, recomputed from its canonical public key bytes."""
    return fingerprint(strict_unb64(entry["public_key"], expected_len=32))


# --- Lifecycle ----------------------------------------------------------------


def _fresh_salts() -> tuple[str, str]:
    salt_auth = secrets.token_hex(32)
    salt_ledger = secrets.token_hex(32)
    while salt_auth == salt_ledger:
        salt_ledger = secrets.token_hex(32)
    return salt_auth, salt_ledger


def _kdf_spec(schema: int) -> dict[str, Any]:
    if schema == SCHEMA_V4:
        return {
            "alg": KDF_ALG_V4,
            "memory_kib": ARGON2_MEMORY_KIB,
            "iterations": ARGON2_ITERATIONS,
            "lanes": ARGON2_LANES,
        }
    if schema == SCHEMA_V3:
        return {"alg": KDF_ALG_V3, "iterations": ITERATIONS}
    raise ValueError(f"Unsupported credential schema: {schema!r}")


def _fresh(
    examiner: str,
    password: str,
    private: Ed25519PrivateKey,
    *,
    schema: int = SCHEMA,
) -> dict[str, Any]:
    """The salts, verifier, KDF metadata, and wrapped key for `password`."""
    kdf = _kdf_spec(schema)
    salt_auth, salt_ledger = _fresh_salts()
    if schema == SCHEMA_V4:
        auth_hash, kek = derive_v4_pair(
            password,
            salt_auth,
            salt_ledger,
            memory_kib=kdf["memory_kib"],
            iterations=kdf["iterations"],
            lanes=kdf["lanes"],
        )
    else:
        iters = kdf["iterations"]
        auth_hash = derive_auth(password, salt_auth, iterations=iters)
        kek = derive_kek(password, salt_ledger, iterations=iters)
    public_b64, wrapped = wrap(private, kek, examiner, schema=schema)
    return {
        "schema": schema,
        "kdf": kdf,
        "salt_auth": salt_auth,
        "salt_ledger": salt_ledger,
        "auth_hash": auth_hash,
        "public_key": public_b64,
        "wrapped_private": wrapped,
    }


def new_credential(
    examiner: str,
    password: str,
    *,
    schema: int = SCHEMA,
) -> dict[str, Any]:
    """Create a new credential with a fresh Ed25519 key pair (Schema 4 Argon2id
    by default, or Schema 3 PBKDF2 when `schema=3` is explicitly requested)."""
    fresh = _fresh(
        examiner,
        password,
        Ed25519PrivateKey.generate(),
        schema=schema,
    )
    return {
        "schema": fresh["schema"],
        "kdf": fresh["kdf"],
        "auth_hash": fresh["auth_hash"],
        "salt_auth": fresh["salt_auth"],
        "salt_ledger": fresh["salt_ledger"],
        "keys": [
            {
                "public_key": fresh["public_key"],
                "wrapped_private": fresh["wrapped_private"],
                "created_at": _now(),
                "status": "active",
            }
        ],
    }


def unlock_active(
    data: dict[str, Any],
    examiner: str,
    password: str,
) -> tuple[bool, Ed25519PrivateKey | None]:
    """Verify `password` and unwrap the active signing key in a single KDF pass
    for Schema 4 (or iteration-aware PBKDF2 with legacy NFD fallback for Schema 3).

    Returns `(False, None)` when `password` does not match `auth_hash` (caller
    records a failed attempt). Raises `KeyUnwrapFailed` if `auth_hash` matched
    but AES-GCM unwrap or public-key verification failed (not counted toward
    passphrase lockout).
    """
    _validate(data)
    entry = active(data)
    if entry is None or not data.get("auth_hash"):
        return False, None
    schema = data["schema"]
    kdf = data["kdf"]
    if schema == SCHEMA_V4:
        derived_auth, derived_kek = derive_v4_pair(
            password,
            data["salt_auth"],
            data["salt_ledger"],
            memory_kib=kdf["memory_kib"],
            iterations=kdf["iterations"],
            lanes=kdf["lanes"],
        )
        if not secrets.compare_digest(derived_auth, data["auth_hash"]):
            return False, None
        return True, unwrap(entry, derived_kek, examiner, schema=SCHEMA_V4)

    iters = kdf["iterations"]
    if secrets.compare_digest(
        derive_auth(password, data["salt_auth"], iterations=iters, normalize_nfc=True),
        data["auth_hash"],
    ):
        kek = derive_kek(
            password, data["salt_ledger"], iterations=iters, normalize_nfc=True
        )
        return True, unwrap(entry, kek, examiner, schema=SCHEMA_V3)

    if _nfc(password) != password and secrets.compare_digest(
        derive_auth(password, data["salt_auth"], iterations=iters, normalize_nfc=False),
        data["auth_hash"],
    ):
        kek = derive_kek(
            password, data["salt_ledger"], iterations=iters, normalize_nfc=False
        )
        return True, unwrap(entry, kek, examiner, schema=SCHEMA_V3)

    return False, None


def check_password(data: dict[str, Any], password: str) -> bool:
    """Return True if `password` matches `data["auth_hash"]` (Schema 3 or 4)."""
    _validate(data)
    if active(data) is None or not data.get("auth_hash"):
        return False
    schema = data["schema"]
    kdf = data["kdf"]
    if schema == SCHEMA_V4:
        derived_auth, _ = derive_v4_pair(
            password,
            data["salt_auth"],
            data["salt_ledger"],
            memory_kib=kdf["memory_kib"],
            iterations=kdf["iterations"],
            lanes=kdf["lanes"],
        )
        return secrets.compare_digest(derived_auth, data["auth_hash"])

    iters = kdf["iterations"]
    if secrets.compare_digest(
        derive_auth(password, data["salt_auth"], iterations=iters, normalize_nfc=True),
        data["auth_hash"],
    ):
        return True
    if _nfc(password) != password:
        return secrets.compare_digest(
            derive_auth(
                password, data["salt_auth"], iterations=iters, normalize_nfc=False
            ),
            data["auth_hash"],
        )
    return False


def open_key(data: dict[str, Any], examiner: str, password: str) -> Ed25519PrivateKey:
    """The active private key, unwrapped with a KEK derived from `password`.
    The verifier isn't consulted: a wrong passphrase, or a replaced or swapped
    key, raises KeyUnwrapFailed."""
    _validate(data)
    entry = active(data)
    if entry is None or not entry.get("wrapped_private"):
        raise KeyUnwrapFailed(KeyUnwrapFailed.MESSAGE)
    schema = data["schema"]
    kdf = data["kdf"]
    if schema == SCHEMA_V4:
        _, kek = derive_v4_pair(
            password,
            data["salt_auth"],
            data["salt_ledger"],
            memory_kib=kdf["memory_kib"],
            iterations=kdf["iterations"],
            lanes=kdf["lanes"],
        )
        return unwrap(entry, kek, examiner, schema=SCHEMA_V4)

    iters = kdf["iterations"]
    try:
        kek = derive_kek(
            password, data["salt_ledger"], iterations=iters, normalize_nfc=True
        )
        return unwrap(entry, kek, examiner, schema=SCHEMA_V3)
    except KeyUnwrapFailed:
        if _nfc(password) != password:
            kek_raw = derive_kek(
                password, data["salt_ledger"], iterations=iters, normalize_nfc=False
            )
            return unwrap(entry, kek_raw, examiner, schema=SCHEMA_V3)
        raise


def rewrap(
    data: dict[str, Any],
    examiner: str,
    old_password: str,
    new_password: str,
    *,
    schema: int = SCHEMA,
) -> dict[str, Any]:
    """Re-wrap the existing active Ed25519 key under `new_password` (upgrading
    Schema-3 credentials in-place to Schema-4 Argon2id by default) while
    preserving the exact public key, fingerprint, and retired key history."""
    private = open_key(data, examiner, old_password)
    fresh = _fresh(examiner, new_password, private, schema=schema)
    out: dict[str, Any] = json.loads(json.dumps(data))
    out["schema"] = fresh["schema"]
    out["kdf"] = fresh["kdf"]
    for field in ("salt_auth", "salt_ledger", "auth_hash"):
        out[field] = fresh[field]
    entry = active(out)
    assert entry is not None
    entry["wrapped_private"] = fresh["wrapped_private"]
    return out


def retired_entry(
    public_b64: str, reason: str, superseded_by: str | None = None
) -> dict[str, Any]:
    raw = strict_unb64(public_b64, expected_len=32)
    validate_ed25519_public_bytes(raw)
    entry: dict[str, Any] = {
        "public_key": b64(raw),
        "wrapped_private": None,
        "status": "retired",
        "retired_at": _now(),
        "retired_reason": reason,
    }
    if superseded_by:
        entry["superseded_by"] = superseded_by
    return entry


def replace_key(
    data: dict[str, Any] | None,
    examiner: str,
    new_password: str,
    reason: str,
    *,
    schema: int = SCHEMA,
) -> dict[str, Any]:
    """A new active key under `new_password`. The previous active key, if any,
    is kept as retired (public key only) with `superseded_by` naming the new
    one. Every earlier entry is kept."""
    fresh = new_credential(examiner, new_password, schema=schema)
    if data is None:
        return fresh
    act = active(fresh)
    assert act is not None
    new_fp = key_fingerprint(act)
    kept = []
    for k in data["keys"]:
        if k["status"] == "active":
            k = retired_entry(k["public_key"], reason, superseded_by=new_fp)
        kept.append(k)
    fresh["keys"] = kept + fresh["keys"]
    return fresh


def public_only(*, schema: int = SCHEMA) -> dict[str, Any]:
    """A keys file with no credential: only retired public keys (a restore
    onto a box where the examiner hasn't enrolled). Enrolment treats it as
    no credential and keeps its records."""
    return {
        "schema": schema,
        "kdf": _kdf_spec(schema),
        "auth_hash": "",
        "salt_auth": "",
        "salt_ledger": "",
        "keys": [],
    }


def is_restored(entry: dict[str, Any]) -> bool:
    """A key a restore recorded ("restored", "restored from a backup"); a
    set-aside keeps that reason first."""
    reason = entry.get("retired_reason")
    return (
        entry.get("status") == "retired"
        and isinstance(reason, str)
        and reason.startswith("restored")
    )


FOUND_IN_LEDGER = "found in ledger, not confirmed"
"""The reason enrol and forgot record for a key known only from this box's
ledger; `found_in_ledger` reads it back."""


def found_in_ledger(entry: dict[str, Any]) -> bool:
    """A key recorded as known only from this box's ledger (FOUND_IN_LEDGER);
    a set-aside keeps that reason first ("<reason>; <why set aside>")."""
    reason = entry.get("retired_reason")
    return (
        entry.get("status") == "retired"
        and isinstance(reason, str)
        and reason.split("; ", 1)[0] == FOUND_IN_LEDGER
    )


def held_once_confirmed(entry: dict[str, Any]) -> bool:
    """A retired key held here only once its examiner confirms it on a
    terminal: one a restore recorded, one known only from this box's ledger,
    or one from a keys file set aside (never adopted: "set aside ..."). Its
    own record can't tell the examiner's key from another's."""
    reason = entry.get("retired_reason")
    from_set_aside = isinstance(reason, str) and reason.startswith("set aside")
    return (
        is_restored(entry)
        or found_in_ledger(entry)
        or (entry.get("status") == "retired" and from_set_aside)
    )


def held_here(entry: dict[str, Any]) -> bool:
    """Held here: active, retired for any other reason than a restore, a
    find in this box's ledger or a keys file set aside, or such a key its
    examiner confirmed on a terminal (`vhir config --confirm-key`)."""
    if entry.get("status") == "active":
        return True
    if entry.get("status") != "retired":
        return False
    return not held_once_confirmed(entry) or bool(entry.get("confirmed_by"))


def add_retired(
    data: dict[str, Any],
    public_b64: str,
    reason: str,
    superseded_by: str | None = None,
) -> bool:
    """Record a validated public key as retired unless the file already holds
    its fingerprint."""
    raw = strict_unb64(public_b64, expected_len=32)
    validate_ed25519_public_bytes(raw)
    fp = fingerprint(raw)
    if any(key_fingerprint(k) == fp for k in data["keys"]):
        return False
    data["keys"].append(retired_entry(b64(raw), reason, superseded_by))
    return True
