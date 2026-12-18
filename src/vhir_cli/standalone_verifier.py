"""Generator for the zero-dependency standalone courtroom verifier `vhir-verify.py`
(`M-MED-50` / `CV-10`, fulfilling `docs/security.md:231`).

The generated single-file Python 3.11+ script runs on any air-gapped opposing-counsel
or court-master machine with zero third-party packages required:
- Uses `cryptography` automatically as a fast path when installed.
- Falls back seamlessly to an embedded pure-Python RFC 8032 §5.1.7 Ed25519
  elliptic-curve verifier (including Curve25519 low-order torsion $E[8]$,
  non-canonical $y \\ge p$, negative-zero, and $S \\ge L$ checks) when
  `cryptography` is absent.
"""

from __future__ import annotations

from pathlib import Path

from vhir_cli.atomic_io import atomic_write_text

STANDALONE_VERIFIER_SOURCE = r'''#!/usr/bin/env python3
"""Valhuntir Standalone Zero-Dependency Courtroom Ledger Verifier (vhir-verify.py).

Independently verifies Ed25519 signatures, SHA-256 hash-chain links, canonical
JSONL structure, VIEW 0..3 content snapshots (including signed examiner_notes
under VIEW=3), causal multi-chain vector clocks, cross-chain key retirement,
and optional full SHA-256 evidence re-hashing on any machine with Python 3.11+
and zero external pip packages installed.

A valid signature only proves that some key signed a line. Which keys belong to
which examiner must come from outside the case: pass each examiner's key
fingerprint, recorded off this machine, with --expect-key. Until then every item
is UNANCHORED and the exit code is 3, never 0 (as with `vhir review --verify`).

Exit codes:
  0  Every APPROVED record and signed ledger chain verified cleanly, and every
     signing key is pinned with --expect-key.
  2  Cryptographic or structural verification FAILURE (tampering, broken chain,
     forged/low-order key, retired key reuse, duplicate JSON key, or evidence
     hash mismatch).
  3  Signatures verify but are not anchored: a signing key not pinned with
     --expect-key, or extra post-head lines after --expect-head.
  5  CLI usage error or invalid target path.
"""

from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSig
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey as _CryptoEd25519Pub,
    )

    _HAS_CRYPTO = True
except Exception:
    _HAS_CRYPTO = False

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

# Edwards25519 parameters (RFC 8032 §5.1)
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_SQRT_M1 = pow(2, (_ED_P - 1) // 4, _ED_P)

_LOW_ORDER_E8 = frozenset(
    {
        bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000"),
        bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000"),
        bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000080"),
        bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
        bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
        bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
    }
)
_NEG_ZERO_X = frozenset(
    {
        bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000080"),
        bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    }
)

_LINE_FORMS: dict[int, tuple[int, ...]] = {3: (0, 1), 4: (2,), 5: (2, 3)}
_HASH_EXCLUDE_KEYS = frozenset(
    {
        "status",
        "approved_at",
        "approved_by",
        "rejected_at",
        "rejected_by",
        "rejection_reason",
        "examiner_notes",
        "examiner_modifications",
        "content_hash",
        "verification",
        "modified_at",
        "provenance",
        "provenance_warnings",
        "timeline_event_id",
        "source_evidence",
    }
)
_REATTEST_KEYS = frozenset({"reattested_at", "reattested_by"})
_IOC_DERIVED_KEYS = frozenset(
    {"source_findings", "sightings", "confidence", "mitre_techniques"}
)
_VIEW_EXCLUDES: dict[int, frozenset[str]] = {
    0: _HASH_EXCLUDE_KEYS,
    1: (_HASH_EXCLUDE_KEYS - {"timeline_event_id"}) | _REATTEST_KEYS,
}
_VIEW_EXCLUDES[2] = _VIEW_EXCLUDES[1] - {
    "source_evidence",
    "provenance",
    "provenance_warnings",
    "examiner_modifications",
}
_VIEW_EXCLUDES[3] = _VIEW_EXCLUDES[2] - {"examiner_notes"}

_PIN_RE = re.compile(
    r"^(?P<name>[a-z0-9][a-z0-9-]{0,19})[:=](?P<fp>SHA256:[A-Za-z0-9+/]{43})"
    r"(?::(?:(?P<chain>[0-9a-f]{16}|[0-9a-f]{32})@)?(?P<first>\d+)-(?P<last>\d*))?$"
)
_HEAD_RE = re.compile(
    r"^(?:(?P<chain>[0-9a-f]{16}|[0-9a-f]{32})[@:])?(?P<seq>\d+):(?P<hash>[0-9a-f]{64})$"
)


def _strict_unb64(text: object, expected_len: int) -> bytes:
    if not isinstance(text, str):
        raise ValueError("base64 value must be str")
    raw = base64.b64decode(text.encode("ascii"), validate=True)
    if base64.b64encode(raw).decode("ascii") != text or len(raw) != expected_len:
        raise ValueError("non-canonical base64")
    return raw


def _fingerprint(pub_raw: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(pub_raw).digest()).decode(
        "ascii"
    ).rstrip("=")


# --- Pure-Python RFC 8032 §5.1.7 Ed25519 Fallback ----------------------------


def _ed_decompress(raw: bytes) -> tuple[int, int, int, int]:
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    x_0 = raw[31] >> 7
    if y >= _ED_P:
        raise ValueError("y >= p")
    y2 = (y * y) % _ED_P
    u = (y2 - 1) % _ED_P
    v = (_ED_D * y2 + 1) % _ED_P
    x2 = (u * pow(v, _ED_P - 2, _ED_P)) % _ED_P
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_SQRT_M1) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        raise ValueError("point not on Edwards25519")
    if x == 0 and x_0 == 1:
        raise ValueError("negative zero x")
    if (x & 1) != x_0:
        x = _ED_P - x
    return (x, y, 1, (x * y) % _ED_P)


def _ed_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * 2 * _ED_D * t2) % _ED_P
    d = (z1 * 2 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_mul(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    acc = (0, 1, 1, 0)
    cur = pt
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed_add(acc, cur)
        cur = _ed_add(cur, cur)
        k >>= 1
    return acc


_ED_BASE = _ed_decompress(((4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P).to_bytes(32, "little"))


def _verify_ed25519(pub_b64: object, sig_b64: object, message: bytes) -> bool:
    try:
        pub_raw = _strict_unb64(pub_b64, 32)
        sig_raw = _strict_unb64(sig_b64, 64)
    except ValueError:
        return False
    y_pub = int.from_bytes(pub_raw, "little") & ((1 << 255) - 1)
    if y_pub >= _ED_P or pub_raw in _NEG_ZERO_X or pub_raw in _LOW_ORDER_E8:
        return False
    r_bytes, s_bytes = sig_raw[:32], sig_raw[32:]
    y_r = int.from_bytes(r_bytes, "little") & ((1 << 255) - 1)
    s_int = int.from_bytes(s_bytes, "little")
    if y_r >= _ED_P or r_bytes in _NEG_ZERO_X or s_int >= _ED_L:
        return False
    if _HAS_CRYPTO:
        try:
            _CryptoEd25519Pub.from_public_bytes(pub_raw).verify(sig_raw, message)
            return True
        except (_CryptoInvalidSig, ValueError):
            return False
    try:
        a_pt = _ed_decompress(pub_raw)
        r_pt = _ed_decompress(r_bytes)
    except ValueError:
        return False
    k_int = (
        int.from_bytes(hashlib.sha512(r_bytes + pub_raw + message).digest(), "little")
        % _ED_L
    )
    lhs = _ed_mul(_ED_BASE, 8 * s_int)
    rhs = _ed_add(_ed_mul(r_pt, 8), _ed_mul(a_pt, 8 * k_int))
    return (
        (lhs[0] * rhs[2] - rhs[0] * lhs[2]) % _ED_P == 0
        and (lhs[1] * rhs[2] - rhs[1] * lhs[2]) % _ED_P == 0
    )


# --- Safe Regular-File & Duplicate-Key JSON Reader ---------------------------


def _read_regular_bytes(path: Path) -> bytes:
    if os.path.islink(path):
        raise ValueError(f"{path} is a symbolic link")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise ValueError(f"{path} is a symbolic link") from e
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path} is not a regular file")
        chunks: list[bytes] = []
        while True:
            buf = os.read(fd, 1 << 20)
            if not buf:
                break
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _sha256_evidence_file(path: Path) -> str:
    flags = os.O_RDONLY | _O_NONBLOCK | _O_CLOEXEC
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path} is not a regular file")
        digest = hashlib.sha256()
        while True:
            buf = os.read(fd, 1 << 20)
            if not buf:
                break
            digest.update(buf)
        return digest.hexdigest()
    finally:
        os.close(fd)


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def _reject_nan(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant forbidden: {token!r}")


def _strict_json_loads(raw: str) -> Any:
    return json.loads(
        raw, object_pairs_hook=_no_dup_pairs, parse_constant=_reject_nan
    )


def _canonical(body: dict[str, Any]) -> bytes:
    return json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _body_of(line: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in line.items() if k != "sig"}


def _body_hash(body: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(body)).hexdigest()


def _chain_id(first_body: dict[str, Any]) -> str:
    v = first_body.get("v")
    width = 32 if isinstance(v, int) and not isinstance(v, bool) and v >= 5 else 16
    return _body_hash(first_body)[:width]


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _list_field(obj: dict[str, Any], key: str) -> list[Any]:
    val = obj.get(key)
    return val if isinstance(val, list) else []


_STR_FIELDS = (
    "prev",
    "case_id",
    "item_id",
    "type",
    "decision",
    "status_after",
    "examiner",
    "at",
    "mode",
    "public_key",
    "content_sha256",
    "content_snapshot",
    "sig",
)
_EXAMINER_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,19}$")


def _malformed_field(obj: dict[str, Any]) -> str:
    """Name of the first structurally invalid field on a ledger line ("" if ok)."""
    v = obj.get("v")
    if not (_is_int(v) and v in _LINE_FORMS):
        return "v"
    vw = obj.get("view")
    if not (_is_int(vw) and vw in _LINE_FORMS[v] and vw in _VIEW_EXCLUDES):
        return "view"
    checks = obj.get("checks")
    if checks is not None and not (
        isinstance(checks, dict)
        and (checks.get("detail") is None or isinstance(checks["detail"], str))
    ):
        return "checks"
    reason = obj.get("approval_override_reason")
    if reason is not None and not isinstance(reason, str):
        return "approval_override_reason"
    rejected = obj.get("rejection_reason")
    if rejected is not None and not isinstance(rejected, str):
        return "rejection_reason"
    peer = obj.get("peer_reason")
    if peer is not None and not isinstance(peer, str):
        return "peer_reason"
    seq = obj.get("seq")
    if not (_is_int(seq) and seq >= 1):
        return "seq"
    for f in _STR_FIELDS:
        if not isinstance(obj.get(f), str):
            return f
    if _EXAMINER_SLUG_RE.fullmatch(obj["examiner"]) is None:
        return "examiner"
    if obj.get("coupled_from") is not None and not isinstance(obj["coupled_from"], str):
        return "coupled_from"
    sup = obj.get("supersedes")
    if sup is not None and not (
        isinstance(sup, list) and all(isinstance(x, str) for x in sup)
    ):
        return "supersedes"
    refs = obj.get("prior_chains")
    if refs is not None and not (
        isinstance(refs, list)
        and all(
            isinstance(r, dict)
            and isinstance(r.get("chain_id"), str)
            and _is_int(r.get("head_seq"))
            and isinstance(r.get("head_hash"), str)
            for r in refs
        )
    ):
        return "prior_chains"
    if obj.get("case_uuid") is not None and not isinstance(obj["case_uuid"], str):
        return "case_uuid"
    if obj.get("vhir_version") is not None and not isinstance(obj["vhir_version"], str):
        return "vhir_version"
    gen = obj.get("genesis")
    if gen is not None and not (
        isinstance(gen, dict)
        and isinstance(gen.get("legacy_sha256"), str)
        and _is_int(gen.get("legacy_bytes"))
    ):
        return "genesis"
    return ""


def _genesis_prev(case_id: str) -> str:
    return hashlib.sha256(f"vhir-ledger-genesis|{case_id}".encode("utf-8")).hexdigest()


def _signed_text(item: dict[str, Any], item_type: str, view: int) -> str:
    excluded = _VIEW_EXCLUDES[view] | (
        _IOC_DERIVED_KEYS if item_type == "ioc" else frozenset()
    )
    return json.dumps(
        {k: v for k, v in item.items() if k not in excluded},
        sort_keys=True,
        default=str,
    )


def _read_case_id_from_yaml(case_dir: Path) -> str:
    meta_path = case_dir / "CASE.yaml"
    if not meta_path.exists():
        return case_dir.name
    try:
        text = _read_regular_bytes(meta_path).decode("utf-8")
    except (OSError, ValueError):
        return case_dir.name
    for line in text.splitlines():
        m = re.match(r"^\s*case_id\s*:\s*(.+?)\s*$", line)
        if m:
            val = m.group(1).strip()
            if (val.startswith('"') and val.endswith('"')) or (
                val.startswith("'") and val.endswith("'")
            ):
                val = val[1:-1]
            if val:
                return val
    return case_dir.name


def verify_target(
    target: Path,
    *,
    expect_keys: list[str] | None = None,
    expect_heads: list[str] | None = None,
    full_hash: bool = False,
    allow_unanchored: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Verify `target`. A signing key not pinned with `expect_keys` leaves its
    items UNANCHORED (exit 3) unless `allow_unanchored` is set."""
    failures: list[dict[str, str]] = []
    after_head: list[str] = []
    unanchored: list[str] = []

    pins: list[dict[str, Any]] = []
    for raw_pin in expect_keys or []:
        mp = _PIN_RE.match(raw_pin)
        if not mp:
            return 5, {"error": f"Invalid --expect-key: {raw_pin!r}"}
        first_s = int(mp["first"]) if mp["first"] else 1
        last_s = int(mp["last"]) if mp["last"] else None
        if first_s < 1 or (last_s is not None and last_s < first_s):
            return 5, {"error": f"Invalid --expect-key range: {raw_pin!r}"}
        pins.append(
            {
                "examiner": mp["name"],
                "fp": mp["fp"],
                "chain": mp["chain"],
                "first": first_s,
                "last": last_s,
            }
        )

    heads: list[dict[str, Any]] = []
    for raw_head in expect_heads or []:
        mh = _HEAD_RE.match(raw_head)
        if not mh or int(mh["seq"]) < 1:
            return 5, {"error": f"Invalid --expect-head: {raw_head!r}"}
        heads.append(
            {"chain": mh["chain"], "seq": int(mh["seq"]), "hash": mh["hash"]}
        )

    if not target.exists():
        return 5, {"error": f"Target not found: {target}"}

    chains_raw: dict[str, list[str]] = {}
    items_by_id: dict[str, tuple[str, dict[str, Any]]] = {}

    def _register_record(
        source_label: str, entry_idx: int, kind: str, obj: Any
    ) -> None:
        if not isinstance(obj, dict):
            failures.append(
                {
                    "code": "MALFORMED_RECORD",
                    "message": f"{source_label} entry {entry_idx} is not a record",
                }
            )
            return
        raw_id = obj.get("id")
        valid_id = isinstance(raw_id, str) and bool(raw_id.strip())
        status_upper = str(obj.get("status") or "").upper()
        if not valid_id:
            if status_upper in ("APPROVED", "REJECTED"):
                failures.append(
                    {
                        "code": "MALFORMED_RECORD",
                        "message": (
                            f"{source_label} entry {entry_idx} is "
                            f"{obj.get('status')} with no id"
                        ),
                    }
                )
            elif raw_id is not None and raw_id != "":
                failures.append(
                    {
                        "code": "MALFORMED_RECORD",
                        "message": f"{source_label} entry {entry_idx} has invalid id",
                    }
                )
            return
        assert isinstance(raw_id, str)
        if raw_id in items_by_id:
            failures.append({"code": "DUPLICATE_ID", "message": raw_id})
        else:
            items_by_id[raw_id] = (kind, obj)

    if target.is_file():
        try:
            bundle = _strict_json_loads(_read_regular_bytes(target).decode("utf-8"))
        except Exception as e:
            return 2, {"failures": [{"code": "BUNDLE_UNREADABLE", "message": str(e)}]}
        if not isinstance(bundle, dict):
            return 2, {"failures": [{"code": "BUNDLE_UNREADABLE", "message": "not a JSON object"}]}
        case_id = str(bundle.get("case_id") or "")
        for key, kind in (("findings", "finding"), ("timeline", "timeline"), ("iocs", "ioc")):
            raw_arr = bundle.get(key)
            arr = [] if raw_arr is None else raw_arr
            if not isinstance(arr, list):
                failures.append({"code": "MALFORMED_RECORD", "message": f"{key} is not a list"})
                continue
            for entry_idx, obj in enumerate(arr, 1):
                _register_record(key, entry_idx, kind, obj)
        lblock = bundle.get("ledger")
        if lblock is not None and not isinstance(lblock, dict):
            failures.append({"code": "BUNDLE_UNREADABLE", "message": "ledger is not an object"})
        elif isinstance(lblock, dict):
            raw_chains = lblock.get("chains")
            if raw_chains is not None and not isinstance(raw_chains, dict):
                failures.append(
                    {"code": "BUNDLE_UNREADABLE", "message": "ledger.chains is not an object"}
                )
            elif isinstance(raw_chains, dict):
                for cid, text in raw_chains.items():
                    if not isinstance(cid, str) or not cid or not isinstance(text, str):
                        failures.append(
                            {
                                "code": "BUNDLE_UNREADABLE",
                                "message": f"ledger.chains[{cid!r}] is not a string",
                            }
                        )
                    else:
                        chains_raw[cid] = [ln for ln in text.splitlines() if ln.strip()]
    elif target.is_dir():
        case_id = _read_case_id_from_yaml(target)
        for fname, kind in (
            ("findings.json", "finding"),
            ("timeline.json", "timeline"),
            ("iocs.json", "ioc"),
        ):
            fpath = target / fname
            if not fpath.exists():
                continue
            try:
                raw_text = _read_regular_bytes(fpath).decode("utf-8")
                arr = _strict_json_loads(raw_text) if raw_text.strip() else []
                if not isinstance(arr, list):
                    raise ValueError("not a list")
            except Exception as e:
                failures.append({"code": "CASE_FILE_UNREADABLE", "message": f"{fname}: {e}"})
                continue
            for entry_idx, obj in enumerate(arr, 1):
                _register_record(fname, entry_idx, kind, obj)
        chains_dir = target / "ledger" / "chains"
        chain_files = sorted(chains_dir.glob("*.jsonl")) if chains_dir.is_dir() else []
        for cfile in chain_files:
            try:
                raw_lines = [
                    ln
                    for ln in _read_regular_bytes(cfile).decode("utf-8").splitlines()
                    if ln.strip()
                ]
            except Exception as e:
                failures.append({"code": "CHAIN_UNREADABLE", "message": f"{cfile.name}: {e}"})
                continue
            if not raw_lines:
                continue
            try:
                first_obj = _strict_json_loads(raw_lines[0])
                if not isinstance(first_obj, dict) or not (
                    _is_int(first_obj.get("seq")) and first_obj["seq"] == 1
                ):
                    raise ValueError("first line is not seq 1")
                cid = _chain_id(_body_of(first_obj))
            except Exception as e:
                failures.append({"code": "CHAIN_BROKEN", "message": f"{cfile.name}: {e}"})
                continue
            if cid in chains_raw:
                prev_lines = chains_raw[cid]
                longer, shorter = (
                    (raw_lines, prev_lines)
                    if len(raw_lines) >= len(prev_lines)
                    else (prev_lines, raw_lines)
                )
                if longer[: len(shorter)] != shorter:
                    failures.append({"code": "CHAIN_COPY_DIVERGED", "message": f"chain {cid} copies diverge"})
                chains_raw[cid] = longer
            else:
                chains_raw[cid] = raw_lines
    else:
        return 5, {"error": f"Unsupported target: {target}"}

    # Parse & verify every chain line
    parsed_chains: dict[str, list[dict[str, Any]]] = {}
    broken_at: dict[str, int | None] = {}

    for cid, raw_lines in chains_raw.items():
        expected_seq = 1
        expected_prev = _genesis_prev(case_id)
        broken: int | None = None
        clines: list[dict[str, Any]] = []
        for idx, raw in enumerate(raw_lines, 1):
            try:
                obj = _strict_json_loads(raw)
            except Exception as e:
                failures.append({"code": "UNPARSEABLE_LINE", "message": f"chain {cid} line {idx}: {e}"})
                broken = expected_seq if broken is None else min(broken, expected_seq)
                expected_seq += 1
                continue
            if not isinstance(obj, dict):
                failures.append({"code": "UNPARSEABLE_LINE", "message": f"chain {cid} line {idx}: not object"})
                broken = expected_seq if broken is None else min(broken, expected_seq)
                expected_seq += 1
                continue
            try:
                canon_str = _canonical(obj).decode("ascii")
            except Exception:
                canon_str = ""
            if raw != canon_str:
                failures.append({"code": "TAMPERED_LINE", "message": f"chain {cid} line {idx}: non-canonical JSONL"})
                broken = expected_seq if broken is None else min(broken, expected_seq)
            bad_field = _malformed_field(obj)
            if bad_field:
                failures.append({"code": "MALFORMED_LINE", "message": f"chain {cid} line {idx}: invalid {bad_field}"})
                broken = expected_seq if broken is None else min(broken, expected_seq)
            if obj.get("case_id") != case_id:
                failures.append({"code": "WRONG_CASE", "message": f"chain {cid} line {idx}: wrong case_id"})
            seq = obj.get("seq")
            valid_seq = _is_int(seq) and seq >= 1
            if not valid_seq or seq != expected_seq or obj.get("prev") != expected_prev:
                failures.append({"code": "CHAIN_BROKEN", "message": f"chain {cid} seq {expected_seq}: broken link"})
                cand_b = min(expected_seq, seq) if valid_seq else expected_seq
                broken = cand_b if broken is None else min(broken, cand_b)
            body = _body_of(obj)
            sig_ok = _verify_ed25519(obj.get("public_key"), obj.get("sig"), _canonical(body))
            if not sig_ok:
                failures.append({"code": "TAMPERED", "message": f"chain {cid} seq {seq}: invalid signature or key"})
            try:
                fp = _fingerprint(_strict_unb64(obj.get("public_key"), 32))
            except ValueError:
                fp = "?"
            line_seq = seq if valid_seq else expected_seq
            clines.append(
                {
                    "chain": cid,
                    "seq": line_seq,
                    "obj": obj,
                    "sig_ok": sig_ok,
                    "form_ok": not bad_field,
                    "fp": fp,
                    "body_hash": _body_hash(body),
                }
            )
            expected_prev = _body_hash(body)
            expected_seq = line_seq + 1
        parsed_chains[cid] = clines
        broken_at[cid] = broken

    # Hash-verified causal vector clocks across chains
    seq_idx = {
        cid: {ln["seq"]: i for i, ln in enumerate(clines)}
        for cid, clines in parsed_chains.items()
    }
    clocks: dict[str, list[dict[str, int]]] = {
        cid: [{} for _ in clines] for cid, clines in parsed_chains.items()
    }
    for _ in range(len(parsed_chains) + 1):
        changed = False
        for cid, clines in parsed_chains.items():
            known: dict[str, int] = {}
            for i, ln in enumerate(clines):
                known = dict(known)
                known[cid] = max(known.get(cid, 0), ln["seq"])
                b_own = broken_at.get(cid)
                ln_ok = (
                    ln["sig_ok"]
                    and ln["form_ok"]
                    and (b_own is None or ln["seq"] < b_own)
                )
                for ref in _list_field(ln["obj"], "prior_chains") if ln_ok else ():
                    if not isinstance(ref, dict):
                        continue
                    rc = str(ref.get("chain_id") or "")
                    rs = ref.get("head_seq")
                    rh = ref.get("head_hash")
                    j = (
                        seq_idx.get(rc, {}).get(rs)
                        if isinstance(rs, int) and not isinstance(rs, bool)
                        else None
                    )
                    if j is None:
                        continue
                    target_ln = parsed_chains[rc][j]
                    b_at = broken_at.get(rc)
                    if (
                        target_ln["sig_ok"]
                        and (b_at is None or target_ln["seq"] < b_at)
                        and target_ln["body_hash"] == rh
                    ):
                        for other_c, other_s in clocks[rc][j].items():
                            known[other_c] = max(known.get(other_c, 0), other_s)
                if clocks[cid][i] != known:
                    clocks[cid][i] = known
                    changed = True
        if not changed:
            break

    def precedes(a: dict[str, Any], b: dict[str, Any]) -> bool:
        if a["chain"] == b["chain"]:
            return bool(a["seq"] < b["seq"])
        bi = seq_idx[b["chain"]].get(b["seq"])
        return bi is not None and clocks[b["chain"]][bi].get(a["chain"], 0) >= a["seq"]

    all_lines = [ln for clines in parsed_chains.values() for ln in clines]

    # Check prior_chains reference validity
    for ln in all_lines:
        for ref in _list_field(ln["obj"], "prior_chains"):
            if not isinstance(ref, dict):
                continue
            rc, rs, rh = ref.get("chain_id"), ref.get("head_seq"), ref.get("head_hash")
            if not isinstance(rc, str) or rc not in parsed_chains:
                failures.append({"code": "CHAIN_MISSING", "message": f"missing referenced chain {rc}"})
            else:
                j = (
                    seq_idx[rc].get(rs)
                    if isinstance(rs, int) and not isinstance(rs, bool)
                    else None
                )
                if j is None or parsed_chains[rc][j]["body_hash"] != rh:
                    failures.append({"code": "HEAD_MISMATCH", "message": f"head mismatch on chain {rc} seq {rs}"})

    # Pin checks & cross-chain retired key checks
    pinned_names = {p["examiner"] for p in pins}
    anchor_check = bool(pins) or not allow_unanchored

    def is_pinned(ln: dict[str, Any]) -> bool:
        ex = ln["obj"].get("examiner")
        return any(
            p["examiner"] == ex
            and p["fp"] == ln["fp"]
            and (p["chain"] is None or p["chain"] == ln["chain"])
            and p["first"] <= ln["seq"]
            and (p["last"] is None or ln["seq"] <= p["last"])
            for p in pins
        )

    def is_pinned_name(ex: object) -> bool:
        return isinstance(ex, str) and ex in pinned_names

    def is_retired_use(ln: dict[str, Any]) -> bool:
        ex = ln["obj"].get("examiner")
        for m in all_lines:
            if (
                m is ln
                or m["obj"].get("examiner") != ex
                or not m["sig_ok"]
                or not m["form_ok"]
            ):
                continue
            b_m = broken_at.get(m["chain"])
            if (b_m is not None and m["seq"] >= b_m) or (
                is_pinned_name(ex) and not is_pinned(m)
            ):
                continue
            if ln["fp"] in _list_field(m["obj"], "supersedes"):
                if m["chain"] == ln["chain"]:
                    if m["seq"] < ln["seq"]:
                        return True
                elif not precedes(ln, m):
                    return True
        return False

    for ln in all_lines:
        ex = ln["obj"].get("examiner")
        if is_pinned_name(ex) and not is_pinned(ln):
            failures.append({"code": "KEY_NOT_PINNED", "message": f"{ex} {ln['fp']} not pinned at seq {ln['seq']}"})
        elif anchor_check and not is_pinned(ln):
            unanchored.append(f"{ex} {ln['fp']}")
        if is_retired_use(ln):
            failures.append({"code": "RETIRED_KEY_USE", "message": f"retired key {ln['fp']} used at chain {ln['chain']} seq {ln['seq']}"})

    keys_of: dict[str, set[str]] = {}
    for ln in all_lines:
        ex_k = str(ln["obj"].get("examiner") or "")
        keys_of.setdefault(ex_k, set()).add(ln["fp"])
    for ex_k, fps in sorted(keys_of.items()):
        if len(fps) < 2:
            continue
        pinned_fps = {p["fp"] for p in pins if p["examiner"] == ex_k}
        if not all(fp in pinned_fps for fp in fps):
            failures.append(
                {
                    "code": "KEY_CHANGED",
                    "message": f"{ex_k} signed with {len(fps)} distinct keys without pins covering all of them",
                }
            )

    # Group lines by item_id
    by_item: dict[str, list[dict[str, Any]]] = {}
    for ln in all_lines:
        iid = str(ln["obj"].get("item_id") or "")
        by_item.setdefault(iid, []).append(ln)
        if iid not in items_by_id:
            failures.append({"code": "ITEM_MISSING", "message": f"{iid} missing from case files"})

    # Verify items against latest causal line(s)
    item_verdicts: list[dict[str, Any]] = []
    for iid, (kind, item) in sorted(items_by_id.items()):
        status = str(item.get("status") or "DRAFT")
        mine = by_item.get(iid, [])
        state_lines = [m for m in mine if m["obj"].get("decision") != "attest"]
        if state_lines:
            last_per_chain: dict[str, dict[str, Any]] = {}
            for m in state_lines:
                if m["chain"] not in last_per_chain or m["seq"] > last_per_chain[m["chain"]]["seq"]:
                    last_per_chain[m["chain"]] = m
            cands = list(last_per_chain.values())
            top = [c for c in cands if not any(o is not c and precedes(c, o) for o in cands)]
            if len(top) > 1 and any(
                (t["obj"].get("status_after"), t["obj"].get("content_sha256"))
                != (top[0]["obj"].get("status_after"), top[0]["obj"].get("content_sha256"))
                for t in top
            ):
                failures.append({"code": "CHAIN_FORK", "message": f"{iid} forked across chains"})
                item_verdicts.append({"id": iid, "status": "CHAIN_FORK"})
                continue
            # Match stamp when identical concurrent branches exist
            chosen = top[0]
            if len(top) > 1 and status == "APPROVED":
                for cand in top:
                    if (cand["obj"].get("examiner"), cand["obj"].get("at")) == (
                        item.get("approved_by"),
                        item.get("approved_at"),
                    ):
                        chosen = cand
                        break
            elif len(top) > 1 and status == "REJECTED":
                for cand in top:
                    if (cand["obj"].get("examiner"), cand["obj"].get("at")) == (
                        item.get("rejected_by"),
                        item.get("rejected_at"),
                    ):
                        chosen = cand
                        break
            o = chosen["obj"]
            b_ch = broken_at.get(chosen["chain"])
            if (
                not chosen["sig_ok"]
                or not chosen["form_ok"]
                or (b_ch is not None and b_ch <= chosen["seq"])
                or is_retired_use(chosen)
            ):
                failures.append({"code": "INVALID_SIGNED_LINE", "message": f"{iid} deciding ledger line at chain {chosen['chain']} seq {chosen['seq']} is not trustworthy (forged signature, malformed, broken chain, or retired key)"})
                item_verdicts.append({"id": iid, "status": "INVALID"})
                continue
            if o.get("type") != kind:
                failures.append({"code": "WRONG_CASE", "message": f"{iid} type mismatch"})
                item_verdicts.append({"id": iid, "status": "WRONG_CASE"})
                continue
            if status != o.get("status_after"):
                failures.append({"code": "UNSIGNED_STATUS", "message": f"{iid} status {status} != {o.get('status_after')}"})
                item_verdicts.append({"id": iid, "status": "UNSIGNED_STATUS"})
                continue
            vw = o["view"]  # validated by _malformed_field (form_ok)
            cur_sha = hashlib.sha256(_signed_text(item, kind, vw).encode("utf-8")).hexdigest()
            if cur_sha != o.get("content_sha256"):
                code = "ALTERED_AFTER_APPROVAL" if status == "APPROVED" else "UNSIGNED_STATUS"
                failures.append({"code": code, "message": f"{iid} content altered since signing"})
                item_verdicts.append({"id": iid, "status": code})
                continue
            if status == "APPROVED":
                if o.get("decision") == "reattest":
                    if (item.get("reattested_by"), item.get("reattested_at")) != (
                        o.get("examiner"),
                        o.get("at"),
                    ):
                        failures.append({"code": "ALTERED_AFTER_APPROVAL", "message": f"{iid} reattest stamp altered"})
                        item_verdicts.append({"id": iid, "status": "ALTERED_AFTER_APPROVAL"})
                        continue
                elif (item.get("approved_by"), item.get("approved_at")) != (
                    o.get("examiner"),
                    o.get("at"),
                ):
                    failures.append({"code": "ALTERED_AFTER_APPROVAL", "message": f"{iid} approval stamp altered"})
                    item_verdicts.append({"id": iid, "status": "ALTERED_AFTER_APPROVAL"})
                    continue
            elif status == "REJECTED":
                rejects = [chosen] if o.get("decision") == "reject" else []
                if not rejects:
                    rej_per_chain: dict[str, dict[str, Any]] = {}
                    for m in mine:
                        if m["obj"].get("decision") != "reject":
                            continue
                        if (
                            m["chain"] not in rej_per_chain
                            or m["seq"] > rej_per_chain[m["chain"]]["seq"]
                        ):
                            rej_per_chain[m["chain"]] = m
                    rej_cands = list(rej_per_chain.values())
                    rejects = [
                        c
                        for c in rej_cands
                        if not any(
                            other is not c and precedes(c, other) for other in rej_cands
                        )
                    ]
                signed_reasons = [
                    r["obj"]["rejection_reason"]
                    for r in rejects
                    if "rejection_reason" in r["obj"]
                ]
                if signed_reasons and item.get("rejection_reason") not in signed_reasons:
                    failures.append(
                        {
                            "code": "UNSIGNED_STATUS",
                            "message": f"{iid} rejection_reason differs from the signed line",
                        }
                    )
                    item_verdicts.append({"id": iid, "status": "UNSIGNED_STATUS"})
                    continue
            # Verify active (non-superseded) peer co-signatures on `iid`
            peer_failed = False
            peer_unanchored = False
            peer_attestors: list[str] = []
            if status == "APPROVED":
                for att_ln in [m for m in mine if m["obj"].get("decision") == "attest"]:
                    b_att = broken_at.get(att_ln["chain"])
                    if (
                        not att_ln["sig_ok"]
                        or not att_ln["form_ok"]
                        or (b_att is not None and b_att <= att_ln["seq"])
                        or is_retired_use(att_ln)
                    ):
                        continue
                    att_vw = att_ln["obj"]["view"]  # validated (form_ok)
                    att_sha = hashlib.sha256(_signed_text(item, kind, att_vw).encode("utf-8")).hexdigest()
                    if precedes(att_ln, chosen) and att_sha != att_ln["obj"].get("content_sha256"):
                        continue
                    if att_sha != att_ln["obj"].get("content_sha256"):
                        failures.append({"code": "ALTERED_AFTER_APPROVAL", "message": f"{iid} altered after peer co-signature"})
                        item_verdicts.append({"id": iid, "status": "ALTERED_AFTER_APPROVAL"})
                        peer_failed = True
                        break
                    ex_peer = str(att_ln["obj"].get("examiner") or "?")
                    if ex_peer in pinned_names and not is_pinned(att_ln):
                        peer_failed = True
                        item_verdicts.append({"id": iid, "status": "KEY_NOT_PINNED"})
                        break
                    if anchor_check and not is_pinned(att_ln):
                        peer_unanchored = True
                    elif ex_peer not in peer_attestors:
                        peer_attestors.append(ex_peer)
            if peer_failed:
                continue
            if status != "APPROVED" and any(
                m["obj"].get("decision") == "attest" and not precedes(m, chosen)
                for m in mine
            ):
                failures.append({"code": "UNSIGNED_STATUS", "message": f"{iid} peer co-signature on an item that is {status}, not APPROVED"})
                item_verdicts.append({"id": iid, "status": "UNSIGNED_STATUS"})
                continue
            iv_status = (
                "UNANCHORED"
                if (peer_unanchored or (anchor_check and not is_pinned(chosen)))
                else "VALID"
            )
            verdict_entry: dict[str, Any] = {
                "id": iid,
                "status": iv_status,
                "examiner": o.get("examiner"),
                "fingerprint": chosen["fp"],
            }
            if peer_attestors and iv_status == "VALID":
                verdict_entry["peer_attested_by"] = peer_attestors
            item_verdicts.append(verdict_entry)
        elif status == "APPROVED":
            failures.append({"code": "APPROVED_NO_LINE", "message": f"{iid} is APPROVED with no signed ledger line"})
            item_verdicts.append({"id": iid, "status": "APPROVED_NO_LINE"})
        elif mine:
            failures.append({"code": "UNSIGNED_STATUS", "message": f"{iid} has peer co-signature without primary signed line"})
            item_verdicts.append({"id": iid, "status": "UNSIGNED_STATUS"})

    if any(it[1].get("status") == "APPROVED" for it in items_by_id.values()) and not parsed_chains:
        failures.append({"code": "LEDGER_MISSING", "message": "APPROVED items present with no signed ledger chains"})

    # Head expectations
    for h in heads:
        target_cids = [h["chain"]] if h["chain"] else list(parsed_chains)
        if h["chain"] and h["chain"] not in parsed_chains:
            failures.append({"code": "CHAIN_MISSING", "message": f"expected chain {h['chain']} missing"})
            continue
        matched_cid: str | None = None
        for cid in target_cids:
            for ln in parsed_chains.get(cid, []):
                if ln["seq"] == h["seq"] and ln["body_hash"] == h["hash"]:
                    matched_cid = cid
                    break
            if matched_cid:
                break
        if matched_cid is None:
            failures.append({"code": "HEAD_MISMATCH", "message": f"expected head seq {h['seq']}:{h['hash']} not found"})
        else:
            tip_seq = parsed_chains[matched_cid][-1]["seq"]
            if h["seq"] < tip_seq:
                after_head.append(f"chain {matched_cid} has {tip_seq - h['seq']} post-head line(s)")

    # Optional --full-hash evidence verification
    if full_hash and target.is_dir():
        ev_file = target / "evidence.json"
        if ev_file.exists():
            try:
                ev_doc = _strict_json_loads(_read_regular_bytes(ev_file).decode("utf-8"))
                ev_entries = ev_doc.get("files", []) if isinstance(ev_doc, dict) else []
            except Exception as e:
                failures.append({"code": "EVIDENCE_UNREADABLE", "message": str(e)})
                ev_entries = []
            case_base = target.resolve()
            for ev in ev_entries:
                if not isinstance(ev, dict):
                    continue
                if ev.get("kind") == "folder":
                    mrel_raw = ev.get("manifest_path")
                    msha_exp = ev.get("manifest_sha256")
                    if (
                        not isinstance(mrel_raw, str)
                        or not mrel_raw
                        or not isinstance(msha_exp, str)
                        or not msha_exp
                    ):
                        failures.append({"code": "EVIDENCE_HASH_MISMATCH", "message": f"folder {ev.get('path')}: missing manifest metadata"})
                        continue
                    mrel = Path(mrel_raw)
                    if mrel.is_absolute() or ".." in mrel.parts:
                        failures.append({"code": "EVIDENCE_HASH_MISMATCH", "message": f"folder {ev.get('path')}: unsafe manifest_path"})
                        continue
                    cur_p = target
                    bad_link = False
                    for part in mrel.parts:
                        cur_p = cur_p / part
                        if os.path.islink(cur_p):
                            bad_link = True
                            break
                    mfile = target / mrel
                    try:
                        mres = mfile.resolve(strict=False)
                    except Exception:
                        bad_link = True
                        mres = case_base
                    if bad_link or mres == case_base or not mres.is_relative_to(case_base):
                        failures.append({"code": "EVIDENCE_HASH_MISMATCH", "message": f"folder {ev.get('path')}: manifest out of bounds"})
                        continue
                    try:
                        mbytes = _read_regular_bytes(mfile)
                        msha_act = hashlib.sha256(mbytes).hexdigest()
                        if msha_act != msha_exp:
                            failures.append({"code": "EVIDENCE_HASH_MISMATCH", "message": f"{mfile}: manifest SHA-256 mismatch"})
                            continue
                        mdoc = _strict_json_loads(mbytes.decode("utf-8"))
                        mrows = mdoc.get("files") if isinstance(mdoc, dict) else None
                        if not isinstance(mrows, list):
                            raise ValueError("manifest files is not a list")
                    except Exception as e:
                        failures.append({"code": "EVIDENCE_HASH_MISMATCH", "message": f"{mrel_raw}: {e}"})
                        continue
                    folder_raw = ev.get("path")
                    folder_root: Path | None = None
                    if isinstance(folder_raw, str) and folder_raw:
                        fp_cand = Path(folder_raw)
                        if not fp_cand.is_absolute():
                            fp_cand = target / fp_cand
                        elif not fp_cand.exists() and (target / "evidence" / fp_cand.name).exists():
                            fp_cand = target / "evidence" / fp_cand.name
                        try:
                            folder_root = fp_cand.resolve(strict=False)
                        except Exception:
                            folder_root = None
                    for row in mrows:
                        if not isinstance(row, dict):
                            failures.append({"code": "EVIDENCE_HASH_MISMATCH", "message": f"{mrel_raw}: non-object row"})
                            continue
                        rpath = row.get("path")
                        rsha = row.get("sha256")
                        if (
                            not isinstance(rpath, str)
                            or not rpath
                            or Path(rpath).is_absolute()
                            or not isinstance(rsha, str)
                            or not rsha
                        ):
                            failures.append({"code": "EVIDENCE_HASH_MISMATCH", "message": f"{mrel_raw}: invalid row {rpath!r}"})
                            continue
                        member = case_base / rpath
                        try:
                            m_resolved = member.resolve(strict=False)
                            in_bounds = m_resolved.is_relative_to(case_base) or (
                                folder_root is not None
                                and (m_resolved == folder_root or m_resolved.is_relative_to(folder_root))
                            )
                            if not in_bounds:
                                raise ValueError("member path escapes case and folder root")
                            actual_msha = _sha256_evidence_file(member)
                            if actual_msha != rsha:
                                failures.append({"code": "EVIDENCE_HASH_MISMATCH", "message": f"{member}: expected {rsha}, got {actual_msha}"})
                        except Exception as e:
                            failures.append({"code": "EVIDENCE_HASH_MISMATCH", "message": f"{rpath}: {e}"})
                    continue
                expected_sha = str(ev.get("sha256") or "")
                raw_p = str(ev.get("path") or "")
                if not expected_sha or not raw_p:
                    continue
                cand = Path(raw_p)
                if not cand.exists() and not cand.is_absolute():
                    cand = target / raw_p
                if not cand.exists():
                    rel_cand = target / "evidence" / Path(raw_p).name
                    if rel_cand.exists():
                        cand = rel_cand
                try:
                    actual_sha = _sha256_evidence_file(cand)
                    if actual_sha != expected_sha:
                        failures.append(
                            {
                                "code": "EVIDENCE_HASH_MISMATCH",
                                "message": f"{cand}: expected {expected_sha}, got {actual_sha}",
                            }
                        )
                except Exception as e:
                    failures.append({"code": "EVIDENCE_HASH_MISMATCH", "message": f"{raw_p}: {e}"})

    exit_code = 2 if failures else (3 if (after_head or unanchored) else 0)
    summary = {
        "case_id": case_id,
        "exit_code": exit_code,
        "chains": {
            cid: {
                "lines": len(clines),
                "head_seq": clines[-1]["seq"] if clines else 0,
                "head_hash": clines[-1]["body_hash"] if clines else "",
            }
            for cid, clines in parsed_chains.items()
        },
        "items": item_verdicts,
        "failures": failures,
        "after_head": after_head,
        "unanchored": sorted(set(unanchored)),
    }
    return exit_code, summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vhir-verify.py",
        description="Standalone zero-dependency Valhuntir signed ledger verifier.",
    )
    parser.add_argument("target", help="Path to case directory or exported bundle JSON")
    parser.add_argument(
        "--expect-key",
        action="append",
        default=[],
        metavar="EXAMINER=SHA256:FP",
        help="Pin expected Ed25519 key fingerprint for an examiner (repeatable)",
    )
    parser.add_argument(
        "--expect-head",
        action="append",
        default=[],
        metavar="[CHAIN@]SEQ:SHA256",
        help="Pin expected ledger chain head (repeatable)",
    )
    parser.add_argument(
        "--full-hash",
        action="store_true",
        help="Re-hash all registered evidence files end-to-end (SHA-256)",
    )
    parser.add_argument(
        "--strict-anchors",
        action="store_true",
        help="Accepted for compatibility: unpinned keys are UNANCHORED by default",
    )
    parser.add_argument(
        "--allow-unanchored",
        action="store_true",
        help=(
            "Report signatures that verify under unpinned keys as VALID (exit 0). "
            "Proves only internal consistency, not who signed."
        ),
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit machine-readable JSON verification report",
    )
    args = parser.parse_args(argv)
    try:
        code, summary = verify_target(
            Path(args.target),
            expect_keys=args.expect_key,
            expect_heads=args.expect_head,
            full_hash=args.full_hash,
            allow_unanchored=args.allow_unanchored and not args.strict_anchors,
        )
    except Exception as e:  # fail closed on hostile input: never VALID, no traceback
        code = 2
        summary = {
            "case_id": "",
            "exit_code": code,
            "chains": {},
            "items": [],
            "failures": [
                {
                    "code": "VERIFIER_ERROR",
                    "message": f"verification aborted on malformed input: {type(e).__name__}: {e}",
                }
            ],
            "after_head": [],
            "unanchored": [],
        }
    if args.as_json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        if "error" in summary:
            print(f"vhir-verify.py: error: {summary['error']}", file=sys.stderr)
            return code
        print(f"Case {summary['case_id']}: exit {code}")
        for cid, cinfo in summary["chains"].items():
            print(
                f"  Chain {cid}: {cinfo['lines']} line(s), head seq {cinfo['head_seq']} sha256:{cinfo['head_hash']}"
            )
        for iv in summary["items"]:
            who = f" ({iv['examiner']} {iv['fingerprint']})" if iv.get("examiner") else ""
            print(f"  Item {iv['id']}: {iv['status']}{who}")
        for f in summary["failures"]:
            print(f"  FAILURE {f['code']}: {f['message']}", file=sys.stderr)
        for ah in summary["after_head"]:
            print(f"  UNANCHORED HEAD: {ah}", file=sys.stderr)
        for uk in summary.get("unanchored", []):
            print(f"  UNANCHORED KEY: {uk}", file=sys.stderr)
        if summary.get("unanchored"):
            print(
                "  Signatures verify, but these keys are not pinned: confirm each "
                "examiner's fingerprint from a record kept off this machine and pass "
                "it with --expect-key EXAMINER=SHA256:<fingerprint>.",
                file=sys.stderr,
            )
        elif args.allow_unanchored and not args.strict_anchors:
            print(
                "  WARNING: --allow-unanchored: signatures were checked for internal "
                "consistency only; no signing key was confirmed with --expect-key.",
                file=sys.stderr,
            )
    return code


if __name__ == "__main__":
    sys.exit(main())
'''


def generate_standalone_verifier() -> str:
    """Return the complete source code of the zero-dependency `vhir-verify.py` verifier."""
    return STANDALONE_VERIFIER_SOURCE


def write_standalone_verifier(dest_path: Path | str, *, mode: int = 0o444) -> Path:
    """Atomically write the self-contained zero-dependency `vhir-verify.py` script."""
    target = Path(dest_path)
    atomic_write_text(target, STANDALONE_VERIFIER_SOURCE, mode=mode)
    return target


__all__ = [
    "STANDALONE_VERIFIER_SOURCE",
    "generate_standalone_verifier",
    "write_standalone_verifier",
]
