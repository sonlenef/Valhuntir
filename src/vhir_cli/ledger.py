"""The signed decision ledger: /var/lib/vhir/ledger/{case_id}.jsonl.

Every examiner decision (approve, reject, edit, re-attest, and each cascade)
is one line: a canonical JSON body signed with the examiner's Ed25519 key.
Lines are chained: each body names the hash of the previous one, and the first
names the case and freezes the 0.6 ledger beside it (its length and hash).

    canonical(body) = json.dumps(body, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=True)
    line            = canonical(body + {"sig": base64(Ed25519.sign(canonical(body)))})
    prev(seq 1)     = sha256("vhir-ledger-genesis|" + case_id)
    prev(seq n)     = sha256(canonical(body of line n-1))
    head            = (seq of the last line, sha256(canonical(its body)))
    chain_id        = the first 16 hex characters of sha256(canonical(seq-1 body))

This module is the only writer. A writer takes the case lock
(`{case_id}.lock` beside the chain) around its whole load-to-save, and
`commit` refuses to append without it. Every line's signature is checked
against the examiner's active public key before anything is written.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import json
import os
import stat
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from vhir_cli._platform import (
    O_CLOEXEC,
    O_NOFOLLOW,
    O_NONBLOCK,
    fsync_dir,
    is_reparse_or_symlink,
    lock_ex,
    unlock,
)
from vhir_cli.keys import (
    strict_unb64,
    validate_ed25519_public_bytes,
    validate_ed25519_signature_bytes,
)
from vhir_cli.rfc3161 import jcs_canonicalize as jcs_canonicalize

LEDGER_DIR = Path("/var/lib/vhir/ledger")
VERSION = 5
VIEW = 3
DECISIONS = ("approve", "reject", "edit", "reattest", "attest")
TYPES = ("finding", "timeline", "ioc")
_STATUS_AFTER = ("APPROVED", "REJECTED", "DRAFT")


class LedgerError(Exception):
    """A ledger write that didn't happen. Nothing was written, except for
    LedgerTorn, which says part of the write may be left in the chain."""


class LedgerMoved(LedgerError):
    """The chain's head isn't the one the bodies were prepared on (LEDGER_MOVED)."""


class LedgerBusy(LedgerError):
    """Another writer held the case lock past the timeout (LEDGER_BUSY)."""


class LedgerTorn(LedgerError):
    """A failed append that couldn't be cut back: the chain may hold part of it."""


class LockDirMissing(LedgerError):
    """The ledger folder is missing or can't be written."""


class LockNotHeld(LedgerError):
    """`commit` was called without holding this case's lock."""


class CaseCopy(LedgerError):
    """This box's chain for the case id begins in another case folder (CASE_COPY)."""


def copy_text(case_id: str) -> str:
    return (
        f"This folder is a copy of case {case_id}; this box's signed chain for "
        f"{case_id} belongs to the original. Signing here would extend {case_id}'s "
        "chain. Sign in the original folder. If the original is gone, restore the "
        "backup as the case, in its own place; work done only in this copy isn't "
        "carried over."
    )


def bound_uuid(lines: list[tuple[int, str, dict | None]]) -> str | None:
    """The case folder the chain's first line binds (its `case_uuid`), or None
    for a chain begun before folders were bound, or none yet."""
    first = lines[0][2] if lines else None
    if not first or first.get("seq") != 1:
        return None
    value = first.get("case_uuid")
    return value if isinstance(value, str) else None


CHAIN_UNREADABLE = (
    "This case's signed chain can't be read; signing is disabled; run "
    "`vhir review --verify`."
)


def first_signed_text(case_id: str, where: str | None = None) -> str:
    """The refusal for a folder with no identity whose case already signed
    elsewhere (cases upgraded from 0.6.4 had none until their first signing).
    `where`: the folder this box recorded for the chain's identity."""
    if where:
        return (
            f"This case's signed record belongs to {where}, which signed first. "
            f"Continue there, or move this folder aside and move {where} to this "
            "location."
        )
    return (
        f"This folder is a copy of case {case_id}: the folder that signed first holds "
        "this case's signed record; continue there."
    )


def copy_problem(case_id: str, case_uuid: str | None) -> str:
    """`copy_text` when this box's chain for `case_id` binds a case folder
    other than the one whose identity is `case_uuid`; CHAIN_UNREADABLE when
    the chain can't be read (or isn't UTF-8); else "". Read-only; never raises."""
    try:
        bound = bound_uuid(read_lines(chain_path(case_id)))
    except (OSError, ValueError):  # unreadable, not UTF-8, a bad case id
        return CHAIN_UNREADABLE
    if bound is None or bound == case_uuid:
        return ""
    return first_signed_text(case_id) if not case_uuid else copy_text(case_id)


class CaseRecordUnwritable(LedgerError):
    """This box's record of case folders couldn't be written (CASE_RECORD_UNWRITABLE)."""


class BadSignature(LedgerError):
    """A line's signature doesn't verify under the examiner's active key (BAD_SIGNATURE)."""


def validate_case_id(case_id: str) -> None:
    if (
        not case_id
        or case_id in (".", "..")
        or ".." in case_id
        or "/" in case_id
        or "\\" in case_id
        or any(ord(c) < 32 or ord(c) == 127 for c in case_id)
    ):
        raise ValueError(f"Invalid case ID: {case_id!r}")


def chain_path(case_id: str) -> Path:
    validate_case_id(case_id)
    return LEDGER_DIR / f"{case_id}.jsonl"


def lock_path(case_id: str) -> Path:
    validate_case_id(case_id)
    return LEDGER_DIR / f"{case_id}.lock"


def legacy_path(case_id: str) -> Path:
    from vhir_cli import verification

    validate_case_id(case_id)
    return verification.VERIFICATION_DIR / f"{case_id}.jsonl"


# --- Bodies and lines ---------------------------------------------------------


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant forbidden: {token!r}")


def strict_json_loads(raw: str) -> Any:
    """Parse JSON strictly rejecting duplicate object keys and NaN/Infinity."""
    return json.loads(
        raw,
        object_pairs_hook=_no_duplicate_pairs,
        parse_constant=_reject_nonfinite,
    )


def canonical(body: dict) -> bytes:
    return json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def body_hash(body: dict) -> str:
    return hashlib.sha256(canonical(body)).hexdigest()


def genesis_prev(case_id: str) -> str:
    return hashlib.sha256(f"vhir-ledger-genesis|{case_id}".encode()).hexdigest()


def chain_id(first_body: dict) -> str:
    """Return 32-hex (128-bit) chain_id for Ledger v5+ chains, preserving 16-hex
    for pre-v5 chains (`M-LOW-14` / `CV-04`)."""
    ver = first_body.get("v")
    width = (
        32 if isinstance(ver, int) and not isinstance(ver, bool) and ver >= 5 else 16
    )
    return body_hash(first_body)[:width]


def body_of(line: dict) -> dict:
    """A parsed line without its signature."""
    return {k: v for k, v in line.items() if k != "sig"}


def sign_body(body: dict, private: Ed25519PrivateKey) -> str:
    """The line for `body`: its canonical form with the signature added."""
    sig = base64.b64encode(private.sign(canonical(body))).decode("ascii")
    return canonical({**body, "sig": sig}).decode("ascii")


def signature_valid(line: dict) -> bool:
    """True when the line's signature verifies under a canonical, non-torsion
    Ed25519 public key and canonical RFC 8032 signature (`M-HIGH-14` / `CRYP-02`)."""
    try:
        pub_raw = strict_unb64(line["public_key"], expected_len=32)
        public = validate_ed25519_public_bytes(pub_raw)
        sig_raw = strict_unb64(line["sig"], expected_len=64)
        validate_ed25519_signature_bytes(sig_raw)
        public.verify(sig_raw, canonical(body_of(line)))
    except (InvalidSignature, KeyError, TypeError, ValueError):
        return False
    return True


def _read_regular_text(path: Path) -> str:
    if is_reparse_or_symlink(path):
        raise ValueError(f"{path} is a symbolic link")
    flags = os.O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise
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
        return b"".join(chunks).decode("utf-8")
    finally:
        os.close(fd)


def read_lines(path: Path) -> list[tuple[int, str, dict | None]]:
    """`(line number, text, parsed or None)` for every non-empty line."""
    try:
        text = _read_regular_text(Path(path))
    except FileNotFoundError:
        return []
    out: list[tuple[int, str, dict | None]] = []
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            parsed = strict_json_loads(raw)
        except (ValueError, RecursionError):
            parsed = None
        out.append((n, raw, parsed if isinstance(parsed, dict) else None))
    return out


def head_of(lines: list[tuple[int, str, dict | None]]) -> tuple[int, str] | None:
    """`(seq, hash)` of the chain's last line, or None for an empty chain."""
    if not lines:
        return None
    last = lines[-1][2]
    if last is None or not isinstance(last.get("seq"), int):
        raise LedgerError(
            "the ledger's last line is incomplete or doesn't parse; nothing was written. "
            "Restore it from a copy."
        )
    return last["seq"], body_hash(body_of(last))


def current_head(case_id: str) -> tuple[int, str] | None:
    return head_of(read_lines(chain_path(case_id)))


def format_head(case_id: str, head: tuple[Any, Any], chain: str = "") -> str:
    """The printed head, at full length."""
    where = f" {chain}" if chain else ""
    return f"Ledger head {case_id}{where}: seq {head[0]} sha256:{head[1]}"


def _genesis(case_id: str) -> dict:
    """The 0.6 ledger beside this case, frozen by length and hash."""
    try:
        data = legacy_path(case_id).read_bytes()
    except FileNotFoundError:
        data = b""
    return {
        "legacy_sha256": hashlib.sha256(data).hexdigest(),
        "legacy_bytes": len(data),
    }


def _supersedes(
    lines: list[tuple[int, str, dict | None]],
    examiner: str,
    public_b64: str,
    retired: list[str],
) -> list[str]:
    """The retired fingerprints to name in this key's line in this chain:
    those of `retired` that signed a line of `examiner` here and have not
    already been declared superseded by `signing` on an earlier line of this
    chain (`M-HIGH-16` / `LEDG-01`), never the signing key itself."""
    from vhir_cli.keys import fingerprint

    def fp(line: dict) -> str | None:
        try:
            return fingerprint(strict_unb64(line["public_key"], expected_len=32))
        except (KeyError, TypeError, ValueError):
            return None

    mine = [p for _, _, p in lines if p and p.get("examiner") == examiner]
    signing = fingerprint(strict_unb64(public_b64, expected_len=32))
    already_declared = {
        s
        for p in mine
        if fp(p) == signing
        for s in (p.get("supersedes") or [])
        if isinstance(s, str)
    }
    used = {fp(p) for p in mine}
    return [
        r for r in retired if r in used and r != signing and r not in already_declared
    ]


def prepare(
    case_id: str,
    decisions: list[dict],
    examiner: str,
    public_key: str,
    mode: str,
    at: str,
    *,
    head: tuple[int, str] | None = None,
    retired: list[str] | None = None,
    prior_chains: list[dict] | None = None,
    case_uuid: str | None = None,
) -> list[dict]:
    """The bodies for `decisions`, chained from the box chain's head (read
    now, or `head` as pinned by a portal challenge). Pure apart from reading
    the chain and, for a first line, the 0.6 ledger."""
    from vhir_cli import __version__

    if mode not in ("cli", "portal"):
        raise ValueError(f"mode {mode!r}")
    lines = read_lines(chain_path(case_id))
    bound = bound_uuid(lines)
    if bound is not None and bound != case_uuid:
        raise CaseCopy(copy_text(case_id))
    if head is None:
        head = head_of(lines)
    seq, prev = (head[0], head[1]) if head else (0, genesis_prev(case_id))
    supersedes = _supersedes(lines, examiner, public_key, list(retired or []))
    bodies: list[dict] = []
    for d in decisions:
        if d["decision"] not in DECISIONS or d["type"] not in TYPES:
            raise ValueError(f"decision {d['decision']!r} on a {d['type']!r}")
        if d["status_after"] not in _STATUS_AFTER:
            raise ValueError(f"status_after {d['status_after']!r}")
        checked = {
            **_checked_fields(d),
            **_rejection_field(d),
            **_peer_field(d),
        }
        snapshot = d["content_snapshot"]
        seq += 1
        body: dict[str, Any] = {
            "v": VERSION,
            "view": VIEW,
            "vhir_version": __version__,
            "seq": seq,
            "prev": prev,
            "case_id": case_id,
            "item_id": d["item_id"],
            "type": d["type"],
            "decision": d["decision"],
            "status_after": d["status_after"],
            "coupled_from": d.get("coupled_from"),
            "examiner": examiner,
            "at": at,
            "mode": mode,
            "public_key": public_key,
            "content_sha256": hashlib.sha256(snapshot.encode("utf-8")).hexdigest(),
            "content_snapshot": snapshot,
            **checked,
        }
        if seq == 1:
            body["genesis"] = _genesis(case_id)
            if case_uuid:
                body["case_uuid"] = case_uuid
        if not bodies:
            if supersedes:
                body["supersedes"] = supersedes
            if prior_chains:
                body["prior_chains"] = prior_chains
        bodies.append(body)
        prev = body_hash(body)
    return bodies


def _checked_fields(d: dict) -> dict:
    """`checks` and `approval_override_reason` for a decision's line, or
    ValueError naming the field when the combination is wrong."""
    allows_checks = (
        d["status_after"] == "APPROVED"
        and d["type"] in ("finding", "timeline")
        and not d.get("coupled_from")
    )
    requires_checks = allows_checks and d["decision"] == "approve"
    checks, reason = d.get("checks"), d.get("approval_override_reason")
    if not allows_checks:
        if checks is not None:
            raise ValueError("checks on a line that isn't a direct approval")
        if reason is not None:
            raise ValueError(
                "approval_override_reason on a line that isn't a direct approval"
            )
        return {}
    if not requires_checks and checks is None and reason is None:
        return {}
    if not isinstance(checks, dict) or checks.get("result") not in (
        "ok",
        "failed",
        "not-applicable",
    ):
        raise ValueError("checks: a direct approval needs the approval checks' result")
    if checks["result"] == "failed":
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(
                "approval_override_reason: failed checks need a typed reason"
            )
        return {"checks": checks, "approval_override_reason": reason}
    if reason is not None:
        raise ValueError("approval_override_reason without a failed check")
    return {"checks": checks}


def _rejection_field(d: dict) -> dict:
    """`rejection_reason` for a reject line that has one, or ValueError
    naming the field when it isn't text or the line isn't a reject."""
    reason = d.get("rejection_reason")
    if reason is None:
        return {}
    if not isinstance(reason, str):
        raise ValueError("rejection_reason: a reason is text")
    if d["decision"] != "reject":
        raise ValueError("rejection_reason on a line that isn't a reject")
    return {"rejection_reason": reason} if reason else {}


def _peer_field(d: dict) -> dict:
    """`peer_reason` for a peer co-signature (`attest`) line."""
    reason = d.get("peer_reason")
    if reason is None:
        return {}
    if not isinstance(reason, str):
        raise ValueError("peer_reason: a reason is text")
    if d["decision"] != "attest":
        raise ValueError("peer_reason on a line that isn't a peer attestation")
    return {"peer_reason": reason} if reason else {}


# --- The case lock --------------------------------------------------------------


class CaseLock:
    """Exclusive cross-platform lock on `{case_id}.lock`, held from a writer's
    load to its save."""

    def __init__(
        self,
        case_id: str,
        timeout: float | None = None,
        on_wait: Callable[[], None] | None = None,
        poll: float = 0.05,
    ):
        self.case_id = case_id
        self.timeout = timeout
        self.on_wait = on_wait
        self.poll = poll
        self.fd: int | None = None

    @property
    def held(self) -> bool:
        return self.fd is not None

    def acquire(self) -> CaseLock:
        path = lock_path(self.case_id)
        try:
            fd = os.open(
                str(path), os.O_CREAT | os.O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600
            )
        except OSError as e:
            raise LockDirMissing(
                f"the case lock directory {LEDGER_DIR}/ is missing or not writable "
                f"({e.strerror or e}); `vhir update`, run by the examiner, "
                f"creates it"
            ) from e
        deadline = None if self.timeout is None else time.monotonic() + self.timeout
        waited = False
        while True:
            try:
                lock_ex(fd, nonblocking=True)
                break
            except (BlockingIOError, PermissionError, OSError) as exc:
                if (
                    isinstance(exc, OSError)
                    and not isinstance(exc, (BlockingIOError, PermissionError))
                    and exc.errno not in (errno.EAGAIN, errno.EACCES)
                ):
                    os.close(fd)
                    raise
                if deadline is not None and time.monotonic() >= deadline:
                    os.close(fd)
                    raise LedgerBusy(
                        f"another writer held the case lock for {self.case_id} "
                        f"for {self.timeout:g}s; nothing was written"
                    ) from None
                if not waited and self.on_wait:
                    self.on_wait()
                waited = True
                time.sleep(self.poll)
        self.fd = fd
        return self

    def release(self) -> None:
        if self.fd is not None:
            try:
                unlock(self.fd)
            finally:
                os.close(self.fd)
                self.fd = None

    def __enter__(self) -> CaseLock:
        return self.acquire()

    def __exit__(self, *exc: object) -> None:
        self.release()


def case_lock(case_id: str, timeout: float | None = None, on_wait=None) -> CaseLock:
    return CaseLock(case_id, timeout=timeout, on_wait=on_wait)


# --- The one writer -------------------------------------------------------------


def commit(
    lock: CaseLock,
    bodies: list[dict],
    lines: list[str],
    active_public_key: str,
    before_write=None,
) -> tuple[int, str]:
    """Append `lines` (the signed `bodies`) to the case's chain and return the
    new head. The caller holds `lock`; this never takes it."""
    if not isinstance(lock, CaseLock) or not lock.held:
        raise LockNotHeld("the case lock must be held to write the ledger")
    if not bodies or len(bodies) != len(lines):
        raise ValueError("one signed line per body")
    case_id = lock.case_id
    if any(b.get("case_id") != case_id for b in bodies):
        raise LockNotHeld("the bodies are for another case than the lock")
    path = chain_path(case_id)
    if is_reparse_or_symlink(path):
        raise LedgerError(f"refusing to write through symbolic link: {path}")
    try:
        existing = path.read_bytes()
    except FileNotFoundError:
        existing = b""
    lead = ""  # never glue a line onto one that lacks its newline
    if existing and not existing.endswith(b"\n"):
        try:
            strict_json_loads(existing.rsplit(b"\n", 1)[-1].decode("utf-8"))
        except ValueError:
            raise LedgerError(
                f"the ledger's last line is incomplete ({path}); nothing was written. "
                "Restore it from a copy."
            ) from None
        lead = "\n"
    head = head_of(read_lines(path))
    seq, prev = (head[0], head[1]) if head else (0, genesis_prev(case_id))
    if bodies[0].get("seq") != seq + 1 or bodies[0].get("prev") != prev:
        raise LedgerMoved(
            f"the ledger for {case_id} moved since these decisions were prepared"
        )
    for before, after in zip(bodies, bodies[1:], strict=False):
        b_seq = before.get("seq")
        if (
            not isinstance(b_seq, int)
            or after.get("seq") != b_seq + 1
            or after.get("prev") != body_hash(before)
        ):
            raise ValueError("the bodies don't follow one another")
    for body, text in zip(bodies, lines, strict=True):
        try:
            line = strict_json_loads(text)
        except ValueError:
            raise BadSignature("a signed line doesn't parse") from None
        if (
            not isinstance(line, dict)
            or text != canonical(line).decode("ascii")
            or canonical(body_of(line)) != canonical(body)
            or body.get("public_key") != active_public_key
            or not signature_valid(line)
        ):
            raise BadSignature(f"the signature on {body.get('item_id')} doesn't verify")
    if before_write is not None:
        before_write()
    LEDGER_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    was_absent = not path.exists()
    size = 0 if was_absent else path.stat().st_size
    fd = os.open(
        path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600
    )
    try:
        with os.fdopen(fd, "a", encoding="ascii") as f:
            f.write(lead)
            for text in lines:
                f.write(text + "\n")
            f.flush()
            os.fsync(f.fileno())
        if was_absent:
            fsync_dir(LEDGER_DIR)
    except BaseException:
        _cut_back(path, size)
        raise
    return int(bodies[-1]["seq"]), body_hash(bodies[-1])


def _cut_back(path: Path, size: int) -> None:
    """Truncate the chain to `size` and make it durable, or LedgerTorn."""
    try:
        with open(path, "r+b") as f:
            f.truncate(size)
            f.flush()
            os.fsync(f.fileno())
    except OSError as e:
        raise LedgerTorn(
            f"a write to {path} failed and couldn't be cut back ({e}); it may hold part "
            "of that write. Restore it from a copy before signing again."
        ) from e
