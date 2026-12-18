"""Gate 3 second-order hardening regressions (M5 iteration 3).

- `vhir-verify.py` fails closed on hostile ledger lines: a validly signed line
  with an unknown `view`, a non-list `prior_chains` / `supersedes`, or an
  unhashable `examiner` never raises a traceback, and an item whose deciding
  line carries a forged signature is never reported `VALID`.
- A peer co-signature (`attest`) on an item that is not APPROVED, and not
  superseded by the item's latest primary decision, fails verification in both
  verifiers instead of exiting 0.
- CASE/UCO and STIX exports require a fully anchored verification (exit 0), and
  an unanchored key never becomes an exported examiner identity.
- `vhir todo` refuses entries with a non-string `todo_id` or malformed `notes`
  on write, and lists non-string cells without crashing.
- `vhir setup join-code` names a corrupt (non-UTF-8, non-mapping) gateway.yaml or
  config.yaml and exits 1 cleanly.
- `vhir restore --target` refuses a target that is itself a symbolic link
  (dangling, to a folder, or to a file) without following, replacing or
  writing through it, and a target whose parent path holds a non-directory
  exits 1 with a message instead of a traceback.
- The shell and Windows client installers, joined over HTTPS, never take the
  join reply's address at plain HTTP (or any other non-HTTPS scheme): they keep
  the address joined through, so the gateway token is never sent in clear.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import types
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

import vhir_cli.commands.backup as backup_cmd
from vhir_cli import (
    case_io,
    exporters,
    keys,
    ledger,
    ledger_verify,
    standalone_verifier,
)
from vhir_cli.commands import join
from vhir_cli.commands.todo import cmd_todo
from vhir_cli.ledger_verify import parse_pin, verify_case

from .test_client_scripts_gateway_url import (
    PWSH,
    REPO,
    SCRIPTS,
    SIFT,
    _ps1_join,
    _sh_join,
)
from .test_restore_destination_and_manifest import _args as _restore_args
from .test_restore_destination_and_manifest import _backup as _restore_backup

CASE_ID = "INC-GATE3"
AT1 = "2026-11-01T10:00:00+00:00"
AT2 = "2026-11-01T10:05:00+00:00"
AT3 = "2026-11-01T10:10:00+00:00"


def _pub(priv: ed25519.Ed25519PrivateKey) -> str:
    return keys.b64(keys.public_raw(priv))


def _fp(priv: ed25519.Ed25519PrivateKey) -> str:
    return keys.fingerprint(keys.public_raw(priv))


def _finding(fid: str, **stamps: Any) -> dict[str, Any]:
    return {
        "id": fid,
        "title": f"Finding {fid}",
        "observation": "Outbound beacon",
        "interpretation": "C2",
        "confidence": "HIGH",
        **stamps,
    }


class SignedLedger:
    """Hand-signed v5 chains for one case: each chain a list of signed lines."""

    def __init__(self, case_dir: Path, case_id: str = CASE_ID) -> None:
        self.case_dir = case_dir
        self.case_id = case_id
        self.chains: dict[str, list[dict[str, Any]]] = {}

    def add(
        self,
        chain: str,
        priv: ed25519.Ed25519PrivateKey,
        examiner: Any,
        item: dict[str, Any],
        decision: str,
        status_after: str,
        at: str,
        *,
        prior: list[dict[str, Any]] | None = None,
        extra: dict[str, Any] | None = None,
        signer: ed25519.Ed25519PrivateKey | None = None,
    ) -> dict[str, Any]:
        lines = self.chains.setdefault(chain, [])
        seq = len(lines) + 1
        prev = (
            ledger.body_hash(ledger.body_of(lines[-1]))
            if lines
            else ledger.genesis_prev(self.case_id)
        )
        snap = case_io.signed_text(item, "finding", 3)
        body: dict[str, Any] = {
            "v": 5,
            "view": 3,
            "seq": seq,
            "prev": prev,
            "case_id": self.case_id,
            "item_id": item["id"],
            "type": "finding",
            "decision": decision,
            "status_after": status_after,
            "coupled_from": None,
            "examiner": examiner,
            "at": at,
            "mode": "cli",
            "public_key": _pub(priv),
            "content_sha256": hashlib.sha256(snap.encode("utf-8")).hexdigest(),
            "content_snapshot": snap,
            "checks": {"result": "not-applicable", "items": []},
        }
        if seq == 1:
            body["genesis"] = {
                "legacy_sha256": hashlib.sha256(b"").hexdigest(),
                "legacy_bytes": 0,
            }
        if prior:
            body["prior_chains"] = prior
        body.update(extra or {})
        sig = keys.b64((signer or priv).sign(ledger.canonical(body)))
        line = {**body, "sig": sig}
        lines.append(line)
        return line

    def ref(self, chain: str) -> dict[str, Any]:
        lines = self.chains[chain]
        return {
            "chain_id": ledger.chain_id(ledger.body_of(lines[0])),
            "head_seq": len(lines),
            "head_hash": ledger.body_hash(ledger.body_of(lines[-1])),
        }

    def write(self, findings: list[dict[str, Any]]) -> None:
        chains_dir = self.case_dir / "ledger" / "chains"
        chains_dir.mkdir(parents=True, exist_ok=True)
        (self.case_dir / "CASE.yaml").write_text(
            f"case_id: {self.case_id}\nstatus: open\n", encoding="utf-8"
        )
        (self.case_dir / "findings.json").write_text(
            json.dumps(findings), encoding="utf-8"
        )
        (self.case_dir / "timeline.json").write_text("[]", encoding="utf-8")
        for lines in self.chains.values():
            cid = ledger.chain_id(ledger.body_of(lines[0]))
            (chains_dir / f"{cid}.jsonl").write_bytes(
                b"".join(ledger.canonical(ln) + b"\n" for ln in lines)
            )


def _run_verifier(case_dir: Path, *extra: str) -> tuple[int, dict[str, Any], str]:
    vpath = standalone_verifier.write_standalone_verifier(case_dir / "vhir-verify.py")
    proc = subprocess.run(
        [sys.executable, "-I", "-B", str(vpath), str(case_dir), "--json", *extra],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert "Traceback" not in proc.stderr, proc.stderr
    return proc.returncode, json.loads(proc.stdout), proc.stderr


def _verifier_namespace() -> dict[str, Any]:
    ns: dict[str, Any] = {"__name__": "vhir_verify_under_test"}
    exec(  # noqa: S102 - the generated verifier's own source, under test
        compile(
            standalone_verifier.STANDALONE_VERIFIER_SOURCE, "vhir-verify.py", "exec"
        ),
        ns,
    )
    return ns


def _statuses(report: dict[str, Any]) -> dict[str, str]:
    return {iv["id"]: iv["status"] for iv in report["items"]}


def _codes(report: dict[str, Any]) -> set[str]:
    return {f["code"] for f in report["failures"]}


# ---------------------------------------------------------------------------
# 1. vhir-verify.py fails closed on hostile lines
# ---------------------------------------------------------------------------


def test_standalone_verifier_baseline_case_verifies_valid(tmp_path: Path) -> None:
    """Positive control: the hand-built ledger verifies, so failures below are
    caused by the single hostile change each makes."""
    k1 = ed25519.Ed25519PrivateKey.generate()
    f1 = _finding("F-001", status="APPROVED", approved_by="alice", approved_at=AT1)
    sl = SignedLedger(tmp_path / CASE_ID)
    sl.add("a", k1, "alice", f1, "approve", "APPROVED", AT1)
    sl.write([f1])
    code, report, _ = _run_verifier(sl.case_dir, "--expect-key", f"alice={_fp(k1)}")
    assert code == 0, report
    assert _statuses(report) == {"F-001": "VALID"}


def _hostile_view(sl: SignedLedger, k1, f1, f2) -> None:
    sl.add("a", k1, "alice", f1, "approve", "APPROVED", AT1, extra={"view": 99})


def _hostile_view_str(sl: SignedLedger, k1, f1, f2) -> None:
    sl.add("a", k1, "alice", f1, "approve", "APPROVED", AT1, extra={"view": "3"})


def _hostile_view_list(sl: SignedLedger, k1, f1, f2) -> None:
    sl.add("a", k1, "alice", f1, "approve", "APPROVED", AT1, extra={"view": [3]})


def _hostile_prior_int(sl: SignedLedger, k1, f1, f2) -> None:
    sl.add("a", k1, "alice", f1, "approve", "APPROVED", AT1, extra={"prior_chains": 5})


def _hostile_prior_unhashable(sl: SignedLedger, k1, f1, f2) -> None:
    bad = [{"chain_id": ["x"], "head_seq": 1, "head_hash": "0" * 64}]
    sl.add(
        "a", k1, "alice", f1, "approve", "APPROVED", AT1, extra={"prior_chains": bad}
    )


def _hostile_supersedes_int(sl: SignedLedger, k1, f1, f2) -> None:
    sl.add("a", k1, "alice", f1, "approve", "APPROVED", AT1, extra={"supersedes": 7})
    sl.add("a", k1, "alice", f2, "approve", "APPROVED", AT2)


def _hostile_examiner_dict(sl: SignedLedger, k1, f1, f2) -> None:
    sl.add("a", k1, {"name": "alice"}, f1, "approve", "APPROVED", AT1)


HOSTILE = {
    "view 99": _hostile_view,
    "view as a string": _hostile_view_str,
    "view as a list": _hostile_view_list,
    "prior_chains an int": _hostile_prior_int,
    "prior_chains with an unhashable chain_id": _hostile_prior_unhashable,
    "supersedes an int": _hostile_supersedes_int,
    "examiner an object": _hostile_examiner_dict,
}


@pytest.mark.parametrize("build", list(HOSTILE.values()), ids=list(HOSTILE))
def test_standalone_verifier_fails_closed_on_validly_signed_malformed_line(
    tmp_path: Path, build
) -> None:
    k1 = ed25519.Ed25519PrivateKey.generate()
    f1 = _finding("F-001", status="APPROVED", approved_by="alice", approved_at=AT1)
    f2 = _finding("F-002", status="APPROVED", approved_by="alice", approved_at=AT2)
    sl = SignedLedger(tmp_path / CASE_ID)
    build(sl, k1, f1, f2)
    sl.write([f1, f2])
    for pins in ((), ("--expect-key", f"alice={_fp(k1)}")):
        code, report, _ = _run_verifier(sl.case_dir, *pins)
        assert code == 2, report
        assert report["exit_code"] == 2
        assert "MALFORMED_LINE" in _codes(report), report
        assert _statuses(report).get("F-001") not in (None, "VALID"), report


def test_standalone_verifier_view_99_item_is_invalid_not_keyerror(
    tmp_path: Path,
) -> None:
    k1 = ed25519.Ed25519PrivateKey.generate()
    f1 = _finding("F-001", status="APPROVED", approved_by="alice", approved_at=AT1)
    sl = SignedLedger(tmp_path / CASE_ID)
    _hostile_view(sl, k1, f1, None)
    sl.write([f1])
    code, report, _ = _run_verifier(sl.case_dir)
    assert code == 2
    assert _statuses(report) == {"F-001": "INVALID"}
    assert "INVALID_SIGNED_LINE" in _codes(report)


@pytest.mark.parametrize("pure_python", [False, True], ids=["cryptography", "fallback"])
def test_forged_signature_item_verdict_is_invalid_never_valid(
    tmp_path: Path, pure_python: bool
) -> None:
    """The line names alice's real key, but its signature is mallory's: the
    case exits 2 and the item's own verdict is INVALID, never VALID."""
    k1 = ed25519.Ed25519PrivateKey.generate()
    mallory = ed25519.Ed25519PrivateKey.generate()
    f1 = _finding("F-001", status="APPROVED", approved_by="alice", approved_at=AT1)
    sl = SignedLedger(tmp_path / CASE_ID)
    sl.add("a", k1, "alice", f1, "approve", "APPROVED", AT1, signer=mallory)
    sl.write([f1])
    ns = _verifier_namespace()
    if pure_python:
        ns["_HAS_CRYPTO"] = False
    code, report = ns["verify_target"](sl.case_dir, expect_keys=[f"alice={_fp(k1)}"])
    assert code == 2
    assert "TAMPERED" in _codes(report)
    assert _statuses(report) == {"F-001": "INVALID"}


def test_retired_key_line_item_verdict_is_invalid(tmp_path: Path) -> None:
    """An item decided by a key its examiner retired on another chain is
    INVALID, not VALID, alongside the case-level RETIRED_KEY_USE."""
    k1 = ed25519.Ed25519PrivateKey.generate()
    k2 = ed25519.Ed25519PrivateKey.generate()
    f1 = _finding("F-001", status="APPROVED", approved_by="alice", approved_at=AT1)
    f2 = _finding("F-002", status="APPROVED", approved_by="alice", approved_at=AT2)
    f_evil = _finding("F-EVIL", status="APPROVED", approved_by="alice", approved_at=AT3)
    sl = SignedLedger(tmp_path / CASE_ID)
    sl.add("a", k1, "alice", f1, "approve", "APPROVED", AT1)
    sl.add(
        "b", k2, "alice", f2, "approve", "APPROVED", AT2,
        prior=[sl.ref("a")], extra={"supersedes": [_fp(k1)]},
    )  # fmt: skip
    sl.add("a", k1, "alice", f_evil, "approve", "APPROVED", AT3)
    sl.write([f1, f2, f_evil])
    code, report, _ = _run_verifier(
        sl.case_dir,
        "--expect-key",
        f"alice={_fp(k1)}",
        "--expect-key",
        f"alice={_fp(k2)}",
    )
    assert code == 2
    assert "RETIRED_KEY_USE" in _codes(report)
    assert _statuses(report)["F-EVIL"] == "INVALID"
    assert _statuses(report)["F-001"] == "VALID"


def test_standalone_main_fails_closed_on_an_unexpected_error(tmp_path: Path) -> None:
    ns = _verifier_namespace()

    def explode(*_a: Any, **_k: Any) -> Any:
        raise RecursionError("maximum recursion depth exceeded")

    ns["verify_target"] = explode
    out = io.StringIO()
    with redirect_stdout(out):
        code = ns["main"]([str(tmp_path), "--json"])
    assert code == 2
    report = json.loads(out.getvalue())
    assert report["exit_code"] == 2 and report["items"] == []
    assert _codes(report) == {"VERIFIER_ERROR"}


# ---------------------------------------------------------------------------
# 2. Peer co-signature on a non-APPROVED item; anchored exports
# ---------------------------------------------------------------------------


@pytest.fixture
def isolated_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from vhir_cli import rfc3161, verification

    store = tmp_path / "var_lib_vhir"
    for sub in ("keys", "ledger", "verification"):
        (store / sub).mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(keys, "KEYS_DIR", store / "keys")
    monkeypatch.setattr(ledger, "LEDGER_DIR", store / "ledger")
    monkeypatch.setattr(rfc3161, "LEDGER_DIR", store / "ledger")
    monkeypatch.setattr(verification, "VERIFICATION_DIR", store / "verification")
    monkeypatch.setenv("HOME", str(tmp_path))
    return store


def _rejected_with_attest(case_dir: Path, *, stray: bool):
    """alice approves F-001, bob co-signs it, alice rejects it. `stray`: bob's
    co-signature comes after the reject (it references alice's reject line)
    instead of before it."""
    alice = ed25519.Ed25519PrivateKey.generate()
    bob = ed25519.Ed25519PrivateKey.generate()
    approved = _finding(
        "F-001", status="APPROVED", approved_by="alice", approved_at=AT1
    )
    rejected = _finding(
        "F-001", status="REJECTED", rejected_by="alice", rejected_at=AT3,
        rejection_reason="duplicate",
    )  # fmt: skip
    sl = SignedLedger(case_dir)
    sl.add("alice", alice, "alice", approved, "approve", "APPROVED", AT1)
    if stray:
        sl.add(
            "alice", alice, "alice", rejected, "reject", "REJECTED", AT3,
            extra={"rejection_reason": "duplicate"},
        )  # fmt: skip
        sl.add(
            "bob", bob, "bob", approved, "attest", "APPROVED", AT2,
            prior=[sl.ref("alice")],
        )  # fmt: skip
    else:
        sl.add(
            "bob", bob, "bob", approved, "attest", "APPROVED", AT2,
            prior=[sl.ref("alice")],
        )  # fmt: skip
        sl.add(
            "alice", alice, "alice", rejected, "reject", "REJECTED", AT3,
            prior=[sl.ref("bob")], extra={"rejection_reason": "duplicate"},
        )  # fmt: skip
    sl.write([rejected])
    return alice, bob


def test_attest_superseded_by_a_reject_verifies_cleanly(
    tmp_path: Path, isolated_store: Path
) -> None:
    case_dir = tmp_path / CASE_ID
    alice, bob = _rejected_with_attest(case_dir, stray=False)
    pins = [parse_pin(f"alice={_fp(alice)}"), parse_pin(f"bob={_fp(bob)}")]
    result = verify_case(case_dir, expect_keys=pins)
    assert result.exit_code == 0, (
        result.failures,
        [(v.item_id, v.status) for v in result.items],
    )
    code, report, _ = _run_verifier(
        case_dir,
        "--expect-key",
        f"alice={_fp(alice)}",
        "--expect-key",
        f"bob={_fp(bob)}",
    )
    assert code == 0, report


def test_standalone_verifier_never_says_valid_for_an_unpinned_key(
    tmp_path: Path,
) -> None:
    """Regression: with no --expect-key, vhir-verify.py reported every item
    VALID (exit 0) for whatever key signed it, so a case re-signed end to end
    with a fresh key under the examiner's name passed, while `vhir review
    --verify` reported it UNANCHORED (exit 3)."""
    forger = ed25519.Ed25519PrivateKey.generate()
    f1 = _finding("F-001", status="APPROVED", approved_by="alice", approved_at=AT1)
    sl = SignedLedger(tmp_path / CASE_ID)
    sl.add("a", forger, "alice", f1, "approve", "APPROVED", AT1)
    sl.write([f1])

    code, report, _ = _run_verifier(sl.case_dir)
    assert code == 3
    assert _statuses(report) == {"F-001": "UNANCHORED"}
    assert report["unanchored"] == [f"alice {_fp(forger)}"]

    vpath = sl.case_dir / "vhir-verify.py"
    text = subprocess.run(
        [sys.executable, "-I", "-B", str(vpath), str(sl.case_dir)],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert text.returncode == 3
    assert "Item F-001: UNANCHORED" in text.stdout
    assert f"UNANCHORED KEY: alice {_fp(forger)}" in text.stderr
    assert "--expect-key" in text.stderr

    # The examiner's real key, recorded off this machine, exposes the forgery.
    real = ed25519.Ed25519PrivateKey.generate()
    code, report, _ = _run_verifier(sl.case_dir, "--expect-key", f"alice={_fp(real)}")
    assert code == 2
    assert "KEY_NOT_PINNED" in _codes(report)

    # The right pin verifies cleanly.
    code, report, _ = _run_verifier(sl.case_dir, "--expect-key", f"alice={_fp(forger)}")
    assert code == 0 and _statuses(report) == {"F-001": "VALID"}

    # Internal consistency only, asked for by name, and said so.
    lenient = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            str(vpath),
            str(sl.case_dir),
            "--allow-unanchored",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert lenient.returncode == 0
    assert "Item F-001: VALID" in lenient.stdout
    assert "--allow-unanchored" in lenient.stderr and "WARNING" in lenient.stderr

    # --strict-anchors (accepted for compatibility) wins over --allow-unanchored.
    code, _, _ = _run_verifier(sl.case_dir, "--allow-unanchored", "--strict-anchors")
    assert code == 3


def test_attest_on_a_rejected_item_after_the_reject_fails_both_verifiers(
    tmp_path: Path, isolated_store: Path
) -> None:
    case_dir = tmp_path / CASE_ID
    alice, bob = _rejected_with_attest(case_dir, stray=True)
    pins = [parse_pin(f"alice={_fp(alice)}"), parse_pin(f"bob={_fp(bob)}")]
    result = verify_case(case_dir, expect_keys=pins)
    assert result.exit_code == 2
    verdict = result.verdict("F-001")
    assert verdict is not None and verdict.status == "UNSIGNED_STATUS"
    assert "not APPROVED" in verdict.label
    code, report, _ = _run_verifier(
        case_dir,
        "--expect-key",
        f"alice={_fp(alice)}",
        "--expect-key",
        f"bob={_fp(bob)}",
    )
    assert code == 2
    assert _statuses(report) == {"F-001": "UNSIGNED_STATUS"}


def test_exports_are_withheld_when_verification_is_unanchored(
    tmp_path: Path, isolated_store: Path
) -> None:
    """alice's key is neither held here nor pinned: verification exits 3, and
    neither exporter emits a partial bundle."""
    case_dir = tmp_path / CASE_ID
    alice = ed25519.Ed25519PrivateKey.generate()
    f1 = _finding("F-001", status="APPROVED", approved_by="alice", approved_at=AT1)
    sl = SignedLedger(case_dir)
    sl.add("alice", alice, "alice", f1, "approve", "APPROVED", AT1)
    sl.write([f1])
    assert verify_case(case_dir).exit_code == 3
    with pytest.raises(exporters.ExportersWithheldError, match="not anchored"):
        exporters.export_case_uco(case_dir)
    with pytest.raises(exporters.ExportersWithheldError, match="not anchored"):
        exporters.export_stix21(case_dir)


def test_case_uco_identities_come_only_from_anchored_keys(
    tmp_path: Path, isolated_store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """alice's key is held here; mallory's co-signature on F-001 (later
    rejected by alice) is unanchored. The case verifies (exit 0), and the
    export names alice but never mallory."""
    case_dir = tmp_path / CASE_ID
    alice = ed25519.Ed25519PrivateKey.generate()
    mallory = ed25519.Ed25519PrivateKey.generate()
    alice_fp = _fp(alice)
    monkeypatch.setattr(
        ledger_verify, "_held", lambda _reg, ex, fp: ex == "alice" and fp == alice_fp
    )
    approved = _finding(
        "F-001", status="APPROVED", approved_by="alice", approved_at=AT1
    )
    rejected = _finding(
        "F-001", status="REJECTED", rejected_by="alice", rejected_at=AT3,
        rejection_reason="duplicate",
    )  # fmt: skip
    f2 = _finding("F-002", status="APPROVED", approved_by="alice", approved_at=AT2)
    sl = SignedLedger(case_dir)
    sl.add("alice", alice, "alice", approved, "approve", "APPROVED", AT1)
    sl.add(
        "mallory", mallory, "mallory", approved, "attest", "APPROVED", AT2,
        prior=[sl.ref("alice")],
    )  # fmt: skip
    sl.add(
        "alice", alice, "alice", rejected, "reject", "REJECTED", AT3,
        prior=[sl.ref("mallory")], extra={"rejection_reason": "duplicate"},
    )  # fmt: skip
    sl.add("alice", alice, "alice", f2, "approve", "APPROVED", AT2)
    sl.write([rejected, f2])
    result = verify_case(case_dir)
    assert result.exit_code == 0, (
        result.failures,
        [(v.item_id, v.status) for v in result.items],
    )
    assert {k["examiner"] for k in result.keys} == {"alice", "mallory"}
    uco = exporters.export_case_uco(case_dir)
    names = {
        node.get("uco-core:name")
        for node in uco["uco-core:object"]
        if node.get("@type") == "uco-identity:Identity"
    }
    assert names == {"alice"}


# ---------------------------------------------------------------------------
# 5. vhir todo and vhir setup join-code on malformed local files
# ---------------------------------------------------------------------------


@pytest.fixture
def todo_case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    case_path = tmp_path / "INC-TODO"
    case_path.mkdir()
    (case_path / "CASE.yaml").write_text("case_id: INC-TODO\nstatus: open\n")
    monkeypatch.setenv("VHIR_CASE_DIR", str(case_path))
    monkeypatch.setenv("VHIR_EXAMINER", "tester")
    return case_path


IDENTITY = {"examiner": "tester", "analyst": "tester", "os_user": "tester"}
BAD_TODOS = {
    "an int todo_id": [{"todo_id": 5, "status": "open"}],
    "a null todo_id": [{"todo_id": None, "status": "open"}],
    "notes a string": [{"todo_id": "TODO-tester-001", "notes": "text"}],
    "notes an object": [{"todo_id": "TODO-tester-001", "notes": {"a": 1}}],
    "notes holding a string": [{"todo_id": "TODO-tester-001", "notes": ["text"]}],
}
WRITES = {
    "add": Namespace(
        case=None,
        todo_action="add",
        description="d",
        assignee="",
        priority="medium",
        finding=None,
    ),  # fmt: skip
    "update --note": Namespace(
        case=None,
        todo_action="update",
        todo_id="TODO-tester-001",
        note="n",
        assignee=None,
        priority=None,
    ),  # fmt: skip
    "complete": Namespace(case=None, todo_action="complete", todo_id="TODO-tester-001"),
}


@pytest.mark.parametrize("todos", list(BAD_TODOS.values()), ids=list(BAD_TODOS))
@pytest.mark.parametrize("args", list(WRITES.values()), ids=list(WRITES))
def test_todo_writes_refuse_malformed_entries_and_leave_the_file(
    todo_case: Path, capsys: pytest.CaptureFixture[str], todos, args
) -> None:
    raw = json.dumps(todos)
    (todo_case / "todos.json").write_text(raw)
    with pytest.raises(SystemExit) as exc:
        cmd_todo(args, IDENTITY)
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert err.startswith("Error: todos.json") and "refusing to overwrite it" in err
    assert (todo_case / "todos.json").read_text() == raw


def test_todo_list_shows_non_string_cells_without_crashing(
    todo_case: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (todo_case / "todos.json").write_text(
        json.dumps(
            [
                {
                    "todo_id": "TODO-tester-001",
                    "status": "open",
                    "priority": ["high"],
                    "assignee": {"name": "jane"},
                    "description": 7,
                }
            ]
        )
    )
    cmd_todo(Namespace(case=None, todo_action=None, all=False, assignee=""), IDENTITY)
    out = capsys.readouterr().out.splitlines()
    row = next(line for line in out if line.startswith("TODO-tester-001"))
    assert (
        "['high']" in row and "{'name': 'jane'}" in row and row.rstrip().endswith("7")
    )


def test_todo_update_still_appends_to_well_formed_notes(todo_case: Path) -> None:
    (todo_case / "todos.json").write_text(
        json.dumps([{"todo_id": "TODO-tester-001", "status": "open", "notes": []}])
    )
    cmd_todo(WRITES["update --note"], IDENTITY)
    saved = json.loads((todo_case / "todos.json").read_text())
    assert [n["note"] for n in saved[0]["notes"]] == ["n"]


@pytest.fixture
def vhir_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(join.Path, "home", staticmethod(lambda: home))
    monkeypatch.setenv("VHIR_STATIC_IP_SETTLED", "1")
    return home


CORRUPT = {
    "bad UTF-8": (b'gateway_token: "\xff\xfe"\n', "is not valid UTF-8"),
    "a list": (b"- a\n- b\n", "does not hold a YAML mapping"),
    "bad YAML": (b"api_keys: [unclosed\n", "is not valid YAML"),
}


@pytest.mark.parametrize(("data", "why"), list(CORRUPT.values()), ids=list(CORRUPT))
@pytest.mark.parametrize("name", ["gateway.yaml", "config.yaml"])
def test_join_code_names_a_corrupt_config_and_exits_1(
    vhir_home: Path,
    capsys: pytest.CaptureFixture[str],
    name: str,
    data: bytes,
    why: str,
) -> None:
    (vhir_home / ".vhir" / name).write_bytes(data)
    with pytest.raises(SystemExit) as exc:
        join.cmd_setup_join_code(Namespace(revoke=False), {})
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert f"WARNING: {vhir_home / '.vhir' / name} {why}" in err
    assert "; skipping it." in err
    assert "No gateway token found" in err


def test_join_code_token_still_read_past_a_corrupt_gateway_yaml(
    vhir_home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (vhir_home / ".vhir" / "gateway.yaml").write_bytes(b'api_keys:\n  "\xff": x\n')
    (vhir_home / ".vhir" / "config.yaml").write_text('gateway_token: "vhir_gw_abc"\n')
    assert join._get_local_gateway_token() == "vhir_gw_abc"
    assert "gateway.yaml is not valid UTF-8; skipping it." in capsys.readouterr().err


def test_rebind_check_treats_a_corrupt_gateway_yaml_as_not_localhost(
    vhir_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vhir_cli import gateway

    (vhir_home / ".vhir" / "gateway.yaml").write_bytes(b'gateway:\n  host: "\xff"\n')
    checked: list[bool] = []

    def health(_deadline: Any, once: bool = False) -> Any:
        checked.append(once)
        return Namespace(ok=True, reason="", fix="")

    monkeypatch.setattr(gateway, "wait_for_health", health)
    join._ensure_remote_binding()
    assert checked == [True]


def test_gateway_config_that_is_not_a_mapping_gives_the_default_url(
    vhir_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vhir_cli import gateway

    monkeypatch.setattr(gateway.Path, "home", staticmethod(lambda: vhir_home))
    monkeypatch.setattr(gateway, "hand_over_older_update", lambda: None)
    (vhir_home / ".vhir" / "gateway.yaml").write_text("- a\n- b\n")
    assert gateway.get_local_gateway_url() == "http://127.0.0.1:4508"
    assert gateway.get_local_ssl_context() is None


def test_standalone_verifier_rejects_non_canonical_base64_key_text() -> None:
    """The verifier's strict base64 rejects a non-canonical key text."""
    ns = _verifier_namespace()
    raw = b"\x01" * 32
    good = base64.b64encode(raw).decode("ascii")
    assert ns["_strict_unb64"](good, 32) == raw
    with pytest.raises(ValueError):
        ns["_strict_unb64"](good.rstrip("=") + "==", 32)


# ---------------------------------------------------------------------------
# 3. vhir restore --target never follows, replaces or writes through a link
# ---------------------------------------------------------------------------


@pytest.fixture
def no_sudo(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Restore's subprocess calls (sudo) recorded, never run; no terminal."""
    calls: list[list[str]] = []

    def run(cmd: Any, *_a: Any, **_k: Any) -> Any:
        calls.append([str(c) for c in cmd])
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(backup_cmd, "subprocess", types.SimpleNamespace(run=run))
    monkeypatch.setattr(
        backup_cmd.sys, "stdin", types.SimpleNamespace(isatty=lambda: False)
    )
    return calls


def _restore_refused(target: Path, backup: Path) -> int:
    """Run restore to `target`, which must exit; return its exit status."""
    with pytest.raises(SystemExit) as exc:
        backup_cmd.cmd_restore(
            _restore_args(backup, target=str(target)), {"examiner": "analyst1"}
        )
    return int(exc.value.code or 0)


def test_restore_refuses_a_dangling_symlink_target_and_creates_nothing(
    tmp_path: Path, no_sudo: list[list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    """The link points at a folder that doesn't exist yet: restore neither
    creates the folder it points at nor replaces the link."""
    backup, _source = _restore_backup(tmp_path, {"case.json": "{}"})
    referent = tmp_path / "attacker-chosen" / "case"
    referent.parent.mkdir()
    target = tmp_path / "restore-here"
    target.symlink_to(referent, target_is_directory=True)
    code = _restore_refused(target, backup)
    assert code == 1
    err = capsys.readouterr().err
    assert "is a symbolic link" in err and "Nothing was written" in err
    assert "Traceback" not in err
    assert target.is_symlink() and os.readlink(target) == str(referent)
    assert not referent.exists()
    assert list(referent.parent.iterdir()) == []
    assert no_sudo == []


def test_restore_refuses_a_symlink_to_an_existing_folder_and_writes_nothing(
    tmp_path: Path, no_sudo: list[list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    backup, _source = _restore_backup(tmp_path, {"case.json": "{}"})
    referent = tmp_path / "elsewhere"
    referent.mkdir()
    target = tmp_path / "restore-here"
    target.symlink_to(referent, target_is_directory=True)
    code = _restore_refused(target, backup)
    assert code == 1
    assert "is a symbolic link" in capsys.readouterr().err
    assert list(referent.iterdir()) == []
    assert target.is_symlink()
    assert no_sudo == []


def test_restore_refuses_a_symlink_to_a_file_and_leaves_the_file(
    tmp_path: Path, no_sudo: list[list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    backup, _source = _restore_backup(tmp_path, {"case.json": "{}"})
    referent = tmp_path / "precious.txt"
    referent.write_text("keep me\n")
    target = tmp_path / "restore-here"
    target.symlink_to(referent)
    code = _restore_refused(target, backup)
    assert code == 1
    assert "is a symbolic link" in capsys.readouterr().err
    assert referent.read_text() == "keep me\n"
    assert target.is_symlink()


def test_restore_refuses_a_self_referencing_symlink_loop(
    tmp_path: Path, no_sudo: list[list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    backup, _source = _restore_backup(tmp_path, {"case.json": "{}"})
    target = tmp_path / "loop"
    target.symlink_to(target)
    code = _restore_refused(target, backup)
    assert code == 1
    err = capsys.readouterr().err
    assert "is a symbolic link" in err and "Traceback" not in err
    assert target.is_symlink()


def test_restore_target_under_a_regular_file_exits_1_with_a_message(
    tmp_path: Path, no_sudo: list[list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    """The target's parent is a regular file: creating the folder fails with
    FileExistsError, reported (and the file kept) instead of a traceback."""
    backup, _source = _restore_backup(tmp_path, {"case.json": "{}"})
    blocker = tmp_path / "not-a-folder"
    blocker.write_text("a file\n")
    code = _restore_refused(blocker / "case", backup)
    assert code == 1
    err = capsys.readouterr().err
    assert "Error:" in err and "Traceback" not in err
    assert "refusing to write through or replace it" in err
    assert blocker.read_text() == "a file\n"


def test_restore_target_below_a_regular_file_exits_1_cannot_create(
    tmp_path: Path, no_sudo: list[list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    """A deeper parent under a regular file fails with NotADirectoryError (an
    OSError): restore says it can't create the folder and exits 1."""
    backup, _source = _restore_backup(tmp_path, {"case.json": "{}"})
    blocker = tmp_path / "not-a-folder"
    blocker.write_text("a file\n")
    target = blocker / "sub" / "case"
    code = _restore_refused(target, backup)
    assert code == 1
    err = capsys.readouterr().err
    assert f"Error: Cannot create {target}" in err
    assert blocker.read_text() == "a file\n"


def test_restore_to_a_plain_new_folder_still_restores(
    tmp_path: Path, no_sudo: list[list[str]]
) -> None:
    """Positive control: the same backup restores into an ordinary folder."""
    backup, _source = _restore_backup(tmp_path, {"case.json": "{}"})
    target = tmp_path / "fresh" / "case"
    backup_cmd.cmd_restore(
        _restore_args(backup, target=str(target)), {"examiner": "analyst1"}
    )
    assert (target / "case.json").read_text() == "{}"
    assert not target.is_symlink()


# ---------------------------------------------------------------------------
# 4. Client installers never downgrade the gateway address from HTTPS
# ---------------------------------------------------------------------------

DOWNGRADE_SAID = "Refusing the gateway's downgraded address"
NOT_HTTPS_REPLIES = {
    "plain http, same host": "http://sift.lab:4508",
    "plain http, other host": "http://other.lab:4508",
    "upper-case HTTP": "HTTP://other.lab:4508",
    "another scheme": "ftp://other.lab:4508",
    "no scheme": "other.lab:4508",
}


@pytest.mark.parametrize(
    "reply", list(NOT_HTTPS_REPLIES.values()), ids=list(NOT_HTTPS_REPLIES)
)
@pytest.mark.parametrize("script", SCRIPTS)
def test_shell_installer_joined_over_https_refuses_a_downgraded_reply_address(
    tmp_path: Path, script: str, reply: str
) -> None:
    """The stand-in curl answers every health probe, so without the guard the
    reply's non-HTTPS address would be taken and the token sent in clear."""
    run = _sh_join(tmp_path, script, SIFT, reply=reply)
    assert run.code == 0, run.said
    assert run.url == SIFT, run.said
    assert DOWNGRADE_SAID in run.said
    assert f"Using {SIFT}, the address you joined through." in run.said


@pytest.mark.parametrize(
    "reply",
    ["https://other.lab:4508", "HTTPS://other.lab:4508", "Https://sift.lab:4509"],
)
@pytest.mark.parametrize("script", SCRIPTS)
def test_shell_installer_still_takes_an_https_reply_address(
    tmp_path: Path, script: str, reply: str
) -> None:
    run = _sh_join(tmp_path, script, SIFT, reply=reply)
    assert run.code == 0, run.said
    assert run.url == reply, run.said
    assert DOWNGRADE_SAID not in run.said


@pytest.mark.parametrize("script", SCRIPTS)
def test_shell_installer_joined_over_http_is_not_a_downgrade(
    tmp_path: Path, script: str
) -> None:
    """Joined over plain HTTP already, an HTTP reply address is no downgrade."""
    run = _sh_join(
        tmp_path, script, "http://sift.lab:4508", reply="http://other.lab:4508"
    )
    assert run.code == 0, run.said
    assert run.url == "http://other.lab:4508", run.said
    assert DOWNGRADE_SAID not in run.said


@pytest.mark.parametrize("script", SCRIPTS)
def test_shell_installer_upper_case_https_join_still_refuses_http(
    tmp_path: Path, script: str
) -> None:
    sift = "HTTPS://sift.lab:4508"
    run = _sh_join(tmp_path, script, sift, reply="http://sift.lab:4508")
    assert run.code == 0, run.said
    assert run.url == sift, run.said
    assert DOWNGRADE_SAID in run.said


def test_windows_installer_has_the_downgrade_guard_before_the_reachability_probe() -> (
    None
):
    """Static check (pwsh may be absent): the guard compares schemes with the
    case-insensitive -like / -notlike and runs before the TCP probe that would
    otherwise accept the downgraded address."""
    text = (REPO / "setup-client-windows.ps1").read_text(encoding="utf-8")
    guard = (
        "if ($gatewayUrl -ne $Sift -and $Sift -like 'https://*' "
        "-and $gatewayUrl -notlike 'https://*') {"
    )
    assert guard in text
    body = text[text.index(guard) :]
    assert body.index("$gatewayUrl = $Sift") < body.index(
        "if ($gatewayUrl -ne $Sift) {"
    )
    assert DOWNGRADE_SAID in body.split("$gatewayUrl = $Sift", 1)[0]
    text.encode("ascii")  # the installer stays pure ASCII


@pytest.mark.skipif(PWSH is None, reason="pwsh is not installed")
@pytest.mark.parametrize(
    ("reply", "taken"),
    [
        ("http://other.lab:4508", False),
        ("HTTP://sift.lab:4508", False),
        ("https://other.lab:4508", True),
    ],
)
def test_windows_installer_joined_over_https_refuses_a_downgraded_reply_address(
    tmp_path: Path, reply: str, taken: bool
) -> None:
    run = _ps1_join(tmp_path, SIFT, reply=reply)
    assert run.code == 0, run.said
    assert run.url == (reply if taken else SIFT), run.said
    assert (DOWNGRADE_SAID in run.said) is (not taken)
