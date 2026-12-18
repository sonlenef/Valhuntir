"""Gate 4 third-order hardening regressions (M5 iteration 4).

Covers all 6 converged Gate Iteration 3 findings across:
1. `standalone_verifier.py` (`vhir-verify.py`) full courtroom parity with
   `ledger_verify.py`: ID-less/non-dict records in case dirs and bundles (even
   with zero ledger chains), post-signing `rejection_reason` tampering on
   `REJECTED` records, full 22-field `_malformed_field` validation parity, and
   `min(expected_seq, seq)` `broken_at` tracking on reused lower `seq` numbers.
2. `case_io.py`, `exporters.py`, and `commands/sync.py`: safe handling of
   non-list optional fields (`artifacts`, `audit_ids`, `mitre_ids`,
   `mitre_techniques`, `evidence.json` `files`) without `TypeError` crashes or
   single-character string iteration in CASE/UCO 1.5.0 and STIX 2.1 exports.
3. `commands/backup.py`: clean `exit 1` without `RuntimeError: Symlink loop`
   tracebacks when `vhir restore --target` traverses a cyclic parent symlink,
   plus non-UTF-8 / non-dict `opensearch.yaml` tolerance.
4. `commands/review.py`: `one_line(...)` formatting safety across `--todos`,
   `--findings`, `--timeline`, and `--audit` when JSON cells hold `null`,
   `list`, `dict`, or `int` values.
5. `commands/{dashboard,join,update}.py`: zero-traceback handling of non-UTF-8
   and non-mapping `~/.vhir/{config,gateway,samba}.yaml` and `manifest.json`.
6. `gateway.py` and `commands/join.py`: validation of `gateway.port` (`null`,
   `bool`, out-of-range, non-numeric strings) falling back to `4508` while
   preserving custom ports (`9999`), plus `HTTPException` / `ValueError` guards
   in `_revoke_join_codes` and `_join_code_urllib`.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import ed25519

from vhir_cli import (
    case_io,
    exporters,
    gateway,
    keys,
    ledger,
    ledger_verify,
    standalone_verifier,
)
from vhir_cli.commands import backup as backup_cmd
from vhir_cli.commands import dashboard as dashboard_cmd
from vhir_cli.commands import join as join_cmd
from vhir_cli.commands import review as review_cmd
from vhir_cli.commands import sync as sync_cmd
from vhir_cli.commands import update as update_cmd
from vhir_cli.ledger_verify import parse_pin, verify_case

from .test_gate3_second_order_hardening import (
    AT1,
    AT2,
    SignedLedger,
    _codes,
    _finding,
    _fp,
    _run_verifier,
    _statuses,
)
from .test_restore_destination_and_manifest import _args as _restore_args
from .test_restore_destination_and_manifest import _backup as _restore_backup

CASE_ID = "INC-GATE4"


def _vhir_cli_env(home: Path, cases: Path) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("SSL_CERT_FILE", "CODEX_CA_CERTIFICATE", "VHIR_CASE_DIR")
    }
    env.update(
        {
            "HOME": str(home),
            "USER": "alice",
            "VHIR_EXAMINER": "alice",
            "VHIR_CASES_DIR": str(cases),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    return env


def _run_vhir(
    args: list[str], env: dict[str, str], cwd: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "vhir_cli", *args],
        env=env,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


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


# ---------------------------------------------------------------------------
# 1. `standalone_verifier.py` (`vhir-verify.py`) Full Courtroom Parity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fname", ["findings.json", "timeline.json", "iocs.json"])
@pytest.mark.parametrize("status", ["APPROVED", "REJECTED"])
@pytest.mark.parametrize("bad_id", [None, "", "   ", 123, ["F-1"]])
def test_standalone_verifier_rejects_idless_decided_records_with_zero_chains(
    tmp_path: Path, fname: str, status: str, bad_id: Any
) -> None:
    case_dir = tmp_path / f"INC-ZERO-{fname}-{status}"
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "CASE.yaml").write_text(
        f"case_id: {case_dir.name}\nstatus: open\n", encoding="utf-8"
    )
    rec: dict[str, Any] = {"status": status, "title": "Unsigned record"}
    if bad_id is not None:
        rec["id"] = bad_id
    (case_dir / fname).write_text(json.dumps([rec]), encoding="utf-8")

    code, report, _ = _run_verifier(case_dir)
    assert code == 2, report
    assert "MALFORMED_RECORD" in _codes(report)


def test_standalone_verifier_rejects_idless_decided_alongside_signed_item(
    tmp_path: Path,
) -> None:
    k1 = ed25519.Ed25519PrivateKey.generate()
    f1 = _finding("F-001", status="APPROVED", approved_by="alice", approved_at=AT1)
    sl = SignedLedger(tmp_path / CASE_ID, case_id=CASE_ID)
    sl.add("a", k1, "alice", f1, "approve", "APPROVED", AT1)
    sl.write([f1, {"status": "APPROVED", "title": "Injected without ID"}])

    code, report, _ = _run_verifier(sl.case_dir, "--expect-key", f"alice={_fp(k1)}")
    assert code == 2, report
    assert "MALFORMED_RECORD" in _codes(report)


def test_standalone_verifier_allows_undecided_draft_without_id_positive_control(
    tmp_path: Path,
) -> None:
    """Positive control matching `test_verify_case.py:1078-1080`: an undecided
    DRAFT record with omitted or empty id is data, not a failure."""
    k1 = ed25519.Ed25519PrivateKey.generate()
    f1 = _finding("F-001", status="APPROVED", approved_by="alice", approved_at=AT1)
    sl = SignedLedger(tmp_path / CASE_ID, case_id=CASE_ID)
    sl.add("a", k1, "alice", f1, "approve", "APPROVED", AT1)
    sl.write(
        [f1, {"status": "DRAFT", "title": "Draft note"}, {"id": "", "status": "DRAFT"}]
    )

    assert (
        verify_case(sl.case_dir, expect_keys=[parse_pin(f"alice={_fp(k1)}")]).exit_code
        == 0
    )
    code, report, _ = _run_verifier(sl.case_dir, "--expect-key", f"alice={_fp(k1)}")
    assert code == 0, report


@pytest.mark.parametrize(
    "bundle_patch",
    [
        {"findings": ["not-a-dict-entry"]},
        {"findings": [{"status": "APPROVED", "title": "Bundle approved without id"}]},
        {"findings": [{"id": "   ", "status": "REJECTED"}]},
        {"findings": 0},
        {"iocs": False},
    ],
    ids=[
        "non_dict_entry",
        "approved_no_id",
        "whitespace_id_rejected",
        "findings_zero",
        "iocs_false",
    ],
)
def test_standalone_verifier_bundle_rejects_non_dict_and_idless_entries(
    tmp_path: Path, bundle_patch: dict[str, Any]
) -> None:
    k1 = ed25519.Ed25519PrivateKey.generate()
    f1 = _finding("F-001", status="APPROVED", approved_by="alice", approved_at=AT1)
    sl = SignedLedger(tmp_path / CASE_ID, case_id=CASE_ID)
    line = sl.add("a", k1, "alice", f1, "approve", "APPROVED", AT1)
    cid = ledger.chain_id(ledger.body_of(line))
    bundle_doc: dict[str, Any] = {
        "case_id": CASE_ID,
        "findings": [f1],
        "timeline": [],
        "iocs": [],
        "ledger": {"chains": {cid: ledger.canonical(line).decode("ascii") + "\n"}},
        **bundle_patch,
    }
    if bundle_patch.get("findings") and isinstance(bundle_patch["findings"], list):
        bundle_doc["findings"] = [f1, *bundle_patch["findings"]]
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(json.dumps(bundle_doc), encoding="utf-8")

    vpath = standalone_verifier.write_standalone_verifier(tmp_path / "vhir-verify.py")
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            str(vpath),
            str(bundle_path),
            "--json",
            "--expect-key",
            f"alice={_fp(k1)}",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert proc.returncode == 2, proc.stdout + proc.stderr
    report = json.loads(proc.stdout)
    assert "MALFORMED_RECORD" in _codes(report)


@pytest.mark.parametrize(
    "with_post_reject_edit", [False, True], ids=["direct_reject", "reject_then_edit"]
)
def test_standalone_verifier_detects_tampered_rejection_reason(
    tmp_path: Path, isolated_store: Path, with_post_reject_edit: bool
) -> None:
    alice = ed25519.Ed25519PrivateKey.generate()
    f_rej = _finding(
        "F-001",
        status="REJECTED",
        rejected_by="alice",
        rejected_at=AT1,
        rejection_reason="Benign admin script",
    )
    sl = SignedLedger(tmp_path / CASE_ID, case_id=CASE_ID)
    sl.add(
        "alice",
        alice,
        "alice",
        f_rej,
        "reject",
        "REJECTED",
        AT1,
        extra={"rejection_reason": "Benign admin script"},
    )
    if with_post_reject_edit:
        f_rej = {**f_rej, "observation": "Edited observation while staying rejected"}
        sl.add("alice", alice, "alice", f_rej, "edit", "REJECTED", AT2)
    tampered = {**f_rej, "rejection_reason": "TAMPERED_REASON_AFTER_SIGNING"}
    sl.write([tampered])

    pins = [parse_pin(f"alice={_fp(alice)}")]
    res = verify_case(sl.case_dir, expect_keys=pins)
    assert res.exit_code == 2
    verdict = res.verdict("F-001")
    assert verdict is not None and verdict.status == "UNSIGNED_STATUS"

    code, report, _ = _run_verifier(sl.case_dir, "--expect-key", f"alice={_fp(alice)}")
    assert code == 2, report
    assert _statuses(report) == {"F-001": "UNSIGNED_STATUS"}


@pytest.mark.parametrize("on_attest", [False, True], ids=["primary", "attest"])
@pytest.mark.parametrize(
    "field,bad_val",
    [
        ("seq", 0),
        ("seq", -3),
        ("seq", True),
        ("prev", 123),
        ("case_id", 123),
        ("type", 0),
        ("decision", 0),
        ("status_after", 0),
        ("examiner", "ALICE!"),
        ("examiner", "-leading"),
        ("examiner", "a" * 21),
        ("at", 123),
        ("mode", 123),
        ("content_sha256", 123),
        ("content_snapshot", 123),
        ("checks", 0),
        ("checks", {"detail": 123}),
        ("approval_override_reason", 123),
        ("rejection_reason", 123),
        ("peer_reason", 123),
        ("coupled_from", 123),
        ("case_uuid", 123),
        ("vhir_version", 123),
        ("genesis", 0),
        ("genesis", {"legacy_sha256": None, "legacy_bytes": 0}),
        ("genesis", {"legacy_sha256": "0" * 64, "legacy_bytes": True}),
    ],
)
def test_standalone_verifier_22_field_malformed_line_parity_with_ledger_verify(
    tmp_path: Path, isolated_store: Path, on_attest: bool, field: str, bad_val: Any
) -> None:
    alice = ed25519.Ed25519PrivateKey.generate()
    bob = ed25519.Ed25519PrivateKey.generate()
    f0 = _finding("F-000", status="APPROVED", approved_by="alice", approved_at=AT1)
    f1 = _finding("F-001", status="APPROVED", approved_by="alice", approved_at=AT1)
    case_dir = tmp_path / f"{CASE_ID}-{field}-{'att' if on_attest else 'pri'}"
    sl = SignedLedger(case_dir, case_id=CASE_ID)
    sl.add("alice", alice, "alice", f0, "approve", "APPROVED", AT1)
    if not on_attest:
        sl.add(
            "alice",
            alice,
            bad_val if field == "examiner" else "alice",
            f1,
            "approve",
            "APPROVED",
            AT2,
            extra={} if field == "examiner" else {field: bad_val},
        )
    else:
        sl.add("alice", alice, "alice", f1, "approve", "APPROVED", AT2)
        sl.add(
            "bob", bob, "bob", f0, "attest", "APPROVED", AT2, prior=[sl.ref("alice")]
        )
        sl.add(
            "bob",
            bob,
            bad_val if field == "examiner" else "bob",
            f1,
            "attest",
            "APPROVED",
            AT2,
            prior=[sl.ref("alice")],
            extra={} if field == "examiner" else {field: bad_val},
        )
    sl.write([f0, f1])

    pins = [parse_pin(f"alice={_fp(alice)}"), parse_pin(f"bob={_fp(bob)}")]
    lv_res = verify_case(case_dir, expect_keys=pins)
    assert lv_res.exit_code == 2
    assert any(c == "MALFORMED_LINE" for c, _ in lv_res.failures), lv_res.failures

    code, report, _ = _run_verifier(
        case_dir,
        "--expect-key",
        f"alice={_fp(alice)}",
        "--expect-key",
        f"bob={_fp(bob)}",
    )
    assert code == 2, (field, bad_val, on_attest, report)
    assert "MALFORMED_LINE" in _codes(report), report


def test_standalone_verifier_reused_lower_seq_never_scores_item_valid(
    tmp_path: Path,
) -> None:
    """Appending a second line onto chain `a` that reuses `seq=1` (`< expected_seq=2`)
    must set `broken_at = min(2, 1) == 1` so `F-002` is scored `INVALID`, never `VALID`."""
    k1 = ed25519.Ed25519PrivateKey.generate()
    f1 = _finding("F-001", status="APPROVED", approved_by="alice", approved_at=AT1)
    f2 = _finding("F-002", status="APPROVED", approved_by="alice", approved_at=AT2)
    sl = SignedLedger(tmp_path / CASE_ID, case_id=CASE_ID)
    sl.add("a", k1, "alice", f1, "approve", "APPROVED", AT1)
    sl.add("a", k1, "alice", f2, "approve", "APPROVED", AT2, extra={"seq": 1})
    sl.write([f1, f2])

    code, report, _ = _run_verifier(sl.case_dir)
    assert code == 2, report
    assert "CHAIN_BROKEN" in _codes(report)
    assert _statuses(report)["F-002"] == "INVALID"


# ---------------------------------------------------------------------------
# 2. `exporters.py`, `case_io.py`, `commands/sync.py` Malformed List-Field Safety
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_mitre",
    [12345, "T1059", True, {"id": "T1059"}],
    ids=["int", "bare_str", "bool", "dict"],
)
def test_approved_ioc_context_ignores_non_list_mitre_fields(bad_mitre: Any) -> None:
    ioc = {
        "id": "IOC-1",
        "type": "domain-name",
        "value": "evil.example",
        "status": "APPROVED",
    }
    finding = {
        "id": "F-1",
        "status": "APPROVED",
        "confidence": "HIGH",
        "iocs": [{"type": "domain-name", "value": "evil.example"}],
        "mitre_ids": bad_mitre,
        "mitre_techniques": bad_mitre,
    }
    ctx = case_io.approved_ioc_context(ioc, [finding])
    assert ctx["mitre_techniques"] == []


@pytest.mark.parametrize(
    "bad_fields",
    [
        {"artifacts": 12345},
        {"audit_ids": 12345},
        {"mitre_ids": 12345, "mitre_techniques": 999},
        {"mitre_ids": "T1059"},
    ],
    ids=["artifacts_int", "audit_ids_int", "mitre_int", "mitre_bare_str"],
)
def test_exporters_and_cmd_export_handle_non_list_fields_without_typeerror(
    tmp_path: Path,
    isolated_store: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_fields: dict[str, Any],
) -> None:
    case_dir = tmp_path / CASE_ID
    monkeypatch.setenv("VHIR_CASE_DIR", str(case_dir))
    alice = ed25519.Ed25519PrivateKey.generate()
    alice_fp = _fp(alice)
    monkeypatch.setattr(
        ledger_verify, "_held", lambda _reg, ex, fp: ex == "alice" and fp == alice_fp
    )
    f1 = _finding(
        "F-001",
        status="APPROVED",
        approved_by="alice",
        approved_at=AT1,
        iocs=[{"type": "domain-name", "value": "c2[.]evil[.]example"}],
        **bad_fields,
    )
    ioc1 = {
        "id": "IOC-001",
        "type": "domain-name",
        "value": "c2[.]evil[.]example",
        "status": "APPROVED",
        "approved_by": "alice",
        "approved_at": AT1,
    }
    sl = SignedLedger(case_dir, case_id=CASE_ID)
    sl.add("alice", alice, "alice", f1, "approve", "APPROVED", AT1)
    ioc_snap = case_io.signed_text(ioc1, "ioc", 3)
    sl.add(
        "alice",
        alice,
        "alice",
        ioc1,
        "approve",
        "APPROVED",
        AT1,
        extra={
            "type": "ioc",
            "content_snapshot": ioc_snap,
            "content_sha256": hashlib.sha256(ioc_snap.encode("utf-8")).hexdigest(),
        },
    )
    sl.write([f1])
    (case_dir / "iocs.json").write_text(json.dumps([ioc1]), encoding="utf-8")
    (case_dir / "evidence.json").write_text(
        json.dumps({"files": 12345}), encoding="utf-8"
    )

    assert verify_case(case_dir).exit_code == 0

    uco_doc = exporters.export_case_uco(case_dir)
    assert uco_doc["@type"] == "uco-core:Bundle"

    stix_doc = exporters.export_stix21(case_dir)
    assert stix_doc["type"] == "bundle"
    ap_names = [o["name"] for o in stix_doc["objects"] if o["type"] == "attack-pattern"]
    assert ap_names == []

    for fmt in ("case-uco", "stix21"):
        out_file = tmp_path / f"export-{fmt}.json"
        with redirect_stdout(io.StringIO()):
            sync_cmd.cmd_export(
                Namespace(
                    case=None,
                    file=str(out_file),
                    format=fmt,
                    since="",
                    include_verifier=False,
                    verifier=None,
                    tlp="amber+strict",
                    include_private=False,
                ),
                {"examiner": "alice"},
            )
        assert out_file.is_file()


def test_cmd_export_catches_typeerror_with_clean_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_dir = tmp_path / CASE_ID
    case_dir.mkdir(parents=True)
    (case_dir / "CASE.yaml").write_text(
        f"case_id: {CASE_ID}\nstatus: open\n", encoding="utf-8"
    )
    monkeypatch.setenv("VHIR_CASE_DIR", str(case_dir))
    monkeypatch.setattr(
        exporters,
        "export_case_uco",
        lambda *_a, **_k: (_ for _ in ()).throw(
            TypeError("unexpected non-iterable field")
        ),
    )
    err = io.StringIO()
    with pytest.raises(SystemExit) as exc, redirect_stderr(err):
        sync_cmd.cmd_export(
            Namespace(
                case=None,
                file=str(tmp_path / "uco.json"),
                format="case-uco",
                since="",
                include_verifier=False,
                verifier=None,
            ),
            {"examiner": "alice"},
        )
    assert exc.value.code == 1
    assert "Error: unexpected non-iterable field" in err.getvalue()


# ---------------------------------------------------------------------------
# 3. `commands/backup.py` Intermediate Parent Symlink-Loop Guard
# ---------------------------------------------------------------------------


def test_restore_target_under_parent_symlink_loop_exits_cleanly_without_traceback(
    tmp_path: Path,
) -> None:
    backup_dir, _src = _restore_backup(
        tmp_path, {"CASE.yaml": "case_id: INC-2026-0001\nstatus: open\n"}
    )
    loop_box = tmp_path / "loop_box"
    loop_box.mkdir()
    hop1 = loop_box / "hop1"
    hop2 = loop_box / "hop2"
    hop1.symlink_to(hop2)
    hop2.symlink_to(hop1)

    target_in_loop = hop1 / "restored_case"
    err = io.StringIO()
    with (
        pytest.raises(SystemExit) as exc,
        redirect_stdout(io.StringIO()),
        redirect_stderr(err),
    ):
        backup_cmd.cmd_restore(
            _restore_args(backup_dir, target=str(target_in_loop)),
            {"examiner": "alice"},
        )
    assert exc.value.code == 1
    assert "Cannot resolve restore path" in err.getvalue()

    # Subprocess verification: zero Python tracebacks on stderr
    home = tmp_path / "home"
    cases = tmp_path / "cases"
    (home / ".vhir").mkdir(parents=True)
    cases.mkdir(exist_ok=True)
    proc = _run_vhir(
        [
            "restore",
            str(backup_dir),
            "--target",
            str(target_in_loop),
            "--skip-opensearch",
        ],
        env=_vhir_cli_env(home, cases),
        cwd=tmp_path,
    )
    assert proc.returncode == 1
    assert "Traceback" not in proc.stderr
    assert "Error: Cannot resolve restore path" in proc.stderr


# ---------------------------------------------------------------------------
# 4. `commands/review.py` Safe `one_line(...)` Table Formatting
# ---------------------------------------------------------------------------


def test_review_todos_findings_timeline_and_audit_handle_null_and_non_string_cells(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    cases = tmp_path / "cases"
    (home / ".vhir").mkdir(parents=True)
    cases.mkdir()
    env = _vhir_cli_env(home, cases)

    init_proc = _run_vhir(
        ["case", "init", "Gate4 Review", "--case-id", CASE_ID], env, tmp_path
    )
    assert init_proc.returncode == 0, init_proc.stderr
    case_dir = cases / CASE_ID

    (case_dir / "todos.json").write_text(
        json.dumps(
            [
                {
                    "todo_id": "TODO-1",
                    "status": ["open"],
                    "priority": None,
                    "assignee": ["alice"],
                    "description": 7,
                    "notes": [{"by": ["alice"], "note": None}],
                },
                {
                    "todo_id": "TODO-2",
                    "status": None,
                    "priority": ["high"],
                    "assignee": {"name": "bob"},
                    "description": None,
                },
            ]
        ),
        encoding="utf-8",
    )
    f_path = case_dir / "findings.json"
    if f_path.exists():
        os.chmod(f_path, 0o600)
    f_path.write_text(
        json.dumps(
            [
                {
                    "id": "F-001",
                    "title": None,
                    "confidence": ["HIGH"],
                    "status": None,
                    "artifacts": 123,
                    "supporting_commands": 456,
                }
            ]
        ),
        encoding="utf-8",
    )
    t_path = case_dir / "timeline.json"
    if t_path.exists():
        os.chmod(t_path, 0o600)
    t_path.write_text(
        json.dumps(
            [
                {
                    "id": None,
                    "status": None,
                    "timestamp": "2026-11-01T00:00:00Z",
                    "description": None,
                }
            ]
        ),
        encoding="utf-8",
    )
    (case_dir / "audit").mkdir(exist_ok=True)
    (case_dir / "audit" / "custom.jsonl").write_text(
        json.dumps(
            {
                "audit_id": None,
                "ts": "2026-12-17T00:00:00Z",
                "examiner": None,
                "mcp": None,
                "tool": ["run_cmd"],
            }
        )
        + "\n",
        encoding="utf-8",
    )

    for flag in (
        ["--todos"],
        ["--findings"],
        ["--findings", "--detail"],
        ["--timeline"],
        ["--timeline", "--detail"],
        ["--audit"],
    ):
        proc = _run_vhir(["review", *flag], env, tmp_path)
        assert "Traceback" not in proc.stderr, (flag, proc.stderr)
        assert proc.returncode == 0, (flag, proc.stdout, proc.stderr)

    # Direct in-process call so mutation run via PYTHONPATH exercises review.py directly
    with redirect_stdout(io.StringIO()):
        review_cmd._show_todos(case_dir)
        review_cmd._show_findings_table(case_dir)
        review_cmd._show_audit(case_dir, 10)


# ---------------------------------------------------------------------------
# 5. `commands/{dashboard,join,update}.py` Corrupt YAML Clean Handling
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fname,raw_bytes",
    [
        ("config.yaml", b"\xff\xfe\x80gateway_url: https://127.0.0.1:4508\n"),
        ("config.yaml", b"42\n"),
        ("config.yaml", b"- item1\n- item2\n"),
        ("gateway.yaml", b"\xff\xfe\x80gateway:\n  port: 4508\n"),
        ("gateway.yaml", b"42\n"),
        ("gateway.yaml", b"- item1\n"),
    ],
    ids=[
        "config_non_utf8",
        "config_int",
        "config_list",
        "gateway_non_utf8",
        "gateway_int",
        "gateway_list",
    ],
)
def test_dashboard_and_portal_reject_corrupt_yaml_cleanly_without_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fname: str, raw_bytes: bytes
) -> None:
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    (home / ".vhir" / fname).write_bytes(raw_bytes)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(dashboard_cmd.Path, "home", staticmethod(lambda: home))

    err = io.StringIO()
    with (
        pytest.raises(SystemExit) as exc,
        redirect_stdout(io.StringIO()),
        redirect_stderr(err),
    ):
        dashboard_cmd._open_url(
            Namespace(no_token=True), {"examiner": "alice"}, "/", "Portal"
        )
    assert exc.value.code == 1
    assert "Error:" in err.getvalue()

    proc = _run_vhir(["portal"], _vhir_cli_env(home, tmp_path / "cases"), tmp_path)
    assert proc.returncode == 1
    assert "Traceback" not in proc.stderr
    assert "Error:" in proc.stderr


def test_dashboard_handles_null_nested_gateway_and_tls_mappings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    (home / ".vhir" / "gateway.yaml").write_text(
        "gateway:\n  host: null\n  port: null\n  tls: null\n", encoding="utf-8"
    )
    monkeypatch.setattr(dashboard_cmd.Path, "home", staticmethod(lambda: home))
    opened: list[str] = []
    monkeypatch.setattr(
        dashboard_cmd.webbrowser, "open", lambda u: opened.append(u) or True
    )

    out = io.StringIO()
    with redirect_stdout(out):
        dashboard_cmd._open_url(
            Namespace(no_token=True), {"examiner": "alice"}, "/", "Portal"
        )
    assert "http://127.0.0.1:4508/" in out.getvalue()
    assert opened == ["http://127.0.0.1:4508/"]


@pytest.mark.parametrize(
    "corrupt_bytes",
    [b"\xff\xfe\x80examiner: alice\n", b"- list_entry\n", b"42\n"],
    ids=["non_utf8", "yaml_list", "yaml_int"],
)
def test_join_write_config_recovers_from_corrupt_existing_config_yaml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, corrupt_bytes: bytes
) -> None:
    home = tmp_path / "home"
    cfg_path = home / ".vhir" / "config.yaml"
    cfg_path.parent.mkdir(parents=True)
    cfg_path.write_bytes(corrupt_bytes)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(join_cmd.Path, "home", staticmethod(lambda: home))

    err = io.StringIO()
    with redirect_stderr(err):
        join_cmd._write_config("https://127.0.0.1:4508", "vhir_gw_tok1234567890")

    assert "WARNING:" in err.getvalue()
    saved = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    assert saved == {
        "gateway_url": "https://127.0.0.1:4508",
        "gateway_token": "vhir_gw_tok1234567890",
    }


@pytest.mark.parametrize(
    "corrupt_payload",
    [b"\xff\xfe\x80", b"- not_a_mapping\n", b"backends: null\n"],
    ids=["non_utf8", "yaml_list", "null_backends"],
)
def test_join_samba_and_wintools_yaml_readers_tolerate_corrupt_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, corrupt_payload: bytes
) -> None:
    home = tmp_path / "home"
    vhir_dir = home / ".vhir"
    vhir_dir.mkdir(parents=True)
    (vhir_dir / "samba.yaml").write_bytes(corrupt_payload)
    (vhir_dir / "gateway.yaml").write_bytes(corrupt_payload)
    (vhir_dir / "active_case").write_bytes(b"\xff\xfe\x80")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(join_cmd.Path, "home", staticmethod(lambda: home))

    assert isinstance(join_cmd.share_settings(), dict)
    assert join_cmd.share_needs_rejoin() is False
    assert join_cmd._active_case_dir() is None
    join_cmd._push_smb_credentials("derived_secret")
    assert join_cmd.notify_wintools_case_activated("INC-1") is True
    assert join_cmd.notify_wintools_case_deactivated() is True


def test_update_setup_rerun_and_manifest_handle_non_utf8_without_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    vhir_dir = home / ".vhir"
    vhir_dir.mkdir(parents=True)
    (vhir_dir / "config.yaml").write_bytes(b"\xff\xfe\x80examiner: alice\n")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(update_cmd.Path, "home", staticmethod(lambda: home))

    cmd = update_cmd._setup_rerun({"tier": "full"})
    assert "--full" in cmd

    (vhir_dir / "manifest.json").write_bytes(b"\xff\xfe\x80")
    proc = _run_vhir(
        ["update", "--check"], _vhir_cli_env(home, tmp_path / "cases"), tmp_path
    )
    assert proc.returncode == 1
    assert "Traceback" not in proc.stderr


# ---------------------------------------------------------------------------
# 6. `gateway.py` & `commands/join.py` Null/Non-Numeric `gateway.port` Guard
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_port",
    [None, "notaport", True, False, 0, -1, 70000, [4508]],
    ids=["null", "alpha", "true", "false", "zero", "neg", "overflow", "list"],
)
def test_gateway_url_and_join_code_revoke_handle_invalid_gateway_ports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_port: Any
) -> None:
    home = tmp_path / "home"
    vhir_dir = home / ".vhir"
    vhir_dir.mkdir(parents=True)
    (vhir_dir / "gateway.yaml").write_text(
        yaml.safe_dump(
            {
                "gateway": {"port": bad_port, "host": "127.0.0.1"},
                "api_keys": {"vhir_key_123456": "admin"},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(gateway.Path, "home", staticmethod(lambda: home))
    monkeypatch.setattr(join_cmd.Path, "home", staticmethod(lambda: home))

    assert gateway.get_local_gateway_url() == "http://127.0.0.1:4508"

    if bad_port is None:
        proc = _run_vhir(
            ["setup", "join-code", "--revoke"],
            _vhir_cli_env(home, tmp_path / "cases"),
            tmp_path,
        )
        assert proc.returncode == 1
        assert "Traceback" not in proc.stderr


def test_gateway_preserves_custom_numeric_ports_positive_control(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    vhir_dir = home / ".vhir"
    vhir_dir.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(gateway.Path, "home", staticmethod(lambda: home))

    for custom in (9999, "9999"):
        (vhir_dir / "gateway.yaml").write_text(
            yaml.safe_dump({"gateway": {"port": custom}}), encoding="utf-8"
        )
        assert gateway.get_local_gateway_url() == "http://127.0.0.1:9999"


def test_join_code_urllib_and_revoke_catch_invalid_url_cleanly() -> None:
    err1 = io.StringIO()
    with pytest.raises(SystemExit) as e1, redirect_stderr(err1):
        join_cmd._revoke_join_codes("http://127.0.0.1:None", "vhir_tok_123")
    assert e1.value.code == 1
    assert "Failed to revoke join codes:" in err1.getvalue()

    err2 = io.StringIO()
    with pytest.raises(SystemExit) as e2, redirect_stderr(err2):
        join_cmd._join_code_urllib(
            "http://127.0.0.1:None",
            "vhir_tok_123",
            Namespace(expires=2, uses=1, label=None),
        )
    assert e2.value.code == 1
    assert "Failed to connect to local gateway:" in err2.getvalue()
