"""Gate 5 corrupt-state CLI & boundary type-guard regressions (M5 iteration 5).

Covers all 5 converged Gate Iteration 4 findings across:
1. `provenance_view.py`, `approval_checks.py`, and `commands/approve.py`:
   `provenance_schema: 2` non-list `artifacts`, `provenance_chain`,
   `provenance_candidates`, and `findings` list guards (`rev2` Findings 1-2,
   `chal1` `BUG-IT4-01`, `chal2` `CHAL2-IT4-01`).
2. `commands/report.py`: non-string, `None`, and unhashable (`list`/`dict`)
   `status` and `id` normalization across `--full`, `--executive-summary`,
   `--status-brief`, `--timeline`, `--ioc`, and `--findings` (`chal2`
   `CHAL2-IT4-02`).
3. `commands/review.py`, `commands/evidence.py`, and `evidence_registry.py`:
   malformed `evidence.json`, non-UTF-8 / non-dict / `null`-cell
   `evidence_access.jsonl`, and fail-closed `audit/*.jsonl` non-list output
   field CLI boundary handling (`rev2` Finding 2c, `chal1` `BUG-IT4-02`,
   `chal2` `CHAL2-IT4-03`).
4. `commands/audit_cmd.py` and `commands/review.py`: `one_line` cell
   normalization in `vhir audit log`, `str` key normalization in
   `vhir audit summary`, and `(TypeError, UnicodeDecodeError)` CLI boundary
   refusals preserving `case_io.KEPT` without tamper verbs or `audit_log.py`
   changes (`chal2` `CHAL2-IT4-04`).
5. `commands/backup.py` and `standalone_verifier.py`: upfront metadata type
   validation in `_read_manifest` (`source`, `total_bytes`,
   `password_examiners`, `opensearch_snapshot`, `skipped`) before touching
   `target_dir`, plus `BUNDLE_UNREADABLE` on non-string `ledger.chains` values
   in empty-item bundles (`chal1` `BUG-IT4-03` & Caveat 2).
"""

from __future__ import annotations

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

from vhir_cli import (
    approval_checks,
    case_io,
    evidence_registry,
    provenance_view,
    standalone_verifier,
)
from vhir_cli.commands import approve as approve_cmd
from vhir_cli.commands import backup as backup_cmd
from vhir_cli.commands import evidence as evidence_cmd
from vhir_cli.commands import report as report_cmd
from vhir_cli.ledger_verify import verify_case

from .signing import sign_approved
from .test_audit_scan import _TAMPER
from .test_gate3_second_order_hardening import (
    _codes,
    _finding,
)
from .test_restore_destination_and_manifest import _args as _restore_args
from .test_restore_destination_and_manifest import _backup as _restore_backup

IDENTITY = {"os_user": "alice", "examiner": "alice", "examiner_source": "env"}


def _cli_env(home: Path, cases: Path) -> dict[str, str]:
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


def _init_cli_case(
    tmp_path: Path, case_id: str = "INC-G5"
) -> tuple[Path, dict[str, str]]:
    home = tmp_path / "home"
    cases = tmp_path / "cases"
    (home / ".vhir").mkdir(parents=True, mode=0o700)
    cases.mkdir(parents=True, mode=0o700)
    env = _cli_env(home, cases)
    cp = _run_vhir(["case", "init", "Gate5", "--case-id", case_id], env, tmp_path)
    assert cp.returncode == 0, cp.stderr
    return cases / case_id, env


def _assert_no_traceback(cp: subprocess.CompletedProcess[str], label: str = "") -> None:
    combined = cp.stdout + cp.stderr
    assert "Traceback (most recent call last)" not in combined, (
        f"{label} emitted unhandled traceback:\nSTDOUT:\n{cp.stdout}\nSTDERR:\n{cp.stderr}"
    )


# ---------------------------------------------------------------------------
# 1. `provenance_schema: 2` & `.get(...) or []` List-Guard Sweep
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("non_dict", [None, 123, True, "str", ["a"]])
def test_provenance_view_registered_by_text_guards_non_dict(non_dict: Any) -> None:
    assert provenance_view.registered_by_text(non_dict) == "?"


@pytest.mark.parametrize("bad_list", [12345, True, "not-a-list", {"k": "v"}])
def test_provenance_view_schema2_non_list_artifacts_and_chains(bad_list: Any) -> None:
    f_bad_art = {
        "id": "F-001",
        "status": "DRAFT",
        "title": "Schema 2 non-list artifacts",
        "provenance_schema": 2,
        "provenance_grade": "VERIFIED",
        "artifacts": bad_list,
    }
    label, why = provenance_view.grade(f_bad_art)
    assert label == "VERIFIED" and why == ""
    assert provenance_view.grade_label(f_bad_art) == "VERIFIED"
    assert provenance_view.finding_lines(f_bad_art) == ["  Provenance: VERIFIED"]

    f_bad_nested = {
        "id": "F-002",
        "status": "DRAFT",
        "title": "Schema 2 non-list chain and candidates",
        "provenance_schema": 2,
        "provenance_grade": "AMBIGUOUS",
        "artifacts": [
            {
                "source": "ev.log",
                "provenance_grade": "AMBIGUOUS",
                "provenance_chain": bad_list,
                "provenance_candidates": bad_list,
            }
        ],
    }
    lines = provenance_view.finding_lines(f_bad_nested)
    assert any("AMBIGUOUS" in ln for ln in lines)

    blk = provenance_view.provenance_block({"findings": f_bad_art["artifacts"]})
    assert "No approved, verified findings." in blk
    blk_item = provenance_view.provenance_block({"findings": [bad_list, f_bad_art]})
    assert any("[F-001]" in ln for ln in blk_item)


@pytest.mark.parametrize("bad_list", [12345, True, "not-a-list", {"a": 1}])
def test_approval_checks_and_approve_lines_guard_non_list_fields(
    tmp_path: Path, bad_list: Any
) -> None:
    (tmp_path / "evidence.json").write_text(
        json.dumps({"files": bad_list}), encoding="utf-8"
    )
    f_bad = {
        "id": "F-001",
        "status": "DRAFT",
        "title": "Schema 2 non-list",
        "provenance_schema": 2,
        "provenance_grade": "AMBIGUOUS",
        "artifacts": bad_list,
    }
    assert approval_checks.check_item(tmp_path, f_bad, "finding") == {
        "result": "ok",
        "items": [],
    }
    assert approval_checks.chained_ids(f_bad, "finding") == set()
    trail = approval_checks.PlanTrail(tmp_path, [(f_bad, "finding")])
    assert trail.ids == set()

    f_bad_chain = {
        **f_bad,
        "artifacts": [{"source": "s", "provenance_chain": bad_list}],
    }
    assert approval_checks.check_item(tmp_path, f_bad_chain, "finding") == {
        "result": "ok",
        "items": [],
    }
    assert approval_checks.chained_ids(f_bad_chain, "finding") == set()
    assert approval_checks._registry(tmp_path) == []
    assert approval_checks.failed_items({"items": bad_list}) == []
    assert approval_checks.failed_codes({"items": bad_list}) == []

    shown = approve_cmd._approval_lines(f_bad, {"result": "ok", "items": bad_list})
    assert any("Provenance: AMBIGUOUS" in ln for ln in shown)


@pytest.mark.parametrize(
    "finding_payload",
    [
        {
            "id": "F-1",
            "title": "ProvInt",
            "status": "DRAFT",
            "provenance_schema": 2,
            "artifacts": 12345,
        },
        {
            "id": "F-1",
            "title": "ProvChainBool",
            "status": "DRAFT",
            "provenance_schema": 2,
            "artifacts": [{"provenance_chain": 12345, "provenance_candidates": True}],
        },
    ],
    ids=["artifacts-int", "chain-int-candidates-bool"],
)
def test_cli_review_findings_schema2_non_list_no_traceback(
    tmp_path: Path, finding_payload: dict[str, Any]
) -> None:
    case_dir, env = _init_cli_case(tmp_path)
    os.chmod(case_dir / "findings.json", 0o600)
    (case_dir / "findings.json").write_text(
        json.dumps([finding_payload]), encoding="utf-8"
    )
    for argv in (["review", "--findings"], ["review", "--findings", "--detail"]):
        cp = _run_vhir(argv, env, tmp_path)
        _assert_no_traceback(cp, f"vhir {' '.join(argv)}")
        assert cp.returncode == 0, cp.stderr


@pytest.mark.parametrize(
    "report_argv",
    [
        ["report", "--executive-summary"],
        ["report", "--timeline"],
        ["report", "--ioc"],
        ["report", "--findings", "F-001"],
        ["report", "--status-brief"],
    ],
)
def test_cli_report_text_modes_signed_schema2_non_list_artifacts_no_traceback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    report_argv: list[str],
) -> None:
    case_dir, _ = _init_cli_case(tmp_path, case_id="INC-SIGNED-G5")
    f_signed = {
        **_finding("F-001", status="APPROVED", approved_by="alice"),
        "provenance_schema": 2,
        "provenance_grade": "VERIFIED",
        "artifacts": 12345,
    }
    os.chmod(case_dir / "findings.json", 0o600)
    (case_dir / "findings.json").write_text(json.dumps([f_signed]), encoding="utf-8")
    sign_approved(case_dir, examiner="alice")

    from vhir_cli.main import main

    monkeypatch.setenv("VHIR_CASE_DIR", str(case_dir))
    monkeypatch.setenv("VHIR_EXAMINER", "alice")
    assert verify_case(case_dir).exit_code == 0

    out_buf, err_buf = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "argv", ["vhir", *report_argv])
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        main()
    assert "[F-001]" in out_buf.getvalue()
    assert "Traceback" not in err_buf.getvalue()


# ---------------------------------------------------------------------------
# 2. `vhir report` Non-String / `None` / Unhashable `status` & `id`
# ---------------------------------------------------------------------------


def test_report_status_counts_normalizes_unhashable_and_none_keys() -> None:
    items: list[Any] = [
        {"status": ["DRAFT"]},
        {"status": {"nested": 1}},
        {"status": None},
        {"status": 99},
        {"title": "missing-status"},
        "not-a-dict",
    ]
    counts = report_cmd._status_counts(items)
    assert all(isinstance(k, str) for k in counts)
    assert counts["UNKNOWN"] == 2
    assert sorted(counts.items())


@pytest.mark.parametrize(
    "findings_payload, argv, expect_rc",
    [
        (
            [{"id": ["F-1"], "title": ["TitleList"], "status": ["DRAFT"]}],
            ["report", "--full"],
            0,
        ),
        (
            [{"id": ["F-1"], "title": ["TitleList"], "status": ["DRAFT"]}],
            ["report", "--executive-summary"],
            0,
        ),
        (
            [{"id": ["F-1"], "title": ["TitleList"], "status": ["DRAFT"]}],
            ["report", "--status-brief"],
            0,
        ),
        (
            [{"id": ["F-1"], "title": ["TitleList"], "status": ["DRAFT"]}],
            ["report", "--findings", "F-1"],
            1,
        ),
        (
            [
                {"id": "F-1", "title": "One", "status": "DRAFT"},
                {"id": "F-2", "title": "Two", "status": None},
            ],
            ["report", "--executive-summary"],
            0,
        ),
        (
            [
                {"id": "F-1", "title": "One", "status": "DRAFT"},
                {"id": "F-2", "title": "Two", "status": 42},
            ],
            ["report", "--status-brief"],
            0,
        ),
    ],
)
def test_cli_report_handles_unhashable_and_mixed_none_status_and_id(
    tmp_path: Path,
    findings_payload: list[dict[str, Any]],
    argv: list[str],
    expect_rc: int,
) -> None:
    case_dir, env = _init_cli_case(tmp_path)
    os.chmod(case_dir / "findings.json", 0o600)
    (case_dir / "findings.json").write_text(
        json.dumps(findings_payload), encoding="utf-8"
    )
    os.chmod(case_dir / "timeline.json", 0o600)
    (case_dir / "timeline.json").write_text(
        json.dumps([{"id": ["T-1"], "status": None}, {"id": "T-2", "status": "DRAFT"}]),
        encoding="utf-8",
    )
    cp = _run_vhir(argv, env, tmp_path)
    _assert_no_traceback(cp, f"vhir {' '.join(argv)}")
    assert cp.returncode == expect_rc, cp.stderr


# ---------------------------------------------------------------------------
# 3. Malformed `evidence.json`, `evidence_access.jsonl` & `audit/*.jsonl`
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_evidence_json",
    [
        "42",
        "[]",
        '{"files": null}',
        '{"files": 12345}',
        '{"files": true}',
        '{"files": "not-a-list"}',
        '{"files": [null, 123, "bad"]}',
    ],
)
def test_cli_review_and_evidence_commands_handle_malformed_evidence_json(
    tmp_path: Path, bad_evidence_json: str
) -> None:
    case_dir, env = _init_cli_case(tmp_path)
    (case_dir / "evidence.json").write_text(bad_evidence_json, encoding="utf-8")

    # `vhir review` and `vhir review --evidence` degrade gracefully with Warning (rc=0)
    for rev_args in (["review"], ["review", "--evidence"]):
        cp_rev = _run_vhir(rev_args, env, tmp_path)
        _assert_no_traceback(
            cp_rev, f"vhir {' '.join(rev_args)} on {bad_evidence_json}"
        )
        assert cp_rev.returncode == 0, cp_rev.stderr
        assert "Warning:" in cp_rev.stderr

    # `vhir evidence list` and `vhir evidence verify` refuse corrupt registry cleanly (rc=1)
    for ev_args in (["evidence", "list"], ["evidence", "verify"]):
        cp_ev = _run_vhir(ev_args, env, tmp_path)
        _assert_no_traceback(cp_ev, f"vhir {' '.join(ev_args)} on {bad_evidence_json}")
        assert cp_ev.returncode == 1
        assert "Failed to read evidence registry:" in cp_ev.stderr

    assert evidence_registry.registered_entry_for(case_dir, case_dir / "x") is None
    with pytest.raises(ValueError, match="nothing was registered"):
        evidence_registry._read_registry(case_dir / "evidence.json")


def test_cli_evidence_list_verify_and_review_handle_null_entry_fields(
    tmp_path: Path,
) -> None:
    case_dir, env = _init_cli_case(tmp_path)
    (case_dir / "evidence.json").write_text(
        json.dumps(
            {
                "files": [
                    {
                        "path": None,
                        "sha256": None,
                        "description": None,
                        "registered_at": None,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    cp_list = _run_vhir(["evidence", "list"], env, tmp_path)
    _assert_no_traceback(cp_list, "vhir evidence list null fields")
    assert cp_list.returncode == 0

    cp_rev = _run_vhir(["review", "--evidence"], env, tmp_path)
    _assert_no_traceback(cp_rev, "vhir review --evidence null fields")
    assert cp_rev.returncode == 0

    cp_ver = _run_vhir(["evidence", "verify"], env, tmp_path)
    _assert_no_traceback(cp_ver, "vhir evidence verify null fields")
    assert cp_ver.returncode == 1
    assert "ERROR" in cp_ver.stdout


def test_cli_review_evidence_and_evidence_log_handle_corrupt_access_jsonl(
    tmp_path: Path,
) -> None:
    case_dir, env = _init_cli_case(tmp_path)
    (case_dir / "evidence.json").write_text(
        json.dumps({"files": [{"path": "/x/sample.img", "sha256": "a" * 64}]}),
        encoding="utf-8",
    )

    # 1. Invalid UTF-8 bytes in evidence_access.jsonl
    (case_dir / "evidence_access.jsonl").write_bytes(b"\xff\xfe\x80\n")
    cp_rev = _run_vhir(["review", "--evidence"], env, tmp_path)
    _assert_no_traceback(cp_rev, "vhir review --evidence non-utf8 access log")
    assert cp_rev.returncode == 0
    assert "Warning: could not read evidence access log" in cp_rev.stderr

    cp_log_bin = _run_vhir(["evidence", "log"], env, tmp_path)
    _assert_no_traceback(cp_log_bin, "vhir evidence log non-utf8")
    assert cp_log_bin.returncode == 1
    assert "Failed to read evidence access log:" in cp_log_bin.stderr

    # 2. Non-dict JSON lines and null cell values in evidence_access.jsonl
    (case_dir / "evidence_access.jsonl").write_text(
        '[1, 2]\n"bare"\n'
        '{"ts": null, "action": null, "examiner": null, "detail": null}\n'
        '{"ts": ["2026"], "action": ["reg"], "examiner": ["alice"], "detail": "alpha"}\n',
        encoding="utf-8",
    )
    for argv in (["evidence", "log"], ["evidence", "log", "--path", "alpha"]):
        cp_log = _run_vhir(argv, env, tmp_path)
        _assert_no_traceback(cp_log, f"vhir {' '.join(argv)} null/non-dict lines")
        assert cp_log.returncode == 0


@pytest.mark.parametrize(
    "bad_audit_entry",
    [
        {"tool": "run_command", "outputs": 123},
        {"tool": "run_command", "outputs": False},
        {"tool": "run_command", "outputs": "str"},
        {
            "tool": "run_command",
            "result_summary": {"output_files": 123, "output_sha256s": ["a"]},
        },
        {
            "tool": "run_command",
            "result_summary": {"output_files": ["/a"], "output_sha256s": 456},
        },
    ],
)
def test_evidence_register_fails_closed_cleanly_at_cli_on_malformed_audit_outputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_audit_entry: dict[str, Any],
) -> None:
    case_dir, _ = _init_cli_case(tmp_path)
    sample = case_dir / "evidence" / "disk.raw"
    sample.write_bytes(b"disk bytes")
    (case_dir / "audit" / "sift-mcp.jsonl").write_text(
        json.dumps(bad_audit_entry) + "\n", encoding="utf-8"
    )

    with pytest.raises(TypeError):
        evidence_cmd._outputs_of(case_dir, bad_audit_entry)

    monkeypatch.setenv("VHIR_CASE_DIR", str(case_dir))
    monkeypatch.setattr(
        "vhir_cli.commands.evidence.require_tty_confirmation", lambda _: True
    )
    err_buf = io.StringIO()
    with redirect_stderr(err_buf), pytest.raises(SystemExit) as exc:
        evidence_cmd.cmd_register_evidence(
            Namespace(
                case=None,
                path=str(sample),
                description="d",
                force_reregister=False,
            ),
            IDENTITY,
        )
    assert exc.value.code == 1
    err_text = err_buf.getvalue()
    assert case_io.KEPT in err_text
    assert _TAMPER.findall(err_text) == []


# ---------------------------------------------------------------------------
# 4. `vhir audit log`, `vhir audit summary` & `vhir review --audit` Safety
# ---------------------------------------------------------------------------


def test_cli_audit_log_and_summary_handle_null_and_unhashable_cells(
    tmp_path: Path,
) -> None:
    case_dir, env = _init_cli_case(tmp_path)
    (case_dir / "audit" / "c.jsonl").write_text(
        '{"audit_id": "a-1", "ts": "2026-12-17T00:00:00Z", "examiner": "alice", "mcp": "sift-mcp", "tool": "t1"}\n'
        '{"audit_id": null, "ts": "2026-12-17T00:00:01Z", "examiner": null, "mcp": null, "tool": null}\n'
        '{"audit_id": ["a-3"], "ts": "2026-12-17T00:00:02Z", "examiner": ["bob"], "mcp": ["m"], "tool": ["t2"]}\n',
        encoding="utf-8",
    )
    for argv in (["audit", "log"], ["audit", "summary"]):
        cp = _run_vhir(argv, env, tmp_path)
        _assert_no_traceback(cp, f"vhir {' '.join(argv)} null/list cells")
        assert cp.returncode == 0, cp.stderr


@pytest.mark.parametrize(
    "raw_audit_bytes",
    [
        b"\xff\xfe\x80\n",
        b"[1, 2]\n",
        b'{"ts": 5, "audit_id": "bad-ts"}\n',
    ],
    ids=["invalid-utf8", "non-dict-json", "non-str-ts"],
)
@pytest.mark.parametrize(
    "argv",
    [
        ["review", "--audit"],
        ["audit", "log"],
        ["audit", "summary"],
    ],
)
def test_cli_audit_views_refuse_corrupt_audit_log_without_traceback_or_tamper_verbs(
    tmp_path: Path, raw_audit_bytes: bytes, argv: list[str]
) -> None:
    case_dir, env = _init_cli_case(tmp_path)
    (case_dir / "audit" / "c.jsonl").write_bytes(raw_audit_bytes)
    cp = _run_vhir(argv, env, tmp_path)
    _assert_no_traceback(cp, f"vhir {' '.join(argv)}")
    assert cp.returncode == 1
    assert case_io.KEPT in cp.stderr
    assert _TAMPER.findall(cp.stderr) == [], cp.stderr


# ---------------------------------------------------------------------------
# 5. Poisoned `backup-manifest.json` Metadata & Empty-Bundle `ledger.chains`
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "manifest_patch",
    [
        {"source": 12345},
        {"source": "   "},
        {"total_bytes": "not_a_number"},
        {"total_bytes": True},
        {"total_bytes": -5},
        {"includes_opensearch": True, "opensearch_snapshot": 12345},
        {"includes_opensearch": True, "opensearch_snapshot": None},
        {"includes_opensearch": True, "opensearch_snapshot": {"total_docs": "bad"}},
        {"includes_opensearch": True, "opensearch_snapshot": {"index_count": True}},
        {"opensearch_snapshot": {"opensearch_version": 123}},
        {"password_examiners": 12345},
        {"password_examiners": [123]},
        {"skipped": 12345},
        {"skipped": ["not_a_dict"]},
    ],
)
def test_restore_and_verify_reject_poisoned_manifest_metadata_before_creating_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    manifest_patch: dict[str, Any],
) -> None:
    monkeypatch.setattr(backup_cmd.sys, "stdin", Namespace(isatty=lambda: False))
    backup_dir, _ = _restore_backup(tmp_path, {"CASE.yaml": "case_id: INC-2026-001\n"})
    m_path = backup_dir / "backup-manifest.json"
    manifest = json.loads(m_path.read_text(encoding="utf-8"))
    manifest.update(manifest_patch)
    m_path.write_text(json.dumps(manifest), encoding="utf-8")

    # 1. `_verify_backup` refuses cleanly without tracebacks
    out_v, err_v = io.StringIO(), io.StringIO()
    with redirect_stdout(out_v), redirect_stderr(err_v):
        ok = backup_cmd._verify_backup(backup_dir)
    assert ok is False
    assert "FAILED:" in err_v.getvalue()

    # 2. `cmd_restore` refuses cleanly (`exit 1`) BEFORE creating `target_dir`
    target_dir = tmp_path / "restore_target"
    out_r, err_r = io.StringIO(), io.StringIO()
    with (
        redirect_stdout(out_r),
        redirect_stderr(err_r),
        pytest.raises(SystemExit) as exc,
    ):
        backup_cmd.cmd_restore(
            _restore_args(backup_dir, target=str(target_dir)), IDENTITY
        )
    assert exc.value.code == 1
    assert "Error:" in err_r.getvalue()
    assert not target_dir.exists()


def test_backup_helpers_guard_malformed_direct_inputs(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert backup_cmd.human_size("bad") == "? B"  # type: ignore[arg-type]
    assert backup_cmd.human_size(True) == "? B"
    assert backup_cmd.human_size(-10) == "? B"
    backup_cmd._print_skipped(12345)
    backup_cmd._print_skipped(["not-a-dict"])
    assert capsys.readouterr().out == ""
    assert (
        backup_cmd._is_control(
            {"case_id": "INC-1", "password_examiners": 12345}, "CASE.yaml"
        )
        is False
    )


@pytest.mark.parametrize(
    "bad_chains",
    [
        {"c1": 12345},
        {"c1": None},
        {"c1": ["not-a-string"]},
        {"": "not-valid"},
    ],
)
def test_standalone_verifier_rejects_empty_item_bundle_with_non_string_chain(
    tmp_path: Path, bad_chains: dict[str, Any]
) -> None:
    bundle_path = tmp_path / "empty_bad_chain_bundle.json"
    bundle_path.write_text(
        json.dumps(
            {
                "case_id": "INC-EMPTY-BUNDLE",
                "findings": [],
                "timeline": [],
                "iocs": [],
                "ledger": {"chains": bad_chains},
            }
        ),
        encoding="utf-8",
    )
    vpath = standalone_verifier.write_standalone_verifier(tmp_path / "vhir-verify.py")
    base_py = str(Path(sys.base_prefix) / "bin" / "python3")
    interpreters = [[sys.executable, "-I", "-B"]]
    if Path(base_py).is_file():
        interpreters.append([base_py, "-I", "-S", "-B"])
    for py_cmd in interpreters:
        proc = subprocess.run(
            [*py_cmd, str(vpath), str(bundle_path), "--json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert "Traceback" not in proc.stderr, proc.stderr
        report = json.loads(proc.stdout)
        assert proc.returncode == 2, (py_cmd, report)
        assert "BUNDLE_UNREADABLE" in _codes(report)
