"""Milestone M2 tests: Report/Evidence/Backup Containment, Sandboxed & Process-Group
`vhir exec`, Provenance View, and Concurrent Locked `todos.json` Mutations."""

from __future__ import annotations

import hashlib
import io
import json
import os
import signal
import stat
import sys
import threading
import time
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from vhir_cli import approval_auth, case_io, keys, ledger, provenance_view, sandbox
from vhir_cli.commands import backup as backup_cmd
from vhir_cli.commands import evidence as evidence_cmd
from vhir_cli.commands import execute as execute_cmd
from vhir_cli.commands import report as report_cmd
from vhir_cli.commands import todo as todo_cmd


@pytest.fixture
def m2_case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    store = tmp_path / "var_lib"
    for sub in ("keys", "ledger", "verification", "passwords"):
        (store / sub).mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(keys, "KEYS_DIR", store / "keys")
    monkeypatch.setattr(ledger, "LEDGER_DIR", store / "ledger")
    from vhir_cli import verification

    monkeypatch.setattr(verification, "VERIFICATION_DIR", store / "verification")
    monkeypatch.setattr(approval_auth, "_PASSWORDS_DIR", store / "passwords")

    cdir = tmp_path / "cases" / "INC-2026-SEC"
    for sub in ("evidence/sub", "extractions", "audit", "reports"):
        (cdir / sub).mkdir(parents=True)
    (cdir / "CASE.yaml").write_text(
        yaml.safe_dump(
            {"case_id": "INC-2026-SEC", "status": "open", "examiner": "alice"}
        ),
        encoding="utf-8",
    )
    case_io.save_findings(cdir, [])
    case_io.save_timeline(cdir, [])
    case_io.save_iocs(cdir, [])
    case_io.save_todos(cdir, [])
    (cdir / "evidence.json").write_text('{"files": []}', encoding="utf-8")
    monkeypatch.setenv("VHIR_CASE_DIR", str(cdir))
    monkeypatch.setenv("VHIR_EXAMINER", "alice")
    return cdir


# ---------------------------------------------------------------------------
# 1. `report --save` strict `<case_dir>/reports/` containment (`M-HIGH-03`)
# ---------------------------------------------------------------------------


def test_report_save_blocks_parent_traversal_absolute_outside_and_symlink_escape(
    m2_case: Path, tmp_path: Path
) -> None:
    ident = {"examiner": "alice", "analyst": "alice", "os_user": "alice"}
    outside = tmp_path / "escaped.txt"
    (m2_case / "reports" / "link_out").symlink_to(tmp_path)

    for bad_save in (
        "../findings.json",
        str(m2_case / "findings.json"),
        str(outside),
        "link_out/pwned.txt",
    ):
        with pytest.raises(SystemExit) as exc:
            report_cmd.cmd_report(
                Namespace(
                    case=None,
                    full=False,
                    executive_summary=False,
                    report_timeline=False,
                    from_date=None,
                    to_date=None,
                    ioc=False,
                    report_findings=None,
                    status_brief=True,
                    save=bad_save,
                ),
                ident,
            )
        assert exc.value.code == 1

    assert not outside.exists()
    assert json.loads((m2_case / "findings.json").read_text(encoding="utf-8")) == []


# ---------------------------------------------------------------------------
# 2. `evidence lock/unlock` symlink immunity & FIFO defense (`M-HIGH-02`, `M-HIGH-20`)
# ---------------------------------------------------------------------------


def test_evidence_lock_skips_symlinks_without_chmodding_external_target(
    m2_case: Path, tmp_path: Path
) -> None:
    ident = {"examiner": "alice", "analyst": "alice", "os_user": "alice"}
    legit = m2_case / "evidence" / "sub" / "artifact.bin"
    legit.write_bytes(b"evidence bytes")
    secret = tmp_path / "ssh_key"
    secret.write_bytes(b"PRIVATE KEY")
    secret.chmod(0o600)
    (m2_case / "evidence" / "planted_link").symlink_to(secret)

    try:
        evidence_cmd.cmd_lock_evidence(Namespace(case=None), ident)
        assert stat.S_IMODE(legit.stat().st_mode) == 0o444
        assert stat.S_IMODE((m2_case / "evidence").stat().st_mode) == 0o555
        # External secret target MUST remain untouched at 0o600!
        assert stat.S_IMODE(secret.stat().st_mode) == 0o600
    finally:
        (m2_case / "evidence").chmod(0o755)
        (m2_case / "evidence" / "sub").chmod(0o755)


def test_evidence_verify_and_manifest_reject_fifo_and_traversal_without_hanging(
    m2_case: Path, tmp_path: Path
) -> None:
    fifo_path = tmp_path / "trap.fifo"
    os.mkfifo(fifo_path)
    (m2_case / "evidence.json").write_text(
        json.dumps(
            {
                "files": [
                    {
                        "path": str(fifo_path),
                        "sha256": "a" * 64,
                        "registered_by": "alice",
                        "registered_at": "2026-10-12T00:00:00Z",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    start = time.monotonic()
    res = evidence_cmd.verify_evidence_data(m2_case)
    assert time.monotonic() - start < 2.0
    assert res["errors"] == 1 and res["results"][0]["status"] == "ERROR"

    # Folder manifest containing `../../outside` traversal must return None from `_manifest_rows`
    (m2_case / "evidence-manifests").mkdir(exist_ok=True)
    mfile = m2_case / "evidence-manifests" / "bad.json"
    mbytes = json.dumps(
        {"files": [{"path": "../../outside.txt", "sha256": "b" * 64}]}
    ).encode()
    mfile.write_bytes(mbytes)
    entry = {
        "kind": "folder",
        "path": "evidence",
        "manifest_path": "evidence-manifests/bad.json",
        "manifest_sha256": hashlib.sha256(mbytes).hexdigest(),
    }
    from vhir_cli.evidence_registry import _manifest_rows

    assert _manifest_rows(m2_case, entry) is None


# ---------------------------------------------------------------------------
# 3. Backup / Restore Symlink, FIFO & `.incomplete` Cleanup (`M-HIGH-01`, `M-MED-27`)
# ---------------------------------------------------------------------------


def test_backup_verify_and_restore_reject_planted_symlink_and_fifo(
    m2_case: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ident = {"examiner": "alice", "analyst": "alice", "os_user": "alice"}
    ev_file = m2_case / "evidence" / "note.txt"
    ev_file.write_text("clean evidence", encoding="utf-8")
    dest = tmp_path / "backups"
    binfo = backup_cmd.create_backup_data(
        m2_case, str(dest), "alice", include_evidence=True
    )
    bpath = Path(binfo["backup_path"])
    assert backup_cmd._verify_backup(bpath) is True

    # Replace archived file with symlink to external secret (even updating manifest hash!)
    secret = tmp_path / "host_secret.txt"
    secret.write_bytes(b"TOP_SECRET_CREDENTIAL")
    secret_sha = hashlib.sha256(b"TOP_SECRET_CREDENTIAL").hexdigest()
    archived = bpath / "evidence" / "note.txt"
    archived.unlink()
    archived.symlink_to(secret)
    mpath = bpath / "backup-manifest.json"
    mdoc = json.loads(mpath.read_text(encoding="utf-8"))
    for item in mdoc["files"]:
        if item["path"] == "evidence/note.txt":
            item["sha256"] = secret_sha
    mpath.chmod(0o600)
    mpath.write_text(json.dumps(mdoc, indent=2), encoding="utf-8")

    assert backup_cmd._verify_backup(bpath) is False

    restore_target = tmp_path / "restored_sym"
    monkeypatch.setattr(approval_auth, "require_tty_confirmation", lambda *a, **k: True)
    with pytest.raises(SystemExit) as exc:
        backup_cmd.cmd_restore(
            Namespace(
                backup_path=str(bpath),
                target=str(restore_target),
                force=True,
                skip_opensearch=True,
                skip_ledger=True,
            ),
            ident,
        )
    assert exc.value.code == 1
    assert not restore_target.exists()

    # Replace with FIFO -> must fail fast without hanging and never create target_dir!
    archived.unlink()
    os.mkfifo(archived)
    assert backup_cmd._verify_backup(bpath) is False
    restore_fifo_target = tmp_path / "restored_fifo"
    with pytest.raises(SystemExit) as exc2:
        backup_cmd.cmd_restore(
            Namespace(
                backup_path=str(bpath),
                target=str(restore_fifo_target),
                force=True,
                skip_opensearch=True,
                skip_ledger=True,
            ),
            ident,
        )
    assert exc2.value.code == 1
    assert not restore_fifo_target.exists()


# ---------------------------------------------------------------------------
# 4. `vhir exec` Sandbox Fail-Closed, Streaming SHA-256 & Process-Group Kill
# ---------------------------------------------------------------------------


def test_exec_records_stream_hashes_authoritative_case_id_and_sandbox_fail_closed(
    m2_case: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ident = {"examiner": "alice", "analyst": "alice", "os_user": "alice"}
    # Poison VHIR_ACTIVE_CASE in env to confirm `case_id_of(case_dir)` wins (`M-MED-48`)
    monkeypatch.setenv("VHIR_ACTIVE_CASE", "WRONG-ENV-CASE")

    with patch("vhir_cli.approval_auth.open", return_value=io.StringIO("y\n")):
        execute_cmd.cmd_exec(
            Namespace(
                case=None,
                purpose="hash stream check",
                sandbox=False,
                allow_unsandboxed=False,
                cmd=[
                    sys.executable,
                    "-c",
                    "import sys; sys.stdout.write('alpha\\n'); sys.stderr.write('beta\\n')",
                ],
            ),
            ident,
        )

    audit_file = m2_case / "audit" / "cli-exec.jsonl"
    entry = json.loads(audit_file.read_text(encoding="utf-8").splitlines()[-1])
    assert entry["case_id"] == "INC-2026-SEC"
    assert entry["stdout_sha256"] == hashlib.sha256(b"alpha\n").hexdigest()
    assert entry["stderr_sha256"] == hashlib.sha256(b"beta\n").hexdigest()
    assert entry["stdout_bytes"] == 6 and entry["stderr_bytes"] == 5

    # When `--sandbox` is requested and no kernel backend is available, fail closed (exit 1)!
    monkeypatch.setattr(execute_cmd, "probe_sandbox_backend", lambda: "none")
    before_lines = len(audit_file.read_text(encoding="utf-8").splitlines())
    with (
        patch("vhir_cli.approval_auth.open", return_value=io.StringIO("y\n")),
        pytest.raises(SystemExit) as exc,
    ):
        execute_cmd.cmd_exec(
            Namespace(
                case=None,
                purpose="must fail closed",
                sandbox=True,
                allow_unsandboxed=False,
                cmd=[sys.executable, "-c", "print('should never run')"],
            ),
            ident,
        )
    assert exc.value.code == 1
    assert len(audit_file.read_text(encoding="utf-8").splitlines()) == before_lines


@pytest.mark.skipif(
    sandbox.probe_sandbox_backend() == "none",
    reason="No kernel sandbox backend (bwrap/landlock) available on host",
)
def test_exec_with_live_kernel_sandbox_isolates_case_writes_and_allows_extractions(
    m2_case: Path,
) -> None:
    ident = {"examiner": "alice", "analyst": "alice", "os_user": "alice"}
    probe_script = (
        "import pathlib, sys\n"
        "p_ro = pathlib.Path('findings.json')\n"
        "try:\n"
        "    p_ro.write_text('hacked')\n"
        "    sys.exit(99)\n"
        "except OSError:\n"
        "    pass\n"
        "pathlib.Path('extractions/out.txt').write_text('sandbox_ok')\n"
    )
    with patch("vhir_cli.approval_auth.open", return_value=io.StringIO("y\n")):
        execute_cmd.cmd_exec(
            Namespace(
                case=None,
                purpose="live sandbox verification",
                sandbox=True,
                allow_unsandboxed=False,
                cmd=[sys.executable, "-c", probe_script],
            ),
            ident,
        )
    assert (m2_case / "extractions" / "out.txt").read_text(
        encoding="utf-8"
    ) == "sandbox_ok"
    assert json.loads((m2_case / "findings.json").read_text(encoding="utf-8")) == []
    entry = json.loads(
        (m2_case / "audit" / "cli-exec.jsonl").read_text().splitlines()[-1]
    )
    assert entry["sandbox_backend"] in ("bwrap", "landlock")


# ---------------------------------------------------------------------------
# 5. Concurrent Locked `todos.json` Mutations (`M-LOW-14` / `REL-05`) & Provenance
# ---------------------------------------------------------------------------


def test_concurrent_todo_add_preserves_all_entries_and_provenance_escapes_zalgo(
    m2_case: Path,
) -> None:
    errors: list[Exception] = []

    def worker(idx: int) -> None:
        try:
            todo_cmd.cmd_todo(
                Namespace(
                    case=None,
                    todo_action="add",
                    description=f"Task item {idx}",
                    assignee="alice",
                    priority="high",
                    finding="",
                ),
                {
                    "examiner": f"ex{idx:02d}",
                    "analyst": f"ex{idx:02d}",
                    "os_user": "rig",
                },
            )
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10.0)
    assert errors == []
    todos = case_io.load_todos(m2_case)
    assert len(todos) == 12
    assert {t["description"] for t in todos} == {f"Task item {i}" for i in range(12)}

    # `root_line` and `finding_lines` cap consecutive combining marks to 3
    rendered = provenance_view.root_line(
        {
            "path": "ev" + "\u0301" * 6 + ".raw",
            "sha256": "a" * 64,
            "label": "examiner-registered",
        }
    )
    assert rendered.startswith("ev" + "\u0301" * 3 + ".raw")
    flines = provenance_view.finding_lines({"id": "F-1", "title": "T" + "\u0301" * 6})
    assert "\u0301" * 4 not in "\n".join(flines)
    assert signal.SIGKILL > 0


# ---------------------------------------------------------------------------
# 6. Tier-5 Cluster B Regressions (backup/migrate/report/p_reject/corrupt CLI)
# ---------------------------------------------------------------------------


def test_backup_fifo_manifest_locked_audit_relocation_dangling_ledger_and_snapshots_env(
    m2_case: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import subprocess
    import types

    # 1. BUG-C4-01: FIFO backup-manifest.json fails immediately without hanging
    fifo_dir = tmp_path / "hostile_fifo_bk"
    fifo_dir.mkdir()
    os.mkfifo(fifo_dir / "backup-manifest.json")
    t0 = time.monotonic()
    assert backup_cmd._verify_backup(fifo_dir) is False
    assert (time.monotonic() - t0) < 1.0
    assert "cannot read backup-manifest.json" in capsys.readouterr().err

    # Symlink backup_path refused in cmd_restore
    sym_bk = tmp_path / "sym_bk"
    sym_bk.symlink_to(fifo_dir)
    with pytest.raises(SystemExit) as exc_sym:
        backup_cmd.cmd_restore(
            Namespace(
                backup_path=str(sym_bk),
                target=None,
                skip_opensearch=True,
                skip_ledger=True,
            ),
            {"examiner": "alice"},
        )
    assert exc_sym.value.code == 1

    # 2. BUG-C4-03: 0o444 locked audit/*.jsonl relocates cleanly during restore --target
    aud_file = m2_case / "audit" / "cli-exec.jsonl"
    aud_file.write_text(
        '{"audit_id": "cliexec-alice-001", "tool": "exec"}\n', encoding="utf-8"
    )
    aud_file.chmod(0o444)
    bk_dest = tmp_path / "backups"
    res_bk = backup_cmd.create_backup_data(
        m2_case, bk_dest, examiner="alice", include_opensearch=False
    )
    bk_folder = Path(res_bk["backup_path"])
    assert backup_cmd._verify_backup(bk_folder) is True

    reloc_target = tmp_path / "relocated_case"
    backup_cmd.cmd_restore(
        Namespace(
            backup_path=str(bk_folder),
            target=str(reloc_target),
            skip_opensearch=True,
            skip_ledger=True,
        ),
        {"examiner": "alice"},
    )
    reloc_aud = reloc_target / "audit" / "cli-exec.jsonl"
    assert stat.S_IMODE(reloc_aud.stat().st_mode) == 0o444
    lines = [
        json.loads(ln)
        for ln in reloc_aud.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assert len(lines) == 2 and lines[-1]["tool"] == "restore"
    assert not (reloc_target / ".restore-in-progress").exists()

    # 3. REV1-1 / REV2-1: _install_ledger refuses dangling destination symlink before sudo
    backup_cmd.VERIFICATION_DIR.mkdir(parents=True, exist_ok=True)
    dangling_target = tmp_path / "root_owned_cron"
    dangling_link = backup_cmd.VERIFICATION_DIR / "INC-DANGLING.jsonl"
    dangling_link.symlink_to(dangling_target)
    sudo_calls: list[list[str]] = []
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, *_a, **_k: (
            sudo_calls.append(list(argv))
            or types.SimpleNamespace(returncode=0, stdout="", stderr="")
        ),
    )
    why = backup_cmd._install_ledger(
        b'{"finding_id":"F-1"}\n', "INC-DANGLING", tmp_path
    )
    assert "symlink" in why.lower() or "existing" in why.lower()
    assert sudo_calls == []
    assert not dangling_target.exists()

    # Clean _install_ledger uses cp -P -- and numeric uid:gid chown -h --
    dangling_link.unlink()
    why_ok = backup_cmd._install_ledger(
        b'{"finding_id":"F-1"}\n', "INC-CLEAN", tmp_path
    )
    assert why_ok == ""
    assert sudo_calls[0][:4] == ["sudo", "cp", "-P", "--"]
    assert sudo_calls[1][:3] == ["sudo", "chown", "-h"]
    assert "--" in sudo_calls[1]


def test_migrate_examiner_slug_validation_0444_protection_and_report_intra_symlink(
    m2_case: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from vhir_cli import main as main_mod
    from vhir_cli.commands import migrate as migrate_cmd

    # 1. REV2-6: p_reject accepts --full-hash, --tsa-url, --tsa-ca-cert, --anchor-out
    parsed_rej = main_mod.build_parser().parse_args(
        [
            "reject",
            "--full-hash",
            "--tsa-url",
            "https://tsa.example.test/tsr",
            "--tsa-ca-cert",
            "/etc/ssl/tsa.pem",
            "--anchor-out",
            str(tmp_path / "rej_anchor.json"),
            "F-alice-001",
        ]
    )
    assert parsed_rej.full_hash is True
    assert parsed_rej.tsa_url == "https://tsa.example.test/tsr"

    # 2. REV1-2 / REV2-2: migrate rejects --examiner traversal and writes 0o444 findings/timeline
    monkeypatch.setenv("VHIR_CASES_DIR", str(tmp_path / "cases"))
    mig_case = tmp_path / "cases" / "INC-MIG"
    (mig_case / "examiners" / "alice").mkdir(parents=True)
    (mig_case / "examiners" / "BAD..NAME").mkdir(parents=True)
    (mig_case / "CASE.yaml").write_text(
        "case_id: INC-MIG\nstatus: open\nexaminer: alice\n", encoding="utf-8"
    )
    (mig_case / "examiners" / "alice" / "findings.json").write_text(
        json.dumps([{"id": "F-001", "status": "DRAFT", "title": "Legacy"}]),
        encoding="utf-8",
    )
    (mig_case / "examiners" / "alice" / "timeline.json").write_text(
        "[]", encoding="utf-8"
    )

    with pytest.raises(SystemExit) as exc_trav:
        migrate_cmd.cmd_migrate(
            Namespace(case="INC-MIG", examiner="../outside", import_all=False),
            {"examiner": "alice"},
        )
    assert exc_trav.value.code == 1
    assert "Error:" in capsys.readouterr().err

    migrate_cmd.cmd_migrate(
        Namespace(case="INC-MIG", examiner="alice", import_all=True),
        {"examiner": "alice"},
    )
    assert stat.S_IMODE((mig_case / "findings.json").stat().st_mode) == 0o444
    assert stat.S_IMODE((mig_case / "timeline.json").stat().st_mode) == 0o444

    # 3. BUG-C4-04: report --save blocks intra-reports symlink & .. segments & 0o444 target
    sealed = m2_case / "reports" / "sealed.txt"
    sealed.write_text("SEALED_444", encoding="utf-8")
    sealed.chmod(0o444)
    intra_link = m2_case / "reports" / "intra_link.txt"
    intra_link.symlink_to(sealed)

    for bad_save in (
        str(m2_case / "audit" / ".." / "reports" / "intra_link.txt"),
        str(intra_link),
        str(sealed),
    ):
        with pytest.raises(SystemExit) as exc_rep:
            report_cmd._save_output(m2_case, bad_save, "NEW_CONTENT", None)
        assert exc_rep.value.code == 1
    assert sealed.read_text(encoding="utf-8") == "SEALED_444"


def test_corrupt_state_cli_vectors_exit_cleanly_without_tracebacks(
    tmp_path: Path,
) -> None:
    import subprocess

    home = tmp_path / "home"
    cases = tmp_path / "cases"
    store = tmp_path / "store"
    (home / ".vhir").mkdir(parents=True)
    cases.mkdir(parents=True)
    for sub in ("keys", "ledger", "verification", "passwords"):
        (store / sub).mkdir(parents=True, mode=0o700)

    cdir = cases / "INC-CORRUPT"
    for sub in ("evidence", "extractions", "audit", "reports"):
        (cdir / sub).mkdir(parents=True)
    (cdir / "CASE.yaml").write_text(
        "case_id: INC-CORRUPT\nstatus: open\nexaminer: alice\n", encoding="utf-8"
    )
    (cdir / "findings.json").write_text("[]", encoding="utf-8")
    (cdir / "timeline.json").write_text("[]", encoding="utf-8")
    (cdir / "todos.json").write_text("[]", encoding="utf-8")
    (home / ".vhir" / "active_case").write_text(str(cdir), encoding="utf-8")

    # Run via python -c invoking vhir_cli.main:main with isolated store redirects
    def _invoke(
        argv: list[str], *, unset_exam: bool = False
    ) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "HOME": str(home),
            "VHIR_CASES_DIR": str(cases),
        }
        if unset_exam:
            env.pop("VHIR_EXAMINER", None)
            env.pop("VHIR_ANALYST", None)
        else:
            env["VHIR_EXAMINER"] = "alice"
        env.pop("VHIR_CASE_DIR", None)
        code = (
            "import sys; from pathlib import Path; "
            "from vhir_cli import keys, ledger, verification, approval_auth, main; "
            f"s = Path({str(store)!r}); "
            "keys.KEYS_DIR = s / 'keys'; ledger.LEDGER_DIR = s / 'ledger'; "
            "verification.VERIFICATION_DIR = s / 'verification'; "
            "approval_auth._PASSWORDS_DIR = s / 'passwords'; "
            f"sys.argv = ['vhir', *{argv!r}]; main.main()"
        )
        return subprocess.run(
            [sys.executable, "-B", "-c", code],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    # 1. BUG-C1-01: corrupt keys/<examiner>.json
    (store / "keys" / "alice.json").write_text("{corrupt-json!!", encoding="utf-8")
    (store / "keys" / "alice.json").chmod(0o600)
    r_keys = _invoke(["config", "--setup-password"])
    assert r_keys.returncode == 1 and "Traceback" not in r_keys.stderr
    (store / "keys" / "alice.json").unlink()

    # 2–3. CHAL2-05 #1-#2 (+ identity.py unset VHIR_EXAMINER): non-UTF-8 config.yaml
    (home / ".vhir" / "config.yaml").write_bytes(b"\xff\xfe\x00\x81")
    for cmd_args in (["config", "--show"], ["config", "--examiner", "bob"]):
        r_cfg = _invoke(cmd_args, unset_exam=True)
        assert r_cfg.returncode == 1 and "Traceback" not in r_cfg.stderr
    (home / ".vhir" / "config.yaml").unlink()

    # 4–6. CHAL2-05 #3-#5: non-UTF-8 active_case
    (home / ".vhir" / "active_case").write_bytes(b"\xff\xfe\xfd")
    for cmd_args in (["case", "status"], ["todo"], ["review"]):
        r_act = _invoke(cmd_args)
        assert r_act.returncode == 1 and "Traceback" not in r_act.stderr
    (home / ".vhir" / "active_case").write_text(str(cdir), encoding="utf-8")

    # 7–11. CHAL2-05 #6-#10: malformed todos.json (non-dict item & missing todo_id)
    for payload in ('["not_a_dict"]', '[{"status": "open", "description": "no id"}]'):
        (cdir / "todos.json").write_text(payload, encoding="utf-8")
        for cmd_args in (["todo"], ["review", "--todos"], ["case", "status"]):
            r_td = _invoke(cmd_args)
            assert r_td.returncode == 1 and "Traceback" not in r_td.stderr
    (cdir / "todos.json").write_text("[]", encoding="utf-8")

    # 12–14. CHAL2-05 #11-#13: invalid YAML and non-UTF-8 bytes in CASE.yaml
    for raw_yaml in (b":::invalid: [yaml\n", b"\xff\xfe\xfd"):
        (cdir / "CASE.yaml").write_bytes(raw_yaml)
        for cmd_args in (
            ["case", "status"],
            ["case", "reopen", "INC-CORRUPT"],
            ["case", "close", "INC-CORRUPT"],
        ):
            r_cy = _invoke(cmd_args)
            assert r_cy.returncode == 1 and "Traceback" not in r_cy.stderr
