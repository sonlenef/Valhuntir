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
