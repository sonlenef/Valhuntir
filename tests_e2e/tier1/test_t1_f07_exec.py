"""Tier 1 (F07): Audited Forensic Command Execution & Sandboxing (`vhir exec`)."""

from __future__ import annotations

import hashlib
import json
import sys

from tests_e2e.helpers import VhirEnv


def test_exec_over_pty_records_case_id_and_stream_sha256s(vhir_env: VhirEnv) -> None:
    """`vhir exec` over `/dev/tty` runs command and records `case_id` + stream SHA-256s."""
    case_dir = vhir_env.init_case("INC-2026-0711")
    expected_out = b"forensic-artifact-line-1\nforensic-artifact-line-2\n"
    expected_err = b"diagnostic-stderr-note\n"

    script = (
        "import sys; "
        f"sys.stdout.buffer.write({expected_out!r}); sys.stdout.flush(); "
        f"sys.stderr.buffer.write({expected_err!r}); sys.stderr.flush()"
    )
    res = vhir_env.run_pty(
        "exec",
        "--purpose",
        "Extract triage indicators",
        "--",
        sys.executable,
        "-c",
        script,
        steps=[("Execute? [y/N]:", "y\n")],
    )
    assert res.returncode == 0, res.combined
    assert "forensic-artifact-line-1" in res.combined
    assert "Audit ID: cliexec-alice-" in res.combined

    audit_file = case_dir / "audit" / "cli-exec.jsonl"
    assert audit_file.is_file()
    entries = [
        json.loads(ln)
        for ln in audit_file.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assert len(entries) == 1
    entry = entries[0]
    assert entry["case_id"] == "INC-2026-0711"
    assert entry["examiner"] == "alice"
    assert entry["source"] == "cli_exec"
    assert entry["params"]["purpose"] == "Extract triage indicators"
    assert entry["result_summary"]["exit_code"] == 0
    assert entry["stdout_sha256"] == hashlib.sha256(expected_out).hexdigest()
    assert entry["stderr_sha256"] == hashlib.sha256(expected_err).hexdigest()


def test_exec_captures_nonzero_child_exit_code_in_audit_trail(
    vhir_env: VhirEnv,
) -> None:
    """`vhir exec` audits commands that exit non-zero with exact exit status & stderr."""
    case_dir = vhir_env.init_case("INC-2026-0712")
    script = "import sys; sys.stderr.write('corrupt hive header\\n'); sys.exit(7)"

    res = vhir_env.run_pty(
        "exec",
        "--purpose",
        "Parse damaged registry hive",
        "--",
        sys.executable,
        "-c",
        script,
        steps=[("Execute? [y/N]:", "y\n")],
    )
    assert res.returncode == 0, res.combined
    assert "Exit code: 7" in res.combined

    entry = json.loads(
        (case_dir / "audit" / "cli-exec.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()[0]
    )
    assert entry["case_id"] == "INC-2026-0712"
    assert entry["result_summary"]["exit_code"] == 7
    assert "corrupt hive header" in entry["result_summary"]["output"]


def test_exec_declined_at_pty_prompt_does_not_run_or_write_audit(
    vhir_env: VhirEnv,
) -> None:
    """Declining `Execute? [y/N]:` with `n` neither runs the child nor writes audit."""
    case_dir = vhir_env.init_case("INC-2026-0713")
    marker = case_dir / "extractions" / "should_not_exist.txt"

    res = vhir_env.run_pty(
        "exec",
        "--purpose",
        "Declined test command",
        "--",
        sys.executable,
        "-c",
        f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran')",
        steps=[("Execute? [y/N]:", "n\n")],
    )
    assert res.returncode == 0, res.combined
    assert "Cancelled." in res.combined
    assert not marker.exists()
    assert not (case_dir / "audit" / "cli-exec.jsonl").exists()


def test_exec_handles_binary_non_utf8_stdout_with_exact_byte_sha256(
    vhir_env: VhirEnv,
) -> None:
    """`vhir exec` safely drains arbitrary non-UTF-8 binary bytes and hashes raw stream."""
    case_dir = vhir_env.init_case("INC-2026-0714")
    raw_bytes = b"\x80\xfe\xffMZ\x90\x00binary-carve\n"

    res = vhir_env.run_pty(
        "exec",
        "--purpose",
        "Carve raw PE header bytes",
        "--",
        sys.executable,
        "-c",
        f"import sys; sys.stdout.buffer.write({raw_bytes!r})",
        steps=[("Execute? [y/N]:", "y\n")],
    )
    assert res.returncode == 0, res.combined
    entry = json.loads(
        (case_dir / "audit" / "cli-exec.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()[0]
    )
    assert entry["stdout_sha256"] == hashlib.sha256(raw_bytes).hexdigest()


def test_exec_sandbox_with_allow_unsandboxed_flag_executes_and_audits(
    vhir_env: VhirEnv,
) -> None:
    """`vhir exec --sandbox --allow-unsandboxed -- <cmd>` runs and logs audit entry."""
    case_dir = vhir_env.init_case("INC-2026-0715")
    res = vhir_env.run_pty(
        "exec",
        "--sandbox",
        "--allow-unsandboxed",
        "--purpose",
        "Sandboxed artifact probe",
        "--",
        sys.executable,
        "-c",
        "print('sandbox-probe-ok')",
        steps=[("Execute? [y/N]:", "y\n")],
    )
    assert res.returncode == 0, res.combined
    assert "sandbox-probe-ok" in res.combined
    entry = json.loads(
        (case_dir / "audit" / "cli-exec.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()[0]
    )
    assert entry["case_id"] == "INC-2026-0715"
    assert entry["result_summary"]["exit_code"] == 0
