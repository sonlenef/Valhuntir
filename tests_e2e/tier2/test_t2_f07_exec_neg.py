"""Tier 2 (F07): `vhir exec` Non-TTY Refusal, Symlink/FIFO Audit Guard, Sandbox Fail-Closed & Process-Group Kill."""

from __future__ import annotations

import errno
import os
import pty
import select
import signal
import subprocess
import sys
import time

from tests_e2e.helpers import VhirEnv


def test_exec_without_tty_refuses_to_run_command(vhir_env: VhirEnv) -> None:
    """`vhir exec` piped `"y"` without a controlling `/dev/tty` never runs the command."""
    case_dir = vhir_env.init_case("INC-2026-2701")
    marker = case_dir / "extractions" / "unauth_ran.txt"

    res = vhir_env.run_cli(
        "exec",
        "--purpose",
        "AI piped bypass attempt",
        "--",
        sys.executable,
        "-c",
        f"import pathlib; pathlib.Path({str(marker)!r}).write_text('pwned')",
        stdin_text="y\n",
    )
    assert not marker.exists()
    assert res.returncode != 0 or "Cancelled" in res.combined


def test_exec_missing_command_or_empty_after_double_dash_exits_nonzero(
    vhir_env: VhirEnv,
) -> None:
    """`vhir exec` without a command or with trailing `--` alone exits `1` cleanly."""
    vhir_env.init_case("INC-2026-2702")
    r1 = vhir_env.run_cli("exec", "--purpose", "missing cmd")
    assert r1.returncode == 1

    r2 = vhir_env.run_cli("exec", "--purpose", "empty after separator", "--")
    assert r2.returncode == 1


def test_exec_refuses_symlinked_and_fifo_audit_log_before_running(
    vhir_env: VhirEnv,
) -> None:
    """`vhir exec` refuses to run when `audit/cli-exec.jsonl` is a symlink or named pipe."""
    case_dir = vhir_env.init_case("INC-2026-2703")
    outside = vhir_env.root / "redirected_audit.jsonl"
    outside.write_text("", encoding="utf-8")
    marker = case_dir / "extractions" / "should_not_run.txt"

    audit_log = case_dir / "audit" / "cli-exec.jsonl"
    audit_log.symlink_to(outside)

    sym_res = vhir_env.run_pty(
        "exec",
        "--purpose",
        "Symlinked audit trail test",
        "--",
        sys.executable,
        "-c",
        f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran')",
        steps=[("Execute? [y/N]:", "y\n")],
    )
    assert sym_res.returncode != 0, sym_res.combined
    assert not marker.exists()

    audit_log.unlink()
    os.mkfifo(audit_log)
    fifo_res = vhir_env.run_pty(
        "exec",
        "--purpose",
        "FIFO audit trail test",
        "--",
        sys.executable,
        "-c",
        f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran')",
        steps=[("Execute? [y/N]:", "y\n")],
        timeout=10.0,
    )
    assert fifo_res.returncode != 0, fifo_res.combined
    assert not marker.exists()


def test_exec_sandbox_enforces_containment_or_fails_closed_without_allow_unsandboxed(
    vhir_env: VhirEnv,
) -> None:
    """`PROJECT.md:72-73`: `vhir exec --sandbox` blocks `~/.vhir` writes or fails closed if unavailable."""
    vhir_env.init_case("INC-2026-2704")
    escape_target = vhir_env.home_dir / ".vhir" / "sandbox_escape_probe.txt"

    res = vhir_env.run_pty(
        "exec",
        "--sandbox",
        "--purpose",
        "Attempt write inside protected ~/.vhir",
        "--",
        sys.executable,
        "-c",
        f"import pathlib; pathlib.Path({str(escape_target)!r}).write_text('escaped')",
        steps=[("Execute? [y/N]:", "y\n")],
    )
    # Regardless of whether bwrap/Landlock blocked open() with EACCES/EROFS or
    # `--sandbox` failed closed because userns/Landlock is disabled in container,
    # the protected `~/.vhir` file must NEVER be created!
    assert not escape_target.exists(), (
        f"`vhir exec --sandbox` allowed write into ~/.vhir! Output:\n{res.combined}"
    )


def test_exec_interruption_terminates_grandchild_process_group(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-10` (`REL-02`): Interrupting/timing out `vhir exec` kills the entire child process group."""
    case_dir = vhir_env.init_case("INC-2026-2705")
    pid_file = vhir_env.root / "grandchild.pid"

    child_code = (
        "import pathlib, subprocess, sys, time; "
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
        f"pathlib.Path({str(pid_file)!r}).write_text(str(gc.pid)); "
        "time.sleep(60)"
    )

    argv = [
        *vhir_env.resolve_entrypoint("vhir"),
        "exec",
        "--purpose",
        "Spawn pipe-holding grandchild",
        "--",
        sys.executable,
        "-c",
        child_code,
    ]
    env = vhir_env.make_env(extra={"VHIR_E2E_CTTY": "1"})
    master_fd, slave_fd = pty.openpty()
    proc: subprocess.Popen[bytes] | None = None
    grandchild_pid: int | None = None
    try:
        proc = subprocess.Popen(
            argv,
            cwd=str(case_dir),
            env=env,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            start_new_session=True,
            close_fds=True,
        )
        os.close(slave_fd)
        slave_fd = -1

        buf = ""
        answered = False
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline and not pid_file.is_file():
            if select.select([master_fd], [], [], 0.05)[0]:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break
                    raise
                if chunk:
                    buf += chunk.decode("utf-8", errors="replace")
            if not answered and "Execute? [y/N]:" in buf:
                os.write(master_fd, b"y\n")
                answered = True

        assert pid_file.is_file(), f"Grandchild never started; PTY output:\n{buf}"
        grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())

        # Send SIGINT to `vhir exec` to trigger `_run_capture`'s `except BaseException:` cleanup
        os.kill(proc.pid, signal.SIGINT)
        proc.wait(timeout=10)

        # Wait briefly for kernel process reaper, then assert grandchild is dead!
        deadline_dead = time.monotonic() + 2.0
        still_alive = True
        while time.monotonic() < deadline_dead:
            try:
                os.kill(grandchild_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                still_alive = False
                break

        assert not still_alive, (
            f"Grandchild process {grandchild_pid} leaked alive after `vhir exec` termination!"
        )
    finally:
        if grandchild_pid is not None:
            try:
                os.kill(grandchild_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if slave_fd >= 0:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            proc.wait(timeout=5)
