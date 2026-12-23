"""Execute forensic commands with case context and audit trail.

Writes to cli-exec.jsonl using the canonical audit schema with
source="cli_exec" and audit IDs (cliexec-{examiner}-{YYYYMMDD}-{NNN}).
"""

from __future__ import annotations

import codecs
import errno
import hashlib
import io
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vhir_cli import __version__, keys
from vhir_cli._platform import (
    IS_WINDOWS,
    O_CLOEXEC,
    O_NOFOLLOW,
    O_NONBLOCK,
    fsync_dir,
    lock_ex,
    unlock,
)
from vhir_cli.approval_auth import require_tty_confirmation
from vhir_cli.case_io import (
    CaseFileNotRegular,
    case_id_of,
    get_case_dir,
    kept,
    open_regular,
)
from vhir_cli.display import one_line
from vhir_cli.environment_meta import resolve_tool_metadata
from vhir_cli.sandbox import (
    SandboxPolicy,
    SandboxUnavailableError,
    apply_landlock_policy,
    apply_no_new_privs,
    build_bwrap_command,
    probe_sandbox_backend,
)

_MCP_NAME = "cli-exec"
_EVIDENCE_PREFIX = "cliexec"
_TIMEOUT_SECONDS = 300
_READ_CHUNK = 65536
_STDOUT_HEAD_CHARS = 10000
_STDERR_HEAD_CHARS = 5000
# Characters str.splitlines() treats as line boundaries. Universal-newline
# decoding has already folded "\r\n" and "\r" into "\n" by the time we see them.
_LINE_BOUNDARIES = frozenset("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")
_SCRUB_ENV_KEYS = frozenset(
    {
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONINSPECT",
        "BASH_ENV",
        "ENV",
        "VHIR_GATEWAY_TOKEN",
    }
)
_LAST_STREAM_META = threading.local()


# A sandboxed tool gets only these variables: a denylist would still hand it
# DBUS_SESSION_BUS_ADDRESS, XDG_RUNTIME_DIR, SSH_AUTH_SOCK, proxy credentials and
# any token the examiner's shell exports.
_SANDBOX_ENV_KEYS = frozenset(
    {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LANGUAGE", "TZ", "TERM"}
)


def _scrubbed_env() -> dict[str, str]:
    """Return child environment with dynamic-linker/preload and gateway token secrets removed."""
    return {
        k: v
        for k, v in os.environ.items()
        if k not in _SCRUB_ENV_KEYS and not k.startswith("VHIR_SECRET_")
    }


def _sandbox_env() -> dict[str, str]:
    """Return the allowlisted environment for a sandboxed tool, with `TMPDIR`
    pointed at the sandbox's private `/tmp`."""
    env = {
        k: v
        for k, v in os.environ.items()
        if k in _SANDBOX_ENV_KEYS or k.startswith("LC_")
    }
    env["TMPDIR"] = "/tmp"
    return env


def _tool_ro_paths(cmd_parts: list[str]) -> tuple[Path, ...]:
    """The folder of the tool being run, so a tool installed under the
    examiner's (hidden) home stays reachable read-only inside the sandbox."""
    if not cmd_parts:
        return ()
    found = shutil.which(cmd_parts[0])
    if not found:
        return ()
    return (Path(found).resolve().parent,)


def cmd_exec(args, identity: dict) -> None:
    """Execute a forensic command with audit logging and optional kernel sandboxing."""
    case_dir = get_case_dir(getattr(args, "case", None))

    if not args.cmd:
        print(
            'No command provided. Usage: vhir exec --purpose "reason" -- <command> [args...]',
            file=sys.stderr,
        )
        sys.exit(1)

    # Strip leading '--' if present
    cmd_parts = list(args.cmd)
    if cmd_parts and cmd_parts[0] == "--":
        cmd_parts = cmd_parts[1:]

    if not cmd_parts:
        print("No command specified after '--'.", file=sys.stderr)
        sys.exit(1)

    command_str = " ".join(cmd_parts)
    purpose = args.purpose
    examiner = identity.get("examiner", identity.get("analyst", ""))
    use_sandbox = bool(getattr(args, "sandbox", False))
    allow_unsandboxed = bool(getattr(args, "allow_unsandboxed", False))

    # Confirm execution via /dev/tty (blocks AI-via-Bash from piping "y")
    print(f"Case: {case_dir.name}")
    print(f"Purpose: {purpose}")
    print(f"Command: {command_str}")
    if not require_tty_confirmation("Execute? [y/N]: "):
        print("Cancelled.")
        return

    log_file = case_dir / "audit" / f"{_MCP_NAME}.jsonl"
    try:
        if log_file.parent.is_symlink():
            raise OSError(errno.ELOOP, "a symbolic link")
        log_file.parent.mkdir(parents=True, exist_ok=True)
        # Check non-regular / symlink / unreadable existing log BEFORE opening O_WRONLY
        # so FIFOs and devices fail immediately without blocking (`M-HIGH-20`).
        if log_file.is_symlink():
            raise OSError(errno.ELOOP, "a symbolic link")
        if log_file.exists():
            st_pre = os.lstat(log_file)
            if stat.S_ISDIR(st_pre.st_mode):
                raise CaseFileNotRegular(str(log_file), "a folder")
            if not stat.S_ISREG(st_pre.st_mode):
                raise CaseFileNotRegular(str(log_file), "not a regular file")
        was_absent = not log_file.exists()
        # Validate read access & pre-read current sequence (`open_regular` catches 0o200 write-only)
        prelim_audit_id = _next_audit_id(case_dir, examiner)
        flags = (
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
        )
        fd = os.open(log_file, flags, 0o644)
        audit_fh = os.fdopen(fd, "ab", buffering=0)
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode):
            audit_fh.close()
            raise CaseFileNotRegular(str(log_file), "not a regular file")
        if not IS_WINDOWS and st_fd.st_nlink != 1:
            audit_fh.close()
            raise OSError(errno.EMLINK, "another name links to it")
        if was_absent:
            fsync_dir(log_file.parent)
    except OSError as e:
        print(f"Not run: vhir exec can't write this command's audit entry ({_why(log_file, e)}). "
              f"{_advice(e)}", file=sys.stderr)  # fmt: skip
        sys.exit(1)

    if use_sandbox:
        backend = probe_sandbox_backend()
        if backend == "none" and not allow_unsandboxed:
            audit_fh.close()
            print(
                "Error: No kernel sandbox backend (bwrap or Landlock LSM) is available; "
                "pass --allow-unsandboxed to execute without kernel isolation.",
                file=sys.stderr,
            )
            sys.exit(1)

    tool_meta = resolve_tool_metadata(cmd_parts[0])
    resolved_case_id = case_id_of(case_dir)
    _LAST_STREAM_META.data = None

    start = time.monotonic()
    try:
        if use_sandbox:
            exit_code, stdout, stdout_lines, stderr = _run_capture(
                cmd_parts,
                case_dir,
                sandbox=True,
                allow_unsandboxed=allow_unsandboxed,
            )
        else:
            exit_code, stdout, stdout_lines, stderr = _run_capture(cmd_parts, case_dir)
    except SandboxUnavailableError as e:
        audit_fh.close()
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    except subprocess.TimeoutExpired:
        exit_code = -1
        stdout = ""
        stdout_lines = 0
        stderr = f"Command timed out ({_TIMEOUT_SECONDS}s)"
    except OSError as e:
        exit_code = -1
        stdout = ""
        stdout_lines = 0
        stderr = f"Failed to execute command: {e}"
        if e.errno == 2:
            stderr = f"Command not found: {cmd_parts[0]}"
    except BaseException as e:  # interrupted or failed mid-run: _run_capture killed it
        how = "interrupted" if isinstance(e, KeyboardInterrupt) else "failed"
        failed, _ = _log_exec(
            audit_fh,
            case_dir,
            command_str,
            purpose,
            -1,
            0,
            f"{how} ({type(e).__name__})",
            examiner,
            prelim_audit_id,
            (time.monotonic() - start) * 1000,
            case_id=resolved_case_id,
            tool_meta=tool_meta,
            stream_meta=getattr(_LAST_STREAM_META, "data", None),
        )
        if failed:
            print(_ran_unaudited(log_file, failed), file=sys.stderr)
        raise
    elapsed_ms = (time.monotonic() - start) * 1000

    # Write audit entry under exclusive lock, before showing the output: printing it can fail
    failed, audit_id = _log_exec(
        audit_fh,
        case_dir,
        command_str,
        purpose,
        exit_code,
        stdout_lines,
        stderr,
        examiner,
        prelim_audit_id,
        elapsed_ms,
        case_id=resolved_case_id,
        tool_meta=tool_meta,
        stream_meta=getattr(_LAST_STREAM_META, "data", None),
    )

    try:
        if stdout:
            print(f"\n--- stdout ---\n{stdout}")
        if stderr:
            print(f"\n--- stderr ---\n{stderr}", file=sys.stderr)
        print(f"\nExit code: {exit_code}")
        sys.stdout.flush()
    except BrokenPipeError:
        if not failed:
            raise
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    if failed:
        print(_ran_unaudited(log_file, failed), file=sys.stderr)
        sys.exit(1)
    print(f"Audit ID: {audit_id}")


class _StreamCapture(threading.Thread):
    """Drain a child pipe to EOF, computing full-stream SHA-256 and byte count
    while keeping only a bounded head and universal-newline line count."""

    def __init__(self, stream, head_chars: int) -> None:
        super().__init__(daemon=True)
        self._stream = stream
        self._head_chars = head_chars
        self.head = ""
        self.lines = 0
        self.total_bytes = 0
        self.sha256 = ""
        self.error: Exception | None = None

    def run(self) -> None:
        parts: list[str] = []
        kept_chars = 0
        terminators = 0
        open_segment = False
        digest = hashlib.sha256()
        total_b = 0
        decoder = io.IncrementalNewlineDecoder(
            codecs.getincrementaldecoder("utf-8")("backslashreplace"),
            translate=True,
        )

        def consume_text(text_piece: str) -> None:
            nonlocal kept_chars, terminators, open_segment
            if not text_piece:
                return
            if kept_chars < self._head_chars:
                piece = text_piece[: self._head_chars - kept_chars]
                parts.append(piece)
                kept_chars += len(piece)
            count = len(text_piece.splitlines())
            if text_piece[-1] in _LINE_BOUNDARIES:
                terminators += count
                open_segment = False
            else:
                terminators += count - 1
                open_segment = True

        try:
            while True:
                raw_chunk = self._stream.read(_READ_CHUNK)
                if not raw_chunk:
                    break
                if isinstance(raw_chunk, bytes):
                    digest.update(raw_chunk)
                    total_b += len(raw_chunk)
                    consume_text(decoder.decode(raw_chunk, final=False))
                else:
                    enc = str(raw_chunk).encode("utf-8", "surrogatepass")
                    digest.update(enc)
                    total_b += len(enc)
                    consume_text(str(raw_chunk))
            consume_text(decoder.decode(b"", final=True))
        except Exception as e:
            self.error = e
            try:
                while self._stream.read(_READ_CHUNK):
                    pass
            except (OSError, ValueError):
                pass
        finally:
            self.head = "".join(parts)
            self.lines = terminators + (1 if open_segment else 0)
            self.total_bytes = total_b
            self.sha256 = digest.hexdigest()
            try:
                self._stream.close()
            except OSError:
                pass


def _kill_process_tree(proc: subprocess.Popen[Any]) -> None:
    """Kill the entire process group started by `proc` (`M-HIGH-10` / `REL-02`)."""
    if not IS_WINDOWS:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


def _run_capture(
    cmd_parts: list[str],
    case_dir: Path,
    *,
    sandbox: bool = False,
    allow_unsandboxed: bool = False,
) -> tuple[int, str, int, str]:
    """Run a command in an isolated process group (and optional kernel sandbox),
    returning `(exit_code, stdout_head, stdout_lines, stderr_head)`."""
    from collections.abc import Callable

    exec_argv = list(cmd_parts)
    preexec_fn: Callable[[], Any] | None = None
    backend_used = "none"

    if sandbox:
        backend_used = probe_sandbox_backend()
        writable = case_dir / "extractions"
        writable.mkdir(exist_ok=True)
        pol = SandboxPolicy(
            case_dir=case_dir,
            writable_dir=writable,
            var_lib_vhir=keys.KEYS_DIR.parent,
            allow_network=False,
            allow_unsandboxed=allow_unsandboxed,
            extra_ro_paths=(
                Path(sys.prefix),
                Path(sys.base_prefix),
                *_tool_ro_paths(cmd_parts),
            ),
        )
        if backend_used == "bwrap":
            exec_argv = build_bwrap_command(cmd_parts, pol)
            if sys.platform.startswith("linux"):
                preexec_fn = apply_no_new_privs
        elif backend_used == "landlock":

            def _landlock_child() -> None:
                if not apply_landlock_policy(pol):
                    raise SandboxUnavailableError("Landlock LSM enforcement failed")

            preexec_fn = _landlock_child
        else:
            if not allow_unsandboxed:
                raise SandboxUnavailableError(
                    "No kernel sandbox backend (bwrap or Landlock LSM) is available; "
                    "pass --allow-unsandboxed to execute without kernel isolation."
                )
            if sys.platform.startswith("linux"):
                preexec_fn = apply_no_new_privs

    popen_kwargs: dict[str, Any] = {
        "shell": False,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "cwd": str(case_dir),
        "env": _sandbox_env() if sandbox else _scrubbed_env(),
    }
    if not IS_WINDOWS:
        popen_kwargs["start_new_session"] = True
        if preexec_fn is not None:
            popen_kwargs["preexec_fn"] = preexec_fn

    proc = subprocess.Popen(exec_argv, **popen_kwargs)
    deadline = time.monotonic() + _TIMEOUT_SECONDS
    out: _StreamCapture | None = None
    err: _StreamCapture | None = None
    try:
        out = _StreamCapture(proc.stdout, _STDOUT_HEAD_CHARS)
        err = _StreamCapture(proc.stderr, _STDERR_HEAD_CHARS)
        out.start()
        err.start()
        proc.wait(timeout=_TIMEOUT_SECONDS)
        for cap in (out, err):
            cap.join(max(0.0, deadline - time.monotonic()))
            if cap.is_alive():
                raise subprocess.TimeoutExpired(cmd_parts, _TIMEOUT_SECONDS)
    except BaseException:
        _kill_process_tree(proc)
        for cap_opt in (out, err):
            if cap_opt is not None and cap_opt.is_alive():
                cap_opt.join(0.5)
        if out is not None and err is not None:
            _LAST_STREAM_META.data = {
                "stdout_sha256": out.sha256,
                "stderr_sha256": err.sha256,
                "stdout_bytes": out.total_bytes,
                "stderr_bytes": err.total_bytes,
                **({"sandbox_backend": backend_used} if sandbox else {}),
            }
        raise
    assert out is not None and err is not None
    _LAST_STREAM_META.data = {
        "stdout_sha256": out.sha256,
        "stderr_sha256": err.sha256,
        "stdout_bytes": out.total_bytes,
        "stderr_bytes": err.total_bytes,
        **({"sandbox_backend": backend_used} if sandbox else {}),
    }
    for cap in (out, err):
        if cap.error is not None:
            raise cap.error
    return proc.returncode, out.head, out.lines, err.head


_WRITABLE = (
    "Check that the case's disk has free space and that its audit/ folder and "
    "log are writable, then run it again."
)
_LOG_SHAPES = (
    "not a regular file",
    "a folder",
    "a symbolic link",
    "another name links to it",
)


def _advice(e: OSError) -> str:
    why = e.why if isinstance(e, CaseFileNotRegular) else (
        "a symbolic link" if e.errno == errno.ELOOP else
        "another name links to it" if e.errno == errno.EMLINK else "")  # fmt: skip
    if why in _LOG_SHAPES:
        return kept(why)
    return _WRITABLE


def _why(log_file: Path, e: OSError) -> str:
    why = (e.why if isinstance(e, CaseFileNotRegular) else
           "a symbolic link" if e.errno == errno.ELOOP else e.strerror)  # fmt: skip
    return one_line(f"{log_file}: {why or type(e).__name__}")


def _ran_unaudited(log_file: Path, e: OSError) -> str:
    return (f"WARNING: the command ran, but its audit entry couldn't be written "
            f"({_why(log_file, e)}), so it is not in the case's audit trail.")  # fmt: skip


def _next_audit_id(case_dir: Path, examiner: str) -> str:
    """Generate next audit ID: cliexec-{examiner}-{date}-{seq}."""
    today = datetime.now(UTC).strftime("%Y%m%d")
    audit_dir = case_dir / "audit"
    log_file = audit_dir / f"{_MCP_NAME}.jsonl"
    max_seq = 0
    if log_file.exists():
        pattern = f"{_EVIDENCE_PREFIX}-{examiner}-{today}-"
        with open_regular(log_file) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    eid = entry.get("audit_id", "")
                    if eid.startswith(pattern):
                        try:
                            seq = int(eid[len(pattern) :])
                            max_seq = max(max_seq, seq)
                        except ValueError:
                            pass
                except json.JSONDecodeError:
                    continue
    return f"{_EVIDENCE_PREFIX}-{examiner}-{today}-{max_seq + 1:03d}"


def _log_exec(
    audit_fh,
    case_dir: Path,
    command: str,
    purpose: str,
    exit_code: int,
    stdout_lines: int,
    stderr: str,
    examiner: str,
    fallback_audit_id: str,
    elapsed_ms: float,
    *,
    case_id: str = "",
    tool_meta: dict | None = None,
    stream_meta: dict | None = None,
) -> tuple[OSError | None, str]:
    """Write execution record to audit trail under exclusive file lock."""
    stdout_summary = f"{stdout_lines} lines"
    if exit_code != 0 and stderr:
        stdout_summary += f"; stderr: {stderr[:200]}"

    chosen_id = fallback_audit_id
    with audit_fh:
        fd = audit_fh.fileno()
        size: int | None = None
        locked = False
        try:
            lock_ex(fd)
            locked = True
            try:
                chosen_id = _next_audit_id(case_dir, examiner)
            except OSError:
                chosen_id = fallback_audit_id
            entry: dict[str, Any] = {
                "ts": datetime.now(UTC).isoformat(),
                "vhir_version": __version__,
                "mcp": _MCP_NAME,
                "tool": "exec",
                "audit_id": chosen_id,
                "examiner": examiner,
                "case_id": case_id,
                "source": "cli_exec",
                "params": {"command": command, "purpose": purpose},
                "result_summary": {"exit_code": exit_code, "output": stdout_summary},
                "elapsed_ms": round(elapsed_ms, 1),
            }
            if tool_meta:
                entry["tool_metadata"] = tool_meta
            if stream_meta:
                entry.update(stream_meta)
            data = (json.dumps(entry, default=str) + "\n").encode("utf-8")
            size = os.fstat(fd).st_size
            done = 0
            while done < len(data):
                n = audit_fh.write(data[done:])
                if not n:
                    raise OSError(errno.EIO, "short write")
                done += n
            os.fsync(fd)
        except OSError as e:
            if size is not None:
                try:
                    os.ftruncate(fd, size)
                except OSError:
                    pass
            return e, chosen_id
        finally:
            if locked:
                try:
                    unlock(fd)
                except OSError:
                    pass
    return None, chosen_id
