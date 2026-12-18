"""Tier-0 kernel sandbox engine for forensic command execution.

Provides defense-in-depth process isolation with two Linux kernel backends:
1. Bubblewrap (`bwrap`): unprivileged mount/network/PID/IPC/UTS namespaces
   with `--ro-bind / /`, `--unshare-net`, `--die-with-parent`, `--new-session`,
   `--cap-drop ALL`, `--tmpfs` hiding `/var/lib/vhir`, the examiner's home
   (`~/.vhir`, `~/.ssh`, client tokens) and the runtime directories (`/run`:
   the D-Bus session bus, the systemd user manager, ssh-agent and container
   sockets, which a read-only mount does not stop a process connecting to),
   then read-only `<case_dir>` and tool paths, and a single writable extraction
   directory (`--bind`).
2. Linux Landlock LSM (ABI v1–v5) + `PR_SET_NO_NEW_PRIVS` (`prctl(38, 1, ...)`):
   pure-Python `ctypes` fallback when container/AppArmor policies block user
   namespaces, using packed 12-byte `LandlockPathBeneathAttr` rulesets and ABI
   v4+ TCP network restriction (`handled_access_net`), degrading cleanly on
   `ENOSYS` / `EOPNOTSUPP`.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vhir_cli._platform import O_CLOEXEC

PR_SET_NO_NEW_PRIVS: int = 38

# Linux syscall numbers (identical on x86_64 and aarch64)
SYS_LANDLOCK_CREATE_RULESET: int = 444
SYS_LANDLOCK_ADD_RULE: int = 445
SYS_LANDLOCK_RESTRICT_SELF: int = 446

LANDLOCK_CREATE_RULESET_VERSION: int = 1 << 0
LANDLOCK_RULE_PATH_BENEATH: int = 1

# Landlock FS access rights (ABI v1..v5)
LANDLOCK_ACCESS_FS_EXECUTE: int = 1 << 0
LANDLOCK_ACCESS_FS_WRITE_FILE: int = 1 << 1
LANDLOCK_ACCESS_FS_READ_FILE: int = 1 << 2
LANDLOCK_ACCESS_FS_READ_DIR: int = 1 << 3
LANDLOCK_ACCESS_FS_REMOVE_DIR: int = 1 << 4
LANDLOCK_ACCESS_FS_REMOVE_FILE: int = 1 << 5
LANDLOCK_ACCESS_FS_MAKE_CHAR: int = 1 << 6
LANDLOCK_ACCESS_FS_MAKE_DIR: int = 1 << 7
LANDLOCK_ACCESS_FS_MAKE_REG: int = 1 << 8
LANDLOCK_ACCESS_FS_MAKE_SOCK: int = 1 << 9
LANDLOCK_ACCESS_FS_MAKE_FIFO: int = 1 << 10
LANDLOCK_ACCESS_FS_MAKE_BLOCK: int = 1 << 11
LANDLOCK_ACCESS_FS_MAKE_SYM: int = 1 << 12
LANDLOCK_ACCESS_FS_REFER: int = 1 << 13  # ABI v2+
LANDLOCK_ACCESS_FS_TRUNCATE: int = 1 << 14  # ABI v3+
LANDLOCK_ACCESS_FS_IOCTL_DEV: int = 1 << 15  # ABI v5+

# Landlock NET access rights (ABI v4+)
LANDLOCK_ACCESS_NET_BIND_TCP: int = 1 << 0
LANDLOCK_ACCESS_NET_CONNECT_TCP: int = 1 << 1

_FS_READ_EXEC_BASE: int = (
    LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_READ_DIR
)
_FS_WRITE_V1: int = (
    LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM
)

_O_PATH: int = getattr(os, "O_PATH", 0o10000000)
_LANDLOCK_ARCHES = frozenset({"x86_64", "AMD64", "aarch64", "arm64"})
_SYSTEM_RO_ROOTS = (
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/opt",
    "/etc",
    "/proc",
    "/dev",
)


class SandboxUnavailableError(RuntimeError):
    """Raised when sandboxed execution is required (`allow_unsandboxed=False`)
    and neither `bwrap` nor Linux Landlock LSM is available."""


class LandlockRulesetAttrV1(ctypes.Structure):
    """Kernel `struct landlock_ruleset_attr` for ABI v1..v3 (8 bytes)."""

    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class LandlockRulesetAttrV4(ctypes.Structure):
    """Kernel `struct landlock_ruleset_attr` for ABI v4+ (16 bytes)."""

    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
    ]


class LandlockPathBeneathAttr(ctypes.Structure):
    """Kernel `struct landlock_path_beneath_attr` (`__attribute__((packed))`,
    12 bytes — `_pack_ = 1` is mandatory to prevent kernel `EINVAL`)."""

    _pack_ = 1
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


@dataclass(frozen=True)
class SandboxPolicy:
    """Declarative sandbox filesystem and network policy for a single tool run."""

    case_dir: Path | None = None
    writable_dir: Path | None = None
    vhir_home: Path | None = None
    var_lib_vhir: Path = Path("/var/lib/vhir")
    allow_network: bool = False
    allow_unsandboxed: bool = False
    extra_ro_paths: tuple[Path, ...] = ()
    home_dir: Path | None = None
    hide_home: bool = True
    runtime_dirs: tuple[Path, ...] = (Path("/run"), Path("/var/run"))

    def resolved_vhir_home(self) -> Path:
        return self.vhir_home if self.vhir_home is not None else (Path.home() / ".vhir")

    def resolved_home(self) -> Path:
        return self.home_dir if self.home_dir is not None else Path.home()


def _load_libc() -> ctypes.CDLL | None:
    if not sys.platform.startswith("linux"):
        return None
    try:
        return ctypes.CDLL(None, use_errno=True)
    except OSError:
        return None


def apply_no_new_privs() -> bool:
    """Set `PR_SET_NO_NEW_PRIVS` (`prctl(38, 1, 0, 0, 0)`) on the calling
    Linux process so `sudo` and setuid/file-capability binaries fail with
    `EPERM`. Returns False on non-Linux platforms."""
    libc = _load_libc()
    if libc is None or not hasattr(libc, "prctl"):
        return False
    prctl = libc.prctl
    prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    prctl.restype = ctypes.c_int
    ctypes.set_errno(0)
    rc = int(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
    if rc < 0:
        err = ctypes.get_errno() or errno.EPERM
        raise OSError(err, os.strerror(err))
    return True


def landlock_access_masks(
    abi: int, *, allow_network: bool = False
) -> tuple[int, int, int]:
    """Return `(fs_read_exec, fs_write, handled_net)` bitmasks for Landlock
    `abi` (`1..5+`)."""
    if abi < 1:
        raise ValueError(f"Landlock ABI version must be >= 1, got {abi}")
    fs_write = _FS_WRITE_V1
    if abi >= 2:
        fs_write |= LANDLOCK_ACCESS_FS_REFER
    if abi >= 3:
        fs_write |= LANDLOCK_ACCESS_FS_TRUNCATE
    if abi >= 5:
        fs_write |= LANDLOCK_ACCESS_FS_IOCTL_DEV
    handled_net = (
        0
        if (abi < 4 or allow_network)
        else (LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP)
    )
    return _FS_READ_EXEC_BASE, fs_write, handled_net


def probe_landlock_abi() -> int:
    """Query the active Linux kernel's Landlock ABI version (`>= 1`), returning
    `0` cleanly on non-Linux hosts, unsupported architectures, or kernels that
    return `ENOSYS` / `EOPNOTSUPP`."""
    if (
        not sys.platform.startswith("linux")
        or platform.machine() not in _LANDLOCK_ARCHES
    ):
        return 0
    libc = _load_libc()
    if libc is None or not hasattr(libc, "syscall"):
        return 0
    syscall = libc.syscall
    syscall.restype = ctypes.c_long
    ctypes.set_errno(0)
    rc = int(
        syscall(
            ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
            ctypes.c_void_p(0),
            ctypes.c_size_t(0),
            ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
        )
    )
    if rc < 0:
        # ENOSYS (38), EOPNOTSUPP (95), or disabled by container seccomp
        return 0
    return rc


def probe_bwrap(bwrap_path: str | None = None) -> bool:
    """Return True if `bwrap` is installed and unprivileged user+net namespaces succeed."""
    if not sys.platform.startswith("linux"):
        return False
    exe = bwrap_path or shutil.which("bwrap")
    if not exe:
        return False
    true_bin = "/bin/true" if os.path.exists("/bin/true") else "/usr/bin/true"
    unshare_bin = shutil.which("unshare")
    inner = [unshare_bin, "-Ur", true_bin] if unshare_bin else [true_bin]
    try:
        proc = subprocess.run(
            [
                exe,
                "--ro-bind",
                "/",
                "/",
                "--unshare-user",
                "--unshare-net",
                "--",
                *inner,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def probe_sandbox_backend() -> str:
    """Return the strongest available kernel sandbox backend: `"bwrap"`,
    `"landlock"`, or `"none"`."""
    if probe_bwrap():
        return "bwrap"
    if probe_landlock_abi() >= 1:
        return "landlock"
    return "none"


def build_bwrap_command(
    command: Sequence[str],
    policy: SandboxPolicy | None = None,
    *,
    bwrap_path: str | None = None,
) -> list[str]:
    """Construct the `bwrap` command line enforcing `policy`.

    Mounts `/` read-only, isolates `/tmp`, hides the runtime directories
    (`/run`), the examiner's home, `/var/lib/vhir` and `~/.vhir` with empty tmpfs
    overlays, then mounts `case_dir` and `extra_ro_paths` read-only and exposes
    only the single `writable_dir` via `--bind` (a later mount shows through an
    earlier tmpfs). Drops every capability, unshares network/IPC/PID/UTS
    namespaces, and sets `--die-with-parent` + `--new-session`.
    """
    if not command:
        raise ValueError("command must not be empty")
    pol = policy or SandboxPolicy()
    exe = bwrap_path or shutil.which("bwrap") or "bwrap"
    vhir_home = pol.resolved_vhir_home()
    home = pol.resolved_home()
    hidden_home = (
        pol.hide_home and home != Path("/") and home.is_dir() and not home.is_symlink()
    )

    cmd: list[str] = [
        exe,
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
    ]
    # A symlinked runtime dir (/var/run -> /run) is covered by its target.
    for runtime in pol.runtime_dirs:
        if runtime.is_dir() and not runtime.is_symlink():
            cmd.extend(["--tmpfs", str(runtime)])
    if hidden_home:
        cmd.extend(["--tmpfs", str(home)])
    if pol.var_lib_vhir.is_dir():
        cmd.extend(["--tmpfs", str(pol.var_lib_vhir)])
    if vhir_home.is_dir() and not (hidden_home and _is_under(vhir_home, home)):
        cmd.extend(["--tmpfs", str(vhir_home)])
    if pol.case_dir is not None and pol.case_dir.is_dir():
        cmd.extend(["--ro-bind", str(pol.case_dir), str(pol.case_dir)])
    for ro_path in pol.extra_ro_paths:
        if not ro_path.exists():
            continue
        # Never re-expose what the tmpfs overlays hide: the vhir state, or the
        # home folder (or a parent of it) as a whole.
        if (
            _is_under(ro_path, pol.var_lib_vhir)
            or _is_under(ro_path, vhir_home)
            or (hidden_home and _is_under(home, ro_path))
        ):
            continue
        cmd.extend(["--ro-bind", str(ro_path), str(ro_path)])
    if pol.writable_dir is not None:
        cmd.extend(["--bind", str(pol.writable_dir), str(pol.writable_dir)])
    if not pol.allow_network:
        cmd.append("--unshare-net")
    cmd.extend(
        [
            "--cap-drop",
            "ALL",
            "--unshare-ipc",
            "--unshare-pid",
            "--unshare-uts",
            "--die-with-parent",
            "--new-session",
            "--",
            *command,
        ]
    )
    return cmd


def _is_under(candidate: Path, forbidden: Path) -> bool:
    try:
        cand_res = candidate.resolve(strict=False)
        forb_res = forbidden.resolve(strict=False)
        return cand_res == forb_res or cand_res.is_relative_to(forb_res)
    except OSError:
        return False


def _add_landlock_path_rule(
    syscall_fn: Any,
    ruleset_fd: int,
    target: Path,
    allowed_access: int,
) -> None:
    try:
        path_fd = os.open(target, _O_PATH | O_CLOEXEC)
    except OSError:
        return
    try:
        rule_attr = LandlockPathBeneathAttr(
            allowed_access=allowed_access,
            parent_fd=path_fd,
        )
        ctypes.set_errno(0)
        rc = int(
            syscall_fn(
                ctypes.c_long(SYS_LANDLOCK_ADD_RULE),
                ctypes.c_int(ruleset_fd),
                ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                ctypes.byref(rule_attr),
                ctypes.c_uint32(0),
            )
        )
        if rc < 0:
            err = ctypes.get_errno() or errno.EINVAL
            raise OSError(err, f"landlock_add_rule({target}): {os.strerror(err)}")
    finally:
        os.close(path_fd)


def apply_landlock_policy(
    policy: SandboxPolicy | None = None,
    *,
    abi: int | None = None,
) -> bool:
    """Enforce `policy` on the current process using Linux Landlock LSM (ABI
    v1–v5) and `PR_SET_NO_NEW_PRIVS`.

    Returns False cleanly if Landlock is unavailable (`ENOSYS` / `EOPNOTSUPP`).
    """
    detected_abi = probe_landlock_abi() if abi is None else abi
    if detected_abi < 1:
        return False
    libc = _load_libc()
    if libc is None or not hasattr(libc, "syscall"):
        return False

    pol = policy or SandboxPolicy()
    vhir_home = pol.resolved_vhir_home()
    fs_read_exec, fs_write, handled_net = landlock_access_masks(
        detected_abi, allow_network=pol.allow_network
    )
    handled_fs = fs_read_exec | fs_write

    syscall = libc.syscall
    syscall.restype = ctypes.c_long
    attr: ctypes.Structure
    if detected_abi >= 4 and handled_net:
        attr = LandlockRulesetAttrV4(
            handled_access_fs=handled_fs,
            handled_access_net=handled_net,
        )
    else:
        attr = LandlockRulesetAttrV1(handled_access_fs=handled_fs)

    ctypes.set_errno(0)
    ruleset_fd = int(
        syscall(
            ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
            ctypes.byref(attr),
            ctypes.c_size_t(ctypes.sizeof(attr)),
            ctypes.c_uint32(0),
        )
    )
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        if err in (errno.ENOSYS, getattr(errno, "EOPNOTSUPP", 95)):
            return False
        raise OSError(err or errno.EPERM, os.strerror(err or errno.EPERM))

    try:
        ro_candidates: list[Path] = [Path(p) for p in _SYSTEM_RO_ROOTS]
        if pol.case_dir is not None:
            ro_candidates.append(pol.case_dir)
        ro_candidates.extend(pol.extra_ro_paths)

        for ro_path in ro_candidates:
            if not ro_path.exists():
                continue
            if _is_under(ro_path, pol.var_lib_vhir) or _is_under(ro_path, vhir_home):
                continue
            _add_landlock_path_rule(syscall, ruleset_fd, ro_path, fs_read_exec)

        if pol.writable_dir is not None and pol.writable_dir.exists():
            if _is_under(pol.writable_dir, pol.var_lib_vhir) or _is_under(
                pol.writable_dir, vhir_home
            ):
                raise ValueError(
                    "Sandbox writable_dir must not reside inside protected vhir state"
                )
            _add_landlock_path_rule(syscall, ruleset_fd, pol.writable_dir, handled_fs)

        apply_no_new_privs()
        ctypes.set_errno(0)
        rc = int(
            syscall(
                ctypes.c_long(SYS_LANDLOCK_RESTRICT_SELF),
                ctypes.c_int(ruleset_fd),
                ctypes.c_uint32(0),
            )
        )
        if rc < 0:
            err = ctypes.get_errno() or errno.EPERM
            raise OSError(err, f"landlock_restrict_self: {os.strerror(err)}")
    finally:
        os.close(ruleset_fd)
    return True


def run_sandboxed(
    command: Sequence[str],
    policy: SandboxPolicy | None = None,
    *,
    backend: str | None = None,
    bwrap_path: str | None = None,
    **run_kwargs: Any,
) -> subprocess.CompletedProcess[Any]:
    """Execute `command` inside the strongest available kernel sandbox (`bwrap`
    or `landlock`), failing closed with `SandboxUnavailableError` when neither
    backend is available unless `policy.allow_unsandboxed` is True."""
    if not command:
        raise ValueError("command must not be empty")
    pol = policy or SandboxPolicy()
    chosen = backend if backend is not None else probe_sandbox_backend()

    if chosen == "bwrap":
        wrapped = build_bwrap_command(command, pol, bwrap_path=bwrap_path)
        if sys.platform.startswith("linux") and "preexec_fn" not in run_kwargs:
            run_kwargs["preexec_fn"] = apply_no_new_privs
        return subprocess.run(wrapped, **run_kwargs)

    if chosen == "landlock":
        user_preexec = run_kwargs.pop("preexec_fn", None)

        def _landlock_preexec() -> None:
            if not apply_landlock_policy(pol):
                raise SandboxUnavailableError("Landlock LSM enforcement failed")
            if callable(user_preexec):
                user_preexec()

        return subprocess.run(list(command), preexec_fn=_landlock_preexec, **run_kwargs)

    if chosen == "none":
        if not pol.allow_unsandboxed:
            raise SandboxUnavailableError(
                "No kernel sandbox backend (bwrap or Landlock LSM) is available; "
                "pass --allow-unsandboxed to run without kernel isolation."
            )
        if sys.platform.startswith("linux") and "preexec_fn" not in run_kwargs:
            run_kwargs["preexec_fn"] = apply_no_new_privs
        return subprocess.run(list(command), **run_kwargs)

    raise ValueError(f"Unknown sandbox backend: {chosen!r}")


__all__ = [
    "LANDLOCK_CREATE_RULESET_VERSION",
    "LANDLOCK_RULE_PATH_BENEATH",
    "LandlockPathBeneathAttr",
    "LandlockRulesetAttrV1",
    "LandlockRulesetAttrV4",
    "PR_SET_NO_NEW_PRIVS",
    "SYS_LANDLOCK_ADD_RULE",
    "SYS_LANDLOCK_CREATE_RULESET",
    "SYS_LANDLOCK_RESTRICT_SELF",
    "SandboxPolicy",
    "SandboxUnavailableError",
    "apply_landlock_policy",
    "apply_no_new_privs",
    "build_bwrap_command",
    "landlock_access_masks",
    "probe_bwrap",
    "probe_landlock_abi",
    "probe_sandbox_backend",
    "run_sandboxed",
]
