"""`vhir exec --sandbox` (bwrap) keeps the tool away from the host's IPC and the
examiner's home.

A read-only bind of `/` does not stop `connect()` on a unix socket, so the
D-Bus session bus (and through it the systemd user manager), the ssh-agent and
container sockets under `/run` stayed reachable, and a tool could start a
process outside the sandbox (`systemd-run --user ...`). The examiner's home
(`~/.ssh`, client tokens) was readable and copyable into `extractions/`, and the
child inherited `DBUS_SESSION_BUS_ADDRESS`, `SSH_AUTH_SOCK` and every exported
token through a denylist environment.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from vhir_cli import sandbox
from vhir_cli.commands import execute


def _layout(tmp_path: Path) -> dict[str, Path]:
    home = tmp_path / "home" / "alice"
    paths = {
        "home": home,
        "vhir_home": home / ".vhir",
        "case": home / "cases" / "INC-1",
        "tools": home / "tools" / "bin",
        "state": tmp_path / "var_lib_vhir",
        "run": tmp_path / "run",
    }
    for p in paths.values():
        p.mkdir(parents=True, exist_ok=True)
    paths["writable"] = paths["case"] / "extractions"
    paths["writable"].mkdir()
    paths["var_run"] = tmp_path / "var_run"
    paths["var_run"].symlink_to(paths["run"])
    return paths


def _policy(p: dict[str, Path], extra: tuple[Path, ...] = ()) -> sandbox.SandboxPolicy:
    return sandbox.SandboxPolicy(
        case_dir=p["case"],
        writable_dir=p["writable"],
        vhir_home=p["vhir_home"],
        var_lib_vhir=p["state"],
        home_dir=p["home"],
        runtime_dirs=(p["run"], p["var_run"]),
        extra_ro_paths=extra,
    )


def _mounts(cmd: list[str]) -> list[tuple[str, str]]:
    """`(option, destination)` for every mount option, in order."""
    out = []
    i = 0
    while i < len(cmd):
        if cmd[i] in ("--tmpfs", "--dev", "--proc"):
            out.append((cmd[i], cmd[i + 1]))
            i += 2
        elif cmd[i] in ("--ro-bind", "--bind"):
            out.append((cmd[i], cmd[i + 2]))
            i += 3
        else:
            i += 1
    return out


def test_bwrap_hides_runtime_sockets_and_home_then_rebinds_only_what_the_tool_needs(
    tmp_path: Path,
) -> None:
    p = _layout(tmp_path)
    cmd = sandbox.build_bwrap_command(
        ["fls", "-r", "image.E01"],
        _policy(p, extra=(p["tools"],)),
        bwrap_path="/usr/bin/bwrap",
    )
    mounts = _mounts(cmd)

    assert ("--tmpfs", str(p["run"])) in mounts
    # /var/run -> /run is covered by its target; a tmpfs on the link is not made.
    assert all(dest != str(p["var_run"]) for _, dest in mounts)
    assert ("--tmpfs", str(p["home"])) in mounts
    assert ("--tmpfs", str(p["state"])) in mounts
    # ~/.vhir sits inside the hidden home: no second overlay needed.
    assert all(dest != str(p["vhir_home"]) for _, dest in mounts)

    # Everything re-exposed is mounted after the overlay that hides it.
    home_at = mounts.index(("--tmpfs", str(p["home"])))
    assert mounts.index(("--ro-bind", str(p["case"]))) > home_at
    assert mounts.index(("--ro-bind", str(p["tools"]))) > home_at
    assert mounts.index(("--bind", str(p["writable"]))) > home_at

    assert cmd[cmd.index("--cap-drop") + 1] == "ALL"
    assert "--unshare-net" in cmd
    assert cmd[-4:] == ["--", "fls", "-r", "image.E01"]


def test_bwrap_never_rebinds_the_home_or_vhir_state_as_a_tool_path(
    tmp_path: Path,
) -> None:
    p = _layout(tmp_path)
    (p["vhir_home"] / "bin").mkdir()
    cmd = sandbox.build_bwrap_command(
        ["tool"],
        _policy(
            p,
            extra=(p["home"], p["home"].parent, p["vhir_home"] / "bin", p["state"]),
        ),
        bwrap_path="/usr/bin/bwrap",
    )
    ro_binds = [dest for opt, dest in _mounts(cmd) if opt == "--ro-bind"]
    assert str(p["home"]) not in ro_binds
    assert str(p["home"].parent) not in ro_binds
    assert str(p["vhir_home"] / "bin") not in ro_binds
    assert str(p["state"]) not in ro_binds


def test_sandboxed_tool_gets_an_allowlisted_environment(monkeypatch) -> None:
    for key, value in {
        "PATH": "/usr/bin:/bin",
        "HOME": "/home/alice",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TMPDIR": "/home/alice/tmp",
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
        "XDG_RUNTIME_DIR": "/run/user/1000",
        "SSH_AUTH_SOCK": "/run/user/1000/ssh-agent.socket",
        "HTTPS_PROXY": "http://user:secret@proxy:3128",
        "AWS_SECRET_ACCESS_KEY": "s3cr3t",
        "LD_PRELOAD": "/tmp/evil.so",
    }.items():
        monkeypatch.setenv(key, value)

    env = execute._sandbox_env()
    assert env["PATH"] == "/usr/bin:/bin"
    assert env["LC_ALL"] == "C.UTF-8"
    assert env["TMPDIR"] == "/tmp"
    for leaked in (
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "SSH_AUTH_SOCK",
        "HTTPS_PROXY",
        "AWS_SECRET_ACCESS_KEY",
        "LD_PRELOAD",
    ):
        assert leaked not in env


def test_run_capture_uses_the_allowlist_and_the_tool_folder_only_when_sandboxed(
    tmp_path: Path, monkeypatch
) -> None:
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    monkeypatch.setenv("SSH_AUTH_SOCK", "/run/user/1000/ssh-agent.socket")
    monkeypatch.setattr(execute, "probe_sandbox_backend", lambda: "bwrap")
    seen: list[tuple[list[str], dict]] = []

    class Stop(Exception):
        pass

    def fake_popen(argv, **kwargs):
        seen.append((argv, kwargs))
        raise Stop

    monkeypatch.setattr(execute.subprocess, "Popen", fake_popen)
    tool = Path(shutil.which("sh") or "/bin/sh").resolve()

    with pytest.raises(Stop):
        execute._run_capture(["sh", "-c", "true"], case_dir, sandbox=True)
    argv, kwargs = seen[-1]
    assert "SSH_AUTH_SOCK" not in kwargs["env"]
    assert kwargs["env"]["TMPDIR"] == "/tmp"
    assert str(tool.parent) in argv

    with pytest.raises(Stop):
        execute._run_capture(["sh", "-c", "true"], case_dir, sandbox=False)
    _, plain = seen[-1]
    assert plain["env"]["SSH_AUTH_SOCK"] == "/run/user/1000/ssh-agent.socket"


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or not sandbox.probe_bwrap(),
    reason="needs a working bwrap (Linux)",
)
def test_real_bwrap_tool_cannot_reach_home_files_or_runtime_sockets(
    tmp_path: Path,
) -> None:
    p = _layout(tmp_path)
    (p["home"] / ".ssh").mkdir()
    (p["home"] / ".ssh" / "id_ed25519").write_text("PRIVATE KEY")
    (p["case"] / "evidence.txt").write_text("evidence")
    bus = p["run"] / "bus"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(bus))
    server.listen(1)
    try:
        probe = (
            f"test -r {p['case'] / 'evidence.txt'} || exit 10; "
            f"test -e {p['home'] / '.ssh' / 'id_ed25519'} && exit 11; "
            f"test -e {bus} && exit 12; "
            f"touch {p['writable'] / 'out.txt'} || exit 13; "
            "exit 0"
        )
        proc = subprocess.run(
            sandbox.build_bwrap_command(["/bin/sh", "-c", probe], _policy(p)),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )
        assert proc.returncode == 0, (proc.returncode, proc.stderr)
        assert (p["writable"] / "out.txt").is_file()
    finally:
        server.close()
