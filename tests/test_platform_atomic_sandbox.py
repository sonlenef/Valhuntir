"""Unit tests for Tier-0 cross-platform primitives (_platform.py), crash-safe
atomic file I/O (atomic_io.py), and kernel sandboxing (sandbox.py).
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest

from vhir_cli import _platform, atomic_io, sandbox


class TestPlatformPrimitives:
    def test_posix_exclusive_lock_blocks_second_nonblocking_holder(self, tmp_path):
        lock_file = tmp_path / "case.lock"
        fd1 = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
        fd2 = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            _platform.lock_ex(fd1, nonblocking=True)
            with pytest.raises(BlockingIOError):
                _platform.lock_ex(fd2, nonblocking=True)
            _platform.unlock(fd1)
            _platform.lock_ex(fd2, nonblocking=True)
            _platform.unlock(fd2)
        finally:
            os.close(fd1)
            os.close(fd2)

    def test_windows_msvcrt_helpers_lock_byte_zero_and_restore_offset(self, tmp_path):
        target = tmp_path / "win.lock"
        target.write_bytes(b"0123456789")
        calls: list[tuple[str, int, int, int]] = []

        class FakeMsvcrt:
            LK_LOCK = 1
            LK_NBLCK = 2
            LK_UNLCK = 0

            @staticmethod
            def locking(fd: int, mode: int, nbytes: int) -> None:
                pos = os.lseek(fd, 0, os.SEEK_CUR)
                calls.append(("locking", mode, nbytes, pos))

        fd = os.open(target, os.O_RDWR)
        try:
            os.lseek(fd, 7, os.SEEK_SET)
            _platform._lock_ex_msvcrt(fd, True, FakeMsvcrt)
            assert os.lseek(fd, 0, os.SEEK_CUR) == 7
            _platform._unlock_msvcrt(fd, FakeMsvcrt)
            assert os.lseek(fd, 0, os.SEEK_CUR) == 7
        finally:
            os.close(fd)
        assert calls == [
            ("locking", FakeMsvcrt.LK_NBLCK, 1, 0),
            ("locking", FakeMsvcrt.LK_UNLCK, 1, 0),
        ]

    def test_fchmod_safe_and_windows_chmod_fallback(self, tmp_path, monkeypatch):
        p = tmp_path / "secret.json"
        fd = os.open(p, os.O_CREAT | os.O_WRONLY, 0o644)
        try:
            _platform.fchmod_safe(fd, 0o600, p)
            assert stat.S_IMODE(p.stat().st_mode) == 0o600
            monkeypatch.setattr(_platform, "IS_WINDOWS", True)
            _platform.fchmod_safe(fd, 0o400, p)
            assert stat.S_IMODE(p.stat().st_mode) == 0o400
            _platform.fchmod_safe(fd, 0o600, p)
        finally:
            os.close(fd)

    def test_fsync_dir_and_uid_gid_strings(self, tmp_path, monkeypatch):
        _platform.fsync_dir(tmp_path)
        _platform.fsync_dir(tmp_path / "missing-dir")  # ENOENT ignored safely
        uid_s, gid_s = _platform.uid_gid_strings()
        assert uid_s.isdigit() and gid_s.isdigit()

        monkeypatch.delattr(os, "getuid", raising=False)
        assert _platform.uid_gid_strings() == ("0", "0")

    def test_is_reparse_or_symlink_detects_symlinks_and_reparse_attributes(
        self, tmp_path, monkeypatch
    ):
        real = tmp_path / "real.txt"
        real.write_text("ok")
        link = tmp_path / "link.txt"
        link.symlink_to(real)

        assert not _platform.is_reparse_or_symlink(real)
        assert not _platform.is_reparse_or_symlink(tmp_path / "nonexistent")
        assert _platform.is_reparse_or_symlink(link)

        fake_stat = SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755,
            st_file_attributes=0x0400,  # FILE_ATTRIBUTE_REPARSE_POINT
        )
        monkeypatch.setattr(os, "lstat", lambda p: fake_stat)
        assert _platform.is_reparse_or_symlink(real)


class TestAtomicIO:
    def test_atomic_write_text_and_preserve_mode(self, tmp_path):
        target = tmp_path / "sub" / "findings.json"
        atomic_io.atomic_write_text(target, '[{"id": 1}]', mode=0o444)
        assert target.read_text(encoding="utf-8") == '[{"id": 1}]'
        assert stat.S_IMODE(target.stat().st_mode) == 0o444

        # preserve_mode keeps 0o444 across atomic replacement without chmod leak
        atomic_io.atomic_write_text(
            target, '[{"id": 2}]', mode=0o600, preserve_mode=True
        )
        assert target.read_text(encoding="utf-8") == '[{"id": 2}]'
        assert stat.S_IMODE(target.stat().st_mode) == 0o444

    def test_atomic_write_refuses_symlinks_and_cleans_up_tmp_on_error(
        self, tmp_path, monkeypatch
    ):
        victim = tmp_path / "victim.txt"
        victim.write_text("keep")
        link = tmp_path / "planted.txt"
        link.symlink_to(victim)

        with pytest.raises(ValueError, match="symbolic link"):
            atomic_io.atomic_write_text(link, "clobber")
        assert victim.read_text() == "keep"

        out = tmp_path / "fail.json"
        monkeypatch.setattr(
            os, "fsync", lambda fd: (_ for _ in ()).throw(OSError("io"))
        )
        with pytest.raises(OSError, match="io"):
            atomic_io.atomic_write_bytes(out, b"payload")
        assert not out.exists()
        assert list(tmp_path.glob("*.tmp")) == []

    def test_append_jsonl_line_recovers_missing_trailing_newline_and_rejects_multiline(
        self, tmp_path
    ):
        log = tmp_path / "audit.jsonl"
        # Simulate crashed writer leaving an unterminated JSON line
        log.write_bytes(b'{"seq":1}')
        os.chmod(log, 0o600)

        atomic_io.append_jsonl_line(log, '{"seq":2}')
        atomic_io.append_jsonl_line(log, '{"seq":3}\n')
        assert log.read_text(encoding="utf-8").splitlines() == [
            '{"seq":1}',
            '{"seq":2}',
            '{"seq":3}',
        ]

        with pytest.raises(ValueError, match="embedded line breaks"):
            atomic_io.append_jsonl_line(log, '{"a":1}\n{"b":2}')

    def test_sha256_regular_file_rejects_symlinks_dirs_fifos_and_oversized_files(
        self, tmp_path
    ):
        payload = b"forensic evidence block " * 1024
        ev = tmp_path / "disk.raw"
        ev.write_bytes(payload)

        digest, size = atomic_io.sha256_regular_file(ev)
        assert digest == hashlib.sha256(payload).hexdigest()
        assert size == len(payload)

        with pytest.raises(ValueError, match="exceeds maximum size"):
            atomic_io.sha256_regular_file(ev, max_bytes=100)

        sym = tmp_path / "sym.raw"
        sym.symlink_to(ev)
        with pytest.raises(ValueError, match="symbolic link"):
            atomic_io.sha256_regular_file(sym)

        with pytest.raises(ValueError, match="not a regular file"):
            atomic_io.sha256_regular_file(tmp_path)

        fifo = tmp_path / "named.pipe"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="not a regular file"):
            atomic_io.sha256_regular_file(fifo)


class TestSandboxEngine:
    def test_landlock_packed_struct_sizes_and_abi_masks(self):
        # Mandatory packed 12-byte kernel ABI layout (uint64 + int32, _pack_ = 1)
        assert ctypes.sizeof(sandbox.LandlockPathBeneathAttr) == 12
        assert ctypes.sizeof(sandbox.LandlockRulesetAttrV1) == 8
        assert ctypes.sizeof(sandbox.LandlockRulesetAttrV4) == 16

        r1, w1, n1 = sandbox.landlock_access_masks(1)
        _, w2, _ = sandbox.landlock_access_masks(2)
        _, w3, _ = sandbox.landlock_access_masks(3)
        _, w4, n4 = sandbox.landlock_access_masks(4)
        _, w5, n5_allow = sandbox.landlock_access_masks(5, allow_network=True)

        assert r1 == (1 << 0) | (1 << 2) | (1 << 3)
        assert (w2 & ~w1) == (1 << 13)  # REFER
        assert (w3 & ~w2) == (1 << 14)  # TRUNCATE
        assert w4 == w3 and n1 == 0 and n4 == ((1 << 0) | (1 << 1))
        assert (w5 & ~w4) == (1 << 15) and n5_allow == 0

    def test_build_bwrap_command_hides_protected_dirs_and_exposes_single_writable_dir(
        self, tmp_path
    ):
        fake_state = tmp_path / "var_lib_vhir"
        fake_home = tmp_path / "dot_vhir"
        case_dir = tmp_path / "case1"
        out_dir = tmp_path / "extractions"
        for d in (fake_state, fake_home, case_dir, out_dir):
            d.mkdir()

        pol = sandbox.SandboxPolicy(
            case_dir=case_dir,
            writable_dir=out_dir,
            vhir_home=fake_home,
            var_lib_vhir=fake_state,
            allow_network=False,
        )
        cmd = sandbox.build_bwrap_command(
            ["python3", "-c", "print(1)"], pol, bwrap_path="/usr/bin/bwrap"
        )
        assert cmd[:3] == ["/usr/bin/bwrap", "--ro-bind", "/"]
        assert "--unshare-net" in cmd
        assert "--die-with-parent" in cmd
        assert "--new-session" in cmd
        # Both protected directories are masked by empty tmpfs overlays
        idx_state = cmd.index(str(fake_state))
        assert cmd[idx_state - 1] == "--tmpfs"
        idx_home = cmd.index(str(fake_home))
        assert cmd[idx_home - 1] == "--tmpfs"
        # Case directory is read-only; extraction directory is writable
        idx_case = cmd.index(str(case_dir))
        assert cmd[idx_case - 1] == "--ro-bind"
        idx_out = cmd.index(str(out_dir))
        assert cmd[idx_out - 1] == "--bind"
        assert cmd[-4:] == ["--", "python3", "-c", "print(1)"]

    def test_apply_no_new_privs_sets_kernel_bit_in_child_process(self):
        if not sys.platform.startswith("linux"):
            pytest.skip("Linux prctl test")
        code = (
            "from vhir_cli.sandbox import apply_no_new_privs; "
            "assert apply_no_new_privs() is True; "
            "status = open('/proc/self/status').read(); "
            "assert 'NoNewPrivs:\t1' in status"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

    def test_probe_landlock_and_graceful_enosys_handling(self, monkeypatch):
        abi = sandbox.probe_landlock_abi()
        assert isinstance(abi, int) and abi >= 0
        assert sandbox.apply_landlock_policy(abi=0) is False

    def test_run_sandboxed_fails_closed_when_unavailable_unless_explicitly_allowed(
        self, tmp_path
    ):
        pol_strict = sandbox.SandboxPolicy(
            var_lib_vhir=tmp_path / "state",
            vhir_home=tmp_path / "home",
            allow_unsandboxed=False,
        )
        with pytest.raises(
            sandbox.SandboxUnavailableError, match="--allow-unsandboxed"
        ):
            sandbox.run_sandboxed(["true"], pol_strict, backend="none")

        pol_opt_in = sandbox.SandboxPolicy(
            var_lib_vhir=tmp_path / "state",
            vhir_home=tmp_path / "home",
            allow_unsandboxed=True,
        )
        res = sandbox.run_sandboxed(
            [sys.executable, "-c", "import sys; sys.stdout.write('ok')"],
            pol_opt_in,
            backend="none",
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0 and res.stdout == "ok"
