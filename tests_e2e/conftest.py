"""Pytest fixtures and host `/var/lib/vhir` protection for opaque-box E2E tests."""

from __future__ import annotations

import os
import stat
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests_e2e.helpers import TlsBundle, VhirEnv, generate_tls_bundle

_REAL_VAR_LIB = "/var/lib/vhir"
_GUARD_EVENTS = {
    "open": (0,),
    "os.listdir": (0,),
    "os.scandir": (0,),
    "os.mkdir": (0,),
    "os.rename": (0, 1),
    "os.replace": (0, 1),
    "os.remove": (0,),
    "os.rmdir": (0,),
    "os.chmod": (0,),
    "os.chown": (0,),
    "os.utime": (0,),
    "os.truncate": (0,),
    "os.link": (0, 1),
    "os.symlink": (0, 1),
}
_HOST_HITS: list[str] = []


def _audit_host_var_lib(event: str, args: tuple[object, ...]) -> None:
    positions = _GUARD_EVENTS.get(event)
    if not positions:
        return
    for idx in positions:
        if idx < len(args) and isinstance(args[idx], (str, bytes, os.PathLike)):
            resolved = os.path.abspath(os.fsdecode(args[idx]))  # type: ignore[arg-type]
            if resolved == _REAL_VAR_LIB or resolved.startswith(_REAL_VAR_LIB + "/"):
                _HOST_HITS.append(f"{event} {resolved}")
                raise PermissionError(f"E2E runner touched host {resolved}")


sys.addaudithook(_audit_host_var_lib)


def _restore_writable_permissions(root: Path) -> None:
    """Restore owner write/traverse bits on locked `0o555`/`0o444` test artifacts."""
    if not root.exists() or root.is_symlink():
        return
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dp = Path(dirpath)
        if not dp.is_symlink():
            try:
                cur = stat.S_IMODE(dp.lstat().st_mode)
                if (cur & 0o700) != 0o700:
                    dp.chmod(cur | 0o700)
            except OSError:
                pass
        for dname in dirnames:
            sub = dp / dname
            if not sub.is_symlink():
                try:
                    cur = stat.S_IMODE(sub.lstat().st_mode)
                    if (cur & 0o700) != 0o700:
                        sub.chmod(cur | 0o700)
                except OSError:
                    pass
        for fname in filenames:
            fp = dp / fname
            if not fp.is_symlink():
                try:
                    mst = fp.lstat().st_mode
                    if stat.S_ISREG(mst):
                        cur = stat.S_IMODE(mst)
                        if (cur & 0o600) != 0o600:
                            fp.chmod(cur | 0o600)
                except OSError:
                    pass


@pytest.fixture(autouse=True)
def _guard_and_cleanup_tmp_path(tmp_path: Path) -> Iterator[None]:
    start = len(_HOST_HITS)
    try:
        yield
    finally:
        _restore_writable_permissions(tmp_path)
    assert _HOST_HITS[start:] == [], f"Touched {_REAL_VAR_LIB}: {_HOST_HITS[start:]}"


@pytest.fixture
def vhir_env(tmp_path: Path) -> VhirEnv:
    """Primary isolated workstation environment (`box_a`)."""
    return VhirEnv(tmp_path / "box_a")


@pytest.fixture
def peer_env(tmp_path: Path) -> VhirEnv:
    """Secondary isolated peer workstation environment (`box_b`)."""
    return VhirEnv(tmp_path / "box_b")


@pytest.fixture(scope="session")
def tls_bundle(tmp_path_factory: pytest.TempPathFactory) -> TlsBundle:
    """Session-scoped local X.509 Root CA, server cert, and self-signed cert."""
    cert_dir = tmp_path_factory.mktemp("e2e_tls")
    return generate_tls_bundle(cert_dir)
