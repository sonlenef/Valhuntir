"""Configuration file utilities."""

from __future__ import annotations

import os
import stat
import sys
import tempfile
from pathlib import Path

from vhir_cli._platform import fchmod_safe, fsync_dir, is_reparse_or_symlink


def _write_600(path: Path, content: str) -> None:
    """Write file with owner-only (0o600) permissions atomically from creation."""
    if is_reparse_or_symlink(path):
        raise OSError(f"Refusing to write config file through symbolic link: {path}")
    try:
        fd, tmp_path = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    except OSError as e:
        raise OSError(f"Failed to create temp file in {path.parent}: {e}") from e
    try:
        fchmod_safe(fd, stat.S_IRUSR | stat.S_IWUSR, Path(tmp_path))
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, str(path))
        if sys.platform == "win32":
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        fsync_dir(path.parent)
    except OSError as e:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise OSError(f"Failed to write config file {path}: {e}") from e
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
