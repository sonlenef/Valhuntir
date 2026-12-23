"""Unit tests for PEP 639 dual-license packaging, security dependency floors,
`vhir` + `valhuntir` console entrypoints, `python -m vhir_cli`, `__init__.py`
PackageNotFoundError fallback, and hermetic wheel/SDist contents.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import os
import subprocess
import tarfile
import tomllib
import zipfile
from pathlib import Path

import vhir_cli

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_toml_pep639_metadata_and_dependency_floors():
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["build-system"]["requires"] == ["hatchling>=1.27"]
    proj = data["project"]
    assert proj["name"] == "vhir-cli"
    assert proj["version"] == "0.6.6.3"
    assert proj["readme"] == "README.md"
    assert proj["requires-python"] == ">=3.11"
    assert proj["license"] == "MIT AND Apache-2.0"
    assert proj["license-files"] == [
        "LICENSE",
        "src/vhir_cli/data/codex/LICENSE",
        "src/vhir_cli/data/codex/NOTICE",
    ]
    assert not any(c.startswith("License ::") for c in proj["classifiers"])
    for minor in ("3.11", "3.12", "3.13", "3.14"):
        assert f"Programming Language :: Python :: {minor}" in proj["classifiers"]
    assert "cryptography>=50.0.2" in proj["dependencies"]
    assert "pyyaml>=6.0.3" in proj["dependencies"]
    assert "argcomplete>=3.6.3" in proj["dependencies"]
    assert proj["scripts"] == {
        "vhir": "vhir_cli.main:main",
        "valhuntir": "vhir_cli.main:main",
    }
    assert data["tool"]["ruff"]["target-version"] == "py311"
    only_include = data["tool"]["hatch"]["build"]["targets"]["sdist"]["only-include"]
    assert "docs" not in only_include and "tests" not in only_include


def test_init_falls_back_cleanly_when_package_metadata_is_missing(monkeypatch):
    def _missing(name: str) -> str:
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", _missing)
    reloaded = importlib.reload(vhir_cli)
    assert reloaded.__version__ == "0.6.6.3"
    monkeypatch.undo()
    importlib.reload(vhir_cli)


def test_built_wheel_and_sdist_satisfy_pep639_and_exclude_docs_and_untracked_files(
    tmp_path,
):
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    try:
        from hatchling.build import build_sdist, build_wheel
    except ImportError:
        subprocess.run(
            ["uv", "build", "--out-dir", str(dist_dir)],
            cwd=str(REPO_ROOT),
            check=True,
        )
        whl_path = next(dist_dir.glob("*.whl"))
        sdist_path = next(dist_dir.glob("*.tar.gz"))
    else:
        orig_cwd = Path.cwd()
        try:
            os.chdir(REPO_ROOT)
            whl_path = dist_dir / build_wheel(str(dist_dir))
            sdist_path = dist_dir / build_sdist(str(dist_dir))
        finally:
            os.chdir(orig_cwd)

    with zipfile.ZipFile(whl_path) as zf:
        names = zf.namelist()
        meta_path = next(n for n in names if n.endswith(".dist-info/METADATA"))
        ep_path = next(n for n in names if n.endswith(".dist-info/entry_points.txt"))
        metadata = zf.read(meta_path).decode("utf-8")
        entry_points = zf.read(ep_path).decode("utf-8")

        assert "License-Expression: MIT AND Apache-2.0" in metadata
        assert "License-File: LICENSE" in metadata
        assert "License-File: src/vhir_cli/data/codex/LICENSE" in metadata
        assert "License-File: src/vhir_cli/data/codex/NOTICE" in metadata
        assert "Description-Content-Type: text/markdown" in metadata
        assert "vhir = vhir_cli.main:main" in entry_points
        assert "valhuntir = vhir_cli.main:main" in entry_points
        assert "vhir_cli/__main__.py" in names

    with tarfile.open(sdist_path, "r:gz") as tf:
        members = tf.getnames()
        assert not any("/docs/" in m or m.endswith("/docs") for m in members)
        assert not any("/tests/" in m or m.endswith("/tests") for m in members)
        assert not any("/.agents/" in m for m in members)
        assert any(m.endswith("/SECURITY.md") for m in members)
        assert any(m.endswith("/src/vhir_cli/data/codex/NOTICE") for m in members)
