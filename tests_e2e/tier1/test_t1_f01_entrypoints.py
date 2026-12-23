"""Tier 1 (F01): CLI Entrypoints (`vhir`, `valhuntir`, `python -m vhir_cli`), Packaging & Help."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from tests_e2e.helpers import VhirEnv


def test_python_m_vhir_cli_version_prints_0_6_6_3(vhir_env: VhirEnv) -> None:
    """`python -m vhir_cli --version` invokes `vhir_cli.__main__` and prints `0.6.6.3`."""
    res = vhir_env.run_cli("--version", entrypoint="module")
    assert res.returncode == 0, res.combined
    assert "0.6.6.3" in res.stdout.strip()


def test_vhir_binary_version_and_top_level_help(vhir_env: VhirEnv) -> None:
    """`vhir --version` and `vhir --help` succeed with expected subcommands listed."""
    venv_vhir = Path(sys.executable).parent / "vhir"
    assert venv_vhir.is_file() and os.access(venv_vhir, os.X_OK)

    ver = vhir_env.run_cli("--version", entrypoint="vhir")
    assert ver.returncode == 0, ver.combined
    assert "0.6.6.3" in ver.stdout

    hlp = vhir_env.run_cli("--help", entrypoint="vhir")
    assert hlp.returncode == 0, hlp.combined
    for subcmd in (
        "case",
        "approve",
        "reject",
        "review",
        "evidence",
        "exec",
        "report",
        "export",
        "merge",
        "backup",
        "restore",
        "todo",
        "audit",
        "service",
        "join",
        "config",
        "enrol",
    ):
        assert subcmd in hlp.stdout, f"Missing {subcmd!r} in `vhir --help`"


def test_valhuntir_binary_entrypoint_parity(vhir_env: VhirEnv) -> None:
    """`valhuntir` console script invokes `vhir_cli.main:main` identically to `vhir`."""
    venv_valhuntir = Path(sys.executable).parent / "valhuntir"
    assert venv_valhuntir.is_file() and os.access(venv_valhuntir, os.X_OK), (
        f"Expected `valhuntir` console script in {venv_valhuntir.parent}"
    )

    ver = vhir_env.run_cli("--version", entrypoint="valhuntir")
    assert ver.returncode == 0, ver.combined
    assert "0.6.6.3" in ver.stdout

    hlp = vhir_env.run_cli("--help", entrypoint="valhuntir")
    assert hlp.returncode == 0, hlp.combined
    assert "Valhuntir" in hlp.stdout


def test_no_subcommand_prints_help_and_exits_zero(vhir_env: VhirEnv) -> None:
    """Running `vhir` with no subcommand prints help usage and exits `0`."""
    res = vhir_env.run_cli()
    assert res.returncode == 0, res.combined
    assert "usage:" in res.stdout.lower()
    assert "Available commands" in res.stdout


def test_pep639_package_metadata_and_dependency_floors(vhir_env: VhirEnv) -> None:
    """Installed `vhir-cli` distribution exposes PEP 639 license & security floors."""
    probe = (
        "import importlib.metadata as im, json; "
        "m = im.metadata('vhir-cli'); "
        "eps = {ep.name: ep.value for ep in im.entry_points(group='console_scripts') "
        "if ep.name in ('vhir', 'valhuntir')}; "
        "print(json.dumps({"
        "'version': m['Version'], "
        "'license_expr': m.get('License-Expression', ''), "
        "'desc_len': len(m.get_payload() or m.get('Description') or ''), "
        "'requires': list(im.requires('vhir-cli') or []), "
        "'eps': eps"
        "}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        env=vhir_env.make_env(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    info = json.loads(proc.stdout)
    assert info["version"] == "0.6.6.3"
    assert info["license_expr"] == "MIT AND Apache-2.0"
    assert info["desc_len"] > 100
    assert info["eps"].get("vhir") == "vhir_cli.main:main"
    assert info["eps"].get("valhuntir") == "vhir_cli.main:main"

    core_reqs = [r for r in info["requires"] if "extra ==" not in r]
    assert any("cryptography>=50.0.2" in r.replace(" ", "") for r in core_reqs), (
        core_reqs
    )
    assert any("pyyaml>=6.0.3" in r.replace(" ", "").lower() for r in core_reqs), (
        core_reqs
    )
    assert any("argcomplete>=3.6.3" in r.replace(" ", "") for r in core_reqs), core_reqs


def test_core_subcommand_help_screens_exit_zero(vhir_env: VhirEnv) -> None:
    """Every core CLI subcommand supports `--help` and exits `0`."""
    for subcmd in (
        "case",
        "approve",
        "reject",
        "review",
        "evidence",
        "exec",
        "report",
        "export",
        "merge",
        "backup",
        "restore",
        "todo",
        "audit",
        "service",
        "join",
        "config",
        "enrol",
    ):
        res = vhir_env.run_cli(subcmd, "--help")
        assert res.returncode == 0, f"`vhir {subcmd} --help` failed:\n{res.combined}"
        assert "usage:" in res.stdout.lower()
