"""Valhuntir's own `python -m` / `-c` launches run isolated (-I).

Without -I, Python puts the current directory first on sys.path, so a
`json.py` or `re.py` in the directory a launch starts from (a case directory
holding extracted evidence, say) runs as the user. `client_setup`'s fresh
signing-directory helper and `update`'s PyTorch probe both launch with `-I`,
while `setup client` routes `opensearch-mcp` strictly over `streamable-http`
through `sift-gateway` (Architectural Invariant #1, `M-HIGH-06` / `DIV-01`)
rather than spawning an unauthenticated local `stdio` process.
"""

import argparse
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

from vhir_cli.commands import client_setup as cs
from vhir_cli.commands import update

REAL_FIND_SPEC = importlib.util.find_spec


def test_setup_client_enforces_http_gateway_and_isolated_signing_helper(
    tmp_path, monkeypatch
):
    # setup client records the client in ~/.vhir/manifest.json: keep it here
    monkeypatch.setenv("HOME", str(tmp_path))
    assert Path.home() == tmp_path
    manifest = tmp_path / ".vhir" / "manifest.json"
    manifest.parent.mkdir()
    manifest.write_text('{"client": "codex"}')
    seen = {}
    monkeypatch.setattr(cs, "_discover_services", lambda *a, **k: [])
    monkeypatch.setattr(cs, "_read_local_token", lambda: None)
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name, *a, **k: (
            object() if name == "opensearch_mcp" else REAL_FIND_SPEC(name, *a, **k)
        ),
    )
    monkeypatch.setattr(
        cs,
        "_generate_config",
        lambda client, servers, ex, gateway=None: seen.update(servers),
    )
    args = argparse.Namespace(
        client="claude-code",
        sift=None,
        windows=None,
        windows_token=None,
        remnux=None,
        remnux_token=None,
        examiner="steve",
        no_mslearn=True,
        no_zeltser=True,
        yes=True,
        uninstall=False,
    )
    cs._setup_client(args, {"examiner": "steve"})
    assert "opensearch-mcp" not in seen
    assert all(entry.get("type") == "streamable-http" for entry in seen.values())
    assert seen["vhir"]["type"] == "streamable-http"
    assert json.loads(manifest.read_text())["client"] == "claude-code"  # here only

    launched: list[list[str]] = []
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, *a, **k: launched.append(list(cmd)),
    )
    cs._ensure_signing_dirs_fresh()
    assert launched == [[sys.executable, "-I", "-B", "-c", cs._ENSURE_SCRIPT]]


def test_the_pytorch_probe_never_imports_from_the_cwd(tmp_path, monkeypatch):
    canary = tmp_path / "CANARY"
    here = tmp_path / "case"
    here.mkdir()
    for name in ("re", "enum", "warnings", "types"):  # what the probe imports
        (here / f"{name}.py").write_text(
            f"open({str(canary)!r}, 'a').write({name!r})\n"
        )
    clean = update._torch_installed(sys.executable)
    monkeypatch.chdir(here)
    assert update._torch_installed(sys.executable) == clean
    assert not canary.exists(), canary.read_text()
