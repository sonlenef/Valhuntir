"""`vhir setup client --client=open-webui` refusal contract (`ARCH-02`).

Open WebUI was retired in 0.6.6.2, and its dead file-generation helpers
(`_write_openwebui`, `_initialize_instructions`, `OPENWEBUI_ENV`,
`OPENWEBUI_ADMIN_PANEL`) have been removed (`M-LOW-04` / `ARCH-02`). The CLI
parser continues to accept `--client open-webui` so examiners receive the
explicit `OPENWEBUI_DROPPED` migration refusal message (exit 1) with zero files
written.
"""

from __future__ import annotations

import argparse
import types

import pytest

from vhir_cli.commands import client_setup as cs


@pytest.fixture
def owui(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cs.Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.setattr("sys.stdin", types.SimpleNamespace(isatty=lambda: False))
    return types.SimpleNamespace(dir=tmp_path)


@pytest.mark.parametrize("remote", [False, True], ids=["local", "remote"])
def test_the_cli_refuses_open_webui(owui, capsys, remote):
    from vhir_cli.main import build_parser

    # still a choice, so the refusal line prints instead of argparse's usage error
    assert build_parser().parse_args(["setup", "client", "--client", "open-webui"])
    args = argparse.Namespace(
        client="open-webui",
        sift="http://127.0.0.1:9",
        windows=None,
        windows_token=None,
        remnux=None,
        remnux_token=None,
        examiner="t",
        no_mslearn=False,
        yes=True,
        uninstall=False,
        remote=remote,
        token="vhir_gw_testtoken",
    )
    with pytest.raises(SystemExit) as e:
        cs.cmd_setup_client(args, {"examiner": "t"})
    assert e.value.code == 1
    assert "Open WebUI is no longer supported as of 0.6.6.2." in capsys.readouterr().err
    assert not (owui.dir / "openwebui-vhir.env").exists()
    assert not (owui.dir / "openwebui-system-prompt.md").exists()


@pytest.mark.parametrize(
    "retired_attr",
    [
        "_write_openwebui",
        "_initialize_instructions",
        "_instructions_context",
        "OPENWEBUI_ENV",
        "OPENWEBUI_ADMIN_PANEL",
    ],
)
def test_dead_openwebui_writer_symbols_are_removed(retired_attr):
    assert not hasattr(cs, retired_attr)
    assert "open-webui" in cs._DROPPED
