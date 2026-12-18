"""`vhir join --name` and `vhir setup join-code --name`.

A join is named after the machine's host name, normalised by the gateway;
`--name` chooses another. The join prints the name it got and the exact
`vhir enrol --name` line that enrols it for approvals. A code the box owner
binds to a name joins as that name only, and the gateway ends that name's
earlier tokens; both commands say so.
"""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from argparse import Namespace

import pytest

import vhir_cli.commands.join as J


def _urlopen_mock(status=200, data=None):
    sent: list[dict] = []
    payload = json.dumps(data or {}).encode("utf-8")

    def _open(req, **kw):
        sent.append(json.loads(req.data.decode("utf-8")))
        if status >= 400:
            raise urllib.error.HTTPError(
                req.full_url, status, "err", {}, io.BytesIO(payload)
            )
        return io.BytesIO(payload)

    _open.sent = sent  # type: ignore[attr-defined]
    return _open


def _join(monkeypatch, data, **args):
    mock_open = _urlopen_mock(200, data)
    monkeypatch.setattr(J, "_find_ca_cert", lambda: None)
    monkeypatch.setattr(J, "_write_config", lambda *a, **k: None)
    monkeypatch.setattr(urllib.request, "urlopen", mock_open)
    J.cmd_join(
        Namespace(
            sift="10.0.0.5",
            code="ABCD-EFGH",
            wintools=False,
            ca_cert=None,
            skip_setup=True,
            **args,
        ),
        {},
    )
    return mock_open.sent[0]


OK = {"gateway_url": "https://10.0.0.5:4508", "backends": [], "gateway_token": "t",
      "examiner": "lab2", "bound": False, "enrol_command": "vhir enrol --name lab2"}  # fmt: skip


def test_join_sends_the_chosen_name(monkeypatch, capsys):
    body = _join(monkeypatch, OK, name="lab2")
    assert body["name"] == "lab2"
    out = capsys.readouterr().out
    assert "Joined as lab2." in out and "  vhir enrol --name lab2" in out


def test_without_name_the_gateway_names_it(monkeypatch, capsys):
    body = _join(monkeypatch, OK)
    assert "name" not in body and body["hostname"]


def test_a_bound_join_says_the_earlier_token_is_gone(monkeypatch, capsys):
    _join(monkeypatch, {**OK, "bound": True})
    assert "Joined as lab2; your earlier token for lab2 no longer works." in (
        capsys.readouterr().out
    )


def test_a_refused_name_prints_the_gateway_s_reason(monkeypatch, capsys):
    mock_open = _urlopen_mock(
        409, {"code": "NAME_IN_USE", "error": "steve is already in use. …"}
    )
    monkeypatch.setattr(J, "_find_ca_cert", lambda: None)
    monkeypatch.setattr(urllib.request, "urlopen", mock_open)
    with pytest.raises(SystemExit):
        J.cmd_join(
            Namespace(
                sift="10.0.0.5",
                code="C",
                wintools=False,
                ca_cert=None,
                skip_setup=True,
                name=None,
            ),
            {},
        )
    assert "Join failed: steve is already in use." in capsys.readouterr().err


def _mint(monkeypatch, data, **args):
    """Run `vhir setup join-code`; returns (the body posted, the Samba and
    firewall setup calls made)."""
    mock_open = _urlopen_mock(200, data)
    setup: list = []
    for name, value in (("_ensure_static_ip", lambda: "10.0.0.5"),
                        ("_ensure_remote_binding", lambda: None),
                        ("_get_local_gateway_url", lambda: "http://127.0.0.1:4508"),
                        ("_get_local_gateway_token", lambda: "vhir_gw_test"),
                        ("_setup_samba_share", lambda code: setup.append(code)),
                        ("_setup_firewall", lambda ip: setup.append(ip))):  # fmt: skip
        monkeypatch.setattr(J, name, value)
    monkeypatch.setattr(urllib.request, "urlopen", mock_open)
    J.cmd_setup_join_code(Namespace(expires=2, **args), {})
    return mock_open.sent[0], setup


def test_a_join_code_can_be_bound_to_a_name(monkeypatch, capsys):
    body, setup = _mint(monkeypatch, {"code": "ABCD-EFGH", "expires_hours": 2, "name": "lab2"},
                 name="lab2")  # fmt: skip
    assert body == {"expires_hours": 2, "name": "lab2"}
    out = capsys.readouterr().out
    assert "This code joins as lab2 only, and ends lab2's earlier gateway tokens" in out
    # the gateway's own scheme (an http gateway refuses an https join)
    assert "  vhir join --sift http://10.0.0.5:4508 --code ABCD-EFGH" in out
    assert "setup-windows.ps1" not in out and "main.zip" not in out
    assert setup == []  # never a wintools join


def test_an_unbound_code_sends_no_name(monkeypatch, capsys):
    body, setup = _mint(
        monkeypatch, {"code": "ABCD-EFGH", "expires_hours": 2}, name=None
    )
    assert body == {"expires_hours": 2} and setup == ["ABCD-EFGH"]


def test_the_parser_takes_name_on_both():
    from vhir_cli.main import build_parser

    p = build_parser()
    assert (
        p.parse_args(["join", "--sift", "x", "--code", "c", "--name", "lab2"]).name
        == "lab2"
    )
    assert p.parse_args(["setup", "join-code", "--name", "lab2"]).name == "lab2"
