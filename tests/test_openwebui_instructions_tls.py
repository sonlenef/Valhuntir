"""TLS trust isolation across remote gateway discovery and wintools pin contexts.

After `ARCH-02` removed the retired Open WebUI file writer (`_write_openwebui`,
`_initialize_instructions`, `_instructions_context`), per-endpoint TLS trust
isolation is enforced by `gateway.remote_ssl_context`,
`gateway.remote_pinned_opener`, `client_setup._probe_health_with_auth`, and
`join._wintools_ssl_context`:

- Remote gateway discovery over HTTPS trusts only the configured CA bundle or
  the pinned leaf SHA-256 certificate digest, refusing untrusted self-signed
  servers before any bearer token is transmitted.
- `wintools-mcp` requests trust only the `tls_cert` pin recorded in
  `gateway.yaml` (or the system store when `tls_cert` is unset), refusing
  rogue certificates and missing/unusable pin files without falling back to the
  system store.
"""

from __future__ import annotations

import hashlib
import json
import ssl
import subprocess
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from vhir_cli import gateway
from vhir_cli.commands import client_setup as cs
from vhir_cli.commands import join

from .test_wintools_join_code_cli import _cert

GW_TOKEN = "vhir_gw_" + "d" * 24
WT_TOKEN = "vhir_wt_" + "e" * 24


class Server:
    """A TLS stand-in on 127.0.0.1 recording Authorization headers post-handshake."""

    def __init__(self, folder: Path):
        folder.mkdir(parents=True, exist_ok=True)
        self.cert = _cert(folder)
        self.bearers: list[str] = []
        me = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                me.bearers.append(self.headers.get("Authorization", ""))
                data = json.dumps({"status": "ok", "services": []}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                me.bearers.append(self.headers.get("Authorization", ""))
                data = json.dumps({"ok": True}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*self.cert)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.server.server_address[1]}"

    @property
    def leaf_sha256(self) -> str:
        der = subprocess.run(
            ["openssl", "x509", "-outform", "DER", "-in", str(self.cert[0])],
            capture_output=True,
            check=True,
        ).stdout
        return hashlib.sha256(der).hexdigest()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def test_remote_gateway_probe_refuses_rogue_cert_and_sends_no_bearer_token(
    tmp_path, monkeypatch
):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)

    rogue = Server(tmp_path / "rogue")
    try:
        ctx = gateway.remote_ssl_context()
        with pytest.raises(gateway.GatewayCertError):
            cs._probe_health_with_auth(rogue.url, GW_TOKEN, ssl_ctx=ctx)
    finally:
        rogue.close()

    assert rogue.bearers == []


def test_remote_gateway_probe_accepts_pinned_ca_or_leaf_sha256_only(
    tmp_path, monkeypatch
):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)

    gw = Server(tmp_path / "gw")
    rogue = Server(tmp_path / "rogue")
    try:
        ca_ctx = gateway.remote_ssl_context(gw.cert[0])
        assert cs._probe_health_with_auth(gw.url, GW_TOKEN, ssl_ctx=ca_ctx) == {
            "status": "ok",
            "services": [],
        }
        assert gw.bearers == [f"Bearer {GW_TOKEN}"]

        # Pinned leaf SHA-256 opener succeeds against `gw`, fails closed on `rogue`
        opener = gateway.remote_pinned_opener(gw.leaf_sha256)
        assert cs._probe_health_with_auth(gw.url, GW_TOKEN, opener=opener) == {
            "status": "ok",
            "services": [],
        }
        with pytest.raises(gateway.GatewayCertError):
            cs._probe_health_with_auth(rogue.url, GW_TOKEN, opener=opener)
        assert rogue.bearers == []
    finally:
        gw.close()
        rogue.close()


@pytest.mark.parametrize("mode", ["pinned", "rogue", "pin-gone"])
def test_wintools_ssl_context_enforces_pinned_cert_without_system_store_fallback(
    tmp_path, monkeypatch, capsys, mode
):
    wt = Server(tmp_path / "wt")
    other = Server(tmp_path / "other")
    try:
        # Even if SSL_CERT_FILE trusts `wt`, a missing or different `tls_cert` pin must refuse!
        monkeypatch.setenv("SSL_CERT_FILE", wt.cert[0])
        if mode == "pinned":
            pin_path = wt.cert[0]
        elif mode == "rogue":
            pin_path = other.cert[0]
        else:
            pin_path = str(tmp_path / "gone.pem")

        ctx = join._wintools_ssl_context(
            {"url": f"{wt.url}/mcp", "tls_cert": pin_path},
            "the test request",
        )
        if mode == "pin-gone":
            assert ctx is None
            assert "pinned certificate" in capsys.readouterr().err
            assert wt.bearers == []
            return

        assert ctx is not None
        req = urllib.request.Request(
            f"{wt.url}/mcp",
            data=b"{}",
            headers={"Authorization": f"Bearer {WT_TOKEN}"},
        )
        if mode == "pinned":
            with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
                assert resp.status == 200
            assert wt.bearers == [f"Bearer {WT_TOKEN}"]
        else:
            with pytest.raises(urllib.error.URLError):
                urllib.request.urlopen(req, context=ctx, timeout=5)
            assert wt.bearers == []
    finally:
        wt.close()
        other.close()
