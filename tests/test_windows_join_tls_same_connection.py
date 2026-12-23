"""The Windows installer checks the gateway's certificate on the join request's
own connection.

It used to check the pin (or CA) on a separate probe connection, close it, and
then send the join code with `SkipCertificateCheck` (PowerShell 7) or a
`{ $true }` callback (PowerShell 5.1 with -CaCert): an on-path attacker could
pass the probe through to the real gateway and take the second connection,
the join code with it, and answer with their own gateway address and token.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import http.server
import ipaddress
import json
import re
import ssl
import subprocess
import threading
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .test_client_scripts_gateway_url import (
    PWSH,
    REPO,
    TOKEN,
    _function,
    _pwsh_own,
    _segment,
)

TEXT = (REPO / "setup-client-windows.ps1").read_text(encoding="ascii")


def _join_section() -> str:
    return _segment(TEXT, 'Write-Info "Joining gateway at $Sift..."', "} finally {")


def test_no_join_path_skips_the_certificate_check_after_a_separate_probe() -> None:
    join = _join_section()
    assert "SkipCertificateCheck" not in TEXT
    assert "{ $true }" not in TEXT
    assert "Test-GatewayTlsPeer" not in TEXT
    assert "Invoke-CheckedJoin" in join
    assert "Initialize-GatewayTlsCheck" in join

    checked = _function(TEXT, "Invoke-CheckedJoin", word="function ")
    assert "ServerCertificateCustomValidationCallback" in checked
    assert "$handler.UseProxy = $false" in checked
    assert "$handler.AllowAutoRedirect = $false" in checked
    assert "[VhirGatewayTls]::LegacyCallback()" in checked
    assert "-MaximumRedirection 0" in checked
    # The C# source is a literal here-string: PowerShell expands nothing in it.
    assert "$script:VhirGatewayTlsSource = @'" in TEXT
    TEXT.encode("ascii")


def _cert(tmp_path: Path, name: str) -> tuple[Path, Path, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / f"{name}.pem", tmp_path / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    pin = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return cert_path, key_path, pin


class _Gateway:
    def __init__(self, cert: Path, key: Path) -> None:
        self.posts: list[bytes] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a):  # quiet
                pass

            def do_POST(self):  # noqa: N802
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.posts.append(body)
                reply = json.dumps(
                    {"status": "joined", "gateway_token": TOKEN, "backends": []}
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> _Gateway:
        self.thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self.server.shutdown()
        self.server.server_close()


def _run_join(tmp_path: Path, sift: str, pin: str = "", ca: Path | None = None):
    helpers = "".join(
        m[0] + "\n"
        for m in re.finditer(r"^function Write-(?:Info|Ok|Warn|Err) .*$", TEXT, re.M)
    )
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    out = tmp_path / "gateway-url"
    out.unlink(missing_ok=True)
    script = tmp_path / "join.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        + helpers
        + _function(TEXT, "Show-Text", word="function ")
        + "$Sift = $env:SIFT_URL\n$Code = 'ABCD-1234'\n$Insecure = $false\n"
        + "$GatewayCertSha256 = $env:PIN\n"
        + "$CaCert = $env:CA\n"
        + _segment(TEXT, "$Sift = $Sift.TrimEnd('/')\n", 'Write-Ok "Joined gateway"\n')
        + "[IO.File]::WriteAllText($env:OUT, $gatewayUrl)\n",
        encoding="utf-8",
    )
    r = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script)],
        env={
            "HOME": str(home),
            "PATH": "/usr/bin:/bin",
            "POWERSHELL_TELEMETRY_OPTOUT": "1",
            **_pwsh_own(tmp_path),
            "SIFT_URL": sift,
            "PIN": pin,
            "CA": str(ca) if ca else "",
            "OUT": str(out),
        },
        capture_output=True,
        encoding="utf-8",
        errors="surrogateescape",
        timeout=120,
    )
    return r.returncode, r.stdout + r.stderr, out.exists()


@pytest.mark.skipif(PWSH is None, reason="pwsh is not installed")
def test_a_pin_or_ca_is_checked_on_the_connection_that_carries_the_join_code(
    tmp_path: Path,
) -> None:
    cert, key, pin = _cert(tmp_path, "gateway")
    other, _, other_pin = _cert(tmp_path, "attacker")
    with _Gateway(cert, key) as gw:
        code, said, joined = _run_join(tmp_path, gw.url, pin=pin)
        assert code == 0 and joined, said
        assert len(gw.posts) == 1 and b"ABCD-1234" in gw.posts[0]

        code, said, joined = _run_join(tmp_path, gw.url, pin=other_pin)
        assert code != 0 and not joined, said
        assert "SHA-256 mismatch" in said
        assert len(gw.posts) == 1  # the join code never reached the server

        code, said, joined = _run_join(tmp_path, gw.url, ca=cert)
        assert code == 0 and joined, said
        assert len(gw.posts) == 2

        code, said, joined = _run_join(tmp_path, gw.url, ca=other)
        assert code != 0 and not joined, said
        assert "not signed by the given CA" in said
        assert len(gw.posts) == 2
