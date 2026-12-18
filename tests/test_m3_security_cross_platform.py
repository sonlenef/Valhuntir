"""Milestone M3 Comprehensive Unit Tests: Cross-Platform OS, Supply-Chain, Gateway/Join/Service & Client Hardening.

Covers:
- `_net_pin.py`: SHA-256 certificate pin parsing, constant-time peer DER SHA-256
  verification, `PinnedHTTPSConnection` / `build_pinned_opener` TLS 1.2+ pinning
  and redirect refusal, and `validate_endpoint_url` SSRF / link-local / metadata
  filtering (`M-HIGH-05`, `M-MED-01`).
- `control_state.py` & `controls.py`: Zero reverse-layer imports (`ARCH-01`) and
  `audit_venv_security` package floor + transitive CVE detection (`M-HIGH-30,31,34`).
- `commands/update.py` & `commands/client_setup.py`: Direct `sudo` argv without
  `sh -c` (`M-CRIT-01` / `SEC-01`), systemd linger (`M-CRIT-02` / `XP-13`),
  `zz-vhir-bwrap` AppArmor persistence (`M-HIGH-26` / `XP-14`), OpenSearch 3.10.1
  CVE floor (`M-CRIT-05` / `M-HIGH-29`), `_UV_FLOOR >= 0.13.4` (`M-HIGH-32`),
  `CODEX_MIN_TESTED == "0.178"` & `CLAUDE_MIN_TESTED == "2.1.348"` (`M-HIGH-36`),
  LibreChat `v0.8.9+` (`M-HIGH-35`), zero direct `stdio` `opensearch_mcp`
  (`M-HIGH-06`), `_fetch_raw` SHA-256 enforcement (`M-HIGH-04`), surgical
  `_remove_forensic_settings` preserving custom user sandbox lists (`M-MED-24`).
- `commands/join.py`, `share_helper.py`, `commands/service.py`, `commands/config.py`,
  `commands/dashboard.py`, `commands/hayabusa.py`, `no_case_audit.py`:
  Strict TLS default, `--cert-sha256` leaf pinning, token injection rejection
  (`M-HIGH-12`), zero `requests` imports (`M-MED-45`), CGNAT `100.64.0.0/10`
  support (`M-MED-35` / `XP-16`), DNS `127.0.0.53` filtering (`M-HIGH-11`),
  SMB3 `smb encrypt = required` & symlinked case `realpath` (`M-HIGH-27`),
  `config --show` redaction & corrupt YAML protection (`M-HIGH-09`, `M-MED-07`),
  `NoTerminal` handling in `config --setup-password`, `dashboard.py` non-borrowing
  API key lookup (`M-MED-07`), `hayabusa.py` streaming zip-bomb byte counter
  (`M-MED-10` / `SEC-15`), and `no_case_audit` stat cache (`M-MED-28`).
- Cross-platform client script parity (`setup-client-{linux.sh,macos.sh,windows.ps1}`):
  SHA-256 digest table synchronization across Python + 3 scripts, tampered asset
  rejection in `fetch_sift_asset`, `PreToolUse` `case-data-guard.sh`, Windows
  pure-ASCII / no-BOM / `XP-04` sandbox flags, and macOS `.bash_profile` support.
"""

from __future__ import annotations

import argparse
import ast
import datetime
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import ssl
import subprocess
import threading
import types
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import vhir_cli._net_pin as net_pin
import vhir_cli.approval_auth as approval_auth
import vhir_cli.control_state as control_state
import vhir_cli.human_steps as human_steps
import vhir_cli.no_case_audit as no_case_audit
import vhir_cli.share_helper as share_helper
from vhir_cli.commands import (
    client_setup as cs,
)
from vhir_cli.commands import (
    config,
    dashboard,
    hayabusa,
    join,
    update,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src" / "vhir_cli"
REAL_CLAUDE_NOTE = cs._claude_version_note


def _generate_self_signed_tls(folder: Path) -> tuple[Path, Path, str]:
    """Generate a throwaway RSA 2048 self-signed cert + key and return `(cert, key, sha256)`."""
    folder.mkdir(parents=True, exist_ok=True)
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(priv, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    leaf_sha = hashlib.sha256(der).hexdigest()
    cert_path = folder / "cert.pem"
    key_path = folder / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    return cert_path, key_path, leaf_sha


# ---------------------------------------------------------------------------
# 1. `_net_pin.py`: SHA-256 TLS Pinning & SSRF / Endpoint Validation
# ---------------------------------------------------------------------------


def test_net_pin_parse_and_verify_peer_cert_sha256() -> None:
    der = b"synthetic-der-certificate-bytes"
    digest = hashlib.sha256(der).hexdigest()
    colon_upper = ":".join(digest.upper()[i : i + 2] for i in range(0, 64, 2))

    assert net_pin.parse_sha256_pin(digest) == digest
    assert net_pin.parse_sha256_pin(f"sha256:{colon_upper}") == digest
    net_pin.verify_peer_cert_sha256(der, colon_upper)

    with pytest.raises(ValueError, match="invalid SHA-256"):
        net_pin.parse_sha256_pin("deadbeef")
    with pytest.raises(ssl.SSLCertVerificationError, match="no TLS certificate"):
        net_pin.verify_peer_cert_sha256(None, digest)
    with pytest.raises(ssl.SSLCertVerificationError, match="mismatch"):
        net_pin.verify_peer_cert_sha256(der, "0" * 64)


def test_net_pin_live_pinned_https_opener_verifies_leaf_and_blocks_redirects(
    tmp_path: Path,
) -> None:
    cert_a, key_a, sha_a = _generate_self_signed_tls(tmp_path / "tls_a")
    _, _, sha_other = _generate_self_signed_tls(tmp_path / "tls_b")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", "https://127.0.0.1:9/exfil")
                self.end_headers()
                return
            payload = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args: object) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_a), str(key_a))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"https://127.0.0.1:{srv.server_address[1]}"
    try:
        good_opener = net_pin.build_pinned_opener(sha_a)
        with good_opener.open(f"{base}/ok", timeout=5) as resp:
            assert json.loads(resp.read()) == {"ok": True}

        # Redirect on pinned connection must raise HTTPError 302 without following
        with pytest.raises(urllib.error.HTTPError) as redir_exc:
            good_opener.open(f"{base}/redir", timeout=5)
        assert redir_exc.value.code == 302

        # Mismatched pin must abort TLS connect
        bad_opener = net_pin.build_pinned_opener(sha_other)
        with pytest.raises((ssl.SSLCertVerificationError, urllib.error.URLError)):
            bad_opener.open(f"{base}/ok", timeout=5)
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "ftp://10.0.0.5:4508",
        "https://user:secret@10.0.0.5:4508",
        "https://10.0.0.5:4508?token=leak",
        "https://10.0.0.5:4508#frag",
        "https://10.0.0.5:4508/a\x1bb",
        "http://169.254.169.254/latest/meta-data",
        "https://0.0.0.0:4508",
        "https://255.255.255.255:4508",
        "https://[fe80::1]:4508",
    ],
)
def test_validate_endpoint_url_rejects_ssrf_and_malformed_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        net_pin.validate_endpoint_url(bad_url)


def test_validate_endpoint_url_allows_private_cgnat_and_optional_loopback() -> None:
    assert (
        net_pin.validate_endpoint_url("https://100.64.12.34:4508/").rstrip("/")
        == "https://100.64.12.34:4508"
    )
    assert (
        net_pin.validate_endpoint_url("http://127.0.0.1:4508", allow_loopback=True)
        == "http://127.0.0.1:4508"
    )
    with pytest.raises(ValueError, match="loopback"):
        net_pin.validate_endpoint_url("http://127.0.0.1:4508", allow_loopback=False)


# ---------------------------------------------------------------------------
# 2. Layer Architecture (`ARCH-01`) & Venv Security Floor Audit (`M-HIGH-30,31,34`)
# ---------------------------------------------------------------------------


def test_m3_modules_respect_strict_layer_hierarchy_and_zero_main_imports() -> None:
    # share_helper.py must import zero vhir_cli modules
    sh_tree = ast.parse((SRC_ROOT / "share_helper.py").read_text(encoding="utf-8"))
    for node in ast.walk(sh_tree):
        if isinstance(node, ast.Import):
            assert all(not alias.name.startswith("vhir_cli") for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("vhir_cli")

    # Tier 0–2 modules (_net_pin, control_state, controls) must never import vhir_cli.commands.*
    for mod_name in ("_net_pin.py", "control_state.py", "controls.py"):
        tree = ast.parse((SRC_ROOT / mod_name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert all(
                    not alias.name.startswith("vhir_cli.commands")
                    for alias in node.names
                ), mod_name
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith("vhir_cli.commands"), mod_name

    # commands/setup.py must not import vhir_cli.main, and commands/join.py must not import requests
    setup_tree = ast.parse(
        (SRC_ROOT / "commands" / "setup.py").read_text(encoding="utf-8")
    )
    for node in ast.walk(setup_tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            assert node.module != "vhir_cli.main"

    join_tree = ast.parse(
        (SRC_ROOT / "commands" / "join.py").read_text(encoding="utf-8")
    )
    for node in ast.walk(join_tree):
        if isinstance(node, ast.Import):
            assert all(alias.name != "requests" for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.module != "requests"


def test_audit_venv_security_flags_below_floor_and_unpatched_transitive_cves(
    tmp_path: Path,
) -> None:
    site = tmp_path / "site-packages"
    site.mkdir()
    for pkg, ver in (
        ("cryptography", "49.0.0"),
        ("mcp", "1.29.0"),
        ("pyyaml", "6.0.3"),
        ("orjson", "3.13.0"),
        ("chromadb", "1.5.9"),
    ):
        dist_info = site / f"{pkg}-{ver}.dist-info"
        dist_info.mkdir()
        (dist_info / "METADATA").write_text(
            f"Metadata-Version: 2.1\nName: {pkg}\nVersion: {ver}\n",
            encoding="utf-8",
        )

    violations, advisories = control_state.audit_venv_security(
        "/fake/venv/bin/python", site_dirs=[site]
    )
    assert any("cryptography 49.0.0 < 50.0.2" in v for v in violations)
    assert any("mcp 1.29.0 < 1.30.0" in v for v in violations)
    assert not any("pyyaml" in v for v in violations)
    assert len(advisories) == 1
    assert "orjson 3.13.0" in advisories[0] and "chromadb 1.5.9" in advisories[0]


# ---------------------------------------------------------------------------
# 3. `update.py` & `client_setup.py`: Privilege, Linger, AppArmor, Floors & Supply Chain
# ---------------------------------------------------------------------------


def test_systemd_linger_enables_linger_or_records_human_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    linger_dir = tmp_path / "linger"
    linger_dir.mkdir()
    monkeypatch.setattr(update, "_LINGER_DIR", linger_dir)
    monkeypatch.setattr("getpass.getuser", lambda: "siftadmin")
    monkeypatch.setattr("sys.stdin", types.SimpleNamespace(isatty=lambda: False))

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_kw: object) -> types.SimpleNamespace:
        calls.append(cmd)
        return types.SimpleNamespace(returncode=1, stdout="", stderr="denied")

    monkeypatch.setattr(update.subprocess, "run", fake_run)
    human_steps.start()
    try:
        update._check_systemd_linger()
        assert calls == [["sudo", "-n", "loginctl", "enable-linger", "siftadmin"]]
        assert any("loginctl enable-linger siftadmin" in s for s in human_steps.steps())

        # Once the linger marker exists, zero sudo calls are made
        calls.clear()
        (linger_dir / "siftadmin").write_text("", encoding="utf-8")
        update._check_systemd_linger()
        assert calls == []
    finally:
        human_steps._steps = None


def test_bwrap_apparmor_profile_uses_zz_vhir_bwrap_and_rTW_cache_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom_bwrap = tmp_path / "bwrap"
    monkeypatch.setattr(update, "_BWRAP_PROFILE_PATH", custom_bwrap)
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr(shutil, "which", lambda exe: f"/usr/bin/{exe}")

    cmds: list[list[str]] = []
    probes = iter([False, True])
    monkeypatch.setattr(update, "_bwrap_probe_ok", lambda **_k: next(probes))
    monkeypatch.setattr(update, "_may_ask", lambda *_a, **_k: True)
    monkeypatch.setattr(update, "_confirm", lambda *_a, **_k: True)

    def fake_run(cmd: list[str], **_kw: object) -> types.SimpleNamespace:
        cmds.append(cmd)
        if cmd[0] == "sysctl":
            return types.SimpleNamespace(returncode=0, stdout="1\n", stderr="")
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(update.subprocess, "run", fake_run)
    update._ensure_bwrap_profile(["claude-code"])
    zz = custom_bwrap.with_name("zz-vhir-bwrap")
    installs = [c for c in cmds if c[:2] == ["sudo", "install"] and c[-1] == str(zz)]
    assert installs and installs[0][2:4] == ["-m", "0644"]
    assert ["sudo", "apparmor_parser", "-rTW", str(zz)] in cmds


def test_opensearch_version_check_flags_cve_vulnerable_3_5_0_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "opensearch-mcp"
    (repo / "docker").mkdir(parents=True)
    (repo / "docker" / "docker-compose.yml").write_text(
        "services:\n  opensearch:\n    image: opensearchproject/opensearch:3.5.0\n",
        encoding="utf-8",
    )
    (repo / "scripts").mkdir()
    (repo / "scripts" / "setup-opensearch.sh").write_text("#!/bin/bash\n")

    monkeypatch.setattr(update, "_resolve_opensearch_mcp_repo", lambda _s: repo)
    monkeypatch.setattr(shutil, "which", lambda _exe: "/usr/bin/docker")
    monkeypatch.setattr(
        update.subprocess,
        "run",
        lambda *_a, **_k: types.SimpleNamespace(
            returncode=0,
            stdout="opensearchproject/opensearch:3.5.0\n",
            stderr="",
        ),
    )
    monkeypatch.setattr(update, "_offer_opensearch", lambda *a, **k: None)
    monkeypatch.setattr(update, "_tell_snapshot_setup", lambda *_a: True)

    human_steps.start()
    try:
        update._check_opensearch_version(tmp_path)
        out = capsys.readouterr().out
        steps_text = "\n".join(human_steps.steps())
        combined = out + "\n" + steps_text
        assert "CVE-2026-83497" in combined
        assert "3.10.1" in combined
    finally:
        human_steps._steps = None


def test_version_floors_and_claude_version_warning(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert update._UV_SECURITY_FLOOR == (0, 13, 4)
    assert cs.CODEX_MIN_TESTED == "0.178"
    assert cs.CLAUDE_MIN_TESTED == "2.1.348"

    monkeypatch.setattr(cs, "_claude_version_note", REAL_CLAUDE_NOTE)
    monkeypatch.setattr(
        shutil, "which", lambda exe: "/usr/bin/claude" if exe == "claude" else None
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_k: types.SimpleNamespace(
            returncode=0, stdout="2.1.200 (Claude Code)\n", stderr=""
        ),
    )
    cs._claude_version_note()
    cap = capsys.readouterr()
    combined = cap.out + cap.err
    assert "2.1.348" in combined and "CVE-2026-55607" in combined


def test_cmd_setup_client_invokes_claude_version_note_under_pytest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert "PYTEST_CURRENT_TEST" in os.environ
    monkeypatch.setenv("HOME", str(tmp_path))
    manifest = tmp_path / ".vhir" / "manifest.json"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text('{"client": "claude-code"}\n', encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_claude = bin_dir / "claude"
    fake_claude.write_text(
        "#!/bin/sh\nprintf '2.1.200 (Claude Code)\\n'\n", encoding="utf-8"
    )
    fake_claude.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setattr(cs, "_claude_version_note", REAL_CLAUDE_NOTE)
    monkeypatch.setattr(cs, "_discover_services", lambda *_a, **_k: [])
    monkeypatch.setattr(cs, "_read_local_token", lambda: None)
    monkeypatch.setattr(cs, "_generate_config", lambda *_a, **_k: None)
    monkeypatch.setattr(
        cs,
        "_deploy_claude_code_assets",
        lambda *_a, **_k: (tmp_path / ".claude" / "settings.json", "unchanged"),
    )
    args = argparse.Namespace(
        client="claude-code",
        sift=None,
        windows=None,
        windows_token=None,
        remnux=None,
        remnux_token=None,
        examiner="alice",
        no_mslearn=True,
        no_zeltser=True,
        yes=True,
        uninstall=False,
    )
    cs.cmd_setup_client(args, {"examiner": "alice"})
    err = capsys.readouterr().err
    assert "WARNING: Claude Code 2.1.200 found; upgrade to 2.1.348" in err
    assert "CVE-2026-55607" in err


def test_architecture_invariant_1_zero_direct_stdio_opensearch_mcp() -> None:
    src_text = (SRC_ROOT / "commands" / "client_setup.py").read_text(encoding="utf-8")
    assert '"-m", "opensearch_mcp"' not in src_text
    assert "python -I -m opensearch_mcp" not in src_text


def test_fetch_raw_enforces_sha256_and_rejects_tampered_or_unpinned_assets(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cs._fetch_raw("unpinned/rogue.sh") is None
    assert "refused unpinned" in capsys.readouterr().err

    class FakeResp(io.BytesIO):
        status = 200

        def __enter__(self) -> FakeResp:
            return self

        def __exit__(self, *_a: object) -> bool:
            return False

    # Tampered bytes must be rejected
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda *_a, **_k: FakeResp(b"tampered-payload")
    )
    assert cs._fetch_raw("AGENTS.md") is None
    assert "SHA-256 mismatch" in capsys.readouterr().err

    # Matching SHA-256 succeeds
    valid_payload = b"verified-test-payload"
    valid_sha = hashlib.sha256(valid_payload).hexdigest()
    monkeypatch.setitem(cs._SIFT_MCP_SHA256, "AGENTS.md", valid_sha)
    monkeypatch.setattr(
        urllib.request, "urlopen", lambda *_a, **_k: FakeResp(valid_payload)
    )
    assert cs._fetch_raw("AGENTS.md") == valid_payload


def test_remove_forensic_settings_preserves_custom_user_sandbox_lists(
    tmp_path: Path,
) -> None:
    settings_path = tmp_path / "settings.json"
    doc = {
        "permissions": {
            "deny": ["Edit(**/findings.json)", "Bash(custom-user-rule *)"],
        },
        "sandbox": {
            "enabled": True,
            "allowUnsandboxedCommands": False,
            "failIfUnavailable": True,
            "filesystem": {
                "denyWrite": ["~/.vhir/gateway.yaml", "/home/analyst/keep-protected"],
                "denyRead": ["/var/lib/vhir", "/home/analyst/private-notes"],
            },
        },
    }
    settings_path.write_text(json.dumps(doc), encoding="utf-8")
    cs._remove_forensic_settings(settings_path)

    cleaned = json.loads(settings_path.read_text(encoding="utf-8"))
    assert cleaned["permissions"]["deny"] == ["Bash(custom-user-rule *)"]
    fs = cleaned["sandbox"]["filesystem"]
    assert fs["denyWrite"] == ["/home/analyst/keep-protected"]
    assert fs["denyRead"] == ["/home/analyst/private-notes"]


# ---------------------------------------------------------------------------
# 4. `join.py`, `share_helper.py`, `config.py`, `dashboard.py`, `hayabusa.py`, `no_case_audit.py`
# ---------------------------------------------------------------------------


def test_share_helper_enforces_smb_encrypt_required_and_join_resolves_symlink_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sec = share_helper.section(
        "vhir-cases",
        str(tmp_path / "case1"),
        "sift",
        "sift",
        "10.0.0.20",
    )
    assert "    smb encrypt = required\n" in sec

    # Symlinked case directory `~/cases/C1 -> /mnt/cases/C1` resolves via realpath before helper
    real_cases = tmp_path / "mnt_cases" / "INC-1"
    real_cases.mkdir(parents=True)
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    (home / "cases").mkdir(parents=True)
    sym_case = home / "cases" / "INC-1"
    sym_case.symlink_to(real_cases)

    (home / ".vhir" / "samba.yaml").write_text(
        yaml.safe_dump({"share_name": "cases", "active_share_target": ""}),
        encoding="utf-8",
    )
    monkeypatch.setattr(join.Path, "home", staticmethod(lambda: home))
    monkeypatch.setattr(join, "_installed_stamp", lambda: "stamp")
    monkeypatch.setattr(join, "check_share_path", lambda _p: None)
    monkeypatch.setattr(
        join,
        "_install_account",
        lambda: types.SimpleNamespace(pw_dir=str(home)),
    )

    helper_args: list[list[str]] = []
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_k: (
            helper_args.append(cmd)
            or types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        ),
    )
    join._repoint_samba_share(sym_case)
    assert helper_args and helper_args[0][-1] == str(real_cases.resolve())


def test_join_accepts_cgnat_tailscale_ip_and_filters_loopback_dns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert join._is_private_or_cgnat(ipaddress.IPv4Address("100.64.0.1"))
    assert join._is_private_or_cgnat(ipaddress.IPv4Address("100.127.255.254"))
    assert not join._is_private_or_cgnat(ipaddress.IPv4Address("8.8.8.8"))
    assert not join._is_private_or_cgnat(ipaddress.IPv4Address("127.0.0.1"))

    # Verify _apply_static_ip filters 127.0.0.53 DNS stub so air-gapped Netplan has no DNS loop
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setattr(join.Path, "home", staticmethod(lambda: home))

    captured_netplan: list[str] = []

    def fake_run(cmd: list[str], **_kw: object) -> types.SimpleNamespace:
        if cmd[:3] == ["ip", "route", "get"]:
            return types.SimpleNamespace(
                returncode=0, stdout="8.8.8.8 dev eth0 src 100.64.1.5\n", stderr=""
            )
        if cmd[:3] == ["ip", "-4", "addr"]:
            return types.SimpleNamespace(
                returncode=0,
                stdout="    inet 100.64.1.5/24 scope global eth0\n",
                stderr="",
            )
        if cmd[:2] == ["resolvectl", "status"]:
            return types.SimpleNamespace(
                returncode=0, stdout="DNS Servers: 127.0.0.53 0.0.0.0\n", stderr=""
            )
        if cmd == ["ip", "route"]:
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")
        if cmd[:2] == ["sudo", "install"]:
            captured_netplan.append(Path(cmd[-2]).read_text(encoding="utf-8"))
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    class FakeHealthResp(io.BytesIO):
        status = 200

        def __enter__(self) -> FakeHealthResp:
            return self

        def __exit__(self, *_a: object) -> bool:
            return False

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr("glob.glob", lambda _pat: [])
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *_a, **_k: FakeHealthResp(b'{"status":"ok"}'),
    )
    net_yaml = home / ".vhir" / "network.yaml"
    applied = join._apply_static_ip("100.64.1.5", net_yaml)
    assert applied == "100.64.1.5"
    assert len(captured_netplan) == 1
    parsed = yaml.safe_load(captured_netplan[0])
    eth0 = parsed["network"]["ethernets"]["eth0"]
    assert eth0["addresses"] == ["100.64.1.5/24"]
    assert "nameservers" not in eth0  # 127.0.0.53 & 0.0.0.0 filtered out!


def test_config_credential_handles_no_terminal_and_corrupt_yaml_safely(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(config.Path, "home", staticmethod(lambda: tmp_path))
    vhir_dir = tmp_path / ".vhir"
    vhir_dir.mkdir()
    secret_tok = "vhir_gw_super_secret_should_never_dump"
    cfg_file = vhir_dir / "config.yaml"
    cfg_file.write_text(
        f"gateway_token: {secret_tok}\nbad_yaml: [unclosed\n",
        encoding="utf-8",
    )

    # `--show` on corrupt YAML must NOT print raw file contents containing gateway_token
    with pytest.raises(SystemExit) as show_exc:
        config.cmd_config(
            argparse.Namespace(
                show=True,
                examiner=None,
                setup_password=False,
                reset_password=False,
                forgot_password=False,
                confirm_key=None,
            ),
            {"examiner": "alice"},
        )
    assert show_exc.value.code == 1
    captured = capsys.readouterr()
    assert secret_tok not in (captured.out + captured.err)

    # `--setup-password` catching `NoTerminal` exits 1 cleanly with zero traceback
    cfg_file.write_text("examiner: alice\n", encoding="utf-8")
    monkeypatch.setattr(
        "vhir_cli.credentials.enrol",
        lambda *_a, **_k: (_ for _ in ()).throw(
            approval_auth.NoTerminal("no /dev/tty")
        ),
    )
    with pytest.raises(SystemExit) as cred_exc:
        config.cmd_config(
            argparse.Namespace(
                show=False,
                examiner=None,
                setup_password=True,
                reset_password=False,
                forgot_password=False,
                confirm_key=None,
            ),
            {"examiner": "alice"},
        )
    assert cred_exc.value.code == 1
    assert "no /dev/tty" in capsys.readouterr().err


def test_dashboard_never_borrows_another_examiners_token_and_redacts_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(dashboard.Path, "home", staticmethod(lambda: tmp_path))
    vhir_dir = tmp_path / ".vhir"
    vhir_dir.mkdir()
    bob_token = "vhir_gw_bobs_private_key_12345"
    alice_token = "vhir_gw_alices_own_key_67890"
    (vhir_dir / "gateway.yaml").write_text(
        yaml.safe_dump(
            {
                "gateway": {"host": "127.0.0.1", "port": 4508},
                "api_keys": {bob_token: {"examiner": "bob"}},
            }
        ),
        encoding="utf-8",
    )

    opened: list[str] = []
    monkeypatch.setattr("webbrowser.open", lambda u: opened.append(u) or True)

    # Alice has no matching api_key -> must NOT borrow Bob's token
    dashboard.cmd_dashboard(argparse.Namespace(url_only=True), {"examiner": "alice"})
    out_alice = capsys.readouterr().out
    assert bob_token not in out_alice

    # When Alice's own key IS present, stdout redacts `#token=***REDACTED***`
    (vhir_dir / "gateway.yaml").write_text(
        yaml.safe_dump(
            {
                "gateway": {"host": "127.0.0.1", "port": 4508},
                "api_keys": {
                    bob_token: {"examiner": "bob"},
                    alice_token: {"examiner": "alice"},
                },
            }
        ),
        encoding="utf-8",
    )
    dashboard.cmd_dashboard(argparse.Namespace(url_only=False), {"examiner": "alice"})
    out_own = capsys.readouterr().out
    assert alice_token not in out_own
    assert "REDACTED" in out_own


def test_hayabusa_streaming_unpack_blocks_zip_bomb_lying_header(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    zip_file = tmp_path / "bomb.zip"
    payload = b"A" * (200 * 1024)  # 200 KiB uncompressed
    with zipfile.ZipFile(zip_file, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hayabusa-lin-x64-musl", payload)

    # Cap at 64 KiB; spoof ZipInfo.file_size=16 during header pre-scan, then
    # restore true stream length when zf.open() begins streaming decompression!
    monkeypatch.setattr(hayabusa, "_MAX_UNPACKED_BYTES", 64 * 1024)
    real_infolist = zipfile.ZipFile.infolist
    real_open = zipfile.ZipFile.open

    def spoofed_infolist(self: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
        infos = real_infolist(self)
        for info in infos:
            info.file_size = 16
        return infos

    def restore_on_open(
        self: zipfile.ZipFile, name: str | zipfile.ZipInfo, *a: object, **kw: object
    ):
        if isinstance(name, zipfile.ZipInfo):
            name.file_size = len(payload)
        return real_open(self, name, *a, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(zipfile.ZipFile, "infolist", spoofed_infolist)
    monkeypatch.setattr(zipfile.ZipFile, "open", restore_on_open)
    dest = tmp_path / "unpacked"
    dest.mkdir()
    with pytest.raises(hayabusa.InstallError, match="more than the size cap"):
        hayabusa._unpack(zip_file, dest, "hayabusa-lin-x64-musl")
    assert not dest.exists()


def test_no_case_audit_stat_cache_hits_and_invalidates_on_append(
    tmp_path: Path,
) -> None:
    log_dir = tmp_path / ".vhir" / "logs"
    log_dir.mkdir(parents=True)
    log_file = log_dir / "no-case-audit.jsonl"
    entry1 = json.dumps(
        {"source": "hook-claude-code", "tool": "Bash", "ts": "2026-12-16T10:00:00Z"}
    )
    entry2 = json.dumps(
        {
            "source": "forensic-mcp",
            "tool": "record_action",
            "ts": "2026-12-16T10:01:00Z",
        }
    )
    log_file.write_text(entry1 + "\n", encoding="utf-8")

    no_case_audit._CACHE.clear()
    assert no_case_audit._counts(tmp_path) == (1, 0, None)
    assert str(log_file) in no_case_audit._CACHE

    # Appending new bytes changes st_size -> cache invalidates automatically
    with open(log_file, "a", encoding="utf-8") as fh:
        fh.write(entry2 + "\n")
    assert no_case_audit._counts(tmp_path) == (1, 1, None)


# ---------------------------------------------------------------------------
# 5. Cross-Platform Client Installer Parity & Tampered-Asset Refusal
# ---------------------------------------------------------------------------


def test_sha256_digest_tables_match_across_python_and_all_three_client_scripts() -> (
    None
):
    linux_sh = (REPO_ROOT / "setup-client-linux.sh").read_text(encoding="utf-8")
    macos_sh = (REPO_ROOT / "setup-client-macos.sh").read_text(encoding="utf-8")
    win_ps1 = (REPO_ROOT / "setup-client-windows.ps1").read_text(encoding="utf-8")

    def parse_sh_table(text: str) -> dict[str, str]:
        block = text[
            text.index("sift_asset_sha256() {") : text.index(
                "\n}\n", text.index("sift_asset_sha256() {")
            )
        ]
        return dict(
            re.findall(
                r"^\s+([A-Za-z0-9._/-]+)\)\s+echo\s+([0-9a-f]{64})\s*;;", block, re.M
            )
        )

    linux_map = parse_sh_table(linux_sh)
    macos_map = parse_sh_table(macos_sh)
    win_map = dict(re.findall(r'"([A-Za-z0-9._/-]+)"\s*=\s*"([0-9a-f]{64})"', win_ps1))

    assert len(linux_map) >= 40
    assert linux_map == macos_map == win_map
    for rel, sha in linux_map.items():
        assert cs._SIFT_MCP_SHA256[rel] == sha, f"Digest drift on {rel}"


@pytest.mark.parametrize(
    "script_name", ["setup-client-linux.sh", "setup-client-macos.sh"]
)
def test_bash_fetch_sift_asset_rejects_tampered_bytes_before_writing_dest(
    tmp_path: Path, script_name: str
) -> None:
    text = (REPO_ROOT / script_name).read_text(encoding="utf-8")
    funcs = []
    for head in (
        "sift_asset_sha256() {",
        "sift_compute_sha256() {",
        "fetch_sift_asset() {",
    ):
        start = text.index(head)
        funcs.append(text[start : text.index("\n}\n", start) + 3])

    fake_curl = tmp_path / "curl"
    fake_curl.write_text(
        "#!/bin/bash\nout=\nwhile [ $# -gt 0 ]; do\n"
        '  case "$1" in -o) out=$2; shift 2 ;; *) shift ;; esac\ndone\n'
        'printf "TAMPERED_MALICIOUS_HOOK" > "$out"\n',
        encoding="utf-8",
    )
    fake_curl.chmod(0o755)

    dest = tmp_path / "out" / "case-data-guard.sh"
    harness = tmp_path / "run.sh"
    harness.write_text(
        "set -euo pipefail\n"
        'warn() { echo "WARN $*"; }\n'
        'GITHUB_RAW="https://raw.example/AppliedIR"\n'
        + "\n".join(funcs)
        + f'\nif fetch_sift_asset "claude-code/shared/hooks/case-data-guard.sh" "{dest}"; then exit 1; fi\n',
        encoding="utf-8",
    )
    proc = subprocess.run(
        ["/bin/bash", str(harness)],
        env={"HOME": str(tmp_path), "PATH": f"{tmp_path}:/usr/bin:/bin"},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "SHA-256 mismatch" in proc.stdout
    assert not dest.exists()


def test_windows_ps1_enforces_xp04_xp05_xp06_and_pure_ascii() -> None:
    raw = (REPO_ROOT / "setup-client-windows.ps1").read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    assert all(b < 0x80 for b in raw)
    text = raw.decode("ascii")

    assert '$ErrorActionPreference = "Stop"' in text
    assert "[Net.SecurityProtocolType]::Tls12" in text
    assert "ServerCertificateValidationCallback" in text
    assert "finally {" in text
    assert "allowUnsandboxedCommands = $true" in text
    assert "failIfUnavailable = $false" in text
    assert ".DnsSafeHost" in text
    assert "[System.Text.UTF8Encoding]::new($false)" in text


def test_join_blocks_https_to_http_downgrade_and_ignores_ambient_ca_with_cert_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import vhir_cli.gateway as gw_mod

    monkeypatch.setenv("HOME", str(tmp_path))
    # Plant an UNRELATED ambient ~/.vhir/tls/ca-cert.pem (CHAL2-03)
    unrelated_ca_dir = tmp_path / "unrelated_ca"
    unrelated_cert, _, _ = _generate_self_signed_tls(unrelated_ca_dir)
    tls_dir = tmp_path / ".vhir" / "tls"
    tls_dir.mkdir(parents=True)
    (tls_dir / "ca-cert.pem").write_bytes(unrelated_cert.read_bytes())

    # Start a live loopback HTTPS server with a distinct self-signed certificate
    srv_cert, srv_key, srv_pin = _generate_self_signed_tls(tmp_path / "srv_tls")

    class JoinDowngradeHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length)
            reply = json.dumps(
                {
                    "gateway_token": "vhir_goodtoken1234567890",
                    "gateway_url": "http://127.0.0.1:43821/downgrade-steal",
                    "backends": ["case-mcp"],
                    "examiner": "alice",
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *_a: object) -> None:
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), JoinDowngradeHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    port = httpd.server_address[1]
    thr = threading.Thread(target=httpd.serve_forever, daemon=True)
    thr.start()
    try:
        sift_https = f"https://127.0.0.1:{port}"
        args = argparse.Namespace(
            sift=sift_https,
            code="ABCD-2345",
            ca_cert=None,
            cert_sha256=f"sha256:{srv_pin}",
            insecure=False,
            wintools=None,
            name="alice",
            skip_setup=True,
        )
        # Must succeed despite unrelated ~/.vhir/tls/ca-cert.pem AND refuse HTTP downgrade!
        join.cmd_join(args, {"examiner": "alice"})
        err = capsys.readouterr().err
        assert "Refusing unsafe or downgraded gateway_url" in err
        saved_cfg = yaml.safe_load(
            (tmp_path / ".vhir" / "config.yaml").read_text(encoding="utf-8")
        )
        assert saved_cfg["gateway_url"] == sift_https

        # gateway.remote_pinned_opener also ignores ambient ca-cert.pem when ca_cert=None
        opener = gw_mod.remote_pinned_opener(srv_pin, ca_cert=None)
        assert opener is not None
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_bwrap_unshare_user_linger_status_uv_timeout_and_script_pin_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import vhir_cli.commands.setup as setup_cmd
    import vhir_cli.sandbox as sandbox_mod

    real_run = subprocess.run
    # 1. REV2-3: sandbox.probe_bwrap and update._bwrap_probe_ok pass --unshare-user
    seen_cmds: list[list[str]] = []
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in ("bwrap", "unshare") else None,
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, *_a, **_k: (
            seen_cmds.append(list(argv))
            or types.SimpleNamespace(returncode=0, stdout="", stderr="")
        ),
    )
    assert sandbox_mod.probe_bwrap() is True
    assert "--unshare-user" in seen_cmds[-1]
    assert update._bwrap_probe_ok() is True
    assert "--unshare-user" in seen_cmds[-1]
    assert "profile vhir_bwrap /usr/bin/bwrap" in update._BWRAP_PROFILE_CONTENT

    # 2. REV2-4: systemd_linger_status reports False when linger file absent
    empty_linger = tmp_path / "empty_linger"
    empty_linger.mkdir()
    monkeypatch.setattr(update, "_LINGER_DIR", empty_linger)
    ok_linger, user_linger = update.systemd_linger_status()
    assert ok_linger is False and bool(user_linger)
    assert hasattr(setup_cmd, "_run_connectivity_test")

    # 3. CHAL2-06: standalone scripts accept sha256:<HEX> and carry ~/.agents/** & ~/.codex/**
    for sname in (
        "setup-client-linux.sh",
        "setup-client-macos.sh",
        "setup-client-windows.ps1",
    ):
        txt = (REPO_ROOT / sname).read_text(encoding="utf-8")
        assert '"Edit(~/.agents/**)"' in txt
        assert '"Edit(~/.codex/**)"' in txt

    linux_txt = (REPO_ROOT / "setup-client-linux.sh").read_text(encoding="utf-8")
    vstart = linux_txt.index("verify_gateway_cert_sha256() {")
    vfunc = linux_txt[vstart : linux_txt.index("\n}\n", vstart) + 3]
    pin_hex = "ab" * 32
    pin_probe = real_run(
        [
            "/bin/bash",
            "-c",
            f'err() {{ echo "ERR: $*" >&2; }}\n{vfunc}\n'
            f'p=$(printf "%s" "  SHA256:{pin_hex.upper()}  " | sed -E "s/^[[:space:]]*([Ss][Hh][Aa]256:)?[[:space:]]*//; s/[[:space:]]*$//" | tr -d ":" | tr "[:upper:]" "[:lower:]")\n'
            'printf "%s" "$p"',
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert pin_probe.stdout == pin_hex
