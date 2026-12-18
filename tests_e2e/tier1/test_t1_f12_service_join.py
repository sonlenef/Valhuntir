"""Tier 1 (F12): Gateway Service Management & TLS-Pinned Remote Join (`vhir service` & `vhir join`)."""

from __future__ import annotations

import stat

import yaml

from tests_e2e.helpers import MockGatewayServer, TlsBundle, VhirEnv


def test_service_status_against_local_mock_gateway_with_bearer_token(
    vhir_env: VhirEnv,
) -> None:
    """`vhir service --gateway --token status` authenticates and renders service table."""
    tok = "vhir_gw_servicetok112233"
    with MockGatewayServer(expected_bearer=tok) as gw:
        res = vhir_env.run_cli(
            "service",
            "--gateway",
            gw.url,
            "--token",
            tok,
            "status",
        )
    assert res.returncode == 0, res.combined
    assert "forensic-mcp" in res.stdout
    assert "running" in res.stdout
    assert "case-mcp" in res.stdout
    assert "stopped" in res.stdout


def test_service_start_stop_restart_single_and_all_backends(
    vhir_env: VhirEnv,
) -> None:
    """`vhir service start/stop/restart` issues POST calls for single or all services."""
    tok = "vhir_gw_servicetok445566"
    with MockGatewayServer(expected_bearer=tok) as gw:
        single = vhir_env.run_cli(
            "service",
            "--gateway",
            gw.url,
            "--token",
            tok,
            "start",
            "case-mcp",
        )
        assert single.returncode == 0, single.combined
        assert "case-mcp: started" in single.stdout

        restart_all = vhir_env.run_cli(
            "service",
            "--gateway",
            gw.url,
            "--token",
            tok,
            "restart",
        )
        assert restart_all.returncode == 0, restart_all.combined
        assert "forensic-mcp: restarted" in restart_all.stdout
        assert "case-mcp: restarted" in restart_all.stdout
        assert "systemctl --user restart vhir-gateway" in restart_all.stdout


def test_service_reads_gateway_url_and_token_from_config_yaml(
    vhir_env: VhirEnv,
) -> None:
    """`vhir service status` honors `gateway_url` and `gateway_token` in `~/.vhir/config.yaml`."""
    tok = "vhir_gw_cfgurltoken778899"
    with MockGatewayServer(expected_bearer=tok) as gw:
        cfg_path = vhir_env.home_dir / ".vhir" / "config.yaml"
        cfg_path.write_text(
            yaml.safe_dump(
                {
                    "examiner": "alice",
                    "gateway_url": gw.url,
                    "gateway_token": tok,
                }
            ),
            encoding="utf-8",
        )
        res = vhir_env.run_cli("service", "status")
    assert res.returncode == 0, res.combined
    assert "forensic-mcp" in res.stdout


def test_join_with_ca_cert_verifies_tls_and_writes_0600_config_yaml(
    vhir_env: VhirEnv,
    tls_bundle: TlsBundle,
) -> None:
    """`vhir join --ca-cert` validates HTTPS gateway certificate and saves `0o600` config."""
    issued = "vhir_gw_joinedcatoken123456"
    with MockGatewayServer(
        certfile=tls_bundle.server_cert_path,
        keyfile=tls_bundle.server_key_path,
        expected_join_code="K7QM-4XRT",
        issued_token=issued,
    ) as gw:
        res = vhir_env.run_cli(
            "join",
            "--sift",
            gw.host_port,
            "--code",
            "K7QM-4XRT",
            "--ca-cert",
            str(tls_bundle.ca_cert_path),
            "--name",
            "lab2",
            "--skip-setup",
        )
    assert res.returncode == 0, res.combined
    assert "Joined gateway at" in res.stdout

    cfg_path = vhir_env.home_dir / ".vhir" / "config.yaml"
    assert cfg_path.is_file()
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    assert cfg["gateway_token"] == issued
    assert cfg["gateway_url"].startswith("https://127.0.0.1:")


def test_join_with_cert_sha256_pins_self_signed_leaf_certificate(
    vhir_env: VhirEnv,
    tls_bundle: TlsBundle,
) -> None:
    """`vhir join --cert-sha256 <HEX>` pins self-signed gateway leaf SHA-256 without CA file."""
    issued = "vhir_gw_pinnedshatoken654321"
    with MockGatewayServer(
        certfile=tls_bundle.self_signed_cert_path,
        keyfile=tls_bundle.self_signed_key_path,
        expected_join_code="W9NP-3GHJ",
        issued_token=issued,
    ) as gw:
        res = vhir_env.run_cli(
            "join",
            "--sift",
            gw.host_port,
            "--code",
            "W9NP-3GHJ",
            "--cert-sha256",
            tls_bundle.self_signed_leaf_sha256,
            "--name",
            "remote2",
            "--skip-setup",
        )
    assert res.returncode == 0, res.combined
    cfg = yaml.safe_load(
        (vhir_env.home_dir / ".vhir" / "config.yaml").read_text(encoding="utf-8")
    )
    assert cfg["gateway_token"] == issued
