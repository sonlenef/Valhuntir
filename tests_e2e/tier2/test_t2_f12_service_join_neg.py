"""Tier 2 (F12): Strict TLS Default (`SEC-06`), Pin Mismatch, Token Injection (`SEC-07`), Service Traversal/Redirect (`SEC-10`) & Zero `requests` (`ADV-08`)."""

from __future__ import annotations

import json

from tests_e2e.helpers import MockGatewayServer, TlsBundle, VhirEnv


def test_join_refuses_self_signed_tls_by_default_without_ca_pin_or_insecure(
    vhir_env: VhirEnv,
    tls_bundle: TlsBundle,
) -> None:
    """`M-HIGH-05` (`SEC-06`): `vhir join` refuses self-signed HTTPS gateway when no `--ca-cert`, `--cert-sha256`, or `--insecure` is given."""
    with MockGatewayServer(
        certfile=tls_bundle.self_signed_cert_path,
        keyfile=tls_bundle.self_signed_key_path,
        expected_join_code="K7QM-4XRT",
    ) as gw:
        res = vhir_env.run_cli(
            "join",
            "--sift",
            gw.host_port,
            "--code",
            "K7QM-4XRT",
            "--skip-setup",
        )
    assert res.returncode != 0, (
        f"Expected `vhir join` to refuse unverified self-signed TLS by default:\n{res.combined}"
    )
    assert not (vhir_env.home_dir / ".vhir" / "config.yaml").exists()


def test_join_refuses_mismatched_cert_sha256_pin(
    vhir_env: VhirEnv,
    tls_bundle: TlsBundle,
) -> None:
    """`vhir join --cert-sha256` aborts connection when server leaf certificate digest mismatches."""
    wrong_pin = "0" * 64
    with MockGatewayServer(
        certfile=tls_bundle.self_signed_cert_path,
        keyfile=tls_bundle.self_signed_key_path,
        expected_join_code="K7QM-4XRT",
    ) as gw:
        res = vhir_env.run_cli(
            "join",
            "--sift",
            gw.host_port,
            "--code",
            "K7QM-4XRT",
            "--cert-sha256",
            wrong_pin,
            "--skip-setup",
        )
    assert res.returncode != 0, res.combined
    assert not (vhir_env.home_dir / ".vhir" / "config.yaml").exists()


def test_join_rejects_malicious_token_character_injection_from_gateway(
    vhir_env: VhirEnv,
    tls_bundle: TlsBundle,
) -> None:
    """`M-HIGH-12` (`SEC-07`): `vhir join` rejects gateway tokens containing YAML/quote/newline injection characters."""
    injected_token = 'vhir_gw_bad"\ninjected_key: "pwned'

    def _malicious_join(
        method: str, path: str, _hdrs: dict[str, str], _body: bytes
    ) -> tuple[int, dict[str, str], bytes] | None:
        if method == "POST" and path == "/api/v1/setup/join":
            payload = json.dumps(
                {
                    "gateway_url": "https://127.0.0.1:4508",
                    "gateway_token": injected_token,
                    "examiner": "lab2",
                    "backends": ["forensic-mcp"],
                }
            ).encode("utf-8")
            return 200, {"Content-Type": "application/json"}, payload
        return None

    with MockGatewayServer(
        certfile=tls_bundle.server_cert_path,
        keyfile=tls_bundle.server_key_path,
        custom_responder=_malicious_join,
    ) as gw:
        res = vhir_env.run_cli(
            "join",
            "--sift",
            gw.host_port,
            "--code",
            "K7QM-4XRT",
            "--ca-cert",
            str(tls_bundle.ca_cert_path),
            "--skip-setup",
        )

    cfg_path = vhir_env.home_dir / ".vhir" / "config.yaml"
    if cfg_path.exists():
        content = cfg_path.read_text(encoding="utf-8")
        assert "injected_key" not in content
        assert injected_token not in content
    else:
        assert res.returncode != 0


def test_service_blocks_backend_name_path_traversal_and_http_redirect_token_leak(
    vhir_env: VhirEnv,
) -> None:
    """`M-MED-01` (`SEC-10`): `vhir service` blocks `../` in `backend_name` and never forwards Bearer token across 302 redirects."""
    secret_tok = "vhir_gw_topsecret_do_not_redirect"

    with (
        MockGatewayServer(expected_bearer=None) as attacker_sink,
        MockGatewayServer(
            expected_bearer=None,
            custom_responder=lambda _m, _p, _h, _b: (
                302,
                {"Location": f"{attacker_sink.url}/exfil"},
                b"",
            ),
        ) as redirecting_gw,
    ):
        # 1. Path traversal in backend_name must be rejected locally before hitting server
        trav = vhir_env.run_cli(
            "service",
            "--gateway",
            redirecting_gw.url,
            "--token",
            secret_tok,
            "start",
            "../../setup/join-code",
        )
        assert trav.returncode != 0
        assert not any("setup/join-code" in r["path"] for r in redirecting_gw.requests)

        # 2. HTTP 302 redirect must NOT leak Authorization header to `attacker_sink`
        redir = vhir_env.run_cli(
            "service",
            "--gateway",
            redirecting_gw.url,
            "--token",
            secret_tok,
            "status",
        )
        assert redir.returncode != 0
        assert attacker_sink.requests == [], (
            f"Bearer token request followed 302 redirect to sink: {attacker_sink.requests}"
        )


def test_service_unreachable_gateway_or_error_payload_exits_nonzero_escaped(
    vhir_env: VhirEnv,
) -> None:
    """Unreachable gateway or gateway error JSON with ANSI escape sequences exits `1` safely."""
    unreach = vhir_env.run_cli(
        "service", "--gateway", "http://127.0.0.1:9", "--token", "vhir_gw_x", "status"
    )
    assert unreach.returncode == 1
    assert "Traceback" not in unreach.combined

    with MockGatewayServer(
        expected_bearer=None,
        custom_responder=lambda _m, _p, _h, _b: (
            500,
            {"Content-Type": "application/json"},
            json.dumps({"error": "bad\x1b[31mANSI"}).encode("utf-8"),
        ),
    ) as gw:
        err_res = vhir_env.run_cli(
            "service", "--gateway", gw.url, "--token", "vhir_gw_x", "status"
        )
    assert err_res.returncode == 1
    assert "\x1b[31m" not in err_res.stderr


def test_join_succeeds_when_requests_library_is_blocked(
    vhir_env: VhirEnv,
    tls_bundle: TlsBundle,
) -> None:
    """`M-MED-45` (`ADV-08`): `vhir join` operates 100% via stdlib `urllib` without hidden `requests` import."""
    with MockGatewayServer(
        certfile=tls_bundle.server_cert_path,
        keyfile=tls_bundle.server_key_path,
        expected_join_code="K7QM-4XRT",
    ) as gw:
        res = vhir_env.run_cli(
            "join",
            "--sift",
            gw.host_port,
            "--code",
            "K7QM-4XRT",
            "--ca-cert",
            str(tls_bundle.ca_cert_path),
            "--skip-setup",
            extra_env={"VHIR_E2E_BLOCK_IMPORTS": "requests"},
        )
    assert res.returncode == 0, res.combined
