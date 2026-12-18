"""Tier 4 (Scenario 07): Distributed SOC TLS-Pinned Remote Join, Gateway Service Operations & Client Script Parity."""

from __future__ import annotations

import stat
import subprocess

import yaml

from tests_e2e.helpers import (
    REPO_ROOT,
    MockGatewayServer,
    TlsBundle,
    VhirEnv,
)


def test_scenario_07_distributed_soc_tls_pinned_join_and_gateway_ops(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
    tls_bundle: TlsBundle,
) -> None:
    """Distributed SOC onboarding: reject MITM/unpinned TLS -> join via `--cert-sha256` & `--ca-cert` -> redact token -> manage services."""
    soc_token = "vhir_gw_soc_cluster_token_88776655"

    with MockGatewayServer(
        certfile=tls_bundle.server_cert_path,
        keyfile=tls_bundle.server_key_path,
        expected_join_code="K7QM-4XRT",
        issued_token=soc_token,
        expected_bearer=soc_token,
    ) as gw:
        # 1. Analyst 1 (`vhir_env`) attempts `vhir join` without TLS trust material -> MUST fail closed!
        untrusted = vhir_env.run_cli(
            "join",
            "--sift",
            gw.host_port,
            "--code",
            "K7QM-4XRT",
            "--name",
            "soc1",
            "--skip-setup",
        )
        assert untrusted.returncode != 0
        assert not (vhir_env.home_dir / ".vhir" / "config.yaml").exists()

        # 2. Analyst 1 joins securely using `--cert-sha256` leaf pinning (zero `requests` dependency!)
        pinned_join = vhir_env.run_cli(
            "join",
            "--sift",
            gw.host_port,
            "--code",
            "K7QM-4XRT",
            "--cert-sha256",
            tls_bundle.server_leaf_sha256,
            "--name",
            "soc1",
            "--skip-setup",
            extra_env={"VHIR_E2E_BLOCK_IMPORTS": "requests"},
        )
        assert pinned_join.returncode == 0, pinned_join.combined

        cfg_a = vhir_env.home_dir / ".vhir" / "config.yaml"
        assert stat.S_IMODE(cfg_a.stat().st_mode) == 0o600
        assert yaml.safe_load(cfg_a.read_text())["gateway_token"] == soc_token

        # `vhir config --show` never leaks `soc_token` to terminal/screen-share!
        shown = vhir_env.run_cli("config", "--show")
        assert shown.returncode == 0
        assert soc_token not in shown.combined
        assert "REDACTED" in shown.stdout

        # 3. Analyst 2 (`peer_env`) joins securely using `--ca-cert` and operates backend services over HTTPS
        tls_dir = peer_env.home_dir / ".vhir" / "tls"
        tls_dir.mkdir(parents=True, exist_ok=True)
        local_ca = tls_dir / "ca-cert.pem"
        local_ca.write_bytes(tls_bundle.ca_cert_path.read_bytes())

        ca_join = peer_env.run_cli(
            "join",
            "--sift",
            gw.host_port,
            "--code",
            "K7QM-4XRT",
            "--ca-cert",
            str(local_ca),
            "--name",
            "soc2",
            "--skip-setup",
        )
        assert ca_join.returncode == 0, ca_join.combined

        st = peer_env.run_cli("service", "status")
        assert st.returncode == 0, st.combined
        assert "forensic-mcp" in st.stdout
        assert "case-mcp" in st.stdout

        start_case_mcp = peer_env.run_cli("service", "start", "case-mcp")
        assert start_case_mcp.returncode == 0, start_case_mcp.combined
        assert "case-mcp: started" in start_case_mcp.stdout

        # Traversal attempt in `vhir service` is blocked before reaching the gateway
        before_count = len(gw.requests)
        trav = peer_env.run_cli("service", "stop", "../setup/join-code")
        assert trav.returncode != 0
        assert len(gw.requests) == before_count

    # 4. Validate standalone cross-platform bootstrap installers (`setup-client-*`) meet SOC hardening bar
    for sh_name in ("setup-client-linux.sh", "setup-client-macos.sh"):
        sh_path = REPO_ROOT / sh_name
        assert (
            subprocess.run(
                ["bash", "-n", str(sh_path)], capture_output=True, timeout=15
            ).returncode
            == 0
        )
        txt = sh_path.read_text(encoding="utf-8")
        assert "v0.6.6.3" in txt
        assert "case-data-guard.sh" in txt
        assert "vhir execute" not in txt
