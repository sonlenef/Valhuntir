"""Tier 2 (F13): Standalone Client Scripts Negative Options, TLS Defaults, macOS Flags & `LC_ALL=C` `sed` Safety."""

from __future__ import annotations

import subprocess

from tests_e2e.helpers import REPO_ROOT, MockGatewayServer, TlsBundle, VhirEnv

LINUX_SCRIPT = REPO_ROOT / "setup-client-linux.sh"
MACOS_SCRIPT = REPO_ROOT / "setup-client-macos.sh"
WINDOWS_SCRIPT = REPO_ROOT / "setup-client-windows.ps1"


def test_linux_and_macos_scripts_reject_unknown_cli_options(
    vhir_env: VhirEnv,
) -> None:
    """`setup-client-{linux,macos}.sh` exit `1` cleanly on unknown CLI flags."""
    for script in (LINUX_SCRIPT, MACOS_SCRIPT):
        proc = subprocess.run(
            ["bash", str(script), "--definitely-unknown-flag"],
            env=vhir_env.make_env(),
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 1
        assert "Unknown option" in proc.stdout or "Unknown option" in proc.stderr


def test_macos_script_accepts_ca_cert_and_cert_sha256_flags(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-05` (`XP-11`): `setup-client-macos.sh` accepts `--ca-cert=...` & `--cert-sha256=...` before `--help`."""
    proc = subprocess.run(
        [
            "bash",
            str(MACOS_SCRIPT),
            "--ca-cert=/nonexistent/ca.pem",
            "--cert-sha256=" + ("a" * 64),
            "--help",
        ],
        env=vhir_env.make_env(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, (
        f"macOS script rejected --ca-cert/--cert-sha256 flags:\n{proc.stdout}\n{proc.stderr}"
    )


def test_linux_script_remote_join_refuses_self_signed_tls_without_ca_or_pin(
    vhir_env: VhirEnv,
    tls_bundle: TlsBundle,
) -> None:
    """`M-HIGH-05` (`SEC-06`): `setup-client-linux.sh` refuses untrusted self-signed TLS when no CA/pin/insecure is given."""
    with MockGatewayServer(
        certfile=tls_bundle.self_signed_cert_path,
        keyfile=tls_bundle.self_signed_key_path,
        expected_join_code="K7QM-4XRT",
    ) as gw:
        proc = subprocess.run(
            [
                "bash",
                str(LINUX_SCRIPT),
                f"--sift={gw.url}",
                "--code=K7QM-4XRT",
                "--client=claude-code",
                "-y",
            ],
            env=vhir_env.make_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
        )
    assert proc.returncode != 0, (
        f"`setup-client-linux.sh` silently disabled TLS verification on untrusted cert!\n"
        f"{proc.stdout}\n{proc.stderr}"
    )
    assert not (vhir_env.home_dir / ".vhir" / "config.yaml").exists()


def test_linux_and_macos_sed_expressions_contain_no_multibyte_ellipsis() -> None:
    """`M-HIGH-24` (`XP-09`): Zero 3-byte UTF-8 `…` (`U+2026`) inside `sed` lines across Bash installers."""
    for script in (LINUX_SCRIPT, MACOS_SCRIPT):
        for lineno, line in enumerate(
            script.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if "sed " in line:
                assert "\u2026" not in line, (
                    f"{script.name}:{lineno} uses multi-byte U+2026 inside `sed` (crashes BSD sed under LC_ALL=C)"
                )


def test_linux_script_uninstall_declined_preserves_existing_config_yaml(
    vhir_env: VhirEnv,
) -> None:
    """Declining `setup-client-linux.sh --uninstall` preserves `~/.vhir/config.yaml` intact."""
    deploy_dir = vhir_env.home_dir / "vhir"
    deploy_dir.mkdir(parents=True)
    cfg_file = vhir_env.home_dir / ".vhir" / "config.yaml"
    cfg_file.write_text("gateway_token: vhir_gw_keep_on_decline\n", encoding="utf-8")

    proc = subprocess.run(
        ["bash", str(LINUX_SCRIPT), "--uninstall"],
        env=vhir_env.make_env(),
        input="n\n",
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0 or cfg_file.is_file()
    assert cfg_file.is_file()
    assert "vhir_gw_keep_on_decline" in cfg_file.read_text(encoding="utf-8")
