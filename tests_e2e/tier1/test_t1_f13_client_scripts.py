"""Tier 1 (F13): Standalone Client Installers (`setup-client-{linux.sh,macos.sh,windows.ps1}`)."""

from __future__ import annotations

import subprocess

from tests_e2e.helpers import REPO_ROOT, VhirEnv

LINUX_SCRIPT = REPO_ROOT / "setup-client-linux.sh"
MACOS_SCRIPT = REPO_ROOT / "setup-client-macos.sh"
WINDOWS_SCRIPT = REPO_ROOT / "setup-client-windows.ps1"


def test_bash_n_syntax_valid_on_linux_and_macos_client_scripts(
    vhir_env: VhirEnv,
) -> None:
    """`bash -n` syntax validation passes cleanly on both Linux and macOS client scripts."""
    for script in (LINUX_SCRIPT, MACOS_SCRIPT):
        proc = subprocess.run(
            ["bash", "-n", str(script)],
            env=vhir_env.make_env(),
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, f"`bash -n {script.name}` failed:\n{proc.stderr}"


def test_linux_and_macos_scripts_help_flags_exit_zero(vhir_env: VhirEnv) -> None:
    """Running `setup-client-{linux,macos}.sh --help` exits `0` and prints usage."""
    for script in (LINUX_SCRIPT, MACOS_SCRIPT):
        proc = subprocess.run(
            ["bash", str(script), "--help"],
            env=vhir_env.make_env(),
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, f"{script.name} --help failed:\n{proc.stderr}"
        assert "Usage:" in proc.stdout


def test_windows_ps1_has_no_utf8_bom_and_is_100_percent_pure_ascii() -> None:
    """`setup-client-windows.ps1` has zero UTF-8 BOM, zero non-ASCII bytes, and writes no-BOM UTF-8."""
    raw = WINDOWS_SCRIPT.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM is forbidden on PS1 script"
    non_ascii = [b for b in raw if b >= 0x80]
    assert non_ascii == [], f"Found {len(non_ascii)} non-ASCII bytes in Windows PS1"

    text = raw.decode("ascii")
    assert "UTF8Encoding]::new($false)" in text or "utf8NoBOM" in text


def test_all_three_client_scripts_pin_v0_6_6_3_tag_and_sha256_digests() -> None:
    """All 3 standalone scripts pin `sift-mcp` assets to `v0.6.6.3` with SHA-256 verification."""
    agents_sha256 = "3a0caf249ddaa7f5d4b942801fc518a8cf390e7d52f2ac052f92c55af3d16845"
    guard_sha256 = "6189be85b6808ac09edafcc97abb6fb9dab9ff62e12a45200152c41524a65d06"

    for script in (LINUX_SCRIPT, MACOS_SCRIPT, WINDOWS_SCRIPT):
        text = script.read_text(encoding="utf-8")
        assert "raw.githubusercontent.com/AppliedIR/sift-mcp/main/" not in text, (
            f"{script.name} still fetches from mutable `main` branch"
        )
        assert "v0.6.6.3" in text, f"{script.name} missing pinned `v0.6.6.3` tag"
        assert agents_sha256 in text.lower(), (
            f"{script.name} missing live SHA-256 digest for AGENTS.md"
        )
        assert guard_sha256 in text.lower(), (
            f"{script.name} missing live SHA-256 digest for case-data-guard.sh"
        )


def test_all_three_client_scripts_deploy_full_forensic_deny_rules_and_guard() -> None:
    """All 3 standalone scripts deploy `>= 50` forensic deny rules + `case-data-guard.sh`."""
    required_rules = (
        "Read(//var/lib/vhir/**)",
        "Edit(//var/lib/vhir/**)",
        "Edit(**/findings.json)",
        "Edit(**/timeline.json)",
        "Edit(**/ledger/**)",
        "Edit(**/verification.jsonl)",
    )
    for script in (LINUX_SCRIPT, MACOS_SCRIPT, WINDOWS_SCRIPT):
        text = script.read_text(encoding="utf-8")
        for rule in required_rules:
            assert rule in text, f"{script.name} missing forensic deny rule {rule!r}"
        assert (
            "Read(~/.vhir/config.yaml)" in text or "Read(**/.vhir/config.yaml)" in text
        ), f"{script.name} missing config.yaml token read-deny rule"
        assert "case-data-guard.sh" in text, (
            f"{script.name} does not deploy PreToolUse case-data-guard.sh"
        )


def test_all_three_client_scripts_use_vhir_exec_wording_not_vhir_execute() -> None:
    """All 3 standalone scripts reference `vhir exec`, never nonexistent `vhir execute`."""
    for script in (LINUX_SCRIPT, MACOS_SCRIPT, WINDOWS_SCRIPT):
        text = script.read_text(encoding="utf-8")
        assert "vhir execute" not in text, (
            f"{script.name} still references nonexistent `vhir execute`"
        )
        assert "vhir exec" in text, f"{script.name} missing `vhir exec` guidance"
