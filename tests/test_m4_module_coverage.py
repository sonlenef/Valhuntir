"""Behavioral and adversarial unit tests for Milestone M4 whole-repo >=90% branch coverage.

Exercises genuine runtime and failure-handling behavior across:
- `vhir_cli.__main__` (`python -m vhir_cli` module entrypoint)
- `vhir_cli.setup.config_gen` (`_write_600` atomic write, symlink refusal, temp cleanup)
- `vhir_cli.commands.sync` (`vhir export` CASE/UCO 1.5.0, STIX 2.1, `--include-verifier`, withheld/error exits, `vhir merge` error paths)
- `vhir_cli.control_state` (fallback Claude/Codex control state readers & `wintools_configured`)
- `vhir_cli.environment_meta` (passive binary hashing, instruction file digests, strict AI client audit extraction)
- `vhir_cli.sandbox` (Landlock ABI v1-v5 bitmasks/syscalls, `bwrap` command builder, `PR_SET_NO_NEW_PRIVS`, `run_sandboxed` fail-closed & fallback modes)
- `vhir_cli.rfc3161` (RFC 8785 JCS canonicalizer, ASN.1 DER codec, X.509/CMS RFC 3161 `TimeStampReq`/`TimeStampResp` roundtrip over local HTTP TSA, detached head-anchor receipts, and `anchors.jsonl` verification)
- `vhir_cli.exporters` (CASE/UCO 1.5.0 observable facets & STIX 2.1 pattern mapping across full IOC taxonomy)
- `vhir_cli.cases` (interactive & CLI lifecycle edges for `init`, `status`, `list`, `activate`, `new-identity`, `close`, `reopen`)
- `vhir_cli.commands.execute`, `vhir_cli.commands.setup`, and `vhir_cli.approval_auth`
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import errno
import hashlib
import http.server
import json
import os
import runpy
import subprocess
import sys
import threading
import types
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from tests.signing import sign_approved
from vhir_cli import (
    approval_auth,
    case_copies,
    case_io,
    cases,
    control_state,
    environment_meta,
    rfc3161,
    sandbox,
)
from vhir_cli.commands import execute as exec_cmd
from vhir_cli.commands import setup as setup_cmd
from vhir_cli.commands import sync as sync_cmd
from vhir_cli.setup import config_gen

# ---------------------------------------------------------------------------
# 1. `__main__.py` & `setup/config_gen.py`
# ---------------------------------------------------------------------------


def test_python_m_vhir_cli_entrypoint_prints_version(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["vhir", "--version"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("vhir_cli", run_name="__main__")
    assert exc.value.code == 0
    assert "0.6.6.3" in capsys.readouterr().out


def test_config_gen_write_600_cleans_temp_on_oserror_and_base_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "cfg.yaml"
    link = tmp_path / "cfg_link.yaml"
    link.symlink_to(target)
    with pytest.raises(OSError, match="symbolic link"):
        config_gen._write_600(link, "a: 1\n")

    def bad_replace_oserror(src: str, dst: str) -> None:
        raise OSError(errno.EIO, "simulated replace failure")

    monkeypatch.setattr(os, "replace", bad_replace_oserror)
    with pytest.raises(OSError, match="Failed to write config file"):
        config_gen._write_600(target, "a: 1\n")
    assert list(tmp_path.glob("*.tmp")) == []

    def bad_replace_cancel(src: str, dst: str) -> None:
        raise KeyboardInterrupt("simulated interrupt")

    monkeypatch.setattr(os, "replace", bad_replace_cancel)
    with pytest.raises(KeyboardInterrupt):
        config_gen._write_600(target, "a: 1\n")
    assert list(tmp_path.glob("*.tmp")) == []


# ---------------------------------------------------------------------------
# 2. `commands/sync.py` & `exporters.py` (Full IOC Taxonomy + Verifier + Withheld)
# ---------------------------------------------------------------------------


def _build_signed_case_with_diverse_iocs(tmp_path: Path) -> Path:
    case_dir = tmp_path / "INC-EXP-01"
    (case_dir / "audit").mkdir(parents=True)
    (case_dir / "evidence").mkdir()
    ev_file = case_dir / "evidence" / "disk.raw"
    ev_file.write_bytes(b"forensic-artifact-bytes")
    ev_sha = hashlib.sha256(b"forensic-artifact-bytes").hexdigest()
    (case_dir / "CASE.yaml").write_text(
        yaml.safe_dump(
            {
                "case_id": "INC-EXP-01",
                "case_uuid": "11111111-2222-4333-8444-555555555555",
                "name": "Exporter Coverage Case",
                "status": "open",
                "examiner": "alice",
            }
        ),
        encoding="utf-8",
    )
    (case_dir / "evidence.json").write_text(
        json.dumps(
            {
                "files": [
                    {
                        "path": str(ev_file),
                        "sha256": ev_sha,
                        "description": "Primary evidence",
                        "registered_by": "alice",
                        "registered_at": "2026-10-10T10:00:00+00:00",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (case_dir / "audit" / "sift-mcp.jsonl").write_text(
        json.dumps(
            {
                "audit_id": "sift-alice-20261010-001",
                "ts": "2026-10-10T10:01:00+00:00",
                "mcp": "sift-mcp",
                "tool": "run_command",
                "client": "codex",
                "model": "gpt-5",
                "params": {"command": "sha256sum disk.raw"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    diverse_iocs = [
        {"id": "IOC-alice-001", "type": "ipv4-addr", "value": "198.51.100.42"},
        {"id": "IOC-alice-002", "type": "ipv6-addr", "value": "2001:db8::dead:beef"},
        {"id": "IOC-alice-003", "type": "domain-name", "value": "c2.bad-actor.example"},
        {
            "id": "IOC-alice-004",
            "type": "url",
            "value": "https://c2.bad-actor.example/stage2",
        },
        {
            "id": "IOC-alice-005",
            "type": "email-addr",
            "value": "phish@bad-actor.example",
        },
        {"id": "IOC-alice-006", "type": "mac-addr", "value": "AA:BB:CC:DD:EE:FF"},
        {"id": "IOC-alice-007", "type": "file:hash:sha256", "value": ev_sha},
        {
            "id": "IOC-alice-008",
            "type": "file:path",
            "value": "C:\\Windows\\Temp\\drop.dll",
        },
        {
            "id": "IOC-alice-009",
            "type": "registry-key",
            "value": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
        },
        {
            "id": "IOC-alice-010",
            "type": "process:command-line",
            "value": "powershell.exe -enc ZQBjAGgAbwA=",
        },
        {"id": "IOC-alice-011", "type": "service-name", "value": "WinDefendUpdaterSvc"},
        {"id": "IOC-alice-012", "type": "mutex", "value": "Global\\EvilMutex99"},
        {"id": "IOC-alice-013", "type": "user-account", "value": "CORP\\svc_backup"},
        {
            "id": "IOC-alice-014",
            "type": "ja3-fingerprint",
            "value": "e7d705a3286e19ea42f587b344ee6865",
        },
    ]
    for item in diverse_iocs:
        item.update(
            {
                "status": "APPROVED",
                "category": "network",
                "description": "Verified indicator",
                "source_findings": ["F-alice-001"],
                "tags": ["apt"],
                "mitre_techniques": ["T1071.001"],
            }
        )
    case_io.save_findings(
        case_dir,
        [
            {
                "id": "F-alice-001",
                "status": "APPROVED",
                "title": "Confirmed C2 & Persistence",
                "confidence": "HIGH",
                "observation": "Outbound beacon and persistence observed",
                "interpretation": "Host compromised",
                "audit_ids": ["sift-alice-20261010-001"],
                "mitre_techniques": ["T1071.001", "T1547.001"],
                "iocs": ["198.51.100.42", "2001:db8::dead:beef"],
            }
        ],
    )
    case_io.save_timeline(
        case_dir,
        [
            {
                "id": "T-alice-001",
                "status": "APPROVED",
                "timestamp": "2026-10-10T10:02:00Z",
                "description": "Stage-2 beacon executed",
                "audit_ids": ["sift-alice-20261010-001"],
            }
        ],
    )
    case_io.save_iocs(case_dir, diverse_iocs)
    (case_dir / "todos.json").write_text("[]", encoding="utf-8")
    sign_approved(case_dir, examiner="alice")
    case_copies.write_case_copies("INC-EXP-01", case_dir)
    return case_dir


def test_sync_cmd_export_case_uco_stix21_verifier_and_withheld_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case_dir = _build_signed_case_with_diverse_iocs(tmp_path)
    monkeypatch.setenv("VHIR_CASE_DIR", str(case_dir))

    # Missing output path -> exit 1
    with pytest.raises(SystemExit) as exc:
        sync_cmd.cmd_export(argparse.Namespace(case=None, file="", output=None), {})
    assert exc.value.code == 1

    # Unsupported format -> exit 2
    with pytest.raises(SystemExit) as exc:
        sync_cmd.cmd_export(
            argparse.Namespace(case=None, file=str(tmp_path / "x.json"), format="xml"),
            {},
        )
    assert exc.value.code == 2

    # CASE/UCO 1.5.0 export + standalone verifier
    uco_out = tmp_path / "out_uco" / "case_uco.jsonld"
    uco_out.parent.mkdir()
    sync_cmd.cmd_export(
        argparse.Namespace(
            case=None,
            file=None,
            output=str(uco_out),
            format="case-uco",
            include_verifier=True,
        ),
        {},
    )
    uco_doc = json.loads(uco_out.read_text(encoding="utf-8"))
    assert uco_doc["@type"] == "uco-core:Bundle"
    facet_types = {
        facet["@type"]
        for obj in uco_doc["uco-core:object"]
        for facet in obj.get("uco-core:hasFacet", [])
        if isinstance(facet, dict) and "@type" in facet
    }
    assert "uco-observable:IPv6AddressFacet" in facet_types
    assert "uco-observable:URLFacet" in facet_types
    assert "uco-observable:EmailAddressFacet" in facet_types
    assert "uco-observable:MACAddressFacet" in facet_types
    assert "uco-observable:ContentDataFacet" in facet_types
    assert "uco-observable:WindowsRegistryKeyFacet" in facet_types
    assert "uco-observable:ProcessFacet" in facet_types
    assert "uco-observable:WindowsServiceFacet" in facet_types
    assert "uco-observable:MutexFacet" in facet_types
    assert "uco-observable:AccountFacet" in facet_types
    assert (uco_out.parent / "vhir-verify.py").is_file()

    # STIX 2.1 export across TLP levels + bundle export with --include-verifier
    stix_out = tmp_path / "out_stix" / "bundle_stix.json"
    stix_out.parent.mkdir()
    sync_cmd.cmd_export(
        argparse.Namespace(
            case=None,
            file=None,
            output=str(stix_out),
            format="stix21",
            tlp="green",
            include_private=True,
            include_verifier=False,
        ),
        {},
    )
    stix_doc = json.loads(stix_out.read_text(encoding="utf-8"))
    assert stix_doc["type"] == "bundle"
    assert any(o.get("type") == "indicator" for o in stix_doc["objects"])

    bundle_out = tmp_path / "out_bundle" / "collab.json"
    bundle_out.parent.mkdir()
    sync_cmd.cmd_export(
        argparse.Namespace(
            case=None,
            file=str(bundle_out),
            format="bundle",
            include_verifier=True,
        ),
        {},
    )
    assert bundle_out.is_file()
    assert (bundle_out.parent / "vhir-verify.py").is_file()

    # Tamper approved finding -> CASE/UCO and STIX exports must withhold with exit 2
    findings = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    findings[0]["title"] = "Tampered after signature!"
    (case_dir / "findings.json").chmod(0o644)
    (case_dir / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        sync_cmd.cmd_export(
            argparse.Namespace(
                case=None,
                file=str(tmp_path / "tampered.jsonld"),
                format="case-uco",
            ),
            {},
        )
    assert exc.value.code == 2
    assert "withheld" in capsys.readouterr().err.lower()

    # cmd_merge validation error paths
    with pytest.raises(SystemExit) as exc:
        sync_cmd.cmd_merge(argparse.Namespace(case=None, file=""), {})
    assert exc.value.code == 1

    with pytest.raises(SystemExit) as exc:
        sync_cmd.cmd_merge(
            argparse.Namespace(case=None, file=str(tmp_path / "missing.json")), {}
        )
    assert exc.value.code == 1

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{corrupt-json", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        sync_cmd.cmd_merge(argparse.Namespace(case=None, file=str(bad_json)), {})
    assert exc.value.code == 1


# ---------------------------------------------------------------------------
# 3. `control_state.py` & `environment_meta.py`
# ---------------------------------------------------------------------------


def test_control_state_fallback_readers_and_wintools_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(control_state, "_claude_checker", None)
    monkeypatch.setattr(control_state, "_codex_checker", None)

    missing = tmp_path / "missing_settings.json"
    assert control_state.claude_settings_applied(missing) == (False, False)

    non_dict = tmp_path / "list_settings.json"
    non_dict.write_text("[1, 2, 3]", encoding="utf-8")
    assert control_state.claude_settings_applied(non_dict) == (False, False)

    incomplete = tmp_path / "incomplete_settings.json"
    incomplete.write_text('{"permissions": {"deny": []}}', encoding="utf-8")
    assert control_state.claude_settings_applied(incomplete) == (False, False)

    valid_settings = tmp_path / "valid_settings.json"
    valid_settings.write_text(
        json.dumps(
            {
                "permissions": {
                    "deny": ["Edit(**/findings.json)", "Read(//var/lib/vhir/**)"]
                },
                "sandbox": {"enabled": True, "failIfUnavailable": False},
                "hooks": {"PreToolUse": [], "PostToolUse": []},
            }
        ),
        encoding="utf-8",
    )
    assert control_state.claude_settings_applied(valid_settings) == (True, True)

    req_path = tmp_path / "requirements.toml"
    monkeypatch.setattr(control_state, "CODEX_REQUIREMENTS", req_path)
    assert "isn't installed" in control_state.codex_not_applied()

    req_path.write_text("# custom admin config\n", encoding="utf-8")
    assert "administrator's own file" in control_state.codex_not_applied()

    req_path.write_text(f"{control_state.CODEX_MARKER}\n[sandbox]\n", encoding="utf-8")
    assert control_state.codex_not_applied() == ""

    monkeypatch.setattr(sys, "platform", "win32")
    assert "Windows has no" in control_state.codex_not_applied()

    assert control_state.wintools_configured(home=tmp_path) is False
    vhir_dir = tmp_path / ".vhir"
    vhir_dir.mkdir()
    (vhir_dir / "samba.yaml").write_text(":::bad_yaml:::[", encoding="utf-8")
    assert control_state.wintools_configured(home=tmp_path) is False
    (vhir_dir / "samba.yaml").write_text("share_name: vhir_cases\n", encoding="utf-8")
    assert control_state.wintools_configured(home=tmp_path) is True


def test_environment_meta_passive_hashing_instructions_and_ai_clients(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".codex").mkdir(parents=True)
    (home / ".claude" / "CLAUDE.md").write_text("# Claude rules\n", encoding="utf-8")
    (home / ".codex" / "AGENTS.md").write_text("# Codex rules\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))

    assert environment_meta.resolve_tool_metadata("") == {}
    assert environment_meta.resolve_tool_metadata("nonexistent-vhir-tool-xyz") == {
        "program": "nonexistent-vhir-tool-xyz"
    }
    tool_bin = tmp_path / "fake_tool"
    tool_bin.write_bytes(b"#!/bin/sh\necho hi\n")
    tmeta = environment_meta.resolve_tool_metadata(str(tool_bin))
    assert tmeta["executable_bytes"] == 18
    assert len(tmeta["executable_sha256"]) == 64

    # Directory and oversized limits return None cleanly
    assert environment_meta._hash_followed_regular(tmp_path) is None
    assert environment_meta._hash_followed_regular(tool_bin, max_bytes=5) is None
    assert environment_meta._hash_followed_regular(tmp_path / "absent") is None

    case_dir = tmp_path / "case1"
    (case_dir / "audit").mkdir(parents=True)
    (case_dir / "CLAUDE.md").write_text("# Case Claude\n", encoding="utf-8")
    (case_dir / "AGENTS.md").write_text("# Case Agents\n", encoding="utf-8")

    # Symlink in audit/ is skipped without reading target
    (case_dir / "audit" / "symlink.jsonl").symlink_to(case_dir / "CLAUDE.md")
    (case_dir / "audit" / "forensic-mcp.jsonl").write_text(
        "\n"
        "{bad-json\n"
        "[1, 2, 3]\n"
        + json.dumps(
            {"client": "claude-code", "model": "claude-opus-4-7", "mcp": "forensic-mcp"}
        )
        + "\n"
        + json.dumps(
            {"client": "claude-code", "model": "claude-opus-4-7", "mcp": "forensic-mcp"}
        )
        + "\n",
        encoding="utf-8",
    )

    assert environment_meta.observed_ai_clients(None) == []
    assert environment_meta.observed_ai_clients(tmp_path / "no_audit") == []
    env_doc = environment_meta.collect_case_environment(case_dir)
    assert set(env_doc["instruction_sha256"]) == {
        "case/CLAUDE.md",
        "case/AGENTS.md",
        "~/.claude/CLAUDE.md",
        "~/.codex/AGENTS.md",
    }
    assert env_doc["observed_clients"] == [
        {"client": "claude-code", "model": "claude-opus-4-7", "mcp": "forensic-mcp"}
    ]


# ---------------------------------------------------------------------------
# 4. `sandbox.py` (Landlock ABI v1-v5, `bwrap`, `PR_SET_NO_NEW_PRIVS`, `run_sandboxed`)
# ---------------------------------------------------------------------------


def test_sandbox_landlock_masks_bwrap_builder_and_run_sandboxed_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match=">= 1"):
        sandbox.landlock_access_masks(0)
    _, w1, n1 = sandbox.landlock_access_masks(1)
    _, w3, n3 = sandbox.landlock_access_masks(3)
    _, w5, n5 = sandbox.landlock_access_masks(5, allow_network=False)
    _, _, n5_open = sandbox.landlock_access_masks(5, allow_network=True)
    assert w1 < w3 < w5
    assert n1 == 0 and n3 == 0 and n5 != 0 and n5_open == 0

    with pytest.raises(ValueError, match="must not be empty"):
        sandbox.build_bwrap_command([])
    with pytest.raises(ValueError, match="must not be empty"):
        sandbox.run_sandboxed([])

    var_lib = tmp_path / "var_lib_vhir"
    vhir_home = tmp_path / "vhir_home"
    case_dir = tmp_path / "case"
    writable = case_dir / "extractions"
    extra_ro = tmp_path / "ro_tools"
    for d in (var_lib, vhir_home, case_dir, writable, extra_ro):
        d.mkdir(parents=True)

    pol = sandbox.SandboxPolicy(
        case_dir=case_dir,
        writable_dir=writable,
        var_lib_vhir=var_lib,
        vhir_home=vhir_home,
        allow_network=False,
        allow_unsandboxed=False,
        extra_ro_paths=(extra_ro,),
    )
    bwrap_cmd = sandbox.build_bwrap_command(
        ["/bin/echo", "ok"], pol, bwrap_path="/usr/bin/bwrap"
    )
    assert "--unshare-net" in bwrap_cmd
    assert str(var_lib) in bwrap_cmd
    assert str(vhir_home) in bwrap_cmd
    assert str(writable) in bwrap_cmd
    assert str(extra_ro) in bwrap_cmd

    # Simulated libc for apply_no_new_privs and apply_landlock_policy
    calls: list[int] = []

    class FakeSyscall:
        restype = ctypes.c_long

        def __call__(self, nr: Any, *rest: Any) -> int:
            sys_nr = nr.value if hasattr(nr, "value") else int(nr)
            calls.append(sys_nr)
            if sys_nr == sandbox.SYS_LANDLOCK_CREATE_RULESET:
                return 42  # simulated fd
            return 0

    class FakePrctl:
        argtypes: list[Any] = []
        restype = ctypes.c_int

        def __call__(self, *args: Any) -> int:
            return 0

    fake_libc = types.SimpleNamespace(syscall=FakeSyscall(), prctl=FakePrctl())
    monkeypatch.setattr(sandbox, "_load_libc", lambda: fake_libc)
    closed_fds: list[int] = []
    real_close = os.close
    monkeypatch.setattr(
        os,
        "close",
        lambda fd: closed_fds.append(fd) if fd == 42 else real_close(fd),
    )

    assert sandbox.apply_no_new_privs() is True
    assert sandbox.apply_landlock_policy(pol, abi=4) is True
    assert 42 in closed_fds
    assert sandbox.SYS_LANDLOCK_RESTRICT_SELF in calls

    # Writable dir inside protected state must raise ValueError
    bad_pol = sandbox.SandboxPolicy(
        case_dir=case_dir,
        writable_dir=vhir_home,
        var_lib_vhir=var_lib,
        vhir_home=vhir_home,
    )
    with pytest.raises(ValueError, match="protected vhir state"):
        sandbox.apply_landlock_policy(bad_pol, abi=4)

    # Fail-closed when backend == "none" and allow_unsandboxed is False
    with pytest.raises(sandbox.SandboxUnavailableError):
        sandbox.run_sandboxed(["/bin/echo", "hi"], pol, backend="none")

    # Permitted fallback when allow_unsandboxed=True
    fallback_pol = sandbox.SandboxPolicy(allow_unsandboxed=True)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "ok", ""),
    )
    cp_none = sandbox.run_sandboxed(["/bin/echo", "hi"], fallback_pol, backend="none")
    assert cp_none.returncode == 0
    cp_bwrap = sandbox.run_sandboxed(
        ["/bin/echo", "hi"], pol, backend="bwrap", bwrap_path="/usr/bin/bwrap"
    )
    assert cp_bwrap.returncode == 0
    cp_ll = sandbox.run_sandboxed(["/bin/echo", "hi"], pol, backend="landlock")
    assert cp_ll.returncode == 0

    with pytest.raises(ValueError, match="Unknown sandbox backend"):
        sandbox.run_sandboxed(["/bin/echo", "hi"], pol, backend="bogus")


# ---------------------------------------------------------------------------
# 5. `rfc3161.py` (JCS, ASN.1 DER, Live Local HTTP TSA Roundtrip, Receipts)
# ---------------------------------------------------------------------------


def _build_test_tsa_ca_and_leaf(
    *, include_eku: bool = True, use_rsa: bool = False
) -> tuple[x509.Certificate, Any, x509.Certificate]:
    now = datetime.now(UTC)
    ca_key: Any = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if use_rsa
        else ec.generate_private_key(ec.SECP256R1())
    )
    ca_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Valhuntir Test TSA Root CA")]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(100)
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    tsa_key: Any = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if use_rsa
        else ec.generate_private_key(ec.SECP256R1())
    )
    tsa_name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Valhuntir Test TSA Signer")]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(tsa_name)
        .issuer_name(ca_name)
        .public_key(tsa_key.public_key())
        .serial_number(202)
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
    )
    if include_eku:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
            critical=True,
        )
    tsa_cert = builder.sign(ca_key, hashes.SHA256())
    return ca_cert, tsa_key, tsa_cert


def _mint_der_timestamp_resp(
    imprint: bytes,
    nonce: int | None,
    tsa_key: Any,
    tsa_cert: x509.Certificate,
    *,
    pki_status: int = 0,
    use_rsa: bool = False,
) -> bytes:
    status_info = rfc3161._der_tlv(0x30, rfc3161._der_int(pki_status))
    if pki_status not in (0, 1):
        return rfc3161._der_tlv(0x30, status_info)

    sha256_alg = rfc3161._der_tlv(
        0x30, rfc3161._der_oid(rfc3161.OID_SHA256) + rfc3161._der_tlv(0x05, b"")
    )
    msg_imprint = rfc3161._der_tlv(0x30, sha256_alg + rfc3161._der_tlv(0x04, imprint))
    gen_time = rfc3161._der_tlv(0x18, b"20261217110000Z")
    tst_fields = (
        rfc3161._der_int(1)
        + rfc3161._der_oid("1.3.6.1.4.1.99999.1")
        + msg_imprint
        + rfc3161._der_int(777)
        + gen_time
    )
    if nonce is not None:
        tst_fields += rfc3161._der_int(nonce)
    tst_info_der = rfc3161._der_tlv(0x30, tst_fields)

    tst_digest = hashlib.sha256(tst_info_der).digest()
    attr_ct = rfc3161._der_tlv(
        0x30,
        rfc3161._der_oid(rfc3161.OID_CONTENT_TYPE)
        + rfc3161._der_tlv(0x31, rfc3161._der_oid(rfc3161.OID_TST_INFO)),
    )
    attr_md = rfc3161._der_tlv(
        0x30,
        rfc3161._der_oid(rfc3161.OID_MESSAGE_DIGEST)
        + rfc3161._der_tlv(0x31, rfc3161._der_tlv(0x04, tst_digest)),
    )
    attrs_body = attr_ct + attr_md
    signed_attrs_set = rfc3161._der_tlv(0x31, attrs_body)
    signed_attrs_implicit = rfc3161._der_tlv(0xA0, attrs_body)

    if use_rsa:
        sig_bytes = tsa_key.sign(signed_attrs_set, padding.PKCS1v15(), hashes.SHA256())
        sig_alg_oid = "1.2.840.113549.1.1.11"
    else:
        sig_bytes = tsa_key.sign(signed_attrs_set, ec.ECDSA(hashes.SHA256()))
        sig_alg_oid = "1.2.840.10045.4.3.2"

    cert_der = tsa_cert.public_bytes(serialization.Encoding.DER)
    issuer_der = tsa_cert.issuer.public_bytes()
    sid = rfc3161._der_tlv(0x30, issuer_der + rfc3161._der_int(tsa_cert.serial_number))
    sig_alg = rfc3161._der_tlv(0x30, rfc3161._der_oid(sig_alg_oid))
    signer_info = rfc3161._der_tlv(
        0x30,
        rfc3161._der_int(1)
        + sid
        + sha256_alg
        + signed_attrs_implicit
        + sig_alg
        + rfc3161._der_tlv(0x04, sig_bytes),
    )

    encap = rfc3161._der_tlv(
        0x30,
        rfc3161._der_oid(rfc3161.OID_TST_INFO)
        + rfc3161._der_tlv(0xA0, rfc3161._der_tlv(0x04, tst_info_der)),
    )
    signed_data = rfc3161._der_tlv(
        0x30,
        rfc3161._der_int(3)
        + rfc3161._der_tlv(0x31, sha256_alg)
        + encap
        + rfc3161._der_tlv(0xA0, cert_der)
        + rfc3161._der_tlv(0x31, signer_info),
    )
    content_info = rfc3161._der_tlv(
        0x30,
        rfc3161._der_oid(rfc3161.OID_SIGNED_DATA) + rfc3161._der_tlv(0xA0, signed_data),
    )
    return rfc3161._der_tlv(0x30, status_info + content_info)


def test_rfc3161_jcs_der_cms_verification_and_live_http_tsa_anchor_receipts(
    tmp_path: Path,
) -> None:
    # RFC 8785 JCS edge cases
    canonical = rfc3161.jcs_dumps(
        {
            "b": [None, True, False, 0.0, -0.0, 100.0, -12.5, 0.0001, 1e25, 1e-8],
            "a": 'tab\tline\nctrl\x01quote"',
        }
    )
    assert canonical.startswith(
        '{"a":"tab\\tline\\nctrl\\u0001quote\\"","b":[null,true,false,0,0,100,-12.5,0.0001,1e+25,1e-8]}'
    )
    with pytest.raises(ValueError, match="NaN"):
        rfc3161.jcs_dumps(float("nan"))
    with pytest.raises(ValueError, match="surrogate"):
        rfc3161.jcs_dumps("\ud800")
    assert rfc3161.jcs_dumps("\ud800", allow_lone_surrogates=True) == '"\\ud800"'
    with pytest.raises(TypeError):
        rfc3161.jcs_dumps({1: "bad"})  # type: ignore[dict-item]
    with pytest.raises(TypeError):
        rfc3161.jcs_dumps(object())

    # ASN.1 DER error guards
    with pytest.raises(rfc3161.TimestampError):
        rfc3161._der_oid("1")
    oid_der = rfc3161._der_oid("1.2.0.840.113549")
    _, oid_body, _ = rfc3161._der_read_tlv(oid_der, 0)
    assert rfc3161._decode_oid(oid_body) == "1.2.0.840.113549"
    with pytest.raises(rfc3161.TimestampError):
        rfc3161._der_read_tlv(b"\x30")
    with pytest.raises(rfc3161.TimestampError):
        rfc3161._der_read_tlv(b"\x30\x80")
    with pytest.raises(rfc3161.TimestampError):
        rfc3161.build_timestamp_req(b"short")
    with pytest.raises(rfc3161.TimestampError):
        rfc3161.build_timestamp_req(b"\x11" * 32, nonce=0)
    with pytest.raises(rfc3161.TimestampError):
        rfc3161.request_timestamp("ftp://bad.example/tsa", b"123")

    # Verify both ECDSA and RSA RFC 3161 TimeStampResp + CA validation + error paths
    imprint = hashlib.sha256(b"anchor-test").digest()
    for use_rsa in (False, True):
        ca_cert, tsa_key, tsa_cert = _build_test_tsa_ca_and_leaf(use_rsa=use_rsa)
        ca_pem = tmp_path / f"ca_{use_rsa}.pem"
        ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
        der_resp = _mint_der_timestamp_resp(
            imprint, 123456, tsa_key, tsa_cert, use_rsa=use_rsa
        )
        info = rfc3161.verify_timestamp_resp(der_resp, imprint, 123456, ca_cert=ca_pem)
        assert info["nonce"] == 123456
        assert info["imprint_sha256"] == imprint.hex()

        # Wrong nonce / wrong imprint / rejected PKIStatus
        with pytest.raises(rfc3161.TimestampError, match="nonce mismatch"):
            rfc3161.verify_timestamp_resp(der_resp, imprint, 999999)
        with pytest.raises(rfc3161.TimestampError, match="messageImprint"):
            rfc3161.verify_timestamp_resp(der_resp, b"\x00" * 32, 123456)
        rej = _mint_der_timestamp_resp(imprint, 123456, tsa_key, tsa_cert, pki_status=2)
        with pytest.raises(rfc3161.TimestampError, match="PKIStatus=2"):
            rfc3161.verify_timestamp_resp(rej, imprint, 123456)

    # Missing EKU rejected
    _, bad_key, no_eku_cert = _build_test_tsa_ca_and_leaf(include_eku=False)
    bad_eku_resp = _mint_der_timestamp_resp(imprint, 42, bad_key, no_eku_cert)
    with pytest.raises(rfc3161.TimestampError, match="ExtendedKeyUsage"):
        rfc3161.verify_timestamp_resp(bad_eku_resp, imprint, 42)

    # Spin up a real local loopback HTTP RFC 3161 TSA server and anchor a signed case
    ca_cert, tsa_key, tsa_cert = _build_test_tsa_ca_and_leaf(use_rsa=False)
    ca_pem = tmp_path / "loopback_tsa_ca.pem"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    class TSAHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0"))
            req_der = self.rfile.read(n)
            # Parse TimeStampReq: SEQUENCE { version, messageImprint, nonce, ... }
            _, req_body, _ = rfc3161._der_read_tlv(req_der, 0)
            _, _, pos = rfc3161._der_read_tlv(req_body, 0)  # version
            _, imp_body, pos = rfc3161._der_read_tlv(req_body, pos)
            _, _, imp_pos = rfc3161._der_read_tlv(imp_body, 0)
            _, req_imprint, _ = rfc3161._der_read_tlv(imp_body, imp_pos)
            _, nonce_raw, _ = rfc3161._der_read_tlv(req_body, pos)
            req_nonce = rfc3161._decode_int(nonce_raw)
            resp_der = _mint_der_timestamp_resp(
                req_imprint, req_nonce, tsa_key, tsa_cert
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/timestamp-reply")
            self.send_header("Content-Length", str(len(resp_der)))
            self.end_headers()
            self.wfile.write(resp_der)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TSAHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        tsa_url = f"http://127.0.0.1:{server.server_port}/tsq"
        case_dir = _build_signed_case_with_diverse_iocs(tmp_path / "tsa_case")
        anchor_file = tmp_path / "receipt.json"
        cfg_file = tmp_path / "tsa_cfg.yaml"
        cfg_file.write_text(
            yaml.safe_dump(
                {
                    "timestamping": {
                        "tsa_url": tsa_url,
                        "ca_bundle": str(ca_pem),
                        "required": True,
                    }
                }
            ),
            encoding="utf-8",
        )
        receipt = rfc3161.create_head_anchor_receipt(
            case_dir,
            anchor_out=anchor_file,
            config_path=cfg_file,
        )
        assert receipt["mode"] == "rfc3161"
        assert len(receipt["rfc3161_timestamps"]) == 1
        assert anchor_file.is_file()

        notices = rfc3161.verify_head_anchor_receipt(receipt, ca_cert=ca_pem)
        assert len(notices) == 1 and "RFC 3161 timestamp verified" in notices[0]

        log_notices, log_failures = rfc3161.verify_case_anchors_log(case_dir)
        assert len(log_notices) == 1 and log_failures == []

        # Append a corrupt JSON line to anchors.jsonl -> flagged as TSA_INVALID
        with open(case_dir / "ledger" / "anchors.jsonl", "a", encoding="utf-8") as fh:
            fh.write("{corrupt-anchor-line\n")
        _, log_failures2 = rfc3161.verify_case_anchors_log(case_dir)
        assert any(code == "TSA_INVALID" for code, _ in log_failures2)
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 6. `cases.py`, `commands/execute.py`, `commands/setup.py`, `approval_auth.py`
# ---------------------------------------------------------------------------


def test_cases_lifecycle_cli_edges_init_close_reopen_and_new_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "home"
    cases_root = tmp_path / "cases"
    home.mkdir()
    cases_root.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VHIR_CASES_DIR", str(cases_root))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))

    # gateway_has_wintools & wintools_configured
    assert cases.gateway_has_wintools() is False
    assert cases.wintools_configured() is False
    (home / ".vhir").mkdir()
    (home / ".vhir" / "gateway.yaml").write_text(
        "backends:\n  wintools-mcp:\n    url: https://10.0.0.5:4624\n",
        encoding="utf-8",
    )
    assert cases.gateway_has_wintools() is True

    # Interactive case_init prompt flow
    answers = iter(["", "Interactive IR Case", "", "", "Investigating host01"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    cases.case_init(
        argparse.Namespace(name=None, case_id=None, description="", cases_dir=None),
        {"examiner": "alice"},
    )
    init_out = capsys.readouterr().out
    assert "Case initialized:" in init_out
    assert "vhir setup join-code" in init_out

    created_dirs = [p for p in cases_root.iterdir() if p.is_dir()]
    assert len(created_dirs) == 1
    cid = created_dirs[0].name

    # case_status and case_list
    cases.case_status(argparse.Namespace(case=cid), {"examiner": "alice"})
    assert cid in capsys.readouterr().out
    listing = cases.case_list_data(cases_root)
    assert len(listing["cases"]) == 1 and listing["cases"][0]["active"] is True

    # case_close cancel, then close with --anchor-out, then already-closed refresh, then reopen
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    cases.case_close(argparse.Namespace(case_id=cid), {"examiner": "alice"})
    assert "Cancelled." in capsys.readouterr().out

    anchor_path = tmp_path / "close_anchor.json"
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    cases.case_close(
        argparse.Namespace(
            case_id=cid,
            summary="Contained",
            full_hash=True,
            tsa_url=None,
            anchor_out=str(anchor_path),
        ),
        {"examiner": "alice"},
    )
    assert f"Case {cid} closed." in capsys.readouterr().out
    assert anchor_path.is_file()

    # Closing an already closed case updates copies cleanly
    cases.case_close(argparse.Namespace(case_id=cid), {"examiner": "alice"})
    assert "already closed" in capsys.readouterr().out

    # Reopen closed case, then second reopen reports not closed
    cases.case_reopen(argparse.Namespace(case_id=cid), {"examiner": "alice"})
    assert "reopened and set as active" in capsys.readouterr().out
    cases.case_reopen(argparse.Namespace(case_id=cid), {"examiner": "alice"})
    assert "is not closed" in capsys.readouterr().out

    # Copy folder & mint new identity
    copied_id = f"{cid}-COPY"
    copied_dir = cases_root / copied_id
    copied_dir.mkdir()
    (copied_dir / "CASE.yaml").write_text(
        (created_dirs[0] / "CASE.yaml").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    pytest.importorskip("sift_common")
    cases.case_new_identity(
        argparse.Namespace(case_id=copied_id, cases_dir=str(cases_root))
    )
    assert "now has its own identity" in capsys.readouterr().out


def test_execute_sandbox_modes_setup_diagnostics_and_approval_auth_lockout_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import shutil
    import time
    import urllib.request

    # 1. execute._run_capture sandbox fail-closed & allow-unsandboxed fallback
    case_dir = tmp_path / "exec_case"
    case_dir.mkdir()
    monkeypatch.setattr(exec_cmd, "probe_sandbox_backend", lambda: "none")
    with pytest.raises(sandbox.SandboxUnavailableError):
        exec_cmd._run_capture(["/bin/echo", "hi"], case_dir, sandbox=True)

    rc, head, lines, err = exec_cmd._run_capture(
        [sys.executable, "-c", "print('sandbox-fallback-ok')"],
        case_dir,
        sandbox=True,
        allow_unsandboxed=True,
    )
    assert rc == 0 and "sandbox-fallback-ok" in head and lines == 1 and err == ""

    # 2. setup._run_connectivity_test container diagnostic & offline gateway branch
    home = tmp_path / "home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")

    def fake_setup_run(
        cmd: list[str], *a: Any, **kw: Any
    ) -> subprocess.CompletedProcess[str]:
        if "bwrap" in cmd[0]:
            return subprocess.CompletedProcess(cmd, 1, "", "Operation not permitted")
        if cmd[0] == "systemd-detect-virt":
            return subprocess.CompletedProcess(cmd, 0, "docker\n", "")
        if cmd[0] == "uname":
            return subprocess.CompletedProcess(cmd, 0, "6.8.0-generic\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_setup_run)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *a, **k: (_ for _ in ()).throw(urllib.error.URLError("refused")),
    )
    setup_cmd._run_connectivity_test(sift_tools=False)
    setup_out = capsys.readouterr().out
    assert "running inside a container" in setup_out
    assert "Gateway: OFFLINE" in setup_out

    # 3. approval_auth migration, re-entrant lockout_guard, and corrupt lockout fail-closed
    pw_dir = tmp_path / "passwords"
    cfg = tmp_path / "config.yaml"
    salt = b"1234567890abcdef"
    digest = hashlib.pbkdf2_hmac(
        "sha256", b"correct-horse-battery", salt, approval_auth.PBKDF2_ITERATIONS
    ).hex()
    cfg.write_text(
        yaml.safe_dump({"passwords": {"alice": {"hash": digest, "salt": salt.hex()}}}),
        encoding="utf-8",
    )
    assert (
        approval_auth.verify_password(
            cfg, "alice", "correct-horse-battery", passwords_dir=pw_dir
        )
        == "correct-horse-battery"
    )
    assert (pw_dir / "alice.json").is_file()

    lockout = tmp_path / "lockout.json"
    monkeypatch.setattr(approval_auth, "_LOCKOUT_FILE", lockout)
    with approval_auth.lockout_guard():
        with approval_auth.lockout_guard():
            assert approval_auth._load_failures_state() == (False, {})

    # Duplicate keys, non-dict JSON, and symlink lockout files all fail closed (corrupt=True)
    lockout.write_text('{"alice": [1.0], "alice": [2.0]}', encoding="utf-8")
    assert approval_auth._load_failures_state()[0] is True
    lockout.write_text("[1, 2, 3]", encoding="utf-8")
    assert approval_auth._load_failures_state()[0] is True
    lockout.write_text('{"alice": ["bad-ts"]}', encoding="utf-8")
    assert approval_auth._load_failures_state()[0] is True
    lockout.unlink()
    target_dummy = tmp_path / "dummy.json"
    target_dummy.write_text("{}", encoding="utf-8")
    lockout.symlink_to(target_dummy)
    assert approval_auth._load_failures_state()[0] is True
    with pytest.raises(OSError, match="symlink"):
        approval_auth._save_failures({})


def test_join_pinned_https_offline_ip_and_ufw_firewall_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import io
    import shutil
    import socket
    import ssl
    import urllib.error

    import vhir_cli._net_pin as net_pin
    from vhir_cli.commands import join as join_cmd

    # 1. _join_pinned error & success paths
    args = argparse.Namespace(
        sift="https://10.0.0.2:4508", code="ABCD-1234", wintools=False
    )
    with pytest.raises(SystemExit) as exc:
        join_cmd._join_pinned("https://10.0.0.2:4508", {}, "not-hex", None, args)
    assert exc.value.code == 1
    assert "TLS error" in capsys.readouterr().err

    pin_hex = "aa" * 32

    class FakeOpener:
        def __init__(self, action: Any) -> None:
            self.action = action

        def open(self, req: Any, timeout: float = 30) -> Any:
            if isinstance(self.action, BaseException):
                raise self.action
            return io.BytesIO(self.action)

    # HTTPError with JSON error message
    http_err = urllib.error.HTTPError(
        "https://10.0.0.2:4508/api/v1/setup/join",
        403,
        "Forbidden",
        {},  # type: ignore[arg-type]
        io.BytesIO(b'{"error": "join code expired"}'),
    )
    monkeypatch.setattr(
        net_pin, "build_pinned_opener", lambda *a, **k: FakeOpener(http_err)
    )
    with pytest.raises(SystemExit) as exc:
        join_cmd._join_pinned("https://10.0.0.2:4508", {}, pin_hex, None, args)
    assert exc.value.code == 1
    assert "join code expired" in capsys.readouterr().err

    # SSLError and URLError(SSLError) and plain URLError and OSError
    for err_obj, expected in (
        (ssl.SSLError("pin mismatch"), "TLS error"),
        (urllib.error.URLError(ssl.SSLError("bad cert")), "TLS error"),
        (urllib.error.URLError("host unreachable"), "Connection failed"),
        (OSError("network down"), "Connection failed"),
    ):
        monkeypatch.setattr(
            net_pin, "build_pinned_opener", lambda *a, _e=err_obj, **k: FakeOpener(_e)
        )
        with pytest.raises(SystemExit) as exc:
            join_cmd._join_pinned("https://10.0.0.2:4508", {}, pin_hex, None, args)
        assert exc.value.code == 1
        assert expected in capsys.readouterr().err

    # Happy path invokes _joined
    joined_seen: list[dict[str, Any]] = []
    monkeypatch.setattr(
        net_pin,
        "build_pinned_opener",
        lambda *a, **k: FakeOpener(b'{"gateway_token": "tok_123"}'),
    )
    monkeypatch.setattr(
        join_cmd, "_joined", lambda data, _a, _u: joined_seen.append(data)
    )
    join_cmd._join_pinned("https://10.0.0.2:4508", {"code": "X"}, pin_hex, None, args)
    assert joined_seen == [{"gateway_token": "tok_123"}]

    # 2. _offline_global_ipv4 & _detect_ip air-gapped fallback
    ip_out = (
        "1: lo    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0  inet 169.254.1.2/16 scope global eth0\n"
        "3: eth1  inet 10.20.30.40/24 brd 10.20.30.255 scope global eth1\n"
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 0, ip_out, ""),
    )
    assert join_cmd._offline_global_ipv4() == ("10.20.30.40", "eth1")

    class OfflineSocket:
        def connect(self, addr: Any) -> None:
            raise OSError("Network is unreachable")

        def close(self) -> None:
            return

    monkeypatch.setattr(socket, "socket", lambda *a, **k: OfflineSocket())
    assert join_cmd._detect_ip() == "10.20.30.40"

    # 3. _setup_firewall: active UFW with older UFW comment fallback + reload
    monkeypatch.setattr(
        shutil, "which", lambda name: "/usr/sbin/ufw" if name == "ufw" else None
    )
    ufw_calls: list[list[str]] = []

    def fake_ufw_run(
        cmd: list[str], *a: Any, **kw: Any
    ) -> subprocess.CompletedProcess[str]:
        ufw_calls.append(list(cmd))
        if cmd[:3] == ["sudo", "ufw", "status"]:
            return subprocess.CompletedProcess(cmd, 0, "Status: active\n", "")
        if "comment" in cmd:
            raise subprocess.CalledProcessError(1, cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_ufw_run)
    join_cmd._setup_firewall("10.20.30.55", gw_port=4508)
    assert ["sudo", "ufw", "reload"] in ufw_calls
    assert any("4508" in c and "comment" not in c for c in ufw_calls)


def test_service_api_request_redirect_refusal_and_status_edges(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from vhir_cli.commands import service as svc_cmd

    class SvcHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", "http://evil.example/steal")
                self.end_headers()
            elif self.path == "/err-json":
                body = b'{"error": "backend crashed"}'
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/err-plain":
                body = b"gateway bad gateway"
                self.send_response(502)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = b'{"services": []}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802
            body = b'{"status": "restarted"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SvcHandler)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        assert svc_cmd._api_request(f"{base}/redir", "secret-tok") is None
        assert "Refusing HTTP 302 redirect" in capsys.readouterr().err

        err_doc = svc_cmd._api_request(f"{base}/err-json", "secret-tok")
        assert err_doc == {"error": "backend crashed"}

        assert svc_cmd._api_request(f"{base}/err-plain", "secret-tok") is None
        assert "HTTP 502" in capsys.readouterr().err

        post_doc = svc_cmd._api_request(f"{base}/restart", "secret-tok", method="POST")
        assert post_doc == {"status": "restarted"}

        monkeypatch.setattr(
            svc_cmd, "_resolve_gateway", lambda _a: (base, "secret-tok", None)
        )
        svc_cmd._service_status(argparse.Namespace())
        assert "No services found." in capsys.readouterr().out
    finally:
        srv.shutdown()
        srv.server_close()


def test_rfc3161_malformed_der_and_untrusted_ca_rejections(tmp_path: Path) -> None:
    imprint = hashlib.sha256(b"der-guards").digest()
    other_ca, _, _ = _build_test_tsa_ca_and_leaf(use_rsa=False)
    _, tsa_key, tsa_cert = _build_test_tsa_ca_and_leaf(use_rsa=False)
    wrong_ca_pem = tmp_path / "wrong_ca.pem"
    wrong_ca_pem.write_bytes(other_ca.public_bytes(serialization.Encoding.PEM))
    valid_resp = _mint_der_timestamp_resp(imprint, 111, tsa_key, tsa_cert)

    # Untrusted CA and tampered signature byte
    with pytest.raises(rfc3161.TimestampError, match="not trusted"):
        rfc3161.verify_timestamp_resp(valid_resp, imprint, 111, ca_cert=wrong_ca_pem)
    tampered_sig = valid_resp[:-2] + bytes([valid_resp[-2] ^ 0xFF, valid_resp[-1]])
    with pytest.raises(rfc3161.TimestampError):
        rfc3161.verify_timestamp_resp(tampered_sig, imprint, 111)

    empty_ca = tmp_path / "empty_ca.pem"
    empty_ca.write_text("", encoding="utf-8")
    with pytest.raises((rfc3161.TimestampError, ValueError)):
        rfc3161.verify_timestamp_resp(valid_resp, imprint, 111, ca_cert=empty_ca)

    # Malformed DER envelopes
    bad_inputs = [
        rfc3161._der_tlv(0x31, b"\x00"),  # outer not SEQUENCE
        rfc3161._der_tlv(
            0x30, rfc3161._der_tlv(0x04, b"bad")
        ),  # PKIStatusInfo not SEQUENCE
        rfc3161._der_tlv(
            0x30, rfc3161._der_tlv(0x30, rfc3161._der_tlv(0x04, b"x"))
        ),  # missing PKIStatus INT
        rfc3161._der_tlv(
            0x30, rfc3161._der_tlv(0x30, rfc3161._der_int(0))
        ),  # missing timeStampToken
        rfc3161._der_tlv(
            0x30,
            rfc3161._der_tlv(0x30, rfc3161._der_int(0))
            + rfc3161._der_tlv(0x30, rfc3161._der_oid(rfc3161.OID_SHA256)),
        ),  # ContentInfo not OID_SIGNED_DATA
    ]
    for bad_der in bad_inputs:
        with pytest.raises(rfc3161.TimestampError):
            rfc3161.verify_timestamp_resp(bad_der, imprint)

    # Receipt envelope and base64 validation
    with pytest.raises(rfc3161.TimestampError, match="Invalid head-anchor"):
        rfc3161.verify_head_anchor_receipt({"domain": "wrong"})
    with pytest.raises(rfc3161.TimestampError, match="Malformed rfc3161_timestamps"):
        rfc3161.verify_head_anchor_receipt(
            {"domain": "vhir-ledger-anchor-v1", "rfc3161_timestamps": ["bad"]}
        )
    with pytest.raises(rfc3161.TimestampError, match="Invalid base64"):
        rfc3161.verify_head_anchor_receipt(
            {
                "domain": "vhir-ledger-anchor-v1",
                "rfc3161_timestamps": [{"timestamp_resp_b64": "%%%not-b64%%%"}],
            }
        )


def test_sandbox_probes_and_cases_cli_error_exits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # sandbox probes
    monkeypatch.setattr(sys, "platform", "darwin")
    assert sandbox.probe_bwrap() is False
    assert sandbox.probe_landlock_abi() == 0
    assert sandbox.apply_no_new_privs() is False
    assert sandbox.probe_sandbox_backend() == "none"

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""),
    )
    assert sandbox.probe_bwrap(bwrap_path="/bin/true") is True
    monkeypatch.setattr(sandbox, "probe_bwrap", lambda: False)
    monkeypatch.setattr(sandbox, "probe_landlock_abi", lambda: 3)
    assert sandbox.probe_sandbox_backend() == "landlock"

    # cases CLI refusal exits
    monkeypatch.setenv("VHIR_CASES_DIR", str(tmp_path))
    with pytest.raises(SystemExit) as exc:
        cases.case_init(argparse.Namespace(name="X", case_id=""), {"examiner": "a"})
    assert exc.value.code == 1

    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    with pytest.raises(SystemExit) as exc:
        cases.case_init(argparse.Namespace(name=None, case_id=None), {"examiner": "a"})
    assert exc.value.code == 1

    with pytest.raises(SystemExit) as exc:
        cases.case_new_identity(
            argparse.Namespace(case_id="../bad", cases_dir=str(tmp_path))
        )
    assert exc.value.code == 1
    with pytest.raises(SystemExit) as exc:
        cases.case_new_identity(
            argparse.Namespace(case_id="MISSING-01", cases_dir=str(tmp_path))
        )
    assert exc.value.code == 1
    with pytest.raises(SystemExit) as exc:
        cases.case_close(argparse.Namespace(case_id="MISSING-01"), {"examiner": "a"})
    assert exc.value.code == 1
    with pytest.raises(SystemExit) as exc:
        cases.case_reopen(argparse.Namespace(case_id="MISSING-01"), {"examiner": "a"})
    assert exc.value.code == 1

    cdir = tmp_path / "INC-EOF-01"
    cdir.mkdir()
    (cdir / "CASE.yaml").write_text(
        "case_id: INC-EOF-01\nstatus: open\n", encoding="utf-8"
    )
    monkeypatch.setattr(
        "builtins.input", lambda prompt="": (_ for _ in ()).throw(EOFError())
    )
    with pytest.raises(SystemExit) as exc:
        cases.case_close(argparse.Namespace(case_id="INC-EOF-01"), {"examiner": "a"})
    assert exc.value.code == 1


def test_client_setup_surgical_uninstall_project_and_sift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from vhir_cli.commands import client_setup as cs
    from vhir_cli.commands import codex_controls

    # 1. Project-level surgical uninstall preserves non-Valhuntir MCP entries & user CLAUDE.md
    home = tmp_path / "home"
    proj = tmp_path / "proj"
    (home / ".vhir").mkdir(parents=True)
    (proj / ".claude" / "hooks").mkdir(parents=True)
    (proj / ".claude" / "commands").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.chdir(proj)
    monkeypatch.setattr(codex_controls, "uninstall_codex_step", lambda *a, **k: None)
    monkeypatch.setattr(cs, "_uninstall_codex", lambda *a, **k: None)

    (proj / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    (proj / "FORENSIC_DISCIPLINE.md").write_text("# Discipline\n", encoding="utf-8")
    (proj / "CLAUDE.md").write_text("# User custom instructions\n", encoding="utf-8")
    (proj / ".claude" / "commands" / "welcome.md").write_text("hi\n", encoding="utf-8")
    (proj / ".claude" / "settings.json").write_text(
        '{"custom": true}\n', encoding="utf-8"
    )
    if cs._PRODUCT_HOOKS:
        first_hook = next(iter(cs._PRODUCT_HOOKS))
        (proj / ".claude" / "hooks" / first_hook).write_text(
            "#!/bin/sh\n", encoding="utf-8"
        )
    (proj / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "forensic-mcp": {"url": "http://127.0.0.1:4508/mcp/forensic-mcp"},
                    "my-custom-mcp": {"url": "http://127.0.0.1:9999/mcp"},
                }
            }
        ),
        encoding="utf-8",
    )
    (home / ".vhir" / "config.yaml").write_text(
        "gateway_token: tok1\n", encoding="utf-8"
    )

    monkeypatch.setattr(cs, "_prompt_yn_strict", lambda _p: True)
    cs._cmd_uninstall(argparse.Namespace())
    assert not (proj / "AGENTS.md").exists()
    assert (proj / "CLAUDE.md").is_file()  # custom CLAUDE.md preserved!
    remaining_mcp = json.loads((proj / ".mcp.json").read_text(encoding="utf-8"))
    assert "forensic-mcp" not in remaining_mcp["mcpServers"]
    assert "my-custom-mcp" in remaining_mcp["mcpServers"]
    assert not (home / ".vhir" / "config.yaml").exists()

    # Second run when clean reports nothing found
    cs._cmd_uninstall(argparse.Namespace())

    # 2. SIFT global surgical uninstall (~/.vhir/gateway.yaml present)
    sift_home = tmp_path / "sift_home"
    sift_cwd = tmp_path / "sift_cwd"
    (sift_home / ".vhir" / "hooks").mkdir(parents=True)
    (sift_home / ".claude" / "rules").mkdir(parents=True)
    (sift_home / ".claude" / "commands").mkdir(parents=True)
    sift_cwd.mkdir()
    monkeypatch.setenv("HOME", str(sift_home))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: sift_home))
    monkeypatch.chdir(sift_cwd)

    (sift_home / ".vhir" / "gateway.yaml").write_text("port: 4508\n", encoding="utf-8")
    (sift_home / ".vhir" / "config.yaml").write_text(
        "gateway_token: t\n", encoding="utf-8"
    )
    (sift_home / "vhir-mcp-config.json").write_text("{}\n", encoding="utf-8")
    (sift_home / ".claude.json").write_text(
        json.dumps({"mcpServers": {"sift-mcp": {"url": "http://127.0.0.1:4508/mcp"}}}),
        encoding="utf-8",
    )
    (sift_home / ".claude" / "settings.json").write_text(
        '{"theme": "dark"}\n', encoding="utf-8"
    )
    (sift_home / ".claude" / "CLAUDE.md").write_text(
        "# Custom user\n", encoding="utf-8"
    )
    (sift_home / ".claude" / "rules" / "FORENSIC_DISCIPLINE.md").write_text(
        "x\n", encoding="utf-8"
    )
    (sift_home / ".claude" / "commands" / "welcome.md").write_text(
        "w\n", encoding="utf-8"
    )
    (sift_cwd / "TOOL_REFERENCE.md").write_text("ref\n", encoding="utf-8")
    if cs._PRODUCT_HOOKS:
        first_hook = next(iter(cs._PRODUCT_HOOKS))
        (sift_home / ".vhir" / "hooks" / first_hook).write_text(
            "#!/bin/sh\n", encoding="utf-8"
        )

    cs._cmd_uninstall(argparse.Namespace())
    out = capsys.readouterr().out
    assert "Uninstall complete." in out
    assert not (sift_home / "vhir-mcp-config.json").exists()
    assert not (sift_cwd / "TOOL_REFERENCE.md").exists()
    assert (
        json.loads((sift_home / ".claude.json").read_text(encoding="utf-8"))[
            "mcpServers"
        ]
        == {}
    )


def test_client_setup_remote_discovery_add_remnux_and_health_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from vhir_cli.commands import client_setup as cs
    from vhir_cli.commands import codex_controls

    home = tmp_path / "remote_home"
    work = tmp_path / "remote_work"
    home.mkdir()
    work.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.chdir(work)

    # 1. Validation refusals on remote setup & token format
    for bad_ns in (
        argparse.Namespace(client="claude-code", yes=True, sift=None, token="tok1"),
        argparse.Namespace(
            client="claude-code", yes=True, sift="http://127.0.0.1:9", token=None
        ),
        argparse.Namespace(
            client="claude-code",
            yes=True,
            sift="http://127.0.0.1:9",
            token="bad\ntoken!",
        ),
    ):
        with pytest.raises(SystemExit) as exc:
            cs._cmd_setup_client_remote(bad_ns, {"examiner": "alice"})
        assert exc.value.code == 1

    cs._save_gateway_config("http://127.0.0.1:4508", "bad token spaces")
    assert not (home / ".vhir" / "config.yaml").exists()

    # 2. Live loopback HTTP gateway for _probe_health & _cmd_setup_client_remote
    class RemoteGWHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                body = b'{"status": "healthy"}'
            elif self.path == "/api/v1/services":
                body = json.dumps(
                    {
                        "services": [
                            {"name": "forensic-mcp", "started": True},
                            {"name": "case-mcp", "started": True},
                        ]
                    }
                ).encode("utf-8")
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RemoteGWHandler)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        gw_url = f"http://127.0.0.1:{srv.server_port}"
        assert cs._probe_health(gw_url) is True
        assert cs._probe_health("http://127.0.0.1:1") is False

        seen_servers: dict[str, Any] = {}
        monkeypatch.setattr(
            cs,
            "_generate_config",
            lambda client, servers, ex, gw: seen_servers.update(servers),
        )
        cs._cmd_setup_client_remote(
            argparse.Namespace(
                client="claude-code",
                yes=True,
                sift=gw_url,
                token="valid_token_123",
                windows=None,
                windows_token=None,
                remnux=None,
                remnux_token=None,
                no_mslearn=True,
                ca_cert=None,
                cert_sha256=None,
            ),
            {"examiner": "alice"},
        )
        assert "forensic-mcp" in seen_servers and "case-mcp" in seen_servers
        saved_cfg = yaml.safe_load(
            (home / ".vhir" / "config.yaml").read_text(encoding="utf-8")
        )
        assert saved_cfg["gateway_url"] == gw_url
        assert saved_cfg["gateway_token"] == "valid_token_123"
    finally:
        srv.shutdown()
        srv.server_close()

    # 3. _cmd_add_remnux when no clients exist vs LibreChat manual snippet
    monkeypatch.setattr(codex_controls, "installed_clients", lambda: [])
    with pytest.raises(SystemExit) as exc:
        cs._cmd_add_remnux(argparse.Namespace(add_remnux="10.0.0.9:3000", yes=True))
    assert exc.value.code == 1

    monkeypatch.setattr(codex_controls, "installed_clients", lambda: ["librechat"])
    monkeypatch.setattr(cs, "_test_remnux_connection", lambda *a, **k: None)
    cs._cmd_add_remnux(
        argparse.Namespace(
            add_remnux="10.0.0.9:3000",
            remnux=None,
            remnux_token="rem_tok_1",
            yes=True,
        )
    )
    assert "librechat.yaml" in capsys.readouterr().out


def test_join_apply_static_ip_netplan_cgnat_and_backup_opensearch_helpers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import glob
    import urllib.request

    from vhir_cli.commands import backup as backup_cmd
    from vhir_cli.commands import join as join_cmd

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    net_yaml = home / ".vhir" / "network.yaml"

    # Invalid and public IPv4 rejected before running netplan
    assert join_cmd._apply_static_ip("not-an-ip", net_yaml) is None
    assert join_cmd._apply_static_ip("8.8.8.8", net_yaml) is None

    # Valid Tailscale CGNAT IPv4 (100.100.10.20) builds safe Netplan YAML & network.yaml
    staged_docs: list[dict[str, Any]] = []

    def fake_netplan_run(
        cmd: list[str], *a: Any, **kw: Any
    ) -> subprocess.CompletedProcess[str]:
        if cmd[:3] == ["ip", "route", "get"]:
            return subprocess.CompletedProcess(
                cmd, 0, "8.8.8.8 via 100.64.0.1 dev eth0 src 100.100.10.5\n", ""
            )
        if cmd[:3] == ["ip", "-4", "addr"]:
            return subprocess.CompletedProcess(
                cmd, 0, "    inet 100.100.10.5/10 scope global eth0\n", ""
            )
        if cmd[0] == "resolvectl":
            return subprocess.CompletedProcess(
                cmd, 0, "DNS Servers: 127.0.0.53 9.9.9.9 1.1.1.1\n", ""
            )
        if cmd == ["ip", "route"]:
            return subprocess.CompletedProcess(
                cmd, 0, "default via 100.64.0.1 dev eth0\n", ""
            )
        if cmd[:2] == ["sudo", "install"]:
            staged_docs.append(
                yaml.safe_load(Path(cmd[-2]).read_text(encoding="utf-8"))
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    conflict_cfg = tmp_path / "01-netcfg.yaml"
    conflict_cfg.write_text(
        "network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: true\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(glob, "glob", lambda _pat: [str(conflict_cfg)])
    monkeypatch.setattr(join_cmd, "_ask", lambda *a, **k: "y")
    monkeypatch.setattr(subprocess, "run", fake_netplan_run)
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *a, **k: (_ for _ in ()).throw(OSError("offline")),
    )

    applied = join_cmd._apply_static_ip("100.100.10.20", net_yaml)
    assert applied == "100.100.10.20"
    assert len(staged_docs) == 1
    eth0_doc = staged_docs[0]["network"]["ethernets"]["eth0"]
    assert eth0_doc["addresses"] == ["100.100.10.20/10"]
    assert eth0_doc["nameservers"]["addresses"] == [
        "9.9.9.9",
        "1.1.1.1",
    ]  # 127.0.0.53 filtered!
    assert eth0_doc["routes"] == [{"to": "default", "via": "100.64.0.1"}]
    assert (
        yaml.safe_load(net_yaml.read_text(encoding="utf-8"))["static_ip"]
        == "100.100.10.20"
    )

    # backup._parse_size & OpenSearch detection helpers
    assert backup_cmd._parse_size("2.5gb") == 2_500_000_000
    assert backup_cmd._parse_size("12mb") == 12_000_000
    assert backup_cmd._parse_size("500kb") == 500_000
    assert backup_cmd._parse_size("64b") == 64
    assert backup_cmd._parse_size("128") == 128
    assert backup_cmd._parse_size("bogus") == 0

    pytest.importorskip("opensearch_mcp")
    import opensearch_mcp.client
    import opensearch_mcp.paths

    os_vhir = tmp_path / "os_vhir"
    os_vhir.mkdir()
    (os_vhir / "opensearch.yaml").write_text(
        "host: https://127.0.0.1:9200\n", encoding="utf-8"
    )

    class FakeOSClient:
        cluster = types.SimpleNamespace(health=lambda: {"status": "green"})
        cat = types.SimpleNamespace(
            indices=lambda **kw: [
                {"docs.count": "120", "store.size": "15mb"},
                {"docs.count": "30", "store.size": "500kb"},
            ]
        )

    monkeypatch.setattr(opensearch_mcp.paths, "vhir_dir", lambda: os_vhir)
    monkeypatch.setattr(opensearch_mcp.client, "get_client", lambda: FakeOSClient())
    assert backup_cmd._is_opensearch_available() is True

    os_case = tmp_path / "INC-OS-01"
    os_case.mkdir()
    (os_case / "CASE.yaml").write_text(
        "case_id: INC-OS-01\nstatus: open\n", encoding="utf-8"
    )
    det = backup_cmd._detect_opensearch(os_case)
    assert det["available"] is True
    assert det["local"] is True
    assert det["total_docs"] == 150
    assert det["size_bytes"] == 15_500_000


def test_evidence_registry_containment_ioc_scope_cidrs_and_setup_bwrap_diagnostics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import shutil
    import time
    import urllib.error
    import urllib.request

    from vhir_cli import evidence_registry as er
    from vhir_cli import ioc_scope

    # 1. evidence_registry containment & manifest validation
    cdir = tmp_path / "ev_case"
    (cdir / "evidence" / "folder").mkdir(parents=True)
    lock_link = cdir / "evidence.json.lock"
    dummy = tmp_path / "dummy"
    dummy.write_text("x", encoding="utf-8")
    lock_link.symlink_to(dummy)
    with pytest.raises(ValueError, match="symbolic link"):
        with er._registry_lock(cdir):
            pass
    lock_link.unlink()

    bad_reg = cdir / "evidence.json"
    bad_reg.write_text("[1, 2]", encoding="utf-8")
    with pytest.raises(ValueError, match="can't be read as JSON"):
        er._read_registry(bad_reg)
    assert er.registered_entry_for(tmp_path / "absent_case", dummy) is None

    assert er._safe_manifest_file(cdir, "") is None
    assert er._safe_manifest_file(cdir, "/etc/passwd") is None
    assert er._safe_manifest_file(cdir, "../outside.json") is None
    sym_dir = cdir / "sym_dir"
    sym_dir.symlink_to(tmp_path)
    assert er._safe_manifest_file(cdir, "sym_dir/m.json") is None

    assert er._row_within_allowed_roots(cdir.resolve(), None, "") is False
    assert er._row_within_allowed_roots(cdir.resolve(), None, "/abs/path") is False
    assert er._row_within_allowed_roots(cdir.resolve(), None, "../escape") is False

    mpath = cdir / "manifests" / "m1.json"
    mpath.parent.mkdir()
    for bad_payload in (
        b"[1]",
        b'{"files": "not-list"}',
        b'{"files": ["not-dict"]}',
        b'{"files": [{"path": "../escape", "sha256": "aa"}]}',
        b'{"files": [{"path": "evidence/folder/f.bin", "sha256": 123}]}',
    ):
        mpath.write_bytes(bad_payload)
        msha = hashlib.sha256(bad_payload).hexdigest()
        assert (
            er._manifest_rows(
                cdir,
                {
                    "path": str((cdir / "evidence" / "folder").resolve()),
                    "manifest_path": "manifests/m1.json",
                    "manifest_sha256": msha,
                },
            )
            is None
        )

    good_payload = json.dumps(
        {"files": [{"path": "evidence/folder/f.bin", "sha256": "aa" * 32}]}
    ).encode("utf-8")
    mpath.write_bytes(good_payload)
    good_sha = hashlib.sha256(good_payload).hexdigest()
    (cdir / "evidence" / "folder" / "f.bin").write_bytes(b"ok")
    bad_reg.write_text(
        json.dumps(
            {
                "files": [
                    {
                        "kind": "folder",
                        "path": str((cdir / "evidence" / "folder").resolve()),
                        "manifest_path": "manifests/m1.json",
                        "manifest_sha256": good_sha,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    found = er.registered_entry_for(cdir, cdir / "evidence" / "folder" / "f.bin")
    assert found is not None and found["sha256"] == "aa" * 32

    # 2. ioc_scope alternate IPv4 encodings, IPv4-mapped IPv6 CIDRs, NAT64 CIDRs, supernets
    assert ioc_scope.classify_address("0xc0.0xa8.0x01.0x01") != ioc_scope.NOT_AN_ADDRESS
    assert ioc_scope.classify_address("0xc0.0xa8.999.1") == ioc_scope.NOT_AN_ADDRESS
    assert ioc_scope.classify_address("192..1.1") == ioc_scope.NOT_AN_ADDRESS
    assert ioc_scope.classify_address("030052000401") != ioc_scope.NOT_AN_ADDRESS
    assert ioc_scope.classify_address("::ffff:192.168.1.0/120") != ioc_scope.ROUTABLE
    assert ioc_scope.classify_address("64:ff9b::/96") == ioc_scope.TRANSLATION
    assert ioc_scope.classify_address("64:ff9b::198.51.100.0/120") != ioc_scope.ROUTABLE
    assert ioc_scope.classify_address("64:ff9b::8.8.8.0/120") == ioc_scope.TRANSLATION
    assert ioc_scope.classify_address("0x0a.0.0.0/8") != ioc_scope.NOT_AN_ADDRESS
    assert ioc_scope.classify_address("0x0a.0.0.0/99") == ioc_scope.NOT_AN_ADDRESS
    assert ioc_scope.classify_address("0.0.0.0/0") != ioc_scope.ROUTABLE
    assert ioc_scope.classify_address("::/0") != ioc_scope.ROUTABLE

    # 3. setup._run_connectivity_test platform & sysctl diagnostic branches
    home = tmp_path / "setup_home"
    (home / ".vhir").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *a, **k: (_ for _ in ()).throw(urllib.error.URLError("down")),
    )

    monkeypatch.setattr(
        shutil,
        "which",
        lambda name: "/usr/bin/bwrap" if name in ("bwrap", "sysctl", "uname") else None,
    )
    for plat, expected_msg in (
        ("win32", "N/A on Windows"),
        ("darwin", "N/A on macOS"),
    ):
        monkeypatch.setattr(sys, "platform", plat)
        setup_cmd._run_connectivity_test(sift_tools=False)
        assert expected_msg in capsys.readouterr().out

    monkeypatch.setattr(sys, "platform", "linux")
    real_exists = Path.exists
    real_read_text = Path.read_text
    monkeypatch.setattr(
        Path,
        "exists",
        lambda self: (
            False
            if str(self) in ("/.dockerenv", "/run/.containerenv")
            else real_exists(self)
        ),
    )
    monkeypatch.setattr(
        Path,
        "read_text",
        lambda self, *a, **k: (
            "" if str(self) == "/proc/1/cgroup" else real_read_text(self, *a, **k)
        ),
    )

    scenarios = [
        ("4.4.0-19041-Microsoft", {}, "WSL1 does not support"),
        (
            "6.8.0-generic",
            {"kernel.apparmor_restrict_unprivileged_userns": "1"},
            "AppArmor blocks",
        ),
        (
            "6.8.0-generic",
            {"kernel.unprivileged_userns_clone": "0"},
            "disabled by sysctl",
        ),
        ("6.8.0-generic", {"user.max_user_namespaces": "0"}, "namespace limit is zero"),
    ]
    for uname_val, sysctls, substr in scenarios:

        def fake_diag_run(
            cmd: list[str],
            *a: Any,
            _u: str = uname_val,
            _sc: dict[str, str] = sysctls,
            **kw: Any,
        ) -> subprocess.CompletedProcess[str]:
            if "bwrap" in cmd[0]:
                return subprocess.CompletedProcess(cmd, 1, "", "perm denied")
            if cmd[0] == "uname":
                return subprocess.CompletedProcess(cmd, 0, _u + "\n", "")
            if cmd[0] == "sysctl":
                fallback = "0" if "apparmor" in cmd[-1] else "1"
                return subprocess.CompletedProcess(
                    cmd, 0, _sc.get(cmd[-1], fallback) + "\n", ""
                )
            return subprocess.CompletedProcess(cmd, 1, "", "")

        monkeypatch.setattr(subprocess, "run", fake_diag_run)
        setup_cmd._run_connectivity_test(sift_tools=False)
        assert substr in capsys.readouterr().out
