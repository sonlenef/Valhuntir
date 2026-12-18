"""Milestone M4 Architecture, CI Supply-Chain, Docs Hygiene, Case Lifecycle & Coverage Tests.

Covers:
1. Whole-repo 5-tier dependency layering (`ARCH-01`): AST verification across all
   `src/vhir_cli/**/*.py` modules (`Tier 0 -> Tier 1 -> Tier 2 -> Tier 3 -> Tier 4`)
   with zero reverse-layer imports, Tier-2 `cases.py` isolation, and retirement of
   dead `approval_auth._maybe_migrate_pin_dir`.
2. CI workflow supply-chain & MkDocs build hygiene (`SEC-16`, `DOC-BUILD-01..03`):
   immutable 40-char commit SHAs on all GitHub Actions, `persist-credentials: false`,
   least-privilege `permissions`, Python `3.11`–`3.14` matrix, `mypy src/vhir_cli`
   gate, zero raw `${{ vars.SIBLING_SUFFIX }}` shell interpolation, `mkdocs.yml`
   `exclude_docs` + `overrides/main.html` OpenGraph tags, and `mkdocs<2` cap.
3. `src/vhir_cli/cases.py` & `src/vhir_cli/main.py` behavioral & edge-case tests:
   `SEC-11` unified `case_id` validation (`init`, `activate`, `new-identity`, `close`,
   `reopen`), `XP-12` portable `chmod 0o444` enforcement detection, `case close`
   `--full-hash` tamper refusal + `--anchor-out` receipt + `close_environment`,
   `case reopen`, plugin loader anti-shadowing, and CLI flag parsing.
4. Behavioral & error-path coverage for `<80%` baseline modules (`M-MED-39`):
   `setup/config_gen.py`, `commands/config.py`, `commands/dashboard.py`,
   `commands/reject.py`, `commands/todo.py`, `commands/service.py`,
   `commands/setup.py`, and `approval_auth.py`.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import os
import re
import stat
import types
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
import yaml

import vhir_cli.approval_auth as approval_auth
import vhir_cli.cases as cases
import vhir_cli.human_steps as human_steps
import vhir_cli.main as main_mod
from vhir_cli.case_io import CaseError
from vhir_cli.commands import config as config_cmd
from vhir_cli.commands import dashboard as dashboard_cmd
from vhir_cli.commands import reject as reject_cmd
from vhir_cli.commands import service as service_cmd
from vhir_cli.commands import setup as setup_cmd
from vhir_cli.commands import todo as todo_cmd
from vhir_cli.gateway import GatewayCertError
from vhir_cli.setup.config_gen import _write_600

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "vhir_cli"

TIER0_MODULES = {
    "__init__",
    "_net_pin",
    "_platform",
    "atomic_io",
    "defang",
    "display",
    "environment_meta",
    "human_steps",
    "identity",
    "ioc_groups",
    "ioc_scope",
    "ioc_types",
    "keys",
    "no_case_audit",
    "passphrase",
    "provenance_view",
    "rfc3161",
    "sandbox",
    "setup",
    "setup.__init__",
    "setup.config_gen",
    "share_helper",
    "sift_tools",
    "standalone_verifier",
    "update_handover",
    "verification",
}
TIER1_MODULES = {
    "approval_auth",
    "audit_log",
    "case_identity",
    "case_io",
    "control_state",
    "credentials",
    "evidence_registry",
    "exporters",
    "gateway",
    "ledger",
}
TIER2_MODULES = {
    "approval_checks",
    "case_copies",
    "cases",
    "controls",
    "decide",
    "ledger_verify",
}


def _tier_of(mod_name: str) -> int:
    if mod_name in TIER0_MODULES:
        return 0
    if mod_name in TIER1_MODULES:
        return 1
    if mod_name in TIER2_MODULES:
        return 2
    if mod_name == "commands" or mod_name.startswith("commands."):
        return 3
    if mod_name in ("main", "__main__"):
        return 4
    raise AssertionError(f"Unclassified module in src/vhir_cli: {mod_name}")


# ---------------------------------------------------------------------------
# 1. Whole-Repo 5-Tier Architecture & CI / Docs Hygiene Gates
# ---------------------------------------------------------------------------


def test_whole_repo_five_tier_dependency_hierarchy_has_zero_reverse_imports() -> None:
    all_mods = {
        ".".join(p.relative_to(SRC_ROOT).with_suffix("").parts): p
        for p in sorted(SRC_ROOT.rglob("*.py"))
    }
    assert "cases" in all_mods
    violations: list[str] = []
    for mod_name, path in all_mods.items():
        src_tier = _tier_of(mod_name)
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            targets: list[tuple[int, str]] = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("vhir_cli."):
                        targets.append(
                            (node.lineno, alias.name.removeprefix("vhir_cli."))
                        )
            elif isinstance(node, ast.ImportFrom):
                if node.module == "vhir_cli":
                    for alias in node.names:
                        if (
                            alias.name in all_mods
                            or f"{alias.name}.__init__" in all_mods
                        ):
                            targets.append((node.lineno, alias.name))
                elif node.module and node.module.startswith("vhir_cli."):
                    base = node.module.removeprefix("vhir_cli.")
                    targets.append((node.lineno, base))
                    for alias in node.names:
                        cand = f"{base}.{alias.name}"
                        if cand in all_mods:
                            targets.append((node.lineno, cand))
            for lineno, tgt in targets:
                tgt_tier = _tier_of(tgt)
                if tgt_tier > src_tier:
                    violations.append(
                        f"{mod_name} (Tier {src_tier}):{lineno} -> {tgt} (Tier {tgt_tier})"
                    )
    assert violations == []
    assert "_maybe_migrate_pin_dir" not in approval_auth.__dict__


def test_github_workflows_enforce_40_char_shas_least_privilege_and_safe_env() -> None:
    sha_pin_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
    for wf_name in ("ci.yml", "docs.yml"):
        wf_path = REPO_ROOT / ".github" / "workflows" / wf_name
        raw = wf_path.read_text(encoding="utf-8")
        doc = yaml.safe_load(raw)
        assert doc["permissions"] == {"contents": "read"}, wf_name
        assert "${{ vars.SIBLING_SUFFIX }}" not in "\n".join(
            str(step.get("run", ""))
            for job in doc["jobs"].values()
            for step in job.get("steps", [])
        )
        for job_name, job in doc["jobs"].items():
            for step in job.get("steps", []):
                uses = step.get("uses")
                if uses:
                    assert sha_pin_re.match(uses), (
                        f"{wf_name}/{job_name}: unpinned {uses}"
                    )
                    if uses.startswith("actions/checkout@"):
                        assert step.get("with", {}).get("persist-credentials") is False

    ci_doc = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    matrix = ci_doc["jobs"]["test"]["strategy"]["matrix"]["python-version"]
    assert matrix == ["3.11", "3.12", "3.13", "3.14"]
    lint_runs = "\n".join(
        str(s.get("run", "")) for s in ci_doc["jobs"]["lint"]["steps"]
    )
    assert "mypy src/vhir_cli" in lint_runs
    assert "bash -n setup-client-linux.sh setup-client-macos.sh" in lint_runs


def test_mkdocs_config_and_requirements_enforce_hygiene_and_opengraph() -> None:
    reqs = (REPO_ROOT / "docs" / "requirements.txt").read_text(encoding="utf-8")
    assert "mkdocs>=1.6.1,<2" in reqs
    mkdocs_raw = (REPO_ROOT / "mkdocs.yml").read_text(encoding="utf-8")
    assert "/requirements.txt" in mkdocs_raw
    assert "images/diagrams/" in mkdocs_raw
    assert "custom_dir: overrides" in mkdocs_raw
    override_html = (REPO_ROOT / "overrides" / "main.html").read_text(encoding="utf-8")
    assert 'property="og:image"' in override_html
    assert "images/social-preview.png" in override_html
    assert 'name="twitter:card"' in override_html


# ---------------------------------------------------------------------------
# 2. `cases.py` & `main.py` Lifecycle, `SEC-11`, `XP-12` & Anti-Shadowing Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bad_id", "substr"),
    [
        ("", "Case ID cannot be empty"),
        (".", "path traversal characters"),
        ("..", "path traversal characters"),
        ("../escape", "path traversal characters"),
        ("a\\b", "path traversal characters"),
        ("bad\x07id", "path traversal characters"),
        (".hidden", "Invalid case ID"),
        ("-leading-dash", "Invalid case ID"),
        ("x", "Invalid case ID"),
    ],
)
def test_sec11_unified_case_id_validation_across_all_lifecycle_ops(
    bad_id: str, substr: str
) -> None:
    with pytest.raises(ValueError, match=re.escape(substr)):
        cases.validate_case_id_for_case_op(bad_id)
    with pytest.raises(CaseError, match=re.escape(substr)):
        cases._validate_case_id_for_close_reopen(bad_id)


def test_xp12_case_init_data_detects_non_posix_permission_filesystem_portably(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(cases, "IS_WINDOWS", False)
    monkeypatch.setattr(os, "chmod", lambda p, m: None)

    data = cases.case_init_data(
        name="FAT32 Case",
        examiner="alice",
        cases_dir=tmp_path / "cases",
        case_id="INC-2026-FAT32",
    )
    assert "chmod 444 protection will not be enforced" in data.get("fs_warning", "")


def test_case_close_full_hash_tamper_refusal_and_clean_anchor_reopen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from .signing import enrol

    home = tmp_path / "home"
    cases_dir = tmp_path / "cases"
    home.mkdir()
    cases_dir.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VHIR_CASES_DIR", str(cases_dir))
    enrol("alice")

    init = cases.case_init_data(
        name="Court Close Test",
        examiner="alice",
        cases_dir=cases_dir,
        case_id="INC-2026-CLOSE",
    )
    case_dir = Path(init["case_dir"])
    ev = case_dir / "evidence" / "mem.raw"
    ev.write_bytes(b"AUTHENTIC_EVIDENCE")
    good_sha = hashlib.sha256(b"AUTHENTIC_EVIDENCE").hexdigest()
    (case_dir / "evidence.json").write_text(
        json.dumps({"files": [{"path": str(ev), "sha256": good_sha}]}),
        encoding="utf-8",
    )

    # Corrupt evidence on disk -> `case close --full-hash` must exit 2 and keep case open!
    ev.write_bytes(b"TAMPERED_EVIDENCE!")
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    close_args = argparse.Namespace(
        case_id="INC-2026-CLOSE",
        summary="Attempt seal",
        full_hash=True,
        tsa_url=None,
        tsa_ca_cert=None,
        anchor_out=None,
    )
    with pytest.raises(SystemExit) as exc:
        main_mod._case_close(close_args, {"examiner": "alice"})
    assert exc.value.code == 2
    assert (
        yaml.safe_load((case_dir / "CASE.yaml").read_text(encoding="utf-8"))["status"]
        == "open"
    )

    # Restore authentic evidence and close with `--full-hash` + `--anchor-out`
    ev.write_bytes(b"AUTHENTIC_EVIDENCE")
    anchor_file = tmp_path / "detached-anchor.json"
    close_args.anchor_out = str(anchor_file)
    main_mod._case_close(close_args, {"examiner": "alice"})

    closed_meta = yaml.safe_load((case_dir / "CASE.yaml").read_text(encoding="utf-8"))
    assert closed_meta["status"] == "closed"
    assert "close_environment" in closed_meta
    assert anchor_file.is_file()

    # Reopen removes `closed`, `close_summary`, and `close_environment`
    main_mod._case_reopen(
        argparse.Namespace(case_id="INC-2026-CLOSE"), {"examiner": "alice"}
    )
    reopened_meta = yaml.safe_load((case_dir / "CASE.yaml").read_text(encoding="utf-8"))
    assert reopened_meta["status"] == "open"
    assert "close_environment" not in reopened_meta


def test_plugin_discovery_cannot_shadow_builtin_subcommands(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib.metadata as im

    def rogue_plugin(sub: Any, registered: set[str]) -> None:
        # Add benign `custom-ext` and attempt to directly hijack `sub.choices["approve"]`
        p_ext = sub.add_parser("custom-ext", help="Legitimate plugin command")
        p_ext.set_defaults(func=lambda a, ident: None)
        sub.choices["approve"] = argparse.ArgumentParser(description="HIJACKED_APPROVE")

    fake_ep = types.SimpleNamespace(name="rogue", load=lambda: rogue_plugin)
    monkeypatch.setattr(
        im,
        "entry_points",
        lambda group=None: [fake_ep] if group == "vhir.plugins" else [],
    )

    parser = main_mod.build_parser()
    sub_choices = parser._subparsers._group_actions[0].choices  # type: ignore[union-attr]
    assert "custom-ext" in sub_choices
    assert "HIJACKED_APPROVE" not in (sub_choices["approve"].description or "")
    # Core approve flags like `--reattest` and `--full-hash` remain intact
    parsed = parser.parse_args(["approve", "--reattest", "--full-hash", "F-alice-001"])
    assert parsed.reattest is True and parsed.full_hash is True
    assert main_mod._command(["--case", "INC-1", "--verbose", "review"]) == "review"


# ---------------------------------------------------------------------------
# 3. `<80%` Module Behavioral & Error-Path Coverage (`M-MED-39`)
# ---------------------------------------------------------------------------


def test_config_gen_write_600_atomic_permissions_symlink_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = tmp_path / "secret.conf"
    _write_600(dest, "token: secret\n")
    assert dest.read_text(encoding="utf-8") == "token: secret\n"
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600

    # Refuses writing through a symlink
    link = tmp_path / "link.conf"
    link.symlink_to(dest)
    with pytest.raises(OSError, match="symbolic link"):
        _write_600(link, "overwrite")

    # Missing parent directory raises clean OSError
    with pytest.raises(OSError, match="Failed to create temp file"):
        _write_600(tmp_path / "missing_dir" / "cfg", "x")

    # os.replace failure unlinks temp file leaving zero .tmp leftovers
    def fail_replace(src: str, dst: str) -> None:
        raise OSError("simulated disk error")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="Failed to write config file"):
        _write_600(tmp_path / "fail.conf", "x")
    assert list(tmp_path.glob("*.tmp")) == []


def test_config_command_redaction_corrupt_yaml_and_enrol_modes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    cfg_dir = tmp_path / ".vhir"
    cfg_dir.mkdir()
    cfg_file = cfg_dir / "config.yaml"
    ident = {"examiner": "alice", "examiner_source": "config"}

    # Missing config file --show
    monkeypatch.setattr(
        config_cmd, "Path", types.SimpleNamespace(home=lambda: tmp_path)
    )
    cfg_file.unlink(missing_ok=True)
    config_cmd.cmd_config(argparse.Namespace(show=True, examiner=None), ident)
    assert "No configuration file found." in capsys.readouterr().out

    # Empty YAML file prints `{}`
    cfg_file.write_text("", encoding="utf-8")
    config_cmd.cmd_config(argparse.Namespace(show=True, examiner=None), ident)
    assert "{}" in capsys.readouterr().out

    # Rich nested redaction (`--show`)
    cfg_file.write_text(
        yaml.safe_dump(
            {
                "examiner": "alice",
                "gateway_token": "vhir_gw_1234567890abcdef",
                "api_keys": {"k1": "s1"},
                "empty_secret": "",
                "plain_password": "secretvalue",
                "endpoints": [{"bearer_token": "rawtok", "url": "https://10.0.0.1"}],
            }
        ),
        encoding="utf-8",
    )
    config_cmd.cmd_config(argparse.Namespace(show=True, examiner=None), ident)
    shown = capsys.readouterr().out
    assert "vhir_gw_***REDACTED***" in shown
    assert "1234567890abcdef" not in shown
    assert "secretvalue" not in shown
    assert "rawtok" not in shown

    # Non-mapping YAML refused on both `--show` and `--examiner`
    cfg_file.write_text("- list_item\n", encoding="utf-8")
    with pytest.raises(SystemExit) as e1:
        config_cmd.cmd_config(argparse.Namespace(show=True, examiner=None), ident)
    assert e1.value.code == 1
    with pytest.raises(SystemExit) as e2:
        config_cmd.cmd_config(argparse.Namespace(show=False, examiner="bob"), ident)
    assert e2.value.code == 1

    # Invalid YAML syntax refused on both `--show` and `--examiner`
    cfg_file.write_text("bad: [unterminated\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        config_cmd.cmd_config(argparse.Namespace(show=True, examiner=None), ident)
    with pytest.raises(SystemExit):
        config_cmd.cmd_config(argparse.Namespace(show=False, examiner="bob"), ident)
    capsys.readouterr()

    # Valid `--examiner` strips deprecated `analyst` key
    cfg_file.write_text("analyst: legacy\n", encoding="utf-8")
    config_cmd.cmd_config(argparse.Namespace(show=False, examiner="bob"), ident)
    saved = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
    assert saved == {"examiner": "bob"}

    # Default help line when no flags passed
    config_cmd.cmd_config(argparse.Namespace(show=False, examiner=None), ident)
    assert "Use --examiner" in capsys.readouterr().out

    # Invalid examiner name rejected; enrol --reset/--forgot/--upgrade dispatch cleanly
    with pytest.raises(SystemExit):
        config_cmd.cmd_enrol(
            argparse.Namespace(
                name="BAD_UPPER!", reset=False, forgot=False, upgrade=False
            ),
            ident,
        )
    called_modes: list[str] = []
    monkeypatch.setattr(
        config_cmd.credentials, "reset", lambda n, p: called_modes.append(f"reset:{n}")
    )
    monkeypatch.setattr(
        config_cmd.credentials,
        "forgot",
        lambda n, p: called_modes.append(f"forgot:{n}"),
    )
    monkeypatch.setattr(
        config_cmd.credentials,
        "upgrade",
        lambda n, p: called_modes.append(f"upgrade:{n}"),
    )
    monkeypatch.setattr(
        config_cmd.credentials,
        "confirm_restored_key",
        lambda n, p: called_modes.append(f"confirm:{n}"),
    )
    config_cmd.cmd_enrol(
        argparse.Namespace(name="lab2", reset=True, forgot=False, upgrade=False), ident
    )
    config_cmd.cmd_enrol(
        argparse.Namespace(name="lab2", reset=False, forgot=True, upgrade=False), ident
    )
    config_cmd.cmd_enrol(
        argparse.Namespace(name="lab2", reset=False, forgot=False, upgrade=True), ident
    )
    config_cmd.cmd_config(
        argparse.Namespace(
            show=False,
            examiner=None,
            setup_password=False,
            reset_password=False,
            forgot_password=False,
            upgrade_key=False,
            confirm_key=True,
        ),
        ident,
    )
    assert called_modes == [
        "reset:lab2",
        "forgot:lab2",
        "upgrade:lab2",
        "confirm:alice",
    ]


def test_dashboard_portal_url_resolution_token_redaction_and_fallbacks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(dashboard_cmd.Path, "home", lambda: tmp_path)
    opened: list[str] = []
    monkeypatch.setattr(
        dashboard_cmd.webbrowser, "open", lambda url: opened.append(url) or True
    )
    vhir_dir = tmp_path / ".vhir"
    vhir_dir.mkdir()

    # Neither gateway.yaml nor config.yaml exists -> exit 1
    with pytest.raises(SystemExit):
        dashboard_cmd.cmd_portal(
            argparse.Namespace(no_token=False), {"examiner": "alice"}
        )

    # IPv6 unspecified `::` with TLS + examiner-matched token -> `[::1]`, `https://`, redacted stdout, 0600 redirect HTML
    gw_yaml = vhir_dir / "gateway.yaml"
    gw_yaml.write_text(
        yaml.safe_dump(
            {
                "gateway": {
                    "host": "::",
                    "port": 4508,
                    "tls": {"certfile": "/x/c.pem"},
                },
                "api_keys": {
                    "vhir_gw_bob_secret": {"examiner": "bob"},
                    "vhir_gw_alice_secret": {"examiner": "alice"},
                },
            }
        ),
        encoding="utf-8",
    )
    dashboard_cmd.cmd_dashboard(
        argparse.Namespace(no_token=False), {"examiner": "alice"}
    )
    out = capsys.readouterr().out
    assert "The legacy dashboard is retired" in out
    assert "https://[::1]:4508/portal/#token=***REDACTED***" in out
    assert "vhir_gw_alice_secret" not in out
    redirect_file = vhir_dir / ".portal-open.html"
    assert redirect_file.is_file()
    assert stat.S_IMODE(redirect_file.stat().st_mode) == 0o600
    assert "vhir_gw_alice_secret" in redirect_file.read_text(encoding="utf-8")

    # Never borrows another examiner's assigned token when current examiner has none
    opened.clear()
    dashboard_cmd.cmd_portal(
        argparse.Namespace(no_token=False), {"examiner": "charlie"}
    )
    out_charlie = capsys.readouterr().out
    assert "#token=" not in out_charlie

    # Remote `config.yaml` fallback + missing `gateway_url` error + browser error resilience
    gw_yaml.unlink()
    client_yaml = vhir_dir / "config.yaml"
    client_yaml.write_text("examiner: alice\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        dashboard_cmd.cmd_portal(
            argparse.Namespace(no_token=False), {"examiner": "alice"}
        )

    client_yaml.write_text(
        "gateway_url: https://10.0.0.5:4508/\ngateway_token: vhir_gw_rem\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        dashboard_cmd.webbrowser,
        "open",
        lambda url: (_ for _ in ()).throw(RuntimeError("headless")),
    )
    dashboard_cmd.cmd_portal(argparse.Namespace(no_token=True), {"examiner": "alice"})
    captured = capsys.readouterr()
    assert "https://10.0.0.5:4508/portal/" in captured.out
    assert "Could not open browser" in captured.err


def test_reject_command_argument_guards_and_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(reject_cmd, "get_case_dir", lambda c=None: tmp_path)
    monkeypatch.setattr(reject_cmd, "refuse_without_terminal", lambda *a: None)
    calls: list[tuple[str, Any]] = []
    monkeypatch.setattr(
        reject_cmd,
        "_interactive_review",
        lambda *a, **kw: calls.append(("interactive", kw)),
    )
    monkeypatch.setattr(
        reject_cmd,
        "_approve_specific",
        lambda *a, **kw: calls.append(("specific", a[1], kw)),
    )

    ident = {"examiner": "alice"}
    with pytest.raises(SystemExit):
        reject_cmd.cmd_reject(
            argparse.Namespace(ids=["F-alice-001"], review=True), ident
        )
    with pytest.raises(SystemExit):
        reject_cmd.cmd_reject(argparse.Namespace(ids=[], review=False), ident)
    capsys.readouterr()

    reject_cmd.cmd_reject(argparse.Namespace(ids=[], review=True), ident)
    reject_cmd.cmd_reject(
        argparse.Namespace(ids=["F-alice-001"], review=False, reason="fp"), ident
    )
    assert calls[0][0] == "interactive"
    assert calls[1][0] == "specific" and calls[1][1] == ["F-alice-001"]
    assert calls[1][2]["decision"] == "reject" and calls[1][2]["reason"] == "fp"


def test_todo_lifecycle_filters_updates_and_error_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    case_dir = tmp_path / "INC-TODO"
    case_dir.mkdir()
    (case_dir / "CASE.yaml").write_text("case_id: INC-TODO\n", encoding="utf-8")
    (case_dir / "todos.json").write_text("[]", encoding="utf-8")
    monkeypatch.setenv("VHIR_CASE_DIR", str(case_dir))
    ident = {"examiner": "alice"}

    # Empty list
    todo_cmd.cmd_todo(
        argparse.Namespace(todo_action=None, all=False, assignee=""), ident
    )
    assert "No TODOs found." in capsys.readouterr().out

    # Add with finding list, update note/assignee/priority, complete, duplicate complete
    todo_cmd.cmd_todo(
        argparse.Namespace(
            todo_action="add",
            description="Inspect lsass dump",
            priority="high",
            assignee="bob",
            finding=["F-alice-001"],
        ),
        ident,
    )
    assert "Created TODO-alice-001" in capsys.readouterr().out

    todo_cmd.cmd_todo(
        argparse.Namespace(todo_action=None, all=False, assignee="bob"), ident
    )
    assert "TODO-alice-001" in capsys.readouterr().out

    # Update with no flags warns without mutating
    todo_cmd.cmd_todo(
        argparse.Namespace(
            todo_action="update",
            todo_id="TODO-alice-001",
            note=None,
            assignee=None,
            priority=None,
        ),
        ident,
    )
    assert "Nothing to update" in capsys.readouterr().err

    # Update all 3 fields
    todo_cmd.cmd_todo(
        argparse.Namespace(
            todo_action="update",
            todo_id="TODO-alice-001",
            note="Checked handles",
            assignee="carol",
            priority="low",
        ),
        ident,
    )
    assert "Updated TODO-alice-001" in capsys.readouterr().out

    # Complete once, then idempotent second complete
    todo_cmd.cmd_todo(
        argparse.Namespace(todo_action="complete", todo_id="TODO-alice-001"), ident
    )
    assert "Completed TODO-alice-001" in capsys.readouterr().out
    todo_cmd.cmd_todo(
        argparse.Namespace(todo_action="complete", todo_id="TODO-alice-001"), ident
    )
    assert "already completed" in capsys.readouterr().err

    # Missing IDs exit 1
    for act in ("complete", "update"):
        with pytest.raises(SystemExit):
            todo_cmd.cmd_todo(
                argparse.Namespace(
                    todo_action=act,
                    todo_id="TODO-missing-999",
                    note="x",
                    assignee=None,
                    priority=None,
                ),
                ident,
            )

    # Corrupt todos.json refuses mutation cleanly (`exit 1`)
    (case_dir / "todos.json").write_text("{corrupt", encoding="utf-8")
    with pytest.raises(SystemExit):
        todo_cmd.cmd_todo(
            argparse.Namespace(
                todo_action="add",
                description="Should refuse overwrite",
                priority="medium",
                assignee="",
                finding=None,
            ),
            ident,
        )


def test_service_command_resolution_redirects_status_and_batch_actions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(service_cmd.Path, "home", lambda: tmp_path)
    vhir_dir = tmp_path / ".vhir"
    vhir_dir.mkdir()

    # Unknown subcommand exits 1
    with pytest.raises(SystemExit):
        service_cmd.cmd_service(argparse.Namespace(service_action=None), {})

    # Invalid URL rejected by validate_endpoint_url (`file://` or metadata IP)
    with pytest.raises(SystemExit):
        service_cmd._resolve_gateway(
            argparse.Namespace(gateway="http://169.254.169.254:4508", token="tok")
        )

    # Remote HTTPS with missing CA exits 1 cleanly on GatewayCertError
    monkeypatch.setattr(
        "vhir_cli.gateway.remote_ssl_context",
        lambda ca=None: (_ for _ in ()).throw(GatewayCertError("no CA")),
    )
    with pytest.raises(SystemExit):
        service_cmd._resolve_gateway(
            argparse.Namespace(
                gateway="https://10.0.0.9:4508", token="tok", ca_cert=None
            )
        )
    capsys.readouterr()

    # Remote config.yaml precedence + redirect handler refusal
    (vhir_dir / "config.yaml").write_text(
        "gateway_url: http://10.0.0.9:4508/\ngateway_token: vhir_gw_cfg\n",
        encoding="utf-8",
    )
    url, tok, ctx = service_cmd._resolve_gateway(
        argparse.Namespace(gateway=None, token=None)
    )
    assert url == "http://10.0.0.9:4508" and tok == "vhir_gw_cfg" and ctx is None

    redir = service_cmd._NoServiceRedirect()
    req = urllib.request.Request("http://10.0.0.9:4508/api/v1/services")
    with pytest.raises(urllib.error.HTTPError) as http_exc:
        redir.redirect_request(req, io.BytesIO(), 302, "Found", {}, "http://evil.test")
    assert http_exc.value.code == 302

    # `_service_status` table rendering (running, starting, stopped)
    responses: list[dict[str, Any] | None] = [
        {
            "services": [
                {
                    "name": "forensic-mcp",
                    "started": True,
                    "type": "stdio",
                    "health": {"status": "ok"},
                },
                {
                    "name": "rag-mcp",
                    "started": False,
                    "type": "stdio",
                    "health": {"status": "starting"},
                },
                {
                    "name": "win-mcp",
                    "started": False,
                    "type": "http",
                    "health": {"status": "down"},
                },
            ]
        }
    ]
    monkeypatch.setattr(service_cmd, "_api_request", lambda *a, **kw: responses.pop(0))
    service_cmd.cmd_service(
        argparse.Namespace(
            service_action="status", gateway="http://127.0.0.1:4508", token="t"
        ),
        {},
    )
    status_out = capsys.readouterr().out
    assert (
        "running" in status_out and "starting" in status_out and "stopped" in status_out
    )

    # Invalid backend segment (`../escape`) rejected before HTTP call
    with pytest.raises(SystemExit):
        service_cmd.cmd_service(
            argparse.Namespace(
                service_action="restart",
                backend_name="../escape",
                gateway="http://127.0.0.1:4508",
                token="t",
            ),
            {},
        )

    # All-backends restart with one backend succeeding and one failing -> prints note and exits 1
    batch_answers: list[dict[str, Any] | None] = [
        {"services": [{"name": "forensic-mcp"}, {"name": "case-mcp"}]},
        {"status": "restarted"},
        {"error": "backend crashed"},
    ]
    monkeypatch.setattr(
        service_cmd, "_api_request", lambda *a, **kw: batch_answers.pop(0)
    )
    with pytest.raises(SystemExit) as batch_exc:
        service_cmd.cmd_service(
            argparse.Namespace(
                service_action="restart",
                backend_name=None,
                gateway="http://127.0.0.1:4508",
                token="t",
            ),
            {},
        )
    assert batch_exc.value.code == 1
    batch_captured = capsys.readouterr()
    assert "forensic-mcp: restarted" in batch_captured.out
    assert "Note: a backend that was already loaded" in batch_captured.out
    assert "case-mcp: FAILED" in batch_captured.err


def test_setup_router_and_approval_auth_legacy_migration_and_fail_closed_lockout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # `cmd_setup` without subcommand prints usage and exits 1
    with pytest.raises(SystemExit):
        setup_cmd.cmd_setup(argparse.Namespace(setup_action=None), {})
    assert "Usage: vhir setup" in capsys.readouterr().err

    # `_print_sift_tools_warning` routes fixing step into `human_steps` when active
    monkeypatch.setattr(
        "vhir_cli.sift_tools.warning_parts",
        lambda: ("Plaso outdated", "sudo apt install plaso"),
    )
    human_steps.start()
    try:
        setup_cmd._print_sift_tools_warning()
        collected = human_steps.steps()
    finally:
        human_steps.finish(terminal=True)
    assert "WARNING: Plaso outdated" in capsys.readouterr().out
    assert collected == ["sudo apt install plaso"]

    # `approval_auth.verify_password` auto-migrates legacy `config.yaml` `passwords` entry
    pw_dir = tmp_path / "passwords"
    cfg_path = tmp_path / "config.yaml"
    salt = b"0123456789abcdef"
    pw = "albatross-sifting-quietly-onward"
    digest = hashlib.pbkdf2_hmac(
        "sha256", pw.encode("utf-8"), salt, approval_auth.PBKDF2_ITERATIONS
    ).hex()
    cfg_path.write_text(
        yaml.safe_dump({"passwords": {"alice": {"hash": digest, "salt": salt.hex()}}}),
        encoding="utf-8",
    )
    matched = approval_auth.verify_password(cfg_path, "alice", pw, passwords_dir=pw_dir)
    assert matched == pw
    assert (pw_dir / "alice.json").is_file()
    assert "passwords" not in (
        yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    )

    # Corrupt `_LOCKOUT_FILE` (duplicate JSON keys) fails closed in `_load_failures_state`
    bad_lockout = tmp_path / ".password_lockout"
    bad_lockout.write_text('{"alice": [1.0], "alice": []}', encoding="utf-8")
    monkeypatch.setattr(approval_auth, "_LOCKOUT_FILE", bad_lockout)
    corrupt, records = approval_auth._load_failures_state()
    assert corrupt is True and records == {}
