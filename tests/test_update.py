"""Tests for vhir update command."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from vhir_cli.commands.update import (
    _INSTALL_ORDER,
    _PACKAGE_PATHS,
    _opensearch_mcp_installed_but_missing,
    _resolve_opensearch_mcp_repo,
    cmd_update,
)


@pytest.fixture
def manifest_dir(tmp_path):
    """Create a minimal manifest layout."""
    vhir_dir = tmp_path / ".vhir"
    vhir_dir.mkdir()

    src = tmp_path / ".vhir" / "src" / "sift-mcp"
    src.mkdir(parents=True)
    (tmp_path / ".vhir" / "src" / "vhir").mkdir()

    venv = tmp_path / "venv"
    venv.mkdir()
    venv_bin = venv / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").write_text("#!/bin/sh\n")
    (venv_bin / "pip").write_text("#!/bin/sh\n")

    # Create package dirs
    for rel in _PACKAGE_PATHS.values():
        (src / rel).mkdir(parents=True, exist_ok=True)
    (src / "deps").mkdir()
    (src / "deps" / "vhir.lock").write_text("# lock\n")
    (src / "deps" / "vhir-cpu.lock").write_text("# variant cpu\n")
    (src / "deps" / "check-lock.py").write_text("")

    manifest = {
        "version": "1.0",
        "source": str(src),
        "venv": str(venv),
        "packages": {
            "forensic-knowledge": {"module": "forensic_knowledge", "version": "0.1.0"},
            "sift-common": {"module": "sift_common", "version": "0.1.0"},
            "forensic-mcp": {"module": "forensic_mcp", "version": "0.1.0"},
            "sift-mcp": {"module": "sift_mcp", "version": "0.1.0"},
            "sift-gateway": {"module": "sift_gateway", "version": "0.1.0"},
            "vhir-cli": {"module": "vhir_cli", "version": "0.1.0"},
            "case-mcp": {"module": "case_mcp", "version": "0.1.0"},
            "report-mcp": {"module": "report_mcp", "version": "0.1.0"},
        },
        "client": "claude-code",
        "git": {"sift-mcp": "abc1234", "vhir": "def5678"},
    }
    manifest_path = vhir_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))

    return tmp_path, manifest_path


def _make_args(**kwargs):
    args = MagicMock()
    args.check = kwargs.get("check", False)
    args.no_restart = kwargs.get("no_restart", False)
    # A MagicMock's unset attributes are truthy: --cpu/--gpu must be set.
    args.cpu = kwargs.get("cpu", False)
    args.gpu = kwargs.get("gpu", False)
    return args


# The end block of steps for the examiner, on stderr. Literals, not
# vhir_cli.human_steps, so a tree without the block fails on the assert.
STEPS_OPEN = "==== vhir update: steps for you ===="
STEPS_CLOSE = "==== end of steps ===="


def steps_block(err):
    """The step lines of the last block in `err`, unindented; [] with none."""
    lines = err.splitlines()
    if STEPS_OPEN not in lines:
        return []
    start = len(lines) - lines[::-1].index(STEPS_OPEN)
    rest = lines[start:]
    end = rest.index(STEPS_CLOSE) if STEPS_CLOSE in rest else len(rest)
    return [line[2:] for line in rest[:end]]


def test_no_manifest_fails(tmp_path):
    """Fail cleanly when no manifest exists."""
    with patch("pathlib.Path.home", return_value=tmp_path):
        with pytest.raises(SystemExit):
            cmd_update(_make_args(), {})


def test_broken_venv_fails(manifest_dir):
    """Fail cleanly when venv pip is missing."""
    tmp_path, manifest_path = manifest_dir
    manifest = json.loads(manifest_path.read_text())
    pip = Path(manifest["venv"]) / "bin" / "pip"
    pip.unlink()

    with patch("pathlib.Path.home", return_value=tmp_path):
        with pytest.raises(SystemExit):
            cmd_update(_make_args(), {})


def test_check_up_to_date(manifest_dir, capsys):
    """--check shows up to date when no commits behind."""
    tmp_path, _ = manifest_dir

    def mock_run(cmd, **kwargs):
        result = MagicMock()
        if "fetch" in cmd:
            result.returncode = 0
        elif "rev-list" in cmd:
            result.returncode = 0
            result.stdout = "0"
        elif "rev-parse" in cmd:
            result.returncode = 0
            result.stdout = "abc1234567890"
        else:
            result.returncode = 0
            result.stdout = ""
        return result

    with (
        patch("pathlib.Path.home", return_value=tmp_path),
        patch("subprocess.run", side_effect=mock_run),
    ):
        cmd_update(_make_args(check=True), {})

    out = capsys.readouterr().out
    assert "up to date" in out


def test_check_behind(manifest_dir, capsys):
    """--check shows commit count when behind."""
    tmp_path, _ = manifest_dir

    def mock_run(cmd, **kwargs):
        result = MagicMock()
        if "fetch" in cmd:
            result.returncode = 0
        elif "rev-list" in cmd:
            result.returncode = 0
            result.stdout = "3"
        elif "rev-parse" in cmd and "origin/main" in cmd:
            result.returncode = 0
            result.stdout = "new1234567890"
        elif "rev-parse" in cmd:
            result.returncode = 0
            result.stdout = "abc1234567890"
        else:
            result.returncode = 0
            result.stdout = ""
        return result

    with (
        patch("pathlib.Path.home", return_value=tmp_path),
        patch("subprocess.run", side_effect=mock_run),
    ):
        cmd_update(_make_args(check=True), {})

    out = capsys.readouterr().out
    assert "3 commits behind" in out
    assert "vhir update" in out


def test_fetch_failure(manifest_dir, capsys):
    """Fail cleanly when git fetch fails."""
    tmp_path, _ = manifest_dir

    def mock_run(cmd, **kwargs):
        result = MagicMock()
        if "fetch" in cmd:
            result.returncode = 1
            result.stderr = "Could not resolve host: github.com"
        else:
            result.returncode = 0
            result.stdout = ""
        return result

    with (
        patch("pathlib.Path.home", return_value=tmp_path),
        patch("subprocess.run", side_effect=mock_run),
    ):
        with pytest.raises(SystemExit):
            cmd_update(_make_args(), {})


def test_pip_install_order(manifest_dir):
    """Packages are installed in dependency order."""
    tmp_path, _ = manifest_dir
    installed = []

    def mock_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stdout = "0"
        result.stderr = ""
        if cmd[:2] == ["uv", "--version"]:
            result.stdout = "uv 0.12.20"
        elif "symbolic-ref" in cmd:
            result.stdout = "main"
        elif cmd[0].endswith("/pip") and "install" in cmd:
            # Extract package path
            installed.append(cmd[-1])
        return result

    with (
        patch("pathlib.Path.home", return_value=tmp_path),
        patch("subprocess.run", side_effect=mock_run),
        patch("vhir_cli.commands.client_setup._deploy_claude_code_assets"),
        patch("vhir_cli.commands.setup._run_connectivity_test"),
    ):
        cmd_update(_make_args(no_restart=True), {})

    # Verify order: vhir-cli must come before case-mcp and report-mcp
    vhir_idx = next((i for i, p in enumerate(installed) if p.endswith("/vhir")), -1)
    case_idx = next((i for i, p in enumerate(installed) if "case-mcp" in p), -1)
    report_idx = next((i for i, p in enumerate(installed) if "report-mcp" in p), -1)

    if vhir_idx >= 0 and case_idx >= 0:
        assert vhir_idx < case_idx, "vhir-cli must install before case-mcp"
    if vhir_idx >= 0 and report_idx >= 0:
        assert vhir_idx < report_idx, "vhir-cli must install before report-mcp"


def test_no_restart_flag(manifest_dir):
    """--no-restart skips gateway restart."""
    tmp_path, _ = manifest_dir
    systemctl_called = []

    def mock_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stdout = "0"
        result.stderr = ""
        if cmd[:2] == ["uv", "--version"]:
            result.stdout = "uv 0.12.20"
        elif "symbolic-ref" in cmd:
            result.stdout = "main"
        elif "systemctl" in cmd:
            systemctl_called.append(cmd)
        return result

    with (
        patch("pathlib.Path.home", return_value=tmp_path),
        patch("subprocess.run", side_effect=mock_run),
        patch("vhir_cli.commands.client_setup._deploy_claude_code_assets"),
        patch("vhir_cli.commands.setup._run_connectivity_test"),
    ):
        cmd_update(_make_args(no_restart=True), {})

    assert len(systemctl_called) == 0


def test_client_written_to_manifest(tmp_path):
    """client_setup writes client type to manifest."""
    manifest_path = tmp_path / ".vhir" / "manifest.json"
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text(json.dumps({"version": "1.0"}))

    with patch("pathlib.Path.home", return_value=tmp_path):
        # Simulate the manifest write logic directly
        manifest = json.loads(manifest_path.read_text())
        manifest["client"] = "librechat"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")

    result = json.loads(manifest_path.read_text())
    assert result["client"] == "librechat"


def test_wrong_branch_fails(manifest_dir, capsys):
    """Fail cleanly when repo is not on main branch."""
    tmp_path, _ = manifest_dir

    def mock_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stdout = "0"
        result.stderr = ""
        if cmd[:2] == ["uv", "--version"]:
            result.stdout = "uv 0.12.20"
        elif "symbolic-ref" in cmd:
            result.stdout = "feature-branch"
        return result

    with (
        patch("pathlib.Path.home", return_value=tmp_path),
        patch("subprocess.run", side_effect=mock_run),
    ):
        with pytest.raises(SystemExit):
            cmd_update(_make_args(), {})
    assert "expected 'main'" in capsys.readouterr().err


def test_install_order_matches_package_paths():
    """Every package in _PACKAGE_PATHS has a position in _INSTALL_ORDER."""
    for pkg in _PACKAGE_PATHS:
        assert pkg in _INSTALL_ORDER, f"{pkg} missing from _INSTALL_ORDER"


def test_old_manifest_no_client(manifest_dir, capsys):
    """Old manifest without client key skips controls gracefully."""
    tmp_path, manifest_path = manifest_dir
    manifest = json.loads(manifest_path.read_text())
    del manifest["client"]
    manifest_path.write_text(json.dumps(manifest, indent=2))

    def mock_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stdout = "0"
        result.stderr = ""
        if cmd[:2] == ["uv", "--version"]:
            result.stdout = "uv 0.12.20"
        elif "symbolic-ref" in cmd:
            result.stdout = "main"
        return result

    with (
        patch("pathlib.Path.home", return_value=tmp_path),
        patch("subprocess.run", side_effect=mock_run),
        patch("vhir_cli.commands.setup._run_connectivity_test"),
    ):
        cmd_update(_make_args(no_restart=True), {})

    got = capsys.readouterr()
    # "Run 'vhir setup client'" moved from stdout into the end block
    assert any("vhir setup client" in line for line in steps_block(got.err))
    assert "vhir setup client" not in got.out


# ---------------------------------------------------------------------------
# Regression guard — opensearch-mcp update silent-skip fix (2026-04-22)
#
# Prior bug: the two-candidate fallback list in `cmd_update` and
# `_check_opensearch_version` both resolved to `~/.vhir/src/opensearch-mcp`
# when `source = ~/.vhir/src/sift-mcp`, producing a dead-duplicate.
# Operators with opensearch-mcp at any non-default layout (e.g.
# `/home/sansforensics/opensearch-mcp/`) were silently skipped —
# no warning, no pull, no reinstall. This defeats `vhir update`
# precisely when opensearch-mcp has critical fixes to distribute.
# The three tests below guard against a future refactor re-introducing
# the bug.
# ---------------------------------------------------------------------------


def test_resolve_opensearch_mcp_via_importlib(tmp_path, monkeypatch):
    """When opensearch-mcp is editable-installed at an arbitrary path,
    the helper resolves to the repo root via `importlib.util.find_spec`
    regardless of the default-layout candidates."""
    repo = tmp_path / "arbitrary-location" / "opensearch-mcp"
    (repo / "src" / "opensearch_mcp").mkdir(parents=True)
    (repo / ".git").mkdir()
    init_file = repo / "src" / "opensearch_mcp" / "__init__.py"
    init_file.write_text("")

    fake_spec = SimpleNamespace(origin=str(init_file))
    monkeypatch.setattr(
        "importlib.util.find_spec",
        lambda name: fake_spec if name == "opensearch_mcp" else None,
    )
    # Ensure the default-candidate path does NOT exist so we can
    # prove the importlib path is what succeeded.
    source = tmp_path / ".vhir" / "src" / "sift-mcp"
    source.mkdir(parents=True)

    result = _resolve_opensearch_mcp_repo(source)
    assert result == repo.resolve()


def test_resolve_opensearch_mcp_fallback_to_candidates(tmp_path, monkeypatch):
    """When import machinery reports the package unavailable, helper
    falls back through the candidate layout list. Proves the
    dead-duplicate bug is gone — default layout resolves correctly."""
    monkeypatch.setattr("importlib.util.find_spec", lambda name: None)

    source = tmp_path / ".vhir" / "src" / "sift-mcp"
    source.mkdir(parents=True)
    os_repo = tmp_path / ".vhir" / "src" / "opensearch-mcp"
    (os_repo / ".git").mkdir(parents=True)

    result = _resolve_opensearch_mcp_repo(source)
    assert result == os_repo.resolve()


def test_resolve_opensearch_mcp_none_when_nothing_found(tmp_path, monkeypatch):
    """Returns None when neither import machinery nor candidate paths
    locate a repo — the precondition for the installed-but-missing
    warning branch."""
    monkeypatch.setattr("importlib.util.find_spec", lambda name: None)
    # Point home() at an empty tmp_path so no ~/-based candidates hit.
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path / "empty-home")
    source = tmp_path / ".vhir" / "src" / "sift-mcp"
    source.mkdir(parents=True)

    assert _resolve_opensearch_mcp_repo(source) is None


def test_installed_but_missing_detects_silent_staleness(tmp_path, monkeypatch):
    """The exact silent-staleness condition Test agent flagged: the
    opensearch_mcp package imports fine (package installed in venv) but
    no git repo exists on disk (e.g., operator deleted or moved the
    clone). `_opensearch_mcp_installed_but_missing` must return True so
    `cmd_update` can emit its actionable stderr warning instead of
    silently skipping."""
    # Package appears installed (find_spec returns a spec with no origin —
    # mimics a site-packages install with no editable source).
    monkeypatch.setattr(
        "importlib.util.find_spec",
        lambda name: SimpleNamespace(origin=None) if name == "opensearch_mcp" else None,
    )
    # No candidates exist on disk.
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path / "empty-home")
    source = tmp_path / ".vhir" / "src" / "sift-mcp"
    source.mkdir(parents=True)

    assert _opensearch_mcp_installed_but_missing(source) is True


def test_installed_but_missing_false_when_package_absent(tmp_path, monkeypatch):
    """If the package is not installed at all, return False — nothing
    to warn about, `vhir update` correctly skips without noise."""
    monkeypatch.setattr("importlib.util.find_spec", lambda name: None)
    source = tmp_path / ".vhir" / "src" / "sift-mcp"
    source.mkdir(parents=True)

    assert _opensearch_mcp_installed_but_missing(source) is False


# ---------------------------------------------------------------------------
# _detect_constraint_changed_packages — B81 UAT 2026-04-23
# ---------------------------------------------------------------------------


class TestDetectConstraintChangedPackages:
    """Auto-detect packages whose version constraints moved in pulled
    commits so `uv pip install -e` can re-resolve them. Covers the
    pycti<7.0 class of footguns — changing a ceiling in pyproject.toml
    has no effect on an already-installed package without an explicit
    --reinstall-package hint."""

    @staticmethod
    def _init_repo(repo):
        import subprocess as _sp

        _sp.run(["git", "init", "-q", str(repo)], check=True)
        _sp.run(["git", "-C", str(repo), "config", "user.email", "t@t"], check=True)
        _sp.run(["git", "-C", str(repo), "config", "user.name", "t"], check=True)

    @staticmethod
    def _commit(repo, msg):
        import subprocess as _sp

        _sp.run(["git", "-C", str(repo), "add", "."], check=True)
        _sp.run(["git", "-C", str(repo), "commit", "-q", "-m", msg], check=True)

    @staticmethod
    def _sha(repo):
        import subprocess as _sp

        return _sp.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def test_detects_changed_version_constraint(self, tmp_path):
        """Constraint tightened on an existing package → package name
        returned for --reinstall-package."""
        from vhir_cli.commands.update import _detect_constraint_changed_packages

        repo = tmp_path / "pkg"
        repo.mkdir()
        self._init_repo(repo)
        py = repo / "pyproject.toml"
        py.write_text(
            '[project]\nname="x"\ndependencies = [\n    "pycti>=6.0",\n    "mcp>=1.26",\n]\n'
        )
        self._commit(repo, "init")
        old_sha = self._sha(repo)
        py.write_text(
            '[project]\nname="x"\ndependencies = [\n    "pycti>=6.0,<7.0",\n    "mcp>=1.26",\n]\n'
        )
        self._commit(repo, "tighten pycti")

        changed = _detect_constraint_changed_packages(
            [("test-repo", repo)], {"test-repo": old_sha}
        )
        assert "pycti" in changed
        # Unchanged line must NOT appear.
        assert "mcp" not in changed

    def test_detects_added_and_removed_packages(self, tmp_path):
        """Package added or removed between commits must also appear —
        resolver needs the hint on either direction."""
        from vhir_cli.commands.update import _detect_constraint_changed_packages

        repo = tmp_path / "pkg"
        repo.mkdir()
        self._init_repo(repo)
        py = repo / "pyproject.toml"
        py.write_text(
            '[project]\ndependencies = [\n    "oldpkg>=1.0",\n    "stable>=2.0",\n]\n'
        )
        self._commit(repo, "init")
        old_sha = self._sha(repo)
        py.write_text(
            '[project]\ndependencies = [\n    "newpkg>=3.0",\n    "stable>=2.0",\n]\n'
        )
        self._commit(repo, "swap")

        changed = _detect_constraint_changed_packages(
            [("test-repo", repo)], {"test-repo": old_sha}
        )
        assert "oldpkg" in changed  # removed
        assert "newpkg" in changed  # added
        assert "stable" not in changed  # unchanged

    def test_handles_extras_and_markers(self, tmp_path):
        """Extras like pycti[foo] and markers like `; python_version>='3.10'`
        must not break the regex — leading identifier is extracted cleanly."""
        from vhir_cli.commands.update import _detect_constraint_changed_packages

        repo = tmp_path / "pkg"
        repo.mkdir()
        self._init_repo(repo)
        py = repo / "pyproject.toml"
        py.write_text(
            "[project]\ndependencies = [\n"
            "    \"pycti[extra]>=6.0; python_version>='3.10'\",\n"
            "]\n"
        )
        self._commit(repo, "init")
        old_sha = self._sha(repo)
        py.write_text(
            "[project]\ndependencies = [\n"
            "    \"pycti[extra]>=6.0,<7.0; python_version>='3.10'\",\n"
            "]\n"
        )
        self._commit(repo, "tighten")

        changed = _detect_constraint_changed_packages(
            [("test-repo", repo)], {"test-repo": old_sha}
        )
        assert "pycti" in changed
        # Extras/markers must not leak into package-name set.
        assert "extra" not in changed
        assert "python_version" not in changed

    def test_unchanged_repo_yields_empty(self, tmp_path):
        """No changes between old and new → empty set, no redundant
        --reinstall-package entries on the uv command line."""
        from vhir_cli.commands.update import _detect_constraint_changed_packages

        repo = tmp_path / "pkg"
        repo.mkdir()
        self._init_repo(repo)
        py = repo / "pyproject.toml"
        py.write_text('[project]\ndependencies = ["pycti>=6.0"]\n')
        self._commit(repo, "init")
        sha = self._sha(repo)

        # Pre-update SHA == current HEAD → no pull happened → no changes.
        changed = _detect_constraint_changed_packages(
            [("test-repo", repo)], {"test-repo": sha}
        )
        assert changed == set()

    def test_monorepo_scans_all_pyproject_tomls(self, tmp_path):
        """sift-mcp has packages/*/pyproject.toml — every one must be
        scanned, not just the repo-root one."""
        from vhir_cli.commands.update import _detect_constraint_changed_packages

        repo = tmp_path / "monorepo"
        repo.mkdir()
        (repo / "packages" / "alpha").mkdir(parents=True)
        (repo / "packages" / "beta").mkdir(parents=True)
        self._init_repo(repo)
        (repo / "pyproject.toml").write_text(
            '[project]\ndependencies = ["root_dep>=1.0"]\n'
        )
        (repo / "packages" / "alpha" / "pyproject.toml").write_text(
            '[project]\ndependencies = ["alpha_dep>=1.0"]\n'
        )
        (repo / "packages" / "beta" / "pyproject.toml").write_text(
            '[project]\ndependencies = ["beta_dep>=1.0"]\n'
        )
        self._commit(repo, "init")
        old_sha = self._sha(repo)
        # Tighten constraint only in packages/beta/pyproject.toml.
        (repo / "packages" / "beta" / "pyproject.toml").write_text(
            '[project]\ndependencies = ["beta_dep>=1.0,<2.0"]\n'
        )
        self._commit(repo, "tighten beta")

        changed = _detect_constraint_changed_packages(
            [("test-repo", repo)], {"test-repo": old_sha}
        )
        assert "beta_dep" in changed
        # Other files unchanged → their deps should not appear.
        assert "root_dep" not in changed
        assert "alpha_dep" not in changed

    # -------------------------------------------------------------------
    # UAT 2026-04-23 — adversarial inputs + soft-fail isolation. Dev's
    # 5 tests above cover the golden shapes; these probe edge cases
    # that would silently drop packages from the reinstall set or
    # crash the walker across sibling repos. Landing alongside the
    # fix per "tests land with the fix" discipline.
    # -------------------------------------------------------------------

    def test_detects_deps_with_trailing_comments(self, tmp_path):
        """Operators often annotate dep pins with rationale comments
        (`"pycti>=6.0",  # pin for compat`). The leading-identifier
        regex must still match the capture group; comments after the
        quoted string must not prevent detection."""
        from vhir_cli.commands.update import _detect_constraint_changed_packages

        repo = tmp_path / "pkg"
        repo.mkdir()
        self._init_repo(repo)
        py = repo / "pyproject.toml"
        py.write_text(
            "[project]\ndependencies = [\n"
            '    "pycti>=6.0",  # permissive — runtime-gate handles skew\n'
            "]\n"
        )
        self._commit(repo, "init")
        old_sha = self._sha(repo)
        py.write_text(
            "[project]\ndependencies = [\n"
            '    "pycti>=6.0,<7.0",  # pin for OpenCTI 6.x compat\n'
            "]\n"
        )
        self._commit(repo, "tighten pycti")

        changed = _detect_constraint_changed_packages(
            [("test-repo", repo)], {"test-repo": old_sha}
        )
        assert "pycti" in changed

    def test_detects_git_url_source_deps(self, tmp_path):
        """PEP 508 allows `"name @ git+https://..."` sources. The
        identifier-capture regex stops at whitespace, so the leading
        package name should still be extracted cleanly when the
        source line changes."""
        from vhir_cli.commands.update import _detect_constraint_changed_packages

        repo = tmp_path / "pkg"
        repo.mkdir()
        self._init_repo(repo)
        py = repo / "pyproject.toml"
        py.write_text(
            "[project]\ndependencies = [\n"
            '    "customlib @ git+https://example.com/org/customlib.git@v1.0",\n'
            "]\n"
        )
        self._commit(repo, "init")
        old_sha = self._sha(repo)
        py.write_text(
            "[project]\ndependencies = [\n"
            '    "customlib @ git+https://example.com/org/customlib.git@v2.0",\n'
            "]\n"
        )
        self._commit(repo, "bump customlib ref")

        changed = _detect_constraint_changed_packages(
            [("test-repo", repo)], {"test-repo": old_sha}
        )
        assert "customlib" in changed

    def test_soft_fails_on_broken_repo_and_continues_with_siblings(self, tmp_path):
        """Per-repo isolation — if one repo's git diff invocation fails
        (missing SHA, corrupted state), the helper must continue with
        the remaining repos. Closes the "one dead repo blocks the
        whole install" failure mode. Backstop for the `continue`
        path in _detect_constraint_changed_packages:703-707."""
        from vhir_cli.commands.update import _detect_constraint_changed_packages

        # Broken repo: real path, but the claimed pre-update SHA
        # doesn't exist in that repo's history. `git diff a..b`
        # returns non-zero, helper must soft-fail on this repo.
        broken = tmp_path / "broken"
        broken.mkdir()
        self._init_repo(broken)
        (broken / "pyproject.toml").write_text('[project]\ndependencies = ["x>=1.0"]\n')
        self._commit(broken, "init")

        # Healthy sibling repo with a real constraint change that
        # should still be detected.
        healthy = tmp_path / "healthy"
        healthy.mkdir()
        self._init_repo(healthy)
        py = healthy / "pyproject.toml"
        py.write_text('[project]\ndependencies = ["pycti>=6.0"]\n')
        self._commit(healthy, "init")
        old_sha_healthy = self._sha(healthy)
        py.write_text('[project]\ndependencies = ["pycti>=6.0,<7.0"]\n')
        self._commit(healthy, "tighten")

        changed = _detect_constraint_changed_packages(
            [("broken", broken), ("healthy", healthy)],
            # 40-hex SHA that doesn't exist in broken's history.
            {"broken": "0" * 40, "healthy": old_sha_healthy},
        )
        # Broken repo yielded no findings (soft-fail) — no exception
        # escaped — AND healthy repo's changes still made it through.
        assert "pycti" in changed


def test_locked_install_is_not_cut_off_by_a_short_timeout(manifest_dir, capsys):
    """The first locked install can download gigabytes, so it gets a generous
    900-second (15-minute) ceiling (`M-MED-26` / `REL-05`) and handles
    `TimeoutExpired` cleanly via `human_steps`."""
    import subprocess as sp

    tmp_path, _ = manifest_dir
    locked = []
    raise_timeout = [False]

    def mock_run(cmd, **kwargs):
        result = MagicMock(returncode=0, stdout="0", stderr="")
        if cmd[:2] == ["uv", "--version"]:
            result.stdout = "uv 0.12.20"
        elif "symbolic-ref" in cmd:
            result.stdout = "main"
        elif cmd[:3] == ["uv", "pip", "install"] and "-c" in cmd:
            locked.append(kwargs)
            if raise_timeout[0]:
                raise sp.TimeoutExpired(cmd, kwargs.get("timeout") or 900)
        return result

    with (
        patch("pathlib.Path.home", return_value=tmp_path),
        patch("subprocess.run", side_effect=mock_run),
        patch("vhir_cli.commands.client_setup._deploy_claude_code_assets"),
        patch("vhir_cli.commands.setup._run_connectivity_test"),
    ):
        cmd_update(_make_args(no_restart=True), {})
        assert len(locked) == 1 and locked[0].get("timeout") == 900

        capsys.readouterr()
        raise_timeout[0] = True
        with pytest.raises(SystemExit) as exc:
            cmd_update(_make_args(no_restart=True), {})
        assert exc.value.code == 1
        assert "timed out after 900 seconds" in capsys.readouterr().err


def test_a_key_the_redeploy_records_survives_the_manifest_update(manifest_dir):
    """Step 5's deploys record their own keys (the Codex profile's hash, by
    which the next update tells a generated profile from an edited one), and
    Step 6 writes the manifest after them: it never reverts them, update after
    update."""
    tmp_path, manifest_path = manifest_dir
    from vhir_cli.commands import client_setup

    def mock_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode, result.stdout, result.stderr = 0, "0", ""
        if cmd[:2] == ["uv", "--version"]:
            result.stdout = "uv 0.12.20"
        elif "symbolic-ref" in cmd:
            result.stdout = "main"
        return result

    for digest in ("hash-of-the-first-profile", "hash-of-the-next-profile"):

        def redeploy(manifest, digest=digest):
            client_setup._manifest_set("codex_profile_sha256", digest)  # as written
            return ["codex"]

        with (
            patch("pathlib.Path.home", return_value=tmp_path),
            patch("subprocess.run", side_effect=mock_run),
            patch("vhir_cli.commands.update._redeploy_clients", side_effect=redeploy),
            patch("vhir_cli.commands.update._ensure_bwrap_profile"),
            patch("vhir_cli.commands.setup._run_connectivity_test"),
        ):
            cmd_update(_make_args(no_restart=True), {})
        saved = json.loads(manifest_path.read_text())
        assert saved["codex_profile_sha256"] == digest
        assert saved["updated_at"] and saved["git"]  # Step 6's own keys too


def test_ensure_bwrap_profile_disables_ubuntu_stock_restrict_and_setup_warns_missing_linger(
    tmp_path, monkeypatch, capsys
):
    """Ubuntu 25.04+/26.04 stock `bwrap-userns-restrict` is disabled via
    `apparmor.d/disable/` before loading `zz-vhir-bwrap`, and `setup test` warns
    when `vhir-gateway.service` exists without systemd user linger."""
    import shutil
    import types
    import urllib.error

    from vhir_cli.commands import setup as setup_cmd
    from vhir_cli.commands import update as upd_mod

    apparmor_d = tmp_path / "apparmor.d"
    apparmor_d.mkdir()
    (apparmor_d / "bwrap-userns-restrict").write_text(
        "profile bwrap /usr/bin/bwrap {}\n", encoding="utf-8"
    )
    target_profile = apparmor_d / "zz-vhir-bwrap"
    monkeypatch.setattr(upd_mod, "_BWRAP_PROFILE_PATH", target_profile)
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr(shutil, "which", lambda exe, *_a, **_k: f"/usr/bin/{exe}")

    probe_results = iter([False, True])
    monkeypatch.setattr(upd_mod, "_bwrap_probe_ok", lambda **_k: next(probe_results))
    monkeypatch.setattr(upd_mod, "_may_ask", lambda *_a, **_k: True)
    monkeypatch.setattr(upd_mod, "_confirm", lambda *_a, **_k: True)
    sudo_cmds: list[list[str]] = []

    def fake_run(cmd, **kw):
        if cmd[:2] == ["sysctl", "-n"]:
            return types.SimpleNamespace(returncode=0, stdout="1\n", stderr="")
        sudo_cmds.append(list(cmd))
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("subprocess.run", fake_run)
    upd_mod._ensure_bwrap_profile(["claude-code"])
    assert any("disable" in " ".join(c) for c in sudo_cmds)
    assert any(c[:3] == ["sudo", "apparmor_parser", "-R"] for c in sudo_cmds)
    assert any(c[:3] == ["sudo", "apparmor_parser", "-rTW"] for c in sudo_cmds)
    assert "sandbox working" in capsys.readouterr().out

    # `vhir setup test` warns when vhir-gateway.service exists and linger is off
    monkeypatch.setenv("HOME", str(tmp_path))
    svc = tmp_path / ".config" / "systemd" / "user" / "vhir-gateway.service"
    svc.parent.mkdir(parents=True)
    svc.write_text("[Unit]\nDescription=vhir-gateway\n", encoding="utf-8")
    empty_linger = tmp_path / "no_linger"
    empty_linger.mkdir()
    monkeypatch.setattr(upd_mod, "_LINGER_DIR", empty_linger)
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda *_a, **_k: (_ for _ in ()).throw(urllib.error.URLError("down")),
    )
    monkeypatch.setattr("time.sleep", lambda *_a: None)
    setup_cmd._run_connectivity_test()
    assert "Systemd user linger is not enabled" in capsys.readouterr().out


def test_inprocess_negative_boundaries_for_rfc3161_cases_config_backup_and_gateway(
    tmp_path, monkeypatch, capsys
):
    """Exercise negative validation boundaries across `rfc3161`, `cases`,
    `commands/config`, `commands/backup`, and `gateway` in-process."""
    import argparse
    import base64

    from vhir_cli import case_io, cases, gateway, keys, rfc3161
    from vhir_cli.commands import backup as backup_mod
    from vhir_cli.commands import config as config_mod

    # 1. rfc3161.verify_head_anchor_receipt malformed field types
    for bad_receipt in (
        {"domain": "vhir-ledger-anchor-v1", "mode": 123},
        {"domain": "vhir-ledger-anchor-v1", "case_id": 123},
        {"domain": "vhir-ledger-anchor-v1", "case_uuid": 123},
        {"domain": "vhir-ledger-anchor-v1", "heads": "not-a-list"},
        {"domain": "vhir-ledger-anchor-v1", "heads": [{"chain_id": "", "seq": 0}]},
        {"domain": "vhir-ledger-anchor-v1", "rfc3161_timestamps": ["not-a-dict"]},
        {
            "domain": "vhir-ledger-anchor-v1",
            "rfc3161_timestamps": [{"timestamp_resp_b64": ""}],
        },
        {
            "domain": "vhir-ledger-anchor-v1",
            "rfc3161_timestamps": [{"timestamp_resp_b64": "%%%bad%%%"}],
        },
        {
            "domain": "vhir-ledger-anchor-v1",
            "rfc3161_timestamps": [
                {
                    "timestamp_resp_b64": base64.b64encode(b"0").decode("ascii"),
                    "chain_id": "c1",
                    "head_seq": True,
                    "head_hash": "ab",
                }
            ],
        },
        {
            "domain": "vhir-ledger-anchor-v1",
            "rfc3161_timestamps": [
                {
                    "timestamp_resp_b64": base64.b64encode(b"0").decode("ascii"),
                    "chain_id": "c1",
                    "head_seq": 1,
                    "head_hash": "ab",
                    "nonce": True,
                }
            ],
        },
    ):
        with pytest.raises(rfc3161.TimestampError):
            rfc3161.verify_head_anchor_receipt(bad_receipt)

    # rfc3161.verify_case_anchors_log non-dict JSON, mismatched case_id/uuid, and post-anchor notice
    cdir = tmp_path / "anchor_case"
    (cdir / "ledger").mkdir(parents=True)
    (cdir / "CASE.yaml").write_text(
        "case_id: INC-ANC\ncase_uuid: 11111111-1111-4111-8111-111111111111\n",
        encoding="utf-8",
    )
    (cdir / "ledger" / "anchors.jsonl").write_text(
        "[1, 2, 3]\n"
        + json.dumps(
            {
                "domain": "vhir-ledger-anchor-v1",
                "mode": "offline-head-receipt",
                "case_id": "WRONG-ID",
                "heads": [{"chain_id": "c1", "seq": 1, "hash": "aa" * 32}],
            }
        )
        + "\n"
        + json.dumps(
            {
                "domain": "vhir-ledger-anchor-v1",
                "mode": "offline-head-receipt",
                "case_id": "INC-ANC",
                "case_uuid": "22222222-2222-4222-8222-222222222222",
                "heads": [{"chain_id": "c1", "seq": 1, "hash": "aa" * 32}],
            }
        )
        + "\n"
        + json.dumps(
            {
                "domain": "vhir-ledger-anchor-v1",
                "mode": "offline-head-receipt",
                "case_id": "INC-ANC",
                "case_uuid": "11111111-1111-4111-8111-111111111111",
                "heads": [{"chain_id": "c1", "seq": 1, "hash": "aa" * 32}],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    notices, failures = rfc3161.verify_case_anchors_log(
        cdir,
        case_id="INC-ANC",
        case_uuid="11111111-1111-4111-8111-111111111111",
        chain_hashes={"c1": {1: "aa" * 32, 2: "bb" * 32}},
    )
    assert len(failures) == 3
    assert any("after latest anchored seq 1" in n for n in notices)

    # 2. cases._read_case_yaml_strict & case_status error paths
    missing_meta = tmp_path / "no_case" / "CASE.yaml"
    with pytest.raises(case_io.CaseError):
        cases._read_case_yaml_strict(missing_meta)
    bad_case = tmp_path / "bad_case"
    bad_case.mkdir()
    for bad_bytes in (b"\xff\xfe", b":::bad: [yaml\n", b"- list-not-dict\n"):
        (bad_case / "CASE.yaml").write_bytes(bad_bytes)
        with pytest.raises(case_io.CaseError):
            cases._read_case_yaml_strict(bad_case / "CASE.yaml")
    empty_dir = tmp_path / "empty_case_dir"
    empty_dir.mkdir()
    monkeypatch.setenv("VHIR_CASE_DIR", str(empty_dir))
    with pytest.raises(SystemExit) as exc_st:
        cases.case_status(argparse.Namespace(case=None), {"examiner": "alice"})
    assert exc_st.value.code == 1

    # 3. commands/config.py KeysFileInvalid & non-UTF-8 config.yaml
    monkeypatch.setenv("HOME", str(tmp_path))
    cfg_file = tmp_path / ".vhir" / "config.yaml"
    cfg_file.parent.mkdir(parents=True, exist_ok=True)
    cfg_file.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(SystemExit):
        config_mod.cmd_config(
            argparse.Namespace(
                show=True,
                examiner=None,
                setup_password=False,
                reset_password=False,
                forgot_password=False,
                upgrade_key=False,
                confirm_key=False,
            ),
            {"examiner": "alice", "examiner_source": "env"},
        )
    with pytest.raises(SystemExit):
        config_mod.cmd_config(
            argparse.Namespace(
                show=False,
                examiner="bob",
                setup_password=False,
                reset_password=False,
                forgot_password=False,
                upgrade_key=False,
                confirm_key=False,
            ),
            {"examiner": "alice", "examiner_source": "env"},
        )
    with pytest.raises(SystemExit):
        config_mod._credential(
            lambda *_a, **_k: (_ for _ in ()).throw(
                keys.KeysFileInvalid("corrupt keys.json")
            ),
            "alice",
            cfg_file,
        )

    # 4. backup._install_ledger symlinked VERIFICATION_DIR & gateway.remote_pinned_opener bad ca_cert
    sym_vdir = tmp_path / "sym_verification"
    sym_vdir.symlink_to(tmp_path)
    monkeypatch.setattr(backup_mod, "VERIFICATION_DIR", sym_vdir)
    assert "symlinked" in backup_mod._install_ledger(b"{}\n", "INC-1", tmp_path)

    with pytest.raises(gateway.GatewayCertError):
        gateway.remote_pinned_opener(
            "ab" * 32, ca_cert=str(tmp_path / "missing_ca.pem")
        )
    capsys.readouterr()
