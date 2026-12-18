"""Tier-1 control state query bridge (zero upward imports into ``commands/``).

Provides read-only filesystem checks and pluggable callbacks so Tier-2
``vhir_cli.controls`` can query Claude Code and Codex control deployment
status without importing ``vhir_cli.commands.*``.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path

CODEX_REQUIREMENTS = Path("/etc/codex/requirements.toml")
CODEX_MARKER = "# managed-by: valhuntir"

_claude_checker: Callable[[Path], tuple[bool, bool]] | None = None
_codex_checker: Callable[[], str] | None = None


def register_claude_checker(fn: Callable[[Path], tuple[bool, bool]]) -> None:
    """Register the full template-aware Claude Code settings checker."""
    global _claude_checker
    _claude_checker = fn


def register_codex_checker(fn: Callable[[], str]) -> None:
    """Register the full template-aware Codex managed-requirements checker."""
    global _codex_checker
    _codex_checker = fn


def claude_settings_applied(path: Path) -> tuple[bool, bool]:
    """Return ``(controls_on, sandbox_off)`` for Claude Code ``settings.json``."""
    if _claude_checker is not None:
        return _claude_checker(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, False
    if not isinstance(data, dict):
        return False, False
    perms = data.get("permissions")
    deny = perms.get("deny") if isinstance(perms, dict) else None
    sandbox = data.get("sandbox")
    hooks = data.get("hooks")
    if not (
        isinstance(deny, list)
        and "Edit(**/findings.json)" in deny
        and "Read(//var/lib/vhir/**)" in deny
        and isinstance(sandbox, dict)
        and sandbox.get("enabled") is True
        and isinstance(hooks, dict)
        and "PreToolUse" in hooks
        and "PostToolUse" in hooks
    ):
        return False, False
    sandbox_off = sandbox.get("failIfUnavailable") is False
    return True, sandbox_off


def codex_not_applied() -> str:
    """Return reason why Codex managed controls are not in effect, or ``""``."""
    if sys.platform == "win32":
        return (
            "CODEX CONTROLS OFF: Windows has no /etc/codex/requirements.toml "
            "managed layer; profile settings are user-switchable"
        )
    if _codex_checker is not None:
        return _codex_checker()
    setup = "run vhir setup client --client=codex"
    try:
        text = CODEX_REQUIREMENTS.read_text(encoding="utf-8")
    except FileNotFoundError:
        return (
            f"CODEX CONTROLS OFF: {CODEX_REQUIREMENTS} isn't installed; "
            f"{setup} to turn them on"
        )
    except OSError:
        return (
            f"{CODEX_REQUIREMENTS} is an administrator's own file; Valhuntir doesn't "
            "check what it requires (merge the block setup prints to have its controls)"
        )
    if CODEX_MARKER not in text.splitlines()[:3]:
        return (
            f"{CODEX_REQUIREMENTS} is an administrator's own file; Valhuntir doesn't "
            "check what it requires (merge the block setup prints to have its controls)"
        )
    return ""


def wintools_configured(home: Path | None = None) -> bool:
    """Return True if Samba sharing is configured in ``~/.vhir/samba.yaml``."""
    import yaml

    base = Path.home() if home is None else home
    samba_yaml = base / ".vhir" / "samba.yaml"
    if not samba_yaml.is_file():
        return False
    try:
        doc = yaml.safe_load(samba_yaml.read_text(encoding="utf-8"))
        return bool(isinstance(doc, dict) and doc.get("share_name"))
    except Exception:  # noqa: BLE001
        return False


SAFE_PACKAGE_FLOORS: dict[str, tuple[int, int, int]] = {
    "cryptography": (50, 0, 2),
    "mcp": (1, 30, 0),
    "pyyaml": (6, 0, 3),
    "requests": (2, 33, 0),
}

UNPATCHED_TRANSITIVE_MAX: dict[str, tuple[tuple[int, int, int], str]] = {
    "orjson": (
        (3, 13, 0),
        "CVE-2026-111182, CVE-2026-111186, CVE-2026-111189, CVE-2026-120506",
    ),
    "chromadb": (
        (1, 5, 9),
        "CVE-2026-45829, CVE-2026-45830, CVE-2026-45831, CVE-2026-45833",
    ),
}


def _parse_ver_triplet(raw: str) -> tuple[int, int, int] | None:
    import re

    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", raw.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def _venv_site_dirs(venv_python: str) -> list[Path]:
    py_path = Path(venv_python)
    venv_root = py_path.parent.parent
    candidates: list[Path] = []
    lib_dir = venv_root / "lib"
    if lib_dir.is_dir():
        candidates.extend(sorted(lib_dir.glob("python*/site-packages")))
    win_site = venv_root / "Lib" / "site-packages"
    if win_site.is_dir():
        candidates.append(win_site)
    return [p for p in candidates if p.is_dir()]


def audit_venv_security(
    venv_python: str,
    *,
    site_dirs: list[Path] | None = None,
) -> tuple[list[str], list[str]]:
    """Inspect installed distributions in ``venv_python`` without subprocesses.

    Returns ``(floor_violations, transitive_advisories)`` as human-readable
    remediation strings. If ``venv_python`` has no readable ``site-packages``
    (e.g. a mock test directory), returns ``([], [])``.
    """
    import importlib.metadata

    dirs = _venv_site_dirs(venv_python) if site_dirs is None else site_dirs
    if not dirs:
        return [], []
    found: dict[str, tuple[str, tuple[int, int, int]]] = {}
    for dist in importlib.metadata.distributions(path=[str(d) for d in dirs]):
        raw_name = getattr(dist, "name", "") or ""
        if not raw_name:
            continue
        norm = raw_name.strip().lower().replace("_", "-")
        ver_str = dist.version or ""
        ver = _parse_ver_triplet(ver_str)
        if ver is not None:
            found[norm] = (ver_str, ver)

    violations: list[str] = []
    for pkg, floor in sorted(SAFE_PACKAGE_FLOORS.items()):
        if pkg in found:
            ver_str, ver = found[pkg]
            if ver < floor:
                floor_str = ".".join(map(str, floor))
                violations.append(
                    f"SECURITY FLOOR FAILED: {pkg} {ver_str} < {floor_str}"
                )

    advisories: list[str] = []
    flagged: list[str] = []
    for pkg, (max_vuln, cves) in sorted(UNPATCHED_TRANSITIVE_MAX.items()):
        if pkg in found:
            ver_str, ver = found[pkg]
            if ver <= max_vuln:
                flagged.append(f"{pkg} {ver_str} ({cves})")
    if flagged:
        advisories.append(
            "Security advisory (rag-mcp transitive dependencies with active "
            f"upstream CVEs): {'; '.join(flagged)}. Keep rag-mcp bound exclusively "
            "to trusted local inputs, or isolate/remove optional RAG packages with: "
            f"uv pip uninstall --python {venv_python} rag-mcp chromadb orjson"
        )
    return violations, advisories
