"""Tier-1 forensic environment, tool-binary, instruction-hash, and AI-client
metadata capture (`M-MED-48` / `CV-06` — NIST AI 600-1 & SWGDE `18-Q-001`).

All probes are strictly passive and filesystem-only (never executing arbitrary
`<tool> --version` binaries), safe for air-gapped forensic workstations.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vhir_cli import __version__
from vhir_cli._platform import (
    O_CLOEXEC,
    O_NOFOLLOW,
    O_NONBLOCK,
    is_reparse_or_symlink,
)

_MAX_TOOL_HASH_BYTES = 64 << 20  # 64 MiB ceiling for passive binary hashing
_HASH_CHUNK = 1 << 20


def _hash_followed_regular(
    path: Path, max_bytes: int | None = None
) -> tuple[str, int] | None:
    """Hash a regular file (following executable symlinks such as `/usr/bin/python3`)
    using `O_NONBLOCK` + `S_ISREG` so FIFOs and devices are never read."""
    try:
        fd = os.open(path, os.O_RDONLY | O_NONBLOCK | O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if max_bytes is not None and st.st_size > max_bytes:
            return None
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, _HASH_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                return None
            digest.update(chunk)
        return digest.hexdigest(), total
    except OSError:
        return None
    finally:
        os.close(fd)


def resolve_tool_metadata(program: str) -> dict[str, Any]:
    """Return passive binary provenance (`executable`, `executable_sha256`,
    `executable_bytes`) for `program` without executing it."""
    if not program:
        return {}
    found = program if os.path.sep in program else shutil.which(program)
    if not found:
        return {"program": program}
    resolved = Path(os.path.realpath(found))
    meta: dict[str, Any] = {"program": program, "executable": str(resolved)}
    hashed = _hash_followed_regular(resolved, max_bytes=_MAX_TOOL_HASH_BYTES)
    if hashed is not None:
        meta["executable_sha256"] = hashed[0]
        meta["executable_bytes"] = hashed[1]
    return meta


def instruction_file_hashes(case_dir: Path | None = None) -> dict[str, str]:
    """Compute SHA-256 digests of active AI instruction files (`CLAUDE.md`,
    `AGENTS.md`) present in `case_dir` or user config directories."""
    candidates: list[tuple[str, Path]] = []
    if case_dir is not None:
        cdir = Path(case_dir)
        candidates.extend(
            [
                ("case/CLAUDE.md", cdir / "CLAUDE.md"),
                ("case/AGENTS.md", cdir / "AGENTS.md"),
            ]
        )
    home = Path.home()
    candidates.extend(
        [
            ("~/.claude/CLAUDE.md", home / ".claude" / "CLAUDE.md"),
            ("~/.codex/AGENTS.md", home / ".codex" / "AGENTS.md"),
        ]
    )
    hashes: dict[str, str] = {}
    for label, path in candidates:
        if not path.exists():
            continue
        hashed = _hash_followed_regular(path, max_bytes=4 << 20)
        if hashed is not None:
            hashes[label] = hashed[0]
    return hashes


def _read_strict_regular_lines(path: Path) -> list[str]:
    if is_reparse_or_symlink(path):
        return []
    try:
        fd = os.open(path, os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    except OSError:
        return []
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return []
        chunks: list[bytes] = []
        while True:
            buf = os.read(fd, _HASH_CHUNK)
            if not buf:
                break
            chunks.append(buf)
        return b"".join(chunks).decode("utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []
    finally:
        os.close(fd)


def observed_ai_clients(case_dir: Path | None) -> list[dict[str, str]]:
    """Extract distinct AI client / model / MCP server identifiers recorded in
    `<case_dir>/audit/*.jsonl`."""
    if case_dir is None:
        return []
    audit_dir = Path(case_dir) / "audit"
    if not audit_dir.is_dir():
        return []
    seen: dict[tuple[str, str, str], dict[str, str]] = {}
    for jsonl_file in sorted(audit_dir.glob("*.jsonl")):
        for raw_line in _read_strict_regular_lines(jsonl_file):
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict):
                continue
            client = str(entry.get("client") or entry.get("source") or "").strip()
            model = str(entry.get("model") or "").strip()
            mcp = str(
                entry.get("mcp_server") or entry.get("mcp") or jsonl_file.stem
            ).strip()
            if client or model:
                key = (client, model, mcp)
                if key not in seen:
                    rec: dict[str, str] = {}
                    if client:
                        rec["client"] = client
                    if model:
                        rec["model"] = model
                    if mcp:
                        rec["mcp"] = mcp
                    seen[key] = rec
    return list(seen.values())


def collect_case_environment(case_dir: Path | None = None) -> dict[str, Any]:
    """Capture courtroom reproducibility metadata for `CASE.yaml` and exports."""
    env: dict[str, Any] = {
        "vhir_version": __version__,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "captured_at": datetime.now(UTC).isoformat(),
    }
    instr = instruction_file_hashes(case_dir)
    if instr:
        env["instruction_sha256"] = instr
    clients = observed_ai_clients(case_dir)
    if clients:
        env["observed_clients"] = clients
    return env


__all__ = [
    "collect_case_environment",
    "instruction_file_hashes",
    "observed_ai_clients",
    "resolve_tool_metadata",
]
