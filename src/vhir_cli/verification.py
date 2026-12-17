"""The 0.6 approval records: /var/lib/vhir/verification/{case-id}.jsonl.

0.6 wrote one HMAC line per approval here, keyed by the stored password hash,
so anyone who could read that file could make lines it accepted. 0.6.4 never
writes this file: every decision is a signed line in the case's ledger
(vhir_cli.ledger). Verify reads these records only to show 0.6 approvals as
"approved before 0.6.4 (before signing)"; once a case has its first signed line,
its 0.6 records are fixed by length and hash in that line. This module keeps
the folder's location and the reader backup uses.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

VERIFICATION_DIR = Path("/var/lib/vhir/verification")
PBKDF2_ITERATIONS = 600_000


def _validate_case_id(case_id: str) -> None:
    """Validate case_id to prevent path traversal and dot-segment collisions."""
    if not case_id:
        raise ValueError("Case ID cannot be empty")
    if (
        case_id == "."
        or ".." in case_id
        or "/" in case_id
        or "\\" in case_id
        or any(ord(c) < 32 or ord(c) == 127 for c in case_id)
    ):
        raise ValueError(f"Invalid case ID (path traversal characters): {case_id}")


def read_ledger(case_id: str) -> list[dict[str, Any]]:
    """Read all entries from verification ledger."""
    _validate_case_id(case_id)
    path = VERIFICATION_DIR / f"{case_id}.jsonl"
    if not path.exists():
        return []
    entries: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    entries.append(parsed)
            except json.JSONDecodeError:
                continue
    return entries
