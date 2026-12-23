"""Tier 2 (F11): Corrupt `todos.json` Non-Destructive Refusal (`REL-01`), Audit Limits (`F-12`) & Symlink/FIFO Logs."""

from __future__ import annotations

import json
import os

from tests_e2e.helpers import VhirEnv


def test_todo_mutations_refuse_corrupt_todos_json_without_wiping_it(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-09` (`REL-01`): `vhir todo add/complete/update` refuse corrupt `todos.json` without overwriting it."""
    case_dir = vhir_env.init_case("INC-2026-21101")
    todos_path = case_dir / "todos.json"
    corrupt_bytes = b'[{"todo_id": "TODO-alice-001", "description": "CRITICAL LEAD"'
    todos_path.write_bytes(corrupt_bytes)

    r_add = vhir_env.run_cli("todo", "add", "Would wipe file if unpatched")
    assert r_add.returncode != 0, r_add.combined
    assert todos_path.read_bytes() == corrupt_bytes

    r_comp = vhir_env.run_cli("todo", "complete", "TODO-alice-001")
    assert r_comp.returncode != 0
    assert todos_path.read_bytes() == corrupt_bytes

    r_upd = vhir_env.run_cli("todo", "update", "TODO-alice-001", "--note", "test")
    assert r_upd.returncode != 0
    assert todos_path.read_bytes() == corrupt_bytes


def test_todo_complete_and_update_nonexistent_id_exit_nonzero(
    vhir_env: VhirEnv,
) -> None:
    """Completing or updating an unknown `TODO-*` ID exits `1` cleanly."""
    vhir_env.init_case("INC-2026-21102")
    r1 = vhir_env.run_cli("todo", "complete", "TODO-alice-999")
    assert r1.returncode == 1
    assert "TODO not found" in r1.stderr

    r2 = vhir_env.run_cli("todo", "update", "TODO-alice-999", "--priority", "high")
    assert r2.returncode == 1
    assert "TODO not found" in r2.stderr


def test_audit_log_and_review_audit_handle_zero_and_negative_limits_safely(
    vhir_env: VhirEnv,
) -> None:
    """`M-MED-25` (`F-12`): `audit log` and `review --audit` reject or clamp `<= 0` limits safely."""
    case_dir = vhir_env.init_case("INC-2026-21103")
    (case_dir / "audit" / "forensic-mcp.jsonl").write_text(
        "\n".join(
            json.dumps(
                {
                    "ts": f"2026-12-16T08:0{i}:00Z",
                    "tool": "record_finding",
                    "examiner": "alice",
                    "audit_id": f"forensic-alice-00{i}",
                }
            )
            for i in range(1, 5)
        )
        + "\n",
        encoding="utf-8",
    )

    neg_audit = vhir_env.run_cli("audit", "log", "--limit", "-3")
    assert neg_audit.returncode != 0

    rev_neg = vhir_env.run_cli("review", "--audit", "--limit", "-1")
    assert "Traceback" not in rev_neg.combined
    # Must either reject `--limit -1` non-zero OR show all/clamped entries — never slice `entries[-(-1):]` dropping entry 1!
    if rev_neg.returncode == 0:
        assert "forensic-alice-001" in rev_neg.stdout


def test_audit_log_refuses_symlinked_and_fifo_audit_jsonl_without_hanging(
    vhir_env: VhirEnv,
) -> None:
    """`vhir audit log` never follows a symlinked `audit/*.jsonl` or blocks on a FIFO."""
    case_dir = vhir_env.init_case("INC-2026-21104")
    outside_log = vhir_env.root / "secret_outside.jsonl"
    outside_log.write_text(
        json.dumps(
            {
                "ts": "2026-12-16T09:00:00Z",
                "tool": "EXFILTRATED_TOOL_SECRET",
                "examiner": "root",
                "audit_id": "secret-001",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    (case_dir / "audit" / "symlinked.jsonl").symlink_to(outside_log)
    os.mkfifo(case_dir / "audit" / "pipe.jsonl")

    res = vhir_env.run_cli("audit", "log", timeout=8.0)
    assert res.returncode == 0, res.combined
    assert "EXFILTRATED_TOOL_SECRET" not in res.stdout
    assert "symbolic link" in res.stderr or "could not read" in res.stderr.lower()


def test_audit_without_subcommand_exits_nonzero_with_usage(vhir_env: VhirEnv) -> None:
    """`vhir audit` with no subcommand prints usage and exits `1`."""
    vhir_env.init_case("INC-2026-21105")
    res = vhir_env.run_cli("audit")
    assert res.returncode == 1
    assert "Usage: vhir audit" in res.stderr
