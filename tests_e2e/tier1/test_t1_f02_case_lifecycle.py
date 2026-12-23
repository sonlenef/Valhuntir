"""Tier 1 (F02): Case Lifecycle (`vhir case init/activate/list/status/close/reopen`)."""

from __future__ import annotations

import json
import shutil
import stat

import yaml

from tests_e2e.helpers import (
    VhirEnv,
    make_draft_finding,
    make_draft_timeline,
    stage_case_records,
)


def test_case_init_creates_layout_protected_modes_and_active_pointer(
    vhir_env: VhirEnv,
) -> None:
    """`vhir case init` scaffolds flat case layout, `0o444` records, and `active_case`."""
    res = vhir_env.run_cli(
        "case",
        "init",
        "Ransomware Response",
        "--case-id",
        "INC-2026-0101",
        "--description",
        "Finance server encryption incident",
        examiner="alice",
    )
    assert res.returncode == 0, res.combined
    assert "Case initialized: INC-2026-0101" in res.stdout

    case_dir = vhir_env.cases_dir / "INC-2026-0101"
    for sub in ("evidence", "extractions", "reports", "audit"):
        assert (case_dir / sub).is_dir()

    meta = yaml.safe_load((case_dir / "CASE.yaml").read_text(encoding="utf-8"))
    assert meta["case_id"] == "INC-2026-0101"
    assert meta["name"] == "Ransomware Response"
    assert meta["description"] == "Finance server encryption incident"
    assert meta["status"] == "open"
    assert meta["examiner"] == "alice"
    assert isinstance(meta.get("created"), str) and meta["created"]

    assert json.loads((case_dir / "findings.json").read_text()) == []
    assert json.loads((case_dir / "timeline.json").read_text()) == []
    assert json.loads((case_dir / "todos.json").read_text()) == []
    assert json.loads((case_dir / "evidence.json").read_text()) == {"files": []}

    assert stat.S_IMODE((case_dir / "findings.json").stat().st_mode) == 0o444
    assert stat.S_IMODE((case_dir / "timeline.json").stat().st_mode) == 0o444

    active_ptr = (vhir_env.home_dir / ".vhir" / "active_case").read_text().strip()
    assert active_ptr == str(case_dir.resolve())


def test_case_activate_switches_active_case_between_multiple_cases(
    vhir_env: VhirEnv,
) -> None:
    """`vhir case activate` switches `~/.vhir/active_case` cleanly between cases."""
    case_a = vhir_env.init_case("INC-2026-0201", name="Case Alpha")
    case_b = vhir_env.init_case("INC-2026-0202", name="Case Beta")

    active_file = vhir_env.home_dir / ".vhir" / "active_case"
    assert active_file.read_text().strip() == str(case_b.resolve())

    act = vhir_env.run_cli("case", "activate", "INC-2026-0201")
    assert act.returncode == 0, act.combined
    assert "Active case: INC-2026-0201" in act.stdout
    assert active_file.read_text().strip() == str(case_a.resolve())


def test_case_list_displays_all_cases_with_active_marker(vhir_env: VhirEnv) -> None:
    """`vhir case list` enumerates cases under `VHIR_CASES_DIR` and marks active."""
    vhir_env.init_case("INC-2026-0301", name="Phishing Triage")
    vhir_env.init_case("INC-2026-0302", name="Cloud Intrusion")

    listed = vhir_env.run_cli("case", "list")
    assert listed.returncode == 0, listed.combined
    assert "INC-2026-0301" in listed.stdout
    assert "Phishing Triage" in listed.stdout
    assert "INC-2026-0302" in listed.stdout
    assert "Cloud Intrusion (active)" in listed.stdout


def test_case_status_reports_draft_approved_and_todo_counts(
    vhir_env: VhirEnv,
) -> None:
    """`vhir case status` accurately summarizes findings, timeline, and open TODOs."""
    case_dir = vhir_env.init_case("INC-2026-0401", name="Endpoint Triage")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding("F-alice-001", title="Approved Finding"),
            make_draft_finding("F-alice-002", title="Draft Finding"),
        ],
        timeline=[make_draft_timeline("T-alice-001")],
    )
    app = vhir_env.approve_ids("F-alice-001")
    assert app.returncode == 0, app.combined

    td = vhir_env.run_cli("todo", "add", "Check persistence keys", "--priority", "high")
    assert td.returncode == 0, td.combined

    st = vhir_env.run_cli("case", "status")
    assert st.returncode == 0, st.combined
    assert "Case: INC-2026-0401" in st.stdout
    assert "Findings: 2 (1 draft, 1 approved, 0 rejected)" in st.stdout
    assert "Timeline: 1 (1 draft, 0 approved, 0 rejected)" in st.stdout
    assert "TODOs:    1 open / 1 total" in st.stdout


def test_case_close_and_reopen_roundtrip(vhir_env: VhirEnv) -> None:
    """`vhir case close` marks case closed & writes ledger copies; `reopen` restores open."""
    case_dir = vhir_env.init_case("INC-2026-0501", name="Closable Case")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    closed = vhir_env.run_cli(
        "case",
        "close",
        "INC-2026-0501",
        "--summary",
        "All findings verified and archived",
        stdin_text="y\n",
    )
    assert closed.returncode == 0, closed.combined
    assert "Case INC-2026-0501 closed." in closed.stdout

    meta_closed = yaml.safe_load((case_dir / "CASE.yaml").read_text(encoding="utf-8"))
    assert meta_closed["status"] == "closed"
    assert meta_closed["close_summary"] == "All findings verified and archived"
    assert (case_dir / "ledger").is_dir()
    assert not (vhir_env.home_dir / ".vhir" / "active_case").exists()

    reopened = vhir_env.run_cli("case", "reopen", "INC-2026-0501")
    assert reopened.returncode == 0, reopened.combined
    assert "reopened and set as active" in reopened.stdout

    meta_reopened = yaml.safe_load((case_dir / "CASE.yaml").read_text(encoding="utf-8"))
    assert meta_reopened["status"] == "open"
    assert "close_summary" not in meta_reopened
    assert (vhir_env.home_dir / ".vhir" / "active_case").is_file()


def test_case_new_identity_mints_distinct_uuid_for_copied_case(
    vhir_env: VhirEnv,
) -> None:
    """`vhir case new-identity` assigns a fresh `case_uuid` (or reports `sift-common` requirement off-SIFT)."""
    orig_dir = vhir_env.init_case("INC-2026-0601", name="Original Case")
    orig_meta = yaml.safe_load((orig_dir / "CASE.yaml").read_text())

    copy_dir = vhir_env.cases_dir / "INC-2026-0601-copy"
    shutil.copytree(orig_dir, copy_dir)

    res = vhir_env.run_cli("case", "new-identity", "INC-2026-0601-copy")
    if "sift-common" in res.stderr:
        assert res.returncode == 1
        assert "Traceback" not in res.combined
    else:
        assert res.returncode == 0, res.combined
        assert "now has its own identity:" in res.stdout
        new_uuid = yaml.safe_load((copy_dir / "CASE.yaml").read_text())["case_uuid"]
        assert isinstance(new_uuid, str) and new_uuid != orig_meta.get("case_uuid")
