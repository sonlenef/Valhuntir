"""Tier 1 (F08): Case Reporting Profiles, `--save` under `reports/` & IOC Defanging."""

from __future__ import annotations

import json

from tests_e2e.helpers import (
    VhirEnv,
    make_draft_finding,
    make_draft_ioc,
    make_draft_timeline,
    stage_case_records,
)


def _setup_approved_case(vhir_env: VhirEnv, case_id: str) -> None:
    case_dir = vhir_env.init_case(case_id, name="Reporting Verification Case")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                title="Cobalt Strike HTTPS Beacon",
                observation="Host contacted https://c2.evil-actor.example/stage and 198.51.100.42",
                iocs=[
                    {"type": "url", "value": "https://c2.evil-actor.example/stage"},
                    {"type": "ipv4-addr", "value": "198.51.100.42"},
                    {"type": "ipv4-addr", "value": "10.10.5.4"},
                ],
            ),
            make_draft_finding(
                "F-alice-002",
                title="Unverified Draft Hypothesis",
                observation="Draft item should not be counted as approved",
            ),
        ],
        timeline=[
            make_draft_timeline(
                "T-alice-001",
                timestamp="2026-12-15T12:00:00Z",
                description="Beacon callback to https://c2.evil-actor.example/stage",
            ),
            make_draft_timeline(
                "T-alice-002",
                timestamp="2026-12-16T18:00:00Z",
                description="Follow-up lateral connection",
            ),
        ],
        iocs=[
            make_draft_ioc(
                "IOC-alice-001",
                ioc_type="ipv4-addr",
                value="198.51.100.42",
                source_findings=["F-alice-001"],
            ),
            make_draft_ioc(
                "IOC-alice-002",
                ioc_type="ipv4-addr",
                value="10.10.5.4",
                description="Compromised internal workstation",
                source_findings=["F-alice-001"],
            ),
            make_draft_ioc(
                "IOC-alice-003",
                ioc_type="url",
                value="https://c2.evil-actor.example/stage",
                source_findings=["F-alice-001"],
            ),
        ],
    )
    res = vhir_env.approve_ids("F-alice-001", "T-alice-001", "T-alice-002")
    assert res.returncode == 0, res.combined


def test_report_full_json_profile_and_save_under_reports_dir(
    vhir_env: VhirEnv,
) -> None:
    """`vhir report --full --save full.json` writes verified approved JSON in `reports/`."""
    _setup_approved_case(vhir_env, "INC-2026-0811")
    case_dir = vhir_env.cases_dir / "INC-2026-0811"

    res = vhir_env.run_cli("report", "--full", "--save", "full-report.json")
    assert res.returncode == 0, res.combined

    saved = case_dir / "reports" / "full-report.json"
    assert saved.is_file()
    doc = json.loads(saved.read_text(encoding="utf-8"))
    assert doc["report_type"] == "full"
    assert doc["case"]["case_id"] == "INC-2026-0811"
    assert [f["id"] for f in doc["approved_findings"]] == ["F-alice-001"]
    assert [t["id"] for t in doc["approved_timeline"]] == ["T-alice-001", "T-alice-002"]


def test_report_executive_summary_and_status_brief_profiles(
    vhir_env: VhirEnv,
) -> None:
    """`vhir report --executive-summary` and `--status-brief` render verified counts."""
    _setup_approved_case(vhir_env, "INC-2026-0812")

    exec_sum = vhir_env.run_cli("report", "--executive-summary")
    assert exec_sum.returncode == 0, exec_sum.combined
    assert "EXECUTIVE SUMMARY" in exec_sum.stdout
    assert "Approved (verified): 1 findings, 2 timeline events" in exec_sum.stdout

    brief = vhir_env.run_cli("report", "--status-brief")
    assert brief.returncode == 0, brief.combined
    assert "INC-2026-0812" in brief.stdout


def test_report_timeline_profile_with_date_range_filters(vhir_env: VhirEnv) -> None:
    """`vhir report --timeline --from --to` filters approved timeline events."""
    _setup_approved_case(vhir_env, "INC-2026-0813")

    tl = vhir_env.run_cli(
        "report",
        "--timeline",
        "--from",
        "2026-12-15",
        "--to",
        "2026-12-15",
    )
    assert tl.returncode == 0, tl.combined
    assert "T-alice-001" in tl.stdout
    assert "T-alice-002" not in tl.stdout
    assert "Total: 1 events" in tl.stdout


def test_report_ioc_profile_separates_routable_and_non_routable_scopes(
    vhir_env: VhirEnv,
) -> None:
    """`vhir report --ioc` separates routable blocklist IOCs from RFC 1918 private IPs."""
    _setup_approved_case(vhir_env, "INC-2026-0814")

    ioc_rep = vhir_env.run_cli("report", "--ioc")
    assert ioc_rep.returncode == 0, ioc_rep.combined
    assert "IOC REPORT" in ioc_rep.stdout
    assert "198.51.100.42" in ioc_rep.stdout
    assert "10.10.5.4" in ioc_rep.stdout
    assert "non-routable" in ioc_rep.stdout.lower()


def test_report_specific_findings_filter(vhir_env: VhirEnv) -> None:
    """`vhir report --findings F-alice-001` renders details of requested approved finding."""
    _setup_approved_case(vhir_env, "INC-2026-0815")

    f_rep = vhir_env.run_cli("report", "--findings", "F-alice-001")
    assert f_rep.returncode == 0, f_rep.combined
    assert "F-alice-001" in f_rep.stdout
    assert "Cobalt Strike HTTPS Beacon" in f_rep.stdout


def test_report_saved_text_defangs_urls_domains_and_ipv4(vhir_env: VhirEnv) -> None:
    """Saved text reports (`--save`) defang live URLs, domains, and IPv4 addresses."""
    _setup_approved_case(vhir_env, "INC-2026-0816")
    case_dir = vhir_env.cases_dir / "INC-2026-0816"

    res = vhir_env.run_cli(
        "report",
        "--findings",
        "F-alice-001",
        "--save",
        "sub/finding-001.txt",
    )
    assert res.returncode == 0, res.combined

    saved = case_dir / "reports" / "sub" / "finding-001.txt"
    assert saved.is_file()
    text = saved.read_text(encoding="utf-8")
    assert "https://c2.evil-actor.example" not in text
    assert "198.51.100.42" not in text
    assert "hxxps://c2[.]evil-actor[.]example/stage" in text
    assert "198[.]51[.]100[.]42" in text
