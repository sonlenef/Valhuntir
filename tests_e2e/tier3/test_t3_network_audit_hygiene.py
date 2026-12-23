"""Tier 3 (`wf18`–`wf22`): TLS Join -> Config Redaction -> Service Ops, Multi-Source Audit, Defang Matrix, Case Isolation & Withdrawals."""

from __future__ import annotations

import json
import sys

from tests_e2e.helpers import (
    MockGatewayServer,
    TlsBundle,
    VhirEnv,
    make_draft_finding,
    make_draft_ioc,
    make_draft_timeline,
    stage_case_records,
)


def test_wf18_join_tls_gateway_then_config_show_redacts_and_service_manages_backends(
    vhir_env: VhirEnv,
    tls_bundle: TlsBundle,
) -> None:
    """`wf18`: `vhir join --ca-cert` -> `vhir config --show` redacts token -> `vhir service` queries same HTTPS gateway."""
    tok = "vhir_gw_workflow18secrettoken"
    # Install CA cert at `~/.vhir/tls/ca-cert.pem` so local/remote SSL contexts trust it too
    tls_dir = vhir_env.home_dir / ".vhir" / "tls"
    tls_dir.mkdir(parents=True, exist_ok=True)
    ca_dest = tls_dir / "ca-cert.pem"
    ca_dest.write_bytes(tls_bundle.ca_cert_path.read_bytes())

    with MockGatewayServer(
        certfile=tls_bundle.server_cert_path,
        keyfile=tls_bundle.server_key_path,
        expected_join_code="K7QM-4XRT",
        issued_token=tok,
        expected_bearer=tok,
    ) as gw:
        joined = vhir_env.run_cli(
            "join",
            "--sift",
            gw.host_port,
            "--code",
            "K7QM-4XRT",
            "--ca-cert",
            str(ca_dest),
            "--name",
            "analyst2",
            "--skip-setup",
        )
        assert joined.returncode == 0, joined.combined

        shown = vhir_env.run_cli("config", "--show")
        assert shown.returncode == 0, shown.combined
        assert tok not in shown.combined
        assert "REDACTED" in shown.stdout

        svc_status = vhir_env.run_cli("service", "status")
        assert svc_status.returncode == 0, svc_status.combined
        assert "forensic-mcp" in svc_status.stdout

        svc_restart = vhir_env.run_cli("service", "restart", "forensic-mcp")
        assert svc_restart.returncode == 0, svc_restart.combined
        assert "forensic-mcp: restarted" in svc_restart.stdout


def test_wf19_exec_audit_trail_cross_referenced_in_audit_log_summary_and_review(
    vhir_env: VhirEnv,
) -> None:
    """`wf19`: `vhir exec`, `evidence register`, and `approve` unify across `audit log`, `audit summary`, and `review --audit`."""
    case_dir = vhir_env.init_case("INC-2026-3019")
    vhir_env.enrol_examiner("alice")

    ev = case_dir / "evidence" / "prefetch.bin"
    ev.write_bytes(b"SCCA" + b"\x00" * 256)
    assert vhir_env.register_evidence(ev).returncode == 0

    for idx in (1, 2):
        ex = vhir_env.run_pty(
            "exec",
            "--purpose",
            f"Run extraction pass {idx}",
            "--",
            sys.executable,
            "-c",
            f"print('pass-{idx}')",
            steps=[("Execute? [y/N]:", "y\n")],
        )
        assert ex.returncode == 0, ex.combined

    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    log_exec = vhir_env.run_cli("audit", "log", "--mcp", "cli-exec")
    assert log_exec.returncode == 0, log_exec.combined
    assert "Showing 2 entries" in log_exec.stdout

    summ = vhir_env.run_cli("audit", "summary")
    assert summ.returncode == 0, summ.combined
    assert "cli-exec" in summ.stdout

    rev_aud = vhir_env.run_cli("review", "--audit")
    assert rev_aud.returncode == 0, rev_aud.combined
    assert "cli-exec" in rev_aud.stdout


def test_wf20_report_defanging_across_saved_text_profiles_vs_live_json_and_stix(
    vhir_env: VhirEnv,
) -> None:
    """`wf20`: Text reports (`--executive-summary`, `--timeline`, `--ioc`, `--findings`) defang on `--save`, while `--full` & `stix21` stay live."""
    case_dir = vhir_env.init_case("INC-2026-3020")
    vhir_env.enrol_examiner("alice")
    c2_url = "https://beacon.dark-nexus.example/checkin"
    c2_ip = "198.51.100.73"

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                observation=f"HTTPS beacon to {c2_url} ({c2_ip})",
                iocs=[
                    {"type": "url", "value": c2_url},
                    {"type": "ipv4-addr", "value": c2_ip},
                ],
            )
        ],
        timeline=[
            make_draft_timeline(
                "T-alice-001",
                description=f"Outbound connection to {c2_url} at {c2_ip}",
            )
        ],
        iocs=[
            make_draft_ioc("IOC-alice-001", ioc_type="url", value=c2_url),
            make_draft_ioc("IOC-alice-002", ioc_type="ipv4-addr", value=c2_ip),
        ],
    )
    assert vhir_env.approve_ids("F-alice-001", "T-alice-001").returncode == 0

    for flag, fname in (
        (("--findings", "F-alice-001"), "findings.txt"),
        (("--timeline",), "timeline.txt"),
        (("--ioc",), "iocs.txt"),
    ):
        r = vhir_env.run_cli("report", *flag, "--save", fname)
        assert r.returncode == 0, r.combined
        txt = (case_dir / "reports" / fname).read_text(encoding="utf-8")
        assert c2_url not in txt, f"{fname} leaked live URL"
        assert c2_ip not in txt, f"{fname} leaked live IP"

    assert vhir_env.run_cli("report", "--full", "--save", "full.json").returncode == 0
    full_txt = (case_dir / "reports" / "full.json").read_text(encoding="utf-8")
    assert c2_ip in full_txt

    stix_path = vhir_env.root / "live.stix.json"
    assert (
        vhir_env.run_cli("export", str(stix_path), "--format", "stix21").returncode == 0
    )
    assert c2_ip in stix_path.read_text(encoding="utf-8")


def test_wf21_active_case_switching_isolates_todos_evidence_exec_and_approvals(
    vhir_env: VhirEnv,
) -> None:
    """`wf21`: Multi-case switching (`activate` & `--case`) strictly isolates `todo`, `evidence`, `exec`, and `approve` chains."""
    case_1 = vhir_env.init_case("INC-2026-3021A", name="Case Alpha")
    case_2 = vhir_env.init_case("INC-2026-3021B", name="Case Beta")
    vhir_env.enrol_examiner("alice")

    # Active case is 3021B; use `--case INC-2026-3021A` override for Case Alpha
    assert (
        vhir_env.run_cli(
            "--case", "INC-2026-3021A", "todo", "add", "Alpha-only task"
        ).returncode
        == 0
    )
    assert vhir_env.run_cli("todo", "add", "Beta-only task").returncode == 0

    ex_a = vhir_env.run_pty(
        "--case",
        "INC-2026-3021A",
        "exec",
        "--purpose",
        "Alpha exec",
        "--",
        sys.executable,
        "-c",
        "print('alpha')",
        steps=[("Execute? [y/N]:", "y\n")],
    )
    assert ex_a.returncode == 0, ex_a.combined
    entry_a = json.loads(
        (case_1 / "audit" / "cli-exec.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()[0]
    )
    assert entry_a["case_id"] == "INC-2026-3021A"
    assert not (case_2 / "audit" / "cli-exec.jsonl").exists()

    stage_case_records(case_1, findings=[make_draft_finding("F-alice-001")])
    stage_case_records(case_2, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0  # approves Beta only

    assert json.loads((case_1 / "findings.json").read_text())[0]["status"] == "DRAFT"
    assert json.loads((case_2 / "findings.json").read_text())[0]["status"] == "APPROVED"


def test_wf22_withdrawn_candidate_findings_surfaced_in_approve_and_review_withdrawn(
    vhir_env: VhirEnv,
) -> None:
    """`wf22`: Finding candidates marked `WITHDRAWN` after skeptic challenge appear in `review --withdrawn` and `approve`."""
    case_dir = vhir_env.init_case("INC-2026-3022")
    vhir_env.enrol_examiner("alice")

    (case_dir / "audit" / "forensic-mcp.jsonl").write_text(
        json.dumps(
            {
                "ts": "2026-12-16T09:15:00Z",
                "mcp": "forensic-mcp",
                "tool": "record_finding",
                "examiner": "alice",
                "audit_id": "forensic-alice-20261216-009",
                "params": {
                    "title": "Suspected Scheduled Task Persistence",
                    "withdrawal_reason": "Verified standard Windows Defender daily task",
                },
                "result_summary": {
                    "status": "WITHDRAWN",
                    "title": "Suspected Scheduled Task Persistence",
                    "reason": "Verified standard Windows Defender daily task",
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])

    wd = vhir_env.run_cli("review", "--withdrawn")
    assert wd.returncode == 0, wd.combined
    assert "withdrawn" in wd.stdout.lower()

    app = vhir_env.approve_ids("F-alice-001")
    assert app.returncode == 0, app.combined
    assert "1 candidate finding(s) withdrawn after challenge" in app.combined
