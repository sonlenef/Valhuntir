"""Tier 4 (Scenario 02): Cloud/IDN Homoglyph Spearphishing & Dual-Stack IPv6 C2 IOC Triage."""

from __future__ import annotations

import json
import re

from tests_e2e.helpers import (
    VhirEnv,
    make_draft_finding,
    make_draft_ioc,
    make_draft_timeline,
    stage_case_records,
)


def test_scenario_02_cloud_idn_phishing_and_ipv6_c2_ioc_triage(
    vhir_env: VhirEnv,
) -> None:
    """End-to-end spearphishing & dual-stack IPv6 C2 triage exercising IDN, UTS#46, WHATWG, NAT64, `myhxxpserver` & STIX 2.1."""
    case_dir = vhir_env.init_case(
        "INC-2026-PHISH-02",
        name="Executive OAuth AitM & IPv6 C2 Campaign",
        examiner="alice",
    )
    vhir_env.enrol_examiner("alice")

    eml_ev = case_dir / "evidence" / "ceo_spearphish.eml"
    eml_ev.write_bytes(
        b"From: alert@login-portal.example\r\n"
        b"Subject: Urgent M365 Token Renewal\r\n\r\n"
        b"Click https://\xd0\xb0pple-sso.com/auth\r\n"
    )
    assert vhir_env.register_evidence(eml_ev).returncode == 0
    assert vhir_env.run_cli("evidence", "lock").returncode == 0

    idn_dom = "\u0430pple-sso.com"  # Cyrillic 'а' (U+0430)
    idn_puny = "xn--pple-sso-06g.com"
    uts_url = r"https://cdn。evil-aitm。org/token\harvest"
    sender_email = "security-alert@evil-aitm.org"
    mapped_v6 = "::ffff:185.220.101.45"
    bracket_v6_url = "https://[2001:db8:dead:beef::9]:8443/beacon"
    nat64_internal = "64:ff9b::10.0.0.15"
    benign_hxxp_host = "myhxxpserver.com"
    zalgo_subject = "Urgent O" + ("\u0308" * 25) + "Auth Renewal"

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                title=f"AitM Credential Harvest ({zalgo_subject})",
                observation=(
                    f"Phish from {sender_email} lured user to {idn_dom} ({idn_puny}) "
                    f"and {uts_url}; internal monitor {benign_hxxp_host} logged DNS."
                ),
                mitre_ids=["T1566.002", "T1557"],
                iocs=[
                    {"type": "email-addr", "value": sender_email},
                    {"type": "domain-name", "value": idn_dom},
                    {"type": "url", "value": uts_url},
                    {"type": "domain-name", "value": benign_hxxp_host},
                ],
                evidence_path=eml_ev,
            ),
            make_draft_finding(
                "F-alice-002",
                title="Dual-Stack IPv6 Token Replay & C2",
                observation=(
                    f"Stolen session replayed from {mapped_v6} and {bracket_v6_url} "
                    f"targeting internal NAT64 endpoint {nat64_internal}"
                ),
                mitre_ids=["T1550.004", "T1071.001"],
                iocs=[
                    {"type": "ipv6-addr", "value": mapped_v6},
                    {"type": "url", "value": bracket_v6_url},
                    {"type": "ipv6-addr", "value": nat64_internal},
                ],
                evidence_path=eml_ev,
            ),
        ],
        timeline=[
            make_draft_timeline(
                "T-alice-001",
                timestamp="2026-12-16T07:10:00Z",
                description=f"Spearphish from {sender_email} linking {idn_dom}",
            ),
            make_draft_timeline(
                "T-alice-002",
                timestamp="2026-12-16T07:14:22Z",
                description=f"Token replay from {mapped_v6} to {bracket_v6_url}",
            ),
        ],
        iocs=[
            make_draft_ioc(
                "IOC-alice-001",
                ioc_type="email-addr",
                value=sender_email,
                source_findings=["F-alice-001"],
            ),
            make_draft_ioc(
                "IOC-alice-002",
                ioc_type="domain-name",
                value=idn_dom,
                source_findings=["F-alice-001"],
            ),
            make_draft_ioc(
                "IOC-alice-003",
                ioc_type="url",
                value=uts_url,
                source_findings=["F-alice-001"],
            ),
            make_draft_ioc(
                "IOC-alice-004",
                ioc_type="domain-name",
                value="evil-aitm.org",
                source_findings=["F-alice-001"],
            ),
            make_draft_ioc(
                "IOC-alice-005",
                ioc_type="domain-name",
                value=benign_hxxp_host,
                source_findings=["F-alice-001"],
            ),
            make_draft_ioc(
                "IOC-alice-006",
                ioc_type="ipv6-addr",
                value=mapped_v6,
                source_findings=["F-alice-002"],
            ),
            make_draft_ioc(
                "IOC-alice-007",
                ioc_type="url",
                value=bracket_v6_url,
                source_findings=["F-alice-002"],
            ),
            make_draft_ioc(
                "IOC-alice-008",
                ioc_type="ipv6-addr",
                value=nat64_internal,
                source_findings=["F-alice-002"],
            ),
        ],
    )

    # Verify terminal display caps Zalgo combining marks (`<= 3`)
    rev = vhir_env.run_cli("review", "--findings")
    assert rev.returncode == 0
    assert re.search("\u0308{4,}", rev.stdout) is None

    # Approve all findings & timeline events
    assert (
        vhir_env.approve_ids(
            "F-alice-001", "F-alice-002", "T-alice-001", "T-alice-002"
        ).returncode
        == 0
    )

    # Save findings & timeline text reports -> 0 live hostile URLs/emails/IPv6 survive
    assert (
        vhir_env.run_cli(
            "report",
            "--findings",
            "F-alice-001,F-alice-002",
            "--save",
            "phish-findings.txt",
        ).returncode
        == 0
    )
    saved_txt = (case_dir / "reports" / "phish-findings.txt").read_text(
        encoding="utf-8"
    )
    for live_indicator in (
        sender_email,
        idn_dom,
        idn_puny,
        "https://cdn\u3002evil-aitm\u3002org",
        mapped_v6,
        "185.220.101.45",
        "https://[2001:db8:dead:beef::9]",
    ):
        assert live_indicator not in saved_txt, (
            f"Live indicator {live_indicator!r} survived defanging:\n{saved_txt}"
        )

    # Check NAT64 private IPv4 is excluded from routable blocklist in `report --ioc`
    ioc_rep = vhir_env.run_cli("report", "--ioc")
    assert ioc_rep.returncode == 0
    routable_top, _, non_routable_bottom = ioc_rep.stdout.partition("\nTotal:")
    assert nat64_internal not in routable_top
    assert nat64_internal in non_routable_bottom

    # Check `myhxxpserver.com` was never mangled into `myhttpserver.com` in STIX 2.1 export
    stix_out = vhir_env.root / "phish-intel.stix.json"
    stix_res = vhir_env.run_cli("export", str(stix_out), "--format", "stix21")
    assert stix_res.returncode == 0, stix_res.combined
    stix_doc = json.loads(stix_out.read_text(encoding="utf-8"))
    stix_raw = json.dumps(stix_doc)
    assert "myhxxpserver.com" in stix_raw
    assert "myhttpserver.com" not in stix_raw
