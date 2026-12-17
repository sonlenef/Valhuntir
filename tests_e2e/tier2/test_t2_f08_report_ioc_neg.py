"""Tier 2 (F08): Report `--save` Containment (`SEC-04`), Timeline Withholding (`F-03`), Live IOC Defang Vectors (`IOC-01..06`) & Zalgo Cap (`IOC-07`)."""

from __future__ import annotations

import json
import re

from tests_e2e.helpers import (
    VhirEnv,
    make_draft_finding,
    make_draft_ioc,
    make_draft_timeline,
    stage_case_records,
    write_protected_json,
)


def test_report_save_blocks_relative_and_absolute_escape_overwriting_0444_records(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-03` (`SEC-04`): `vhir report --save` refuses `../findings.json`, absolute case paths, and symlinks."""
    case_dir = vhir_env.init_case("INC-2026-2801")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    protected_findings = (case_dir / "findings.json").read_bytes()

    # 1. Relative traversal `../findings.json`
    r_rel = vhir_env.run_cli("report", "--status-brief", "--save", "../findings.json")
    assert r_rel.returncode != 0, r_rel.combined
    assert (case_dir / "findings.json").read_bytes() == protected_findings

    # 2. Absolute path pointing inside `case_dir` but outside `case_dir/reports/`
    r_abs = vhir_env.run_cli(
        "report", "--status-brief", "--save", str(case_dir / "findings.json")
    )
    assert r_abs.returncode != 0, r_abs.combined
    assert (case_dir / "findings.json").read_bytes() == protected_findings

    # 3. Symlinked subdirectory under `reports/` pointing back to `case_dir`
    (case_dir / "reports" / "escape_dir").symlink_to(case_dir)
    r_sym = vhir_env.run_cli(
        "report", "--status-brief", "--save", "escape_dir/findings.json"
    )
    assert r_sym.returncode != 0, r_sym.combined
    assert (case_dir / "findings.json").read_bytes() == protected_findings


def test_report_timeline_withholds_draft_rejected_and_tampered_events(
    vhir_env: VhirEnv,
) -> None:
    """`M-CRIT-03` (`F-03`): `vhir report --timeline` omits `DRAFT`/`REJECTED` and withholds tampered events."""
    case_dir = vhir_env.init_case("INC-2026-2802")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        timeline=[
            make_draft_timeline(
                "T-alice-001",
                timestamp="2026-12-16T08:00:00Z",
                description="VERIFIED_APPROVED_EVENT",
            ),
            make_draft_timeline(
                "T-alice-002",
                timestamp="2026-12-16T09:00:00Z",
                description="UNAPPROVED_AI_DRAFT_HALLUCINATION",
            ),
            make_draft_timeline(
                "T-alice-003",
                timestamp="2026-12-16T10:00:00Z",
                description="EXAMINER_REJECTED_FALSE_EVENT",
            ),
        ],
    )
    assert vhir_env.approve_ids("T-alice-001").returncode == 0
    assert vhir_env.reject_ids("T-alice-003", reason="False timestamp").returncode == 0

    rep = vhir_env.run_cli("report", "--timeline")
    assert rep.returncode == 0, rep.combined
    assert "T-alice-001" in rep.stdout
    assert "VERIFIED_APPROVED_EVENT" in rep.stdout
    assert "T-alice-002" not in rep.stdout
    assert "UNAPPROVED_AI_DRAFT_HALLUCINATION" not in rep.stdout
    assert "T-alice-003" not in rep.stdout
    assert "EXAMINER_REJECTED_FALSE_EVENT" not in rep.stdout

    # Now tamper `T-alice-001` on disk after approval -> timeline report must withhold it!
    tl_data = json.loads((case_dir / "timeline.json").read_text(encoding="utf-8"))
    tl_data[0]["description"] = "TAMPERED_AFTER_APPROVAL_EVENT"
    write_protected_json(case_dir / "timeline.json", tl_data, mode=0o444)

    tampered_rep = vhir_env.run_cli("report", "--timeline")
    assert "TAMPERED_AFTER_APPROVAL_EVENT" not in tampered_rep.stdout


def test_report_save_defangs_ipv4_mapped_ipv6_and_bracketed_ipv6_urls(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-18` (`IOC-01`): Saved text reports defang `::ffff:x.x.x.x` and `http://[IPv6]:port/`."""
    case_dir = vhir_env.init_case("INC-2026-2803")
    vhir_env.enrol_examiner("alice")
    mapped_v6 = "::ffff:185.220.101.45"
    bracket_url = "http://[2001:db8:bad::1]:8080/stage2"

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                observation=f"Dual-stack C2 via {mapped_v6} and {bracket_url}",
                iocs=[
                    {"type": "ipv6-addr", "value": mapped_v6},
                    {"type": "url", "value": bracket_url},
                ],
            )
        ],
        iocs=[
            make_draft_ioc("IOC-alice-001", ioc_type="ipv6-addr", value=mapped_v6),
            make_draft_ioc("IOC-alice-002", ioc_type="url", value=bracket_url),
        ],
    )
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    res = vhir_env.run_cli("report", "--findings", "F-alice-001", "--save", "ipv6.txt")
    assert res.returncode == 0, res.combined

    saved = (case_dir / "reports" / "ipv6.txt").read_text(encoding="utf-8")
    assert mapped_v6 not in saved, f"Live IPv4-mapped IPv6 leaked:\n{saved}"
    assert "185.220.101.45" not in saved, f"Live dotted IPv4 tail leaked:\n{saved}"
    assert "http://[2001:db8:bad::1]" not in saved, (
        f"Live bracketed IPv6 URL leaked:\n{saved}"
    )


def test_report_save_defangs_idn_homoglyph_punycode_and_uts46_fullwidth_dots(
    vhir_env: VhirEnv,
) -> None:
    """`M-HIGH-19` (`IOC-02`): Saved reports defang Cyrillic IDN homoglyphs, Punycode, and UTS #46 dots (`。`, `．`, `｡`)."""
    case_dir = vhir_env.init_case("INC-2026-2804")
    vhir_env.enrol_examiner("alice")
    idn_unicode = "\u0430pple.com"  # Cyrillic 'а' (U+0430)
    idn_puny = "xn--pple-43d.com"
    uts_url_1 = "https://evil\u3002com/drop"
    uts_dom_2 = "evil\uff0ecom"
    uts_dom_3 = "evil\uff61com"

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                observation=(
                    f"Phish domains {idn_unicode} ({idn_puny}) and "
                    f"{uts_url_1} / {uts_dom_2} / {uts_dom_3}"
                ),
                iocs=[
                    {"type": "domain-name", "value": idn_unicode},
                    {"type": "domain-name", "value": "evil.com"},
                ],
            )
        ],
        iocs=[
            make_draft_ioc("IOC-alice-001", ioc_type="domain-name", value=idn_unicode),
            make_draft_ioc("IOC-alice-002", ioc_type="domain-name", value="evil.com"),
        ],
    )
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    res = vhir_env.run_cli("report", "--findings", "F-alice-001", "--save", "idn.txt")
    assert res.returncode == 0, res.combined
    saved = (case_dir / "reports" / "idn.txt").read_text(encoding="utf-8")

    for live in (idn_unicode, idn_puny, "https://evil\u3002com", uts_dom_2, uts_dom_3):
        assert live not in saved, f"Live IDN/UTS#46 indicator {live!r} leaked:\n{saved}"


def test_report_save_defangs_email_hostname_underscore_domain_and_whatwg_backslash(
    vhir_env: VhirEnv,
) -> None:
    """`M-MED-20,21` (`IOC-03,04`): Defangs `email-addr`, `hostname`, `_` subdomain, and WHATWG `\\` URL."""
    case_dir = vhir_env.init_case("INC-2026-2805")
    vhir_env.enrol_examiner("alice")
    email_ioc = "lure@phish-portal.example"
    host_ioc = "filesrv01.corp.internal"
    under_dom = "_dmarc.phish-portal.example"
    whatwg_url = r"https://phish-portal.example\oauth\login"

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                observation=(
                    f"Sender {email_ioc}, TXT {under_dom}, host {host_ioc}, "
                    f"redirect {whatwg_url}"
                ),
                iocs=[
                    {"type": "email-addr", "value": email_ioc},
                    {"type": "hostname", "value": host_ioc},
                    {"type": "domain-name", "value": under_dom},
                    {"type": "url", "value": whatwg_url},
                ],
            )
        ],
        iocs=[
            make_draft_ioc("IOC-alice-001", ioc_type="email-addr", value=email_ioc),
            make_draft_ioc("IOC-alice-002", ioc_type="hostname", value=host_ioc),
            make_draft_ioc("IOC-alice-003", ioc_type="domain-name", value=under_dom),
            make_draft_ioc("IOC-alice-004", ioc_type="url", value=whatwg_url),
        ],
    )
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    res = vhir_env.run_cli("report", "--findings", "F-alice-001", "--save", "mail.txt")
    assert res.returncode == 0, res.combined
    saved = (case_dir / "reports" / "mail.txt").read_text(encoding="utf-8")

    assert "lure@phish-portal.example" not in saved
    assert "filesrv01.corp.internal" not in saved
    assert "_dmarc.phish-portal.example" not in saved
    assert "https://phish-portal.example" not in saved


def test_report_ioc_excludes_rfc1918_cidr_and_nat64_private_from_routable(
    vhir_env: VhirEnv,
) -> None:
    """`M-MED-22` (`IOC-05`): `10.0.0.0/8`, `192.168.1.0/24`, and `64:ff9b::10.0.0.1` are excluded from `routable`."""
    case_dir = vhir_env.init_case("INC-2026-2806")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                iocs=[
                    {"type": "ipv4-addr", "value": "198.51.100.99"},
                    {"type": "ipv4-addr", "value": "10.0.0.0/8"},
                    {"type": "ipv4-addr", "value": "192.168.1.0/24"},
                    {"type": "ipv6-addr", "value": "64:ff9b::10.0.0.1"},
                ],
            )
        ],
        iocs=[
            make_draft_ioc(
                "IOC-alice-001", ioc_type="ipv4-addr", value="198.51.100.99"
            ),
            make_draft_ioc("IOC-alice-002", ioc_type="ipv4-addr", value="10.0.0.0/8"),
            make_draft_ioc(
                "IOC-alice-003", ioc_type="ipv4-addr", value="192.168.1.0/24"
            ),
            make_draft_ioc(
                "IOC-alice-004", ioc_type="ipv6-addr", value="64:ff9b::10.0.0.1"
            ),
        ],
    )
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    rep = vhir_env.run_cli("report", "--ioc")
    assert rep.returncode == 0, rep.combined

    # Split at `Total:` line separating routable blocklist above from non-routable below
    routable_part, _, non_routable_part = rep.stdout.partition("\nTotal:")
    assert "198.51.100.99" in routable_part
    assert "10.0.0.0/8" not in routable_part, (
        f"RFC 1918 CIDR leaked into routable:\n{rep.stdout}"
    )
    assert "192.168.1.0/24" not in routable_part
    assert "64:ff9b::10.0.0.1" not in routable_part
    assert "10.0.0.0/8" in non_routable_part


def test_ioc_myhxxpserver_domain_does_not_collide_with_myhttpserver(
    vhir_env: VhirEnv,
) -> None:
    """`M-MED-23` (`IOC-06`): Substring `hxxp` inside `myhxxpserver.com` is NOT refanged to `myhttpserver.com`."""
    case_dir = vhir_env.init_case("INC-2026-2807")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                observation="Host queried myhxxpserver.com and myhttpserver.com",
                iocs=[
                    {"type": "domain-name", "value": "myhxxpserver.com"},
                    {"type": "domain-name", "value": "myhttpserver.com"},
                ],
            )
        ],
        iocs=[
            make_draft_ioc(
                "IOC-alice-001", ioc_type="domain-name", value="myhxxpserver.com"
            ),
            make_draft_ioc(
                "IOC-alice-002", ioc_type="domain-name", value="myhttpserver.com"
            ),
        ],
    )
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    full = vhir_env.run_cli("report", "--full")
    assert full.returncode == 0, full.combined
    doc = json.loads(full.stdout)
    all_ioc_text = json.dumps(doc["iocs"])
    assert "myhxxpserver.com" in all_ioc_text
    assert "myhttpserver.com" in all_ioc_text


def test_zalgo_combining_marks_capped_in_cli_display(vhir_env: VhirEnv) -> None:
    """`M-LOW-07` (`IOC-07`): Consecutive Unicode combining marks (`Mn`/`Me` Zalgo) are capped to `<= 3`."""
    case_dir = vhir_env.init_case("INC-2026-2808")
    zalgo_title = "Suspicious e" + ("\u0301" * 30) + "xecution alert"
    stage_case_records(
        case_dir,
        findings=[make_draft_finding("F-alice-001", title=zalgo_title)],
    )

    rev = vhir_env.run_cli("review", "--findings")
    assert rev.returncode == 0, rev.combined
    # Never allow > 3 consecutive U+0301 combining marks in terminal output!
    assert re.search("\u0301{4,}", rev.stdout) is None, (
        f"Uncapped Zalgo combining sequence leaked to terminal:\n{rev.stdout!r}"
    )
