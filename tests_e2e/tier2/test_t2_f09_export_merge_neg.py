"""Tier 2 (F09): `vhir export` Withheld Refusal, Standalone `vhir-verify.py` Tamper Detection & `merge` Bombs."""

from __future__ import annotations

import json
import subprocess
import sys

from tests_e2e.helpers import (
    VhirEnv,
    make_draft_finding,
    make_draft_ioc,
    stage_case_records,
    write_protected_json,
)


def test_export_case_uco_and_stix21_refuse_when_ledger_verification_withheld(
    vhir_env: VhirEnv,
) -> None:
    """`PROJECT.md:63-64`: `vhir export --format {case-uco,stix21}` exit non-zero when verification is withheld."""
    case_dir = vhir_env.init_case("INC-2026-2901")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[make_draft_finding("F-alice-001")],
        iocs=[make_draft_ioc("IOC-alice-001")],
    )
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    # Tamper approved finding after signing so `withheld(view)` is True
    findings = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    findings[0]["observation"] = "FORGED_OBSERVATION_AFTER_SIGNING"
    write_protected_json(case_dir / "findings.json", findings, mode=0o444)

    uco_out = vhir_env.root / "tampered.jsonld"
    r_uco = vhir_env.run_cli("export", str(uco_out), "--format", "case-uco")
    assert r_uco.returncode != 0, r_uco.combined
    assert not uco_out.exists()

    stix_out = vhir_env.root / "tampered.stix.json"
    r_stix = vhir_env.run_cli("export", str(stix_out), "--format", "stix21")
    assert r_stix.returncode != 0, r_stix.combined
    assert not stix_out.exists()


def test_standalone_vhir_verify_exits_nonzero_on_tampered_finding_or_ledger(
    vhir_env: VhirEnv,
) -> None:
    """`PROJECT.md:65`: Standalone `vhir-verify.py <case_dir>` exits non-zero (`2` or `3`) on any tampering."""
    case_dir = vhir_env.init_case("INC-2026-2902")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])
    assert vhir_env.approve_ids("F-alice-001").returncode == 0
    assert (
        vhir_env.run_cli("case", "close", "INC-2026-2902", stdin_text="y\n").returncode
        == 0
    )

    verifier = case_dir / "ledger" / "vhir-verify.py"
    assert verifier.is_file()

    # Tamper `findings.json` after close
    findings = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    findings[0]["title"] = "Tampered Post-Close Title"
    write_protected_json(case_dir / "findings.json", findings, mode=0o444)

    clean_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(vhir_env.root / "clean_home"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    proc = subprocess.run(
        [sys.executable, str(verifier), str(case_dir)],
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode in (2, 3), (
        f"Expected standalone verifier to reject tampered case with exit 2 or 3, got {proc.returncode}:\n"
        f"{proc.stdout}\n{proc.stderr}"
    )


def test_merge_rejects_corrupt_json_and_deep_recursion_bomb_without_traceback(
    vhir_env: VhirEnv,
) -> None:
    """`vhir merge` rejects invalid JSON and deeply nested JSON bombs cleanly (`exit 1`)."""
    vhir_env.init_case("INC-2026-2903")

    corrupt = vhir_env.root / "corrupt_bundle.json"
    corrupt.write_text("{not-valid-json", encoding="utf-8")
    r_bad = vhir_env.run_cli("merge", "--file", str(corrupt))
    assert r_bad.returncode == 1
    assert "Traceback" not in r_bad.combined

    deep = vhir_env.root / "deep_bomb.json"
    deep.write_text('{"a":' * 3500 + "1" + "}" * 3500, encoding="utf-8")
    r_deep = vhir_env.run_cli("merge", "--file", str(deep))
    assert r_deep.returncode == 1
    assert "Traceback" not in r_deep.combined


def test_merge_never_overwrites_local_approved_or_rejected_findings(
    vhir_env: VhirEnv,
) -> None:
    """`vhir merge` never overwrites an item already `APPROVED` or `REJECTED` in the local case."""
    case_dir = vhir_env.init_case("INC-2026-2904")
    vhir_env.enrol_examiner("alice")
    stage_case_records(
        case_dir,
        findings=[make_draft_finding("F-alice-001", title="Local Approved Truth")],
    )
    assert vhir_env.approve_ids("F-alice-001").returncode == 0

    incoming_bundle = vhir_env.root / "incoming_override.json"
    incoming_bundle.write_text(
        json.dumps(
            {
                "case_id": "INC-2026-2904",
                "examiner": "bob",
                "exported_at": "2026-12-16T23:59:59Z",
                "findings": [
                    make_draft_finding(
                        "F-alice-001",
                        title="Remote Replacement Attempt",
                        examiner="bob",
                        extra={"modified_at": "2026-12-16T23:59:59Z"},
                    )
                ],
                "timeline": [],
                "iocs": [],
            }
        ),
        encoding="utf-8",
    )

    mrg = vhir_env.run_cli("merge", "--file", str(incoming_bundle))
    assert mrg.returncode == 0, mrg.combined
    local = json.loads((case_dir / "findings.json").read_text(encoding="utf-8"))
    assert local[0]["status"] == "APPROVED"
    assert local[0]["title"] == "Local Approved Truth"


def test_export_unknown_format_or_missing_file_exits_nonzero(
    vhir_env: VhirEnv,
) -> None:
    """`vhir export` rejects unsupported `--format` values and missing output arguments."""
    vhir_env.init_case("INC-2026-2905")
    r_fmt = vhir_env.run_cli(
        "export", str(vhir_env.root / "bad.out"), "--format", "xml-unsupported"
    )
    assert r_fmt.returncode != 0
    assert "Traceback" not in r_fmt.combined

    r_no_out = vhir_env.run_cli("export")
    assert r_no_out.returncode != 0
