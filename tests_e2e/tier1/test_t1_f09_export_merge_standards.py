"""Tier 1 (F09): `vhir export` (`bundle`, `case-uco`, `stix21`, `--include-verifier`), `merge`, `attest-peer` & RFC 3161."""

from __future__ import annotations

import json
import re
import stat
import subprocess
import sys

from tests_e2e.helpers import (
    PEER_PASSPHRASE,
    MockRfc3161TsaServer,
    VhirEnv,
    make_draft_finding,
    make_draft_ioc,
    make_draft_timeline,
    stage_case_records,
)


def _prepare_signed_case(vhir_env: VhirEnv, case_id: str) -> str:
    """Stage and approve a case signed by alice; return alice's key fingerprint."""
    case_dir = vhir_env.init_case(case_id, name="Standards Export Investigation")
    alice_fp = vhir_env.enrol_examiner("alice")
    ev = case_dir / "evidence" / "Security.evtx"
    ev.write_bytes(b"ElfFile\x00" + b"\xab" * 2048)
    assert vhir_env.register_evidence(ev).returncode == 0

    stage_case_records(
        case_dir,
        findings=[
            make_draft_finding(
                "F-alice-001",
                title="Malicious C2 Domain Callback",
                observation="DNS query and HTTPS POST to c2.apt-group.example",
                iocs=[{"type": "domain-name", "value": "c2.apt-group.example"}],
                evidence_path=ev,
            )
        ],
        timeline=[
            make_draft_timeline(
                "T-alice-001",
                timestamp="2026-12-16T08:30:00Z",
                description="Outbound C2 beacon from WKSTN02",
            )
        ],
        iocs=[
            make_draft_ioc(
                "IOC-alice-001",
                ioc_type="domain-name",
                value="c2.apt-group.example",
                source_findings=["F-alice-001"],
            )
        ],
    )
    app = vhir_env.approve_ids("F-alice-001", "T-alice-001")
    assert app.returncode == 0, app.combined
    return alice_fp


def test_export_default_bundle_writes_0600_json_and_merges_into_peer_case(
    vhir_env: VhirEnv,
    peer_env: VhirEnv,
) -> None:
    """`vhir export` writes collaboration JSON (`0o600`), and `vhir merge` imports items as `DRAFT`."""
    _prepare_signed_case(vhir_env, "INC-2026-0911")
    bundle_path = vhir_env.root / "collab-bundle.json"

    exp = vhir_env.run_cli("export", "--file", str(bundle_path))
    assert exp.returncode == 0, exp.combined
    assert bundle_path.is_file()
    assert stat.S_IMODE(bundle_path.stat().st_mode) == 0o600

    peer_case = peer_env.init_case("INC-2026-0911", examiner="bob")
    mrg = peer_env.run_cli("merge", "--file", str(bundle_path), examiner="bob")
    assert mrg.returncode == 0, mrg.combined
    assert "Merge complete:" in mrg.stdout

    peer_findings = json.loads(
        (peer_case / "findings.json").read_text(encoding="utf-8")
    )
    assert len(peer_findings) == 1
    assert peer_findings[0]["id"] == "F-alice-001"
    assert peer_findings[0]["status"] == "DRAFT"


def test_export_case_uco_1_5_0_jsonld_schema_and_0600_mode(
    vhir_env: VhirEnv,
) -> None:
    """`vhir export <out> --format case-uco` writes CASE `1.5.0` / UCO `1.5.0` JSON-LD (`0o600`)."""
    _prepare_signed_case(vhir_env, "INC-2026-0912")
    out_path = vhir_env.root / "case-export.jsonld"

    res = vhir_env.run_cli("export", str(out_path), "--format", "case-uco")
    assert res.returncode == 0, res.combined
    assert out_path.is_file()
    assert stat.S_IMODE(out_path.stat().st_mode) == 0o600

    doc = json.loads(out_path.read_text(encoding="utf-8"))
    ctx = doc.get("@context", {})
    ctx_str = json.dumps(ctx)
    assert "caseontology.org" in ctx_str
    assert "unifiedcyberontology.org" in ctx_str
    assert doc.get("@type") == "uco-core:Bundle"

    serialized = json.dumps(doc)
    assert "InvestigativeAction" in serialized
    assert "ProvenanceRecord" in serialized
    assert "c2.apt-group.example" in serialized


def test_export_stix21_bundle_schema_and_0600_mode(vhir_env: VhirEnv) -> None:
    """`vhir export <out> --format stix21` writes OASIS STIX `2.1` bundle (`0o600`)."""
    _prepare_signed_case(vhir_env, "INC-2026-0913")
    out_path = vhir_env.root / "case-export.stix.json"

    res = vhir_env.run_cli("export", str(out_path), "--format", "stix21")
    assert res.returncode == 0, res.combined
    assert out_path.is_file()
    assert stat.S_IMODE(out_path.stat().st_mode) == 0o600

    doc = json.loads(out_path.read_text(encoding="utf-8"))
    assert doc["type"] == "bundle"
    assert doc["id"].startswith("bundle--")
    objects = doc.get("objects", [])
    assert len(objects) >= 2
    assert all(
        obj.get("spec_version") == "2.1" for obj in objects if "spec_version" in obj
    )
    indicators = [obj for obj in objects if obj.get("type") == "indicator"]
    assert any("c2.apt-group.example" in obj.get("pattern", "") for obj in indicators)


def test_export_include_verifier_and_standalone_vhir_verify_execution(
    vhir_env: VhirEnv,
) -> None:
    """`vhir export --include-verifier` emits zero-dependency `vhir-verify.py` that verifies case."""
    alice_fp = _prepare_signed_case(vhir_env, "INC-2026-0914")
    case_dir = vhir_env.cases_dir / "INC-2026-0914"
    out_dir = vhir_env.root / "verifier_pkg"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_bundle = out_dir / "bundle.json"

    exp = vhir_env.run_cli(
        "export", str(out_bundle), "--format", "bundle", "--include-verifier"
    )
    assert exp.returncode == 0, exp.combined

    verifier_script = out_dir / "vhir-verify.py"
    assert verifier_script.is_file()

    # Close case so ledger copies are written inside `<case_dir>/ledger/`
    closed = vhir_env.run_cli("case", "close", "INC-2026-0914", stdin_text="y\n")
    assert closed.returncode == 0, closed.combined
    assert (case_dir / "ledger" / "vhir-verify.py").is_file()

    # Execute standalone `vhir-verify.py` with clean stdlib-only environment (no PYTHONPATH!)
    clean_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(vhir_env.root / "airgapped_home"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    # Without the examiner's fingerprint, recorded off this machine, signatures
    # verify but nothing proves who signed: UNANCHORED, exit 3.
    unpinned = subprocess.run(
        [sys.executable, str(verifier_script), str(case_dir)],
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert unpinned.returncode == 3, f"{unpinned.stdout}\n{unpinned.stderr}"
    assert "UNANCHORED" in unpinned.stdout

    proc = subprocess.run(
        [
            sys.executable,
            str(verifier_script),
            str(case_dir),
            "--expect-key",
            f"alice={alice_fp}",
        ],
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, f"vhir-verify.py failed:\n{proc.stdout}\n{proc.stderr}"


def test_attest_peer_second_examiner_cosigns_approved_item_over_pty(
    vhir_env: VhirEnv,
) -> None:
    """`vhir attest-peer` allows a second enrolled examiner to co-sign an item."""
    _prepare_signed_case(vhir_env, "INC-2026-0915")
    vhir_env.enrol_examiner("bob", passphrase=PEER_PASSPHRASE)

    att = vhir_env.run_pty(
        "attest-peer",
        "--item",
        "F-alice-001",
        "--reason",
        "Independently verified EVTX record 4624",
        examiner="bob",
        steps=[(re.compile(r"passphrase", re.IGNORECASE), PEER_PASSPHRASE + "\n")],  # type: ignore[list-item]
    )
    assert att.returncode == 0, att.combined

    ver = vhir_env.run_cli("review", "--verify")
    assert ver.returncode == 0, ver.combined
    assert "alice" in ver.stdout
    assert "bob" in ver.stdout


def test_approve_with_anchor_out_and_local_rfc3161_tsa(vhir_env: VhirEnv) -> None:
    """`vhir approve --anchor-out --tsa-url` writes detached head receipt & queries RFC 3161 TSA."""
    case_dir = vhir_env.init_case("INC-2026-0916")
    vhir_env.enrol_examiner("alice")
    stage_case_records(case_dir, findings=[make_draft_finding("F-alice-001")])

    anchor_path = vhir_env.root / "head-anchor-receipt.json"
    with MockRfc3161TsaServer(vhir_env.root / "tsa_certs") as tsa:
        app = vhir_env.approve_ids(
            "F-alice-001",
            extra_flags=(
                "--tsa-url",
                tsa.url,
                "--anchor-out",
                str(anchor_path),
            ),
        )
        assert app.returncode == 0, app.combined
        assert len(tsa.requests) >= 1
        assert "timestamp-query" in tsa.requests[0]["content_type"].lower()

    assert anchor_path.is_file()
    receipt = json.loads(anchor_path.read_text(encoding="utf-8"))
    assert isinstance(receipt, dict)
    serialized = json.dumps(receipt)
    assert "INC-2026-0916" in serialized
