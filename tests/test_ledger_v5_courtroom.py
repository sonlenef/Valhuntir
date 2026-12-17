"""Milestone M2 tests: Ledger v5, Dual-Examiner Peer Review, RFC 3161 Timestamping,
Zero-Install Standalone Verifier, and CASE/UCO 1.5.0 + STIX 2.1 Exporters."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
from argparse import Namespace
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from vhir_cli import (
    __version__,
    approval_auth,
    approval_checks,
    case_copies,
    case_io,
    exporters,
    ioc_types,
    keys,
    ledger,
    provenance_view,
    rfc3161,
    standalone_verifier,
)
from vhir_cli.commands import approve as approve_cmd
from vhir_cli.commands.evidence import register_evidence_data
from vhir_cli.ledger_verify import parse_head, parse_pin, verify_case

from .signing import PASSPHRASE, enrol, with_checks

AT = "2026-10-12T12:00:00+00:00"
AT2 = "2026-10-12T12:05:00+00:00"
AT3 = "2026-10-12T12:10:00+00:00"


def _pub_b64(priv: ed25519.Ed25519PrivateKey) -> str:
    return keys.b64(keys.public_raw(priv))


def _fp(priv: ed25519.Ed25519PrivateKey) -> str:
    return keys.fingerprint(keys.public_raw(priv))


@pytest.fixture
def isolated_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    store = tmp_path / "var_lib_vhir"
    for sub in ("keys", "ledger", "verification", "passwords"):
        (store / sub).mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(keys, "KEYS_DIR", store / "keys")
    monkeypatch.setattr(ledger, "LEDGER_DIR", store / "ledger")
    from vhir_cli import verification

    monkeypatch.setattr(verification, "VERIFICATION_DIR", store / "verification")
    monkeypatch.setattr(approval_auth, "_PASSWORDS_DIR", store / "passwords")
    monkeypatch.setattr(approval_auth, "_LOCKOUT_FILE", tmp_path / "lockout")
    monkeypatch.setattr(approval_auth, "getpass_prompt", lambda prompt="": PASSPHRASE)
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".vhir").mkdir(exist_ok=True)
    return store


@pytest.fixture
def signed_case(
    tmp_path: Path, isolated_store: Path, monkeypatch: pytest.MonkeyPatch
) -> Path:
    cdir = tmp_path / "cases" / "INC-2026-V5"
    for sub in ("evidence", "extractions", "audit", "reports"):
        (cdir / sub).mkdir(parents=True)
    (cdir / "CASE.yaml").write_text(
        yaml.safe_dump(
            {
                "case_id": "INC-2026-V5",
                "case_uuid": "12345678-1234-4321-8123-123456789abc",
                "name": "Courtroom Incident",
                "status": "open",
                "examiner": "alice",
                "created": "2026-10-12T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    ev_path = cdir / "evidence" / "disk.img"
    ev_path.write_bytes(b"forensic disk image payload\n" * 16)
    monkeypatch.setenv("VHIR_CASE_DIR", str(cdir))
    monkeypatch.setenv("VHIR_EXAMINER", "alice")
    reg = register_evidence_data(
        cdir, str(ev_path), "alice", description="Primary image"
    )

    audit_line = json.dumps(
        {
            "audit_id": "cliexec-alice-20261012-001",
            "ts": "2026-10-12T01:00:00Z",
            "mcp": "cli-exec",
            "tool": "fls",
            "examiner": "alice",
            "case_id": "INC-2026-V5",
        }
    )
    (cdir / "audit" / "cli-exec.jsonl").write_text(audit_line + "\n", encoding="utf-8")
    audit_sha = hashlib.sha256(audit_line.encode("utf-8")).hexdigest()

    finding = {
        "id": "F-alice-001",
        "status": "DRAFT",
        "title": "Malicious beacon observed",
        "observation": "Outbound HTTPS beacon to 198.51.100.10 and c2.bad-actor.example",
        "interpretation": "Active C2 channel",
        "confidence": "HIGH",
        "mitre_ids": ["T1071.001"],
        "audit_ids": ["cliexec-alice-20261012-001"],
        "iocs": [
            {"type": "domain-name", "value": "c2[.]bad-actor[.]example"},
            {"type": "ipv4-addr", "value": "10.0.0.5"},
        ],
        "examiner_notes": [{"note": "Initial triage note", "by": "alice", "at": AT}],
        "provenance_schema": 2,
        "provenance_grade": "FULL",
        "artifacts": [
            {
                "source": str(ev_path),
                "extraction": "fls",
                "content": "beacon.exe",
                "provenance_grade": "FULL",
                "provenance_root": {
                    "path": str(ev_path),
                    "sha256": reg["sha256"],
                    "label": "examiner-registered",
                },
                "provenance_chain": [
                    {
                        "method": "registered-path",
                        "audit_id": "cliexec-alice-20261012-001",
                        "entry_sha256": audit_sha,
                    }
                ],
            }
        ],
    }
    timeline = [
        {
            "id": "T-alice-001",
            "status": "DRAFT",
            "timestamp": "2026-10-12T01:05:00Z",
            "description": "Beacon process started",
            "audit_ids": ["cliexec-alice-20261012-001"],
            "provenance_schema": 2,
            "artifacts": finding["artifacts"],
        }
    ]
    iocs = [
        {
            "id": "IOC-alice-001",
            "status": "DRAFT",
            "type": "domain-name",
            "value": "c2[.]bad-actor[.]example",
            "confidence": "HIGH",
            "source_findings": ["F-alice-001"],
            "mitre_techniques": ["T1071.001"],
            "manually_reviewed": False,
            "tags": ["c2"],
        },
        {
            "id": "IOC-alice-002",
            "status": "DRAFT",
            "type": "ipv4-addr",
            "value": "10.0.0.5",
            "confidence": "MEDIUM",
            "source_findings": ["F-alice-001"],
            "mitre_techniques": [],
            "manually_reviewed": False,
            "tags": ["internal"],
        },
        {
            "id": "IOC-alice-003",
            "status": "DRAFT",
            "type": "ipv4-addr",
            "value": "8.8.4.4",
            "confidence": "HIGH",
            "source_findings": ["F-alice-001"],
            "mitre_techniques": ["T1071.001"],
            "manually_reviewed": True,
            "tags": ["egress"],
        },
    ]
    case_io.save_findings(cdir, [finding])
    case_io.save_timeline(cdir, timeline)
    case_io.save_iocs(cdir, iocs)

    enrol("alice")
    enrol("bob")
    monkeypatch.setattr(approve_cmd, "refuse_without_terminal", lambda *a, **k: None)
    monkeypatch.setattr(approval_auth, "read_tty_line", lambda prompt="": "")
    ident_alice = {"examiner": "alice", "analyst": "alice", "os_user": "alice"}
    approve_cmd._approve_specific(
        cdir,
        ["F-alice-001", "T-alice-001", "IOC-alice-003"],
        ident_alice,
        tmp_path / ".vhir" / "config.yaml",
    )
    return cdir


# ---------------------------------------------------------------------------
# 1. Ledger v5, View 3, 128-bit chain_id, causal retired keys & post-head
# ---------------------------------------------------------------------------


def test_ledger_v5_view3_signs_examiner_notes_vhir_version_and_32hex_chain_id(
    signed_case: Path,
) -> None:
    lines = [
        obj for _, _, obj in ledger.read_lines(ledger.chain_path("INC-2026-V5")) if obj
    ]
    assert len(lines) >= 3
    first = lines[0]
    assert first["v"] == 5
    assert first["view"] == 3
    assert first["vhir_version"] == __version__
    cid = ledger.chain_id(ledger.body_of(first))
    assert len(cid) == 32 and all(c in "0123456789abcdef" for c in cid)

    res = verify_case(signed_case)
    assert res.exit_code == 0

    # Mutating examiner_notes on an APPROVED finding must fail View 3 verification!
    findings = case_io.load_findings(signed_case)
    findings[0]["examiner_notes"].append(
        {"note": "Injected unsigned note", "by": "eve"}
    )
    case_io.save_findings(signed_case, findings)

    tampered = verify_case(signed_case)
    assert tampered.exit_code == 2
    verdicts = {v.item_id: v.status for v in tampered.items}
    assert verdicts["F-alice-001"] == "ALTERED_AFTER_APPROVAL"


def test_supersedes_tracks_second_retirement_and_cross_chain_registry_retirement(
    tmp_path: Path, isolated_store: Path
) -> None:
    k1 = ed25519.Ed25519PrivateKey.generate()
    k2 = ed25519.Ed25519PrivateKey.generate()
    k3 = ed25519.Ed25519PrivateKey.generate()

    # Scenario A: K1 signs seq 1, K2 retires K1 on seq 2, K3 signs seq 3 retiring K1+K2,
    # then K2 is compromised/retired AFTER K3 already signed seq 3 -> seq 4 by K3 still declares K2!
    def _d(iid: str) -> dict[str, Any]:
        return with_checks(
            {
                "item_id": iid,
                "type": "finding",
                "decision": "approve",
                "status_after": "APPROVED",
                "coupled_from": None,
                "content_snapshot": json.dumps({"id": iid, "title": iid}),
            }
        )

    b1 = ledger.prepare("CASE-ROT", [_d("F-a-001")], "alice", _pub_b64(k1), "cli", AT)
    with ledger.case_lock("CASE-ROT") as lk:
        ledger.commit(lk, b1, [ledger.sign_body(b1[0], k1)], _pub_b64(k1))

    b2 = ledger.prepare(
        "CASE-ROT",
        [_d("F-a-002")],
        "alice",
        _pub_b64(k2),
        "cli",
        AT2,
        retired=[_fp(k1)],
    )
    assert b2[0]["supersedes"] == [_fp(k1)]
    with ledger.case_lock("CASE-ROT") as lk:
        ledger.commit(lk, b2, [ledger.sign_body(b2[0], k2)], _pub_b64(k2))

    # K3 signs seq 3 before K2 is marked retired, then K2 is retired before seq 4:
    b3 = ledger.prepare(
        "CASE-ROT",
        [_d("F-a-003")],
        "alice",
        _pub_b64(k3),
        "cli",
        AT2,
        retired=[_fp(k1)],
    )
    with ledger.case_lock("CASE-ROT") as lk:
        ledger.commit(lk, b3, [ledger.sign_body(b3[0], k3)], _pub_b64(k3))

    b4 = ledger.prepare(
        "CASE-ROT",
        [_d("F-a-004")],
        "alice",
        _pub_b64(k3),
        "cli",
        AT3,
        retired=[_fp(k1), _fp(k2)],
    )
    assert b4[0]["supersedes"] == [_fp(k2)]

    # Scenario B: Cross-chain retirement via registry `superseded_by` when K1 never signed on Chain B
    cdir = tmp_path / "CASE-XCHAIN"
    (cdir / "ledger" / "chains").mkdir(parents=True)
    (cdir / "CASE.yaml").write_text(
        "case_id: CASE-XCHAIN\nstatus: open\n", encoding="utf-8"
    )
    f1 = {
        "id": "F-alice-001",
        "status": "APPROVED",
        "title": "t1",
        "approved_by": "alice",
        "approved_at": AT,
    }
    f2 = {
        "id": "F-alice-002",
        "status": "APPROVED",
        "title": "t2",
        "approved_by": "alice",
        "approved_at": AT2,
    }
    f3 = {
        "id": "F-alice-003",
        "status": "APPROVED",
        "title": "t3",
        "approved_by": "alice",
        "approved_at": AT3,
    }
    case_io.save_findings(cdir, [f1, f2, f3])

    # Chain A: seq 1 signed by K1
    ba1 = ledger.prepare(
        "CASE-XCHAIN",
        [
            with_checks(
                {
                    "item_id": "F-alice-001",
                    "type": "finding",
                    "decision": "approve",
                    "status_after": "APPROVED",
                    "coupled_from": None,
                    "content_snapshot": case_io.signed_text(f1, "finding"),
                }
            )
        ],
        "alice",
        _pub_b64(k1),
        "cli",
        AT,
    )[0]
    cid_a = ledger.chain_id(ba1)
    ha1 = ledger.body_hash(ba1)
    la1 = ledger.sign_body(ba1, k1)

    # Chain B: seq 1 signed by K2 referencing Chain A head (no `supersedes` because K1 wasn't on Chain B)
    ledger.chain_path("CASE-XCHAIN").unlink(missing_ok=True)
    bb1 = ledger.prepare(
        "CASE-XCHAIN",
        [
            with_checks(
                {
                    "item_id": "F-alice-002",
                    "type": "finding",
                    "decision": "approve",
                    "status_after": "APPROVED",
                    "coupled_from": None,
                    "content_snapshot": case_io.signed_text(f2, "finding"),
                }
            )
        ],
        "alice",
        _pub_b64(k2),
        "cli",
        AT2,
        prior_chains=[{"chain_id": cid_a, "head_seq": 1, "head_hash": ha1}],
    )[0]
    cid_b = ledger.chain_id(bb1)
    hb1 = ledger.body_hash(bb1)
    lb1 = ledger.sign_body(bb1, k2)

    # Chain C: attacker uses retired K1 AFTER Chain B's K2 head!
    ledger.chain_path("CASE-XCHAIN").unlink(missing_ok=True)
    bc1 = ledger.prepare(
        "CASE-XCHAIN",
        [
            with_checks(
                {
                    "item_id": "F-alice-003",
                    "type": "finding",
                    "decision": "approve",
                    "status_after": "APPROVED",
                    "coupled_from": None,
                    "content_snapshot": case_io.signed_text(f3, "finding"),
                }
            )
        ],
        "alice",
        _pub_b64(k1),
        "cli",
        AT3,
        prior_chains=[{"chain_id": cid_b, "head_seq": 1, "head_hash": hb1}],
    )[0]
    cid_c = ledger.chain_id(bc1)
    lc1 = ledger.sign_body(bc1, k1)

    (cdir / "ledger" / "chains" / f"{cid_a}.jsonl").write_text(
        la1 + "\n", encoding="utf-8"
    )
    (cdir / "ledger" / "chains" / f"{cid_b}.jsonl").write_text(
        lb1 + "\n", encoding="utf-8"
    )
    (cdir / "ledger" / "chains" / f"{cid_c}.jsonl").write_text(
        lc1 + "\n", encoding="utf-8"
    )

    registry = {
        "alice": {
            "schema": 4,
            "keys": [
                {
                    "public_key": _pub_b64(k1),
                    "status": "retired",
                    "superseded_by": _fp(k2),
                    "wrapped_private": "xx",
                },
                {
                    "public_key": _pub_b64(k2),
                    "status": "active",
                    "wrapped_private": "yy",
                },
            ],
        }
    }
    res = verify_case(cdir, registry=registry)
    assert res.exit_code == 2
    verdicts = {v.item_id: v.status for v in res.items}
    assert verdicts["F-alice-001"] == "VALID"
    assert verdicts["F-alice-002"] == "VALID"
    assert verdicts["F-alice-003"] == "RETIRED_KEY_USE"


def test_identical_concurrent_branches_reconcile_without_false_chain_fork(
    tmp_path: Path, isolated_store: Path
) -> None:
    k1 = ed25519.Ed25519PrivateKey.generate()
    cdir = tmp_path / "CASE-CONC"
    (cdir / "ledger" / "chains").mkdir(parents=True)
    (cdir / "CASE.yaml").write_text(
        "case_id: CASE-CONC\nstatus: open\n", encoding="utf-8"
    )
    f1 = {
        "id": "F-alice-001",
        "status": "APPROVED",
        "title": "Same verdict on two boxes",
        "approved_by": "alice",
        "approved_at": AT2,
    }
    case_io.save_findings(cdir, [f1])
    snap = case_io.signed_text(f1, "finding")

    b_a = ledger.prepare(
        "CASE-CONC",
        [
            with_checks(
                {
                    "item_id": "F-alice-001",
                    "type": "finding",
                    "decision": "approve",
                    "status_after": "APPROVED",
                    "coupled_from": None,
                    "content_snapshot": snap,
                }
            )
        ],
        "alice",
        _pub_b64(k1),
        "cli",
        AT,
    )[0]
    b_b = ledger.prepare(
        "CASE-CONC",
        [
            with_checks(
                {
                    "item_id": "F-alice-001",
                    "type": "finding",
                    "decision": "approve",
                    "status_after": "APPROVED",
                    "coupled_from": None,
                    "content_snapshot": snap,
                }
            )
        ],
        "alice",
        _pub_b64(k1),
        "cli",
        AT2,
    )[0]
    (cdir / "ledger" / "chains" / f"{ledger.chain_id(b_a)}.jsonl").write_text(
        ledger.sign_body(b_a, k1) + "\n", encoding="utf-8"
    )
    (cdir / "ledger" / "chains" / f"{ledger.chain_id(b_b)}.jsonl").write_text(
        ledger.sign_body(b_b, k1) + "\n", encoding="utf-8"
    )
    reg = {
        "alice": {
            "schema": 4,
            "keys": [
                {"public_key": _pub_b64(k1), "status": "active", "wrapped_private": "x"}
            ],
        }
    }
    res = verify_case(cdir, registry=reg)
    assert res.exit_code == 0
    assert res.items[0].status == "VALID"


# ---------------------------------------------------------------------------
# 2. Dual-Examiner Peer Attestation (`cmd_attest_peer`)
# ---------------------------------------------------------------------------


def test_dual_examiner_peer_attestation_and_self_attest_refusal(
    signed_case: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ident_alice = {"examiner": "alice", "analyst": "alice", "os_user": "alice"}
    ident_bob = {"examiner": "bob", "analyst": "bob", "os_user": "bob"}

    # Primary approver cannot peer-attest their own approval
    with pytest.raises(SystemExit) as exc:
        approve_cmd.cmd_attest_peer(
            Namespace(
                case=None,
                ids=["F-alice-001"],
                item=None,
                all=False,
                reason="self review",
                show_signed=False,
                full_hash=False,
                tsa_url=None,
                tsa_ca_cert=None,
                anchor_out=None,
            ),
            ident_alice,
        )
    assert exc.value.code == 1

    # Second examiner `bob` co-signs `F-alice-001`
    monkeypatch.setenv("VHIR_EXAMINER", "bob")
    approve_cmd.cmd_attest_peer(
        Namespace(
            case=None,
            ids=["F-alice-001"],
            item=None,
            all=False,
            reason="Independent SWGDE technical peer review",
            show_signed=False,
            full_hash=True,
            tsa_url=None,
            tsa_ca_cert=None,
            anchor_out=None,
        ),
        ident_bob,
    )

    f_after = case_io.load_findings(signed_case)[0]
    assert f_after["approved_by"] == "alice"  # primary approver preserved

    res = verify_case(signed_case, full_hash=True)
    assert res.exit_code == 0
    f_verdict = next(v for v in res.items if v.item_id == "F-alice-001")
    assert f_verdict.status == "VALID"
    assert "peer-attested by bob" in f_verdict.label


# ---------------------------------------------------------------------------
# 3. HMAC Cache, `--full-hash`, Delta Validation, Combining Cap & `_Skim`
# ---------------------------------------------------------------------------


def test_hmac_cache_defeats_forged_cache_and_full_hash_catches_same_stat_tamper(
    signed_case: Path,
) -> None:
    ev_path = signed_case / "evidence" / "disk.img"
    f = case_io.load_findings(signed_case)[0]

    # Force a cached entry by touching mtime slightly, then running check_item
    orig_bytes = ev_path.read_bytes()
    os.utime(
        ev_path, ns=(ev_path.stat().st_atime_ns, ev_path.stat().st_mtime_ns + 1000)
    )
    ok_res = approval_checks.check_item(signed_case, f, "finding")
    assert ok_res["result"] == "ok"
    cache_file = signed_case / approval_checks.VERIFIED
    assert cache_file.is_file()

    # Corrupt evidence bytes AND forge `evidence-verified.json` without knowing `.cache-hmac`
    tampered_bytes = b"TAMPERED_DISK_IMAGE_BYTES!\n" + orig_bytes[27:]
    ev_path.write_bytes(tampered_bytes)
    st_now = ev_path.stat()
    forged = {
        os.path.realpath(ev_path): {
            "sha256": hashlib.sha256(orig_bytes).hexdigest(),
            "stat": [
                st_now.st_size,
                st_now.st_mtime_ns,
                st_now.st_ctime_ns,
                st_now.st_dev,
                st_now.st_ino,
            ],
            "hmac": "0" * 64,
        }
    }
    cache_file.write_text(json.dumps(forged), encoding="utf-8")

    # Forged HMAC entry is rejected -> re-hashes file and detects ROOT_CHANGED!
    chk = approval_checks.check_item(signed_case, f, "finding")
    assert chk["result"] == "failed"
    assert approval_checks.failed_codes(chk) == ["ROOT_CHANGED"]

    # `verify_case(..., full_hash=True)` also reports `EVIDENCE_CHANGED`
    vres = verify_case(signed_case, full_hash=True)
    assert vres.exit_code == 2
    assert any(code == "EVIDENCE_CHANGED" for code, _ in vres.failures)


def test_review_delta_rejects_cross_type_smuggling_and_malformed_modifications(
    signed_case: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f0 = case_io.load_findings(signed_case)[0]
    tl = case_io.load_timeline(signed_case)
    tl.append(
        {
            "id": "T-alice-002",
            "status": "DRAFT",
            "timestamp": "2026-10-12T02:00:00Z",
            "description": "Legitimate timeline event",
        }
    )
    case_io.save_timeline(signed_case, tl)
    (signed_case / "pending-reviews.json").write_text(
        json.dumps(
            {
                "case_id": "INC-2026-V5",
                "items": [
                    {
                        "id": "T-alice-002",
                        "type": "timeline",
                        "action": "approve",
                        "staged_by": "alice",
                        "modifications": {
                            "title": {
                                "original": "",
                                "modified": "Smuggled finding title",
                            }
                        },
                    },
                    {
                        "id": "F-alice-001",
                        "type": "finding",
                        "action": "edit",
                        "staged_by": "alice",
                        "modifications": {
                            "observation": {
                                "original": f0["observation"],
                                "modified": ["not-text-list"],
                            }
                        },
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    ident_alice = {"examiner": "alice", "analyst": "alice", "os_user": "alice"}
    approve_cmd._review_mode(signed_case, ident_alice, signed_case.parent / "cfg.yaml")
    out = capsys.readouterr().out
    assert "Skipped 2 item(s)" in out
    assert "isn't text" in out
    tl_after = {x["id"]: x for x in case_io.load_timeline(signed_case)}["T-alice-002"]
    assert tl_after["status"] == "DRAFT" and "title" not in tl_after

    # 2-step LEDG-03 defense: timeline item carrying an injected "title" key still renders as timeline
    approve_cmd._display_item(
        {
            "id": "T-alice-999",
            "title": "Spoofed Finding Header",
            "timestamp": "2026-10-12T03:00:00Z",
            "description": "wevtutil cl Security",
        }
    )
    disp_out = capsys.readouterr().out
    assert "Timestamp: 2026-10-12T03:00:00Z" in disp_out
    assert "wevtutil cl Security" in disp_out
    assert "Observation:" not in disp_out

    # Top-level deep JSON bundle bomb (>102 levels without findings/timeline/iocs keys) is rejected
    bomb: dict[str, Any] = {"leaf": 1}
    for _ in range(150):
        bomb = {"a": bomb}
    assert case_io.import_bundle(signed_case, bomb) == case_io.bundle_too_deep()


def test_combining_mark_cap_and_skim_mismatched_bracket_rejection() -> None:
    zalgo = "A" + "\u0300" * 8 + "B"
    escaped = approve_cmd._safe(zalgo)
    assert escaped == "A" + "\u0300" * 3 + "\\u0300" * 5 + "B"

    disp = provenance_view.finding_lines  # module sanity
    assert callable(disp)

    # `_Skim` must reject mismatched `{"nested": [1, 2}}, "audit_id": "forged"}`!
    bad_json = (
        b'{"nested": [1, 2}}, "audit_id": "forged-id", "pad": "' + b"x" * 128 + b'"}\n'
    )
    skim = approval_checks._Skim(cap=128)
    skim.feed(bad_json.rstrip(b"\n"))
    assert skim.end() is None

    good_json = (
        b'{"nested": [1, 2], "audit_id": "real-id", "pad": "' + b"x" * 128 + b'"}\n'
    )
    skim_ok = approval_checks._Skim(cap=128)
    skim_ok.feed(good_json.rstrip(b"\n"))
    got = skim_ok.end()
    assert got is not None and got[0] == "real-id"
    assert list(approval_checks._scan(io.BytesIO(bad_json + good_json), 128)) == [got]


# ---------------------------------------------------------------------------
# 4. RFC 3161 Cryptographic Timestamping & Offline Anchor (`rfc3161.py`)
# ---------------------------------------------------------------------------


def _build_local_tsa_response(
    der_req: bytes,
) -> tuple[bytes, bytes, ec.EllipticCurvePrivateKey]:
    """Generate a real ECDSA P-256 TSA certificate + DER CMS `TimeStampResp`."""
    from cryptography.x509.oid import ExtendedKeyUsageOID

    tsa_key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Valhuntir Test TSA")]
    )
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(tsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
            critical=True,
        )
        .sign(tsa_key, hashes.SHA256())
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    # Parse digest and nonce directly from the DER TimeStampReq
    _, req_body, _ = rfc3161._der_read_tlv(der_req, 0)
    _, _ver_raw, pos = rfc3161._der_read_tlv(req_body, 0)
    _, imp_body, pos = rfc3161._der_read_tlv(req_body, pos)
    _, _alg_raw, imp_pos = rfc3161._der_read_tlv(imp_body, 0)
    _, digest_bytes, _ = rfc3161._der_read_tlv(imp_body, imp_pos)
    _, nonce_raw, _ = rfc3161._der_read_tlv(req_body, pos)
    nonce_int = rfc3161._decode_int(nonce_raw)

    _tlv = rfc3161._der_tlv
    alg_sha256 = _tlv(0x30, rfc3161._der_oid(rfc3161.OID_SHA256) + _tlv(0x05, b""))
    msg_imprint = _tlv(0x30, alg_sha256 + _tlv(0x04, digest_bytes))
    policy = rfc3161._der_oid("1.3.6.1.4.1.55555.1.1")
    serial_tlv = rfc3161._der_int(1001)
    gen_time = _tlv(0x18, now.strftime("%Y%m%d%H%M%SZ").encode("ascii"))
    nonce_tlv = rfc3161._der_int(nonce_int)
    tst_info = _tlv(
        0x30,
        rfc3161._der_int(1) + policy + msg_imprint + serial_tlv + gen_time + nonce_tlv,
    )

    # SignedAttributes (contentType = id-ct-TSTInfo and messageDigest)
    attr_ct = _tlv(
        0x30,
        rfc3161._der_oid(rfc3161.OID_CONTENT_TYPE)
        + _tlv(0x31, rfc3161._der_oid(rfc3161.OID_TST_INFO)),
    )
    attr_md = _tlv(
        0x30,
        rfc3161._der_oid(rfc3161.OID_MESSAGE_DIGEST)
        + _tlv(0x31, _tlv(0x04, hashlib.sha256(tst_info).digest())),
    )
    attrs_sorted = b"".join(sorted([attr_ct, attr_md]))
    signed_attrs_for_sig = _tlv(0x31, attrs_sorted)
    signed_attrs_implicit = _tlv(0xA0, attrs_sorted)
    sig_bytes = tsa_key.sign(signed_attrs_for_sig, ec.ECDSA(hashes.SHA256()))

    # Extract raw DER issuer and serial from certificate tbsCertificate
    _, cert_body, _ = rfc3161._der_read_tlv(cert_der, 0)
    _, tbs_body, _ = rfc3161._der_read_tlv(cert_body, 0)
    c_pos = 0
    first_tag, _, next_c = rfc3161._der_read_tlv(tbs_body, 0)
    if first_tag == 0xA0:
        c_pos = next_c
    _, _, ser_end = rfc3161._der_read_tlv(tbs_body, c_pos)
    serial_raw = tbs_body[c_pos:ser_end]
    _, _, sig_alg_end = rfc3161._der_read_tlv(tbs_body, ser_end)
    _, _, iss_end = rfc3161._der_read_tlv(tbs_body, sig_alg_end)
    issuer_raw = tbs_body[sig_alg_end:iss_end]
    sid = _tlv(0x30, issuer_raw + serial_raw)

    alg_ecdsa_sha256 = _tlv(0x30, rfc3161._der_oid("1.2.840.10045.4.3.2"))
    signer_info = _tlv(
        0x30,
        rfc3161._der_int(1)
        + sid
        + alg_sha256
        + signed_attrs_implicit
        + alg_ecdsa_sha256
        + _tlv(0x04, sig_bytes),
    )
    encap = _tlv(
        0x30,
        rfc3161._der_oid(rfc3161.OID_TST_INFO) + _tlv(0xA0, _tlv(0x04, tst_info)),
    )
    signed_data = _tlv(
        0x30,
        rfc3161._der_int(3)
        + _tlv(0x31, alg_sha256)
        + encap
        + _tlv(0xA0, cert_der)
        + _tlv(0x31, signer_info),
    )
    content_info = _tlv(
        0x30,
        rfc3161._der_oid(rfc3161.OID_SIGNED_DATA) + _tlv(0xA0, signed_data),
    )
    pki_status_info = _tlv(0x30, rfc3161._der_int(0))
    ts_resp = _tlv(0x30, pki_status_info + content_info)
    return ts_resp, cert_pem, tsa_key


def test_rfc3161_timestamp_verify_and_offline_anchor_receipt(
    signed_case: Path, tmp_path: Path
) -> None:
    # 1. Offline anchor receipt creation & verification
    anchor_file = tmp_path / "offline-anchor.json"
    rec = rfc3161.create_head_anchor_receipt(
        signed_case, anchor_out=anchor_file, persist_in_case=False
    )
    assert rec["mode"] == "offline-head-receipt"
    assert anchor_file.is_file()
    v_off = rfc3161.verify_head_anchor_receipt(rec)
    assert isinstance(v_off, list)

    # 2. Cryptographic RFC 3161 DER TimeStampReq -> TimeStampResp verification
    payload = b"vhir-head-anchor-digest-material"
    digest = hashlib.sha256(payload).digest()
    nonce = 0x123456789ABCDEF0
    der_req, built_nonce = rfc3161.build_timestamp_req(digest, nonce=nonce)
    assert built_nonce == nonce
    der_resp, ca_pem, _ = _build_local_tsa_response(der_req)
    ca_path = tmp_path / "tsa_ca.pem"
    ca_path.write_bytes(ca_pem)

    parsed = rfc3161.verify_timestamp_resp(
        der_resp,
        digest,
        nonce,
        ca_cert=ca_path,
    )
    assert parsed["nonce"] == nonce
    assert "Valhuntir Test TSA" in parsed["tsa_subject"]

    # Wrong expected digest or wrong nonce must raise TimestampError!
    with pytest.raises(rfc3161.TimestampError, match="messageImprint"):
        rfc3161.verify_timestamp_resp(
            der_resp,
            hashlib.sha256(b"other").digest(),
            nonce,
            ca_cert=ca_path,
        )
    with pytest.raises(rfc3161.TimestampError, match="nonce"):
        rfc3161.verify_timestamp_resp(
            der_resp,
            digest,
            nonce + 1,
            ca_cert=ca_path,
        )


# ---------------------------------------------------------------------------
# 5. Zero-Install Standalone Verifier (`standalone_verifier.py`)
# ---------------------------------------------------------------------------


def test_standalone_verifier_verifies_case_post_head_exit3_and_rejects_torsion_key(
    signed_case: Path, tmp_path: Path
) -> None:
    copied = case_copies.write_case_copies("INC-2026-V5", signed_case)
    vpath = signed_case / "ledger" / "vhir-verify.py"
    assert vpath.is_file()
    assert stat.S_IMODE(vpath.stat().st_mode) == 0o444

    head_info = copied["heads"][0]
    key_info = copied["keys"][0]
    head_arg = f"{head_info['chain_id']}@{head_info['seq']}:{head_info['hash']}"
    key_arg = f"{key_info['examiner']}={key_info['fingerprint']}"

    proc = subprocess.run(
        [
            sys.executable,
            str(vpath),
            str(signed_case),
            "--expect-head",
            head_arg,
            "--expect-key",
            key_arg,
            "--full-hash",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads(proc.stdout)
    assert report["exit_code"] == 0 and report["failures"] == []

    # Older pinned head (seq 1) must return exit code 3 (`after_head`)!
    chain_file = signed_case / "ledger" / "chains" / f"{head_info['chain_id']}.jsonl"
    first_line = json.loads(chain_file.read_text(encoding="utf-8").splitlines()[0])
    seq1_hash = ledger.body_hash(ledger.body_of(first_line))
    proc_old = subprocess.run(
        [
            sys.executable,
            str(vpath),
            str(signed_case),
            "--expect-head",
            f"1:{seq1_hash}",
            "--expect-key",
            key_arg,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_old.returncode == 3, proc_old.stdout + proc_old.stderr
    assert len(parse_head(f"1:{seq1_hash}").hash) == 64
    assert parse_pin(key_arg).examiner == "alice"

    # Low-order Curve25519 E[8] torsion public key (0x01 || 0x00*31) + zero sig MUST fail (exit 2)!
    torsion_case = tmp_path / "TORSION-CASE"
    (torsion_case / "ledger" / "chains").mkdir(parents=True)
    (torsion_case / "CASE.yaml").write_text(
        "case_id: TORSION-CASE\nstatus: open\n", encoding="utf-8"
    )
    f_tor = {
        "id": "F-eve-001",
        "status": "APPROVED",
        "title": "forged",
        "approved_by": "eve",
        "approved_at": AT,
    }
    (torsion_case / "findings.json").write_text(json.dumps([f_tor]), encoding="utf-8")
    snap = case_io.signed_text(f_tor, "finding")
    torsion_body = {
        "v": 5,
        "view": 3,
        "seq": 1,
        "prev": ledger.genesis_prev("TORSION-CASE"),
        "case_id": "TORSION-CASE",
        "item_id": "F-eve-001",
        "type": "finding",
        "decision": "approve",
        "status_after": "APPROVED",
        "coupled_from": None,
        "examiner": "eve",
        "at": AT,
        "mode": "cli",
        "public_key": base64.b64encode(b"\x01" + b"\x00" * 31).decode("ascii"),
        "content_sha256": hashlib.sha256(snap.encode("utf-8")).hexdigest(),
        "content_snapshot": snap,
        "checks": {"result": "not-applicable", "items": []},
        "genesis": {"legacy_sha256": None, "legacy_bytes": 0},
    }
    torsion_sig = base64.b64encode(b"\x01" + b"\x00" * 63).decode("ascii")
    cid_t = ledger.chain_id(torsion_body)
    (torsion_case / "ledger" / "chains" / f"{cid_t}.jsonl").write_bytes(
        ledger.canonical({**torsion_body, "sig": torsion_sig}) + b"\n"
    )
    standalone_verifier.write_standalone_verifier(torsion_case / "vhir-verify.py")
    proc_tor = subprocess.run(
        [sys.executable, str(torsion_case / "vhir-verify.py"), str(torsion_case)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_tor.returncode == 2


# ---------------------------------------------------------------------------
# 6. CASE 1.5.0 / UCO 1.5.0 JSON-LD & OASIS STIX 2.1 Exporters (`exporters.py`)
# ---------------------------------------------------------------------------


def test_case_uco_and_stix21_exporters_schema_refanging_scope_and_withholding(
    signed_case: Path,
) -> None:
    # 1. All canonical IOC types (including ja4/jarm/hassh/hassh-server) produce valid STIX 2.1 patterns
    assert len(ioc_types.IDS) >= 37
    for needed in ("ja4", "jarm", "hassh", "hassh-server"):
        assert needed in ioc_types.IDS
    for canonical_id in ioc_types.IDS:
        pat = exporters.stix21_pattern_for_ioc(canonical_id, "sample.example.com")
        assert pat.startswith("[") and pat.endswith("]"), (canonical_id, pat)

    # 2. CASE / UCO 1.5.0 JSON-LD bundle structure
    uco = exporters.export_case_uco_jsonld(signed_case)
    assert uco["@type"] == "uco-core:Bundle"
    assert "case-investigation" in uco["@context"]
    assert "uco-observable" in uco["@context"]
    types_present = {node.get("@type") for node in uco["uco-core:object"]}
    assert "case-investigation:Investigation" in types_present
    assert "case-investigation:ProvenanceRecord" in types_present
    assert "case-investigation:InvestigativeAction" in types_present
    assert "uco-tool:Tool" in types_present

    # 3. STIX 2.1 bundle: refangs `c2[.]bad-actor[.]example`, filters RFC 1918 `10.0.0.5` by default
    stix_default = exporters.export_stix21_bundle(signed_case, tlp="amber+strict")
    assert stix_default["type"] == "bundle"
    stix_objs = stix_default["objects"]
    sdo_types = {o["type"] for o in stix_objs}
    assert {
        "marking-definition",
        "identity",
        "indicator",
        "attack-pattern",
        "relationship",
        "note",
        "report",
    } <= sdo_types
    patterns = [o["pattern"] for o in stix_objs if o["type"] == "indicator"]
    assert "[domain-name:value = 'c2.bad-actor.example']" in patterns
    assert "[ipv4-addr:value = '8.8.4.4']" in patterns
    assert not any("10.0.0.5" in p for p in patterns)

    # `include_private=True` includes private RFC 1918 `10.0.0.5`
    stix_priv = exporters.export_stix21_bundle(signed_case, include_private=True)
    patterns_priv = [
        o["pattern"] for o in stix_priv["objects"] if o["type"] == "indicator"
    ]
    assert "[ipv4-addr:value = '10.0.0.5']" in patterns_priv

    # 4. Case-level verification failure withholds both exporters (`ExportersWithheldError`)
    findings = case_io.load_findings(signed_case)
    findings.append({"status": "APPROVED", "title": "Malformed without ID"})
    (signed_case / "findings.json").chmod(0o600)
    (signed_case / "findings.json").write_text(json.dumps(findings), encoding="utf-8")

    with pytest.raises(exporters.ExportersWithheldError):
        exporters.export_case_uco(signed_case)
    with pytest.raises(exporters.ExportersWithheldError):
        exporters.export_stix21(signed_case)
