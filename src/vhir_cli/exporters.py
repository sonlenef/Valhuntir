"""Tier-2 courtroom and threat-intelligence standards exporters (`M-MED-50` / `CV-10`).

Implements:
1. CASE `1.5.0` / UCO `1.5.0` JSON-LD (`uco-core:Bundle`) provenance graph export.
2. OASIS STIX `2.1` (`bundle`) threat intelligence export across all 39 Valhuntir
   IOC types with official TLPv2 marking definitions.

Both exporters read strictly from `ledger_verify.approved_view(case_dir)` and
refuse (`ExportersWithheldError`) whenever case-level or item-level cryptographic
verification fails or is unanchored (`withheld(view)` or `result.exit_code != 0`),
guaranteeing unapproved, rejected, unanchored, or tampered records never enter
external legal or TIP feeds.
"""

from __future__ import annotations

import importlib
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vhir_cli import __version__, ioc_scope, ioc_types
from vhir_cli.case_io import (
    approved_ioc_context,
    case_id_of,
    load_audit_index,
    load_case_meta,
    read_regular,
)
from vhir_cli.environment_meta import collect_case_environment
from vhir_cli.provenance_view import roots_of, withheld

# Deterministic UUIDv5 namespaces
VHIR_UCO_NS = uuid.UUID("7b8e1f30-9a2d-4d67-b152-3c0e6f84a911")
STIX_SCO_NS = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")

_TLP_V2_MARKINGS: dict[str, tuple[str, str]] = {
    "clear": (
        "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
        "TLP:CLEAR",
    ),
    "green": (
        "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
        "TLP:GREEN",
    ),
    "amber": (
        "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
        "TLP:AMBER",
    ),
    "amber+strict": (
        "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
        "TLP:AMBER+STRICT",
    ),
    "red": (
        "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
        "TLP:RED",
    ),
}


class ExportersWithheldError(ValueError):
    """Raised when `case-uco` or `stix21` export is requested on a case failing
    cryptographic ledger verification."""


def _uco_id(seed: str, slug: str) -> str:
    return f"kb:{slug}-{uuid.uuid5(VHIR_UCO_NS, seed)}"


def _stix_id(stix_type: str, seed: str, *, sco: bool = False) -> str:
    ns = STIX_SCO_NS if sco else VHIR_UCO_NS
    return f"{stix_type}--{uuid.uuid5(ns, f'{stix_type}:{seed}')}"


def _iso_utc(raw: object, fallback: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        return fallback
    s = raw.strip()
    if s.endswith("Z"):
        s_norm = s[:-1] + "+00:00"
    else:
        s_norm = s
    try:
        dt = datetime.fromisoformat(s_norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        else:
            dt = dt.astimezone(UTC)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    except ValueError:
        return fallback


def _verified_approved_view(
    case_dir: Path, view: dict[str, Any] | None = None
) -> tuple[dict[str, Any], Any]:
    if view is None:
        lv = importlib.import_module("vhir_cli.ledger_verify")
        view = lv.approved_view(case_dir)
    assert view is not None
    result: Any = view["result"]
    exit_code = getattr(result, "exit_code", 2)
    if withheld(view) or exit_code != 0:
        reasons = [f"{c}: {m}" for c, m in getattr(result, "failures", [])]
        reasons += [
            f"{n.get('id')}: {n.get('status')}" for n in view.get("not_verified", [])
        ]
        detail = "; ".join(reasons[:5]) or "case verification failed"
        hint = (
            " A signing or peer co-signing key is not anchored (held here or "
            "pinned); confirm it with `vhir config --confirm-key` or verify with "
            "`--expect-key`."
            if exit_code == 3
            else ""
        )
        raise ExportersWithheldError(
            f"Export withheld: ledger verification failed ({detail}).{hint} "
            "Run `vhir review --verify` to inspect and recover."
        )
    return view, result


def _anchored_signers(result: Any) -> set[tuple[str, str]]:
    """(examiner, fingerprint) of every key that is anchored (held here or
    pinned) or that signed a VALID verdict; unanchored keys never become
    exported identities."""
    out: set[tuple[str, str]] = set()
    for k in getattr(result, "keys", []) or []:
        if isinstance(k, dict) and k.get("anchored") is True:
            out.add((str(k.get("examiner") or ""), str(k.get("fingerprint") or "")))
    for v in getattr(result, "items", []) or []:
        if getattr(v, "status", "") == "VALID" and getattr(v, "fingerprint", ""):
            out.add((str(v.examiner), str(v.fingerprint)))
    return out


def _load_registered_evidence(case_dir: Path) -> list[dict[str, Any]]:
    import json

    ev_path = case_dir / "evidence.json"
    if not ev_path.exists():
        return []
    try:
        doc = json.loads(read_regular(ev_path).decode("utf-8"))
    except (OSError, ValueError):
        return []
    raw_files = doc.get("files") if isinstance(doc, dict) else None
    files = raw_files if isinstance(raw_files, list) else []
    return [e for e in files if isinstance(e, dict)]


def _uco_observable_for_ioc(
    case_seed: str, ioc_type: str, raw_value: str
) -> dict[str, Any]:
    live_val = ioc_types.refang(raw_value).strip() or raw_value
    canonical_type = ioc_types.canonical(ioc_type) or "unknown"
    obs_id = _uco_id(f"{case_seed}:ioc:{canonical_type}:{live_val}", "observable-ioc")
    facet_id = _uco_id(f"{case_seed}:facet:{canonical_type}:{live_val}", "facet")

    facet: dict[str, Any]
    if canonical_type == "ipv4-addr":
        facet = {
            "@id": facet_id,
            "@type": "uco-observable:IPv4AddressFacet",
            "uco-observable:addressValue": live_val,
        }
    elif canonical_type == "ipv6-addr":
        facet = {
            "@id": facet_id,
            "@type": "uco-observable:IPv6AddressFacet",
            "uco-observable:addressValue": live_val,
        }
    elif canonical_type in ("domain-name", "hostname"):
        facet = {
            "@id": facet_id,
            "@type": "uco-observable:DomainNameFacet",
            "uco-observable:value": live_val,
        }
    elif canonical_type in ("url", "url:path"):
        facet = {
            "@id": facet_id,
            "@type": "uco-observable:URLFacet",
            "uco-observable:fullValue": live_val,
        }
    elif canonical_type == "email-addr":
        facet = {
            "@id": facet_id,
            "@type": "uco-observable:EmailAddressFacet",
            "uco-observable:addressValue": live_val,
        }
    elif canonical_type == "mac-addr":
        facet = {
            "@id": facet_id,
            "@type": "uco-observable:MACAddressFacet",
            "uco-observable:addressValue": live_val.lower(),
        }
    elif canonical_type.startswith("file:hash:"):
        method_map = {
            "file:hash:sha256": "SHA256",
            "file:hash:sha1": "SHA1",
            "file:hash:md5": "MD5",
            "file:hash:sha512": "SHA512",
            "file:hash:ssdeep": "SSDEEP",
        }
        method = method_map.get(
            canonical_type, canonical_type.rsplit(":", 1)[-1].upper()
        )
        facet = {
            "@id": facet_id,
            "@type": "uco-observable:ContentDataFacet",
            "uco-observable:hash": [
                {
                    "@id": _uco_id(f"{facet_id}:hash", "hash"),
                    "@type": "uco-types:Hash",
                    "uco-types:hashMethod": method,
                    "uco-types:hashValue": {
                        "@type": "xsd:hexBinary",
                        "@value": live_val,
                    },
                }
            ],
        }
    elif canonical_type in ("file:name", "file:path", "named-pipe"):
        facet = {
            "@id": facet_id,
            "@type": "uco-observable:FileFacet",
            "uco-observable:filePath": live_val,
        }
    elif canonical_type == "registry-key":
        facet = {
            "@id": facet_id,
            "@type": "uco-observable:WindowsRegistryKeyFacet",
            "uco-observable:key": live_val,
        }
    elif canonical_type == "process:command-line":
        facet = {
            "@id": facet_id,
            "@type": "uco-observable:ProcessFacet",
            "uco-observable:arguments": [live_val],
        }
    elif canonical_type == "service-name":
        facet = {
            "@id": facet_id,
            "@type": "uco-observable:WindowsServiceFacet",
            "uco-observable:serviceName": live_val,
        }
    elif canonical_type == "mutex":
        facet = {
            "@id": facet_id,
            "@type": "uco-observable:MutexFacet",
            "uco-core:name": live_val,
        }
    elif canonical_type in ("user-account", "windows-sid"):
        facet = {
            "@id": facet_id,
            "@type": "uco-observable:AccountFacet",
            "uco-observable:accountIdentifier": live_val,
        }
    else:
        facet = {
            "@id": facet_id,
            "@type": "uco-core:UcoInherentCharacterizationThing",
            "uco-core:name": canonical_type,
            "uco-core:description": live_val,
        }

    return {
        "@id": obs_id,
        "@type": "uco-observable:ObservableObject",
        "uco-core:name": f"{canonical_type}: {live_val}",
        "uco-core:hasFacet": [facet],
    }


def export_case_uco(
    case_dir: Path, *, kb_prefix: str = "urn:valhuntir:kb:"
) -> dict[str, Any]:
    """Export verified `APPROVED` case artifacts to CASE `1.5.0` / UCO `1.5.0` JSON-LD."""
    cdir = Path(case_dir)
    view, result = _verified_approved_view(cdir)
    meta = load_case_meta(cdir)
    case_id = case_id_of(cdir)
    case_uuid = str(meta.get("case_uuid") or case_id)
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    created_iso = _iso_utc(meta.get("created") or meta.get("created_at"), now_iso)

    graph_objects: list[dict[str, Any]] = []
    inv_object_refs: list[dict[str, str]] = []

    # 1. Tool & Environment node
    tool_id = _uco_id(f"{case_uuid}:tool:vhir-cli:{__version__}", "tool")
    env_meta = collect_case_environment(cdir)
    graph_objects.append(
        {
            "@id": tool_id,
            "@type": "uco-tool:Tool",
            "uco-core:name": "Valhuntir vhir-cli",
            "uco-tool:version": __version__,
            "uco-tool:toolType": "Analysis",
            "uco-core:description": (
                f"Python {env_meta['python_version']} on {env_meta['platform']}"
            ),
        }
    )

    # 2. Examiner Identity nodes from verified, anchored ledger signing keys
    examiner_ids: dict[str, str] = {}
    trusted_signers = _anchored_signers(result)
    for k in result.keys:
        ex_name = str(k.get("examiner") or "examiner")
        fp = str(k.get("fingerprint") or "")
        if (str(k.get("examiner") or ""), fp) not in trusted_signers:
            continue
        ident_id = examiner_ids.get(ex_name)
        if ident_id is None:
            ident_id = _uco_id(f"{case_uuid}:examiner:{ex_name}", "identity")
            examiner_ids[ex_name] = ident_id
            ext_refs = []
            if fp:
                ext_refs.append(
                    {
                        "@id": _uco_id(f"{case_uuid}:fp:{ex_name}:{fp}", "extref"),
                        "@type": "uco-core:ExternalReference",
                        "uco-core:definingContext": "Valhuntir Ed25519 Key Fingerprint",
                        "uco-core:referenceIdentifier": fp,
                    }
                )
            node: dict[str, Any] = {
                "@id": ident_id,
                "@type": "uco-identity:Identity",
                "uco-core:name": ex_name,
            }
            if ext_refs:
                node["uco-core:externalReference"] = ext_refs
            graph_objects.append(node)

    # 3. Registered Evidence -> ObservableObject + ProvenanceRecord
    evidence_prov_by_path: dict[str, str] = {}
    for idx, ev in enumerate(_load_registered_evidence(cdir), 1):
        ev_path = str(ev.get("path") or f"evidence-{idx}")
        ev_sha = str(ev.get("sha256") or ev.get("manifest_sha256") or "")
        obs_id = _uco_id(
            f"{case_uuid}:evidence:{ev_path}:{ev_sha}", "observable-evidence"
        )
        facets: list[dict[str, Any]] = [
            {
                "@id": _uco_id(f"{obs_id}:file", "file-facet"),
                "@type": "uco-observable:FileFacet",
                "uco-observable:fileName": Path(ev_path).name,
                "uco-observable:filePath": ev_path,
                **(
                    {
                        "uco-observable:sizeInBytes": {
                            "@type": "xsd:integer",
                            "@value": int(ev["size"]),
                        }
                    }
                    if isinstance(ev.get("size"), int)
                    else {}
                ),
            }
        ]
        if ev_sha:
            facets.append(
                {
                    "@id": _uco_id(f"{obs_id}:content", "content-data-facet"),
                    "@type": "uco-observable:ContentDataFacet",
                    "uco-observable:hash": [
                        {
                            "@id": _uco_id(f"{obs_id}:sha256", "hash"),
                            "@type": "uco-types:Hash",
                            "uco-types:hashMethod": "SHA256",
                            "uco-types:hashValue": {
                                "@type": "xsd:hexBinary",
                                "@value": ev_sha,
                            },
                        }
                    ],
                }
            )
        graph_objects.append(
            {
                "@id": obs_id,
                "@type": "uco-observable:ObservableObject",
                "uco-core:hasFacet": facets,
            }
        )
        inv_object_refs.append({"@id": obs_id})

        prov_id = _uco_id(
            f"{case_uuid}:prov:evidence:{ev_path}:{ev_sha}", "provenance-record"
        )
        reg_by = str(ev.get("registered_by") or "")
        prov_node: dict[str, Any] = {
            "@id": prov_id,
            "@type": "case-investigation:ProvenanceRecord",
            "case-investigation:exhibitNumber": Path(ev_path).name,
            "uco-core:description": str(
                ev.get("description") or f"Registered evidence {Path(ev_path).name}"
            ),
            "uco-core:objectCreatedTime": {
                "@type": "xsd:dateTime",
                "@value": _iso_utc(ev.get("registered_at"), created_iso),
            },
            "uco-core:object": [{"@id": obs_id}],
        }
        if reg_by and reg_by in examiner_ids:
            prov_node["uco-core:createdBy"] = {"@id": examiner_ids[reg_by]}
        graph_objects.append(prov_node)
        inv_object_refs.append({"@id": prov_id})
        evidence_prov_by_path[ev_path] = prov_id

    # 4. Approved IOCs (and IOCs cited in approved findings) -> ObservableObject
    raw_vf = view.get("findings")
    approved_findings: list[dict[str, Any]] = [
        f for f in (raw_vf if isinstance(raw_vf, list) else []) if isinstance(f, dict)
    ]
    raw_vt = view.get("timeline")
    approved_timeline: list[dict[str, Any]] = [
        t for t in (raw_vt if isinstance(raw_vt, list) else []) if isinstance(t, dict)
    ]
    raw_vi = view.get("iocs")
    approved_iocs: list[dict[str, Any]] = [
        approved_ioc_context(ioc, approved_findings)
        for ioc in (raw_vi if isinstance(raw_vi, list) else [])
        if isinstance(ioc, dict)
    ]

    ioc_obs_ids: dict[tuple[str, str], str] = {}
    for ioc in approved_iocs:
        val = str(ioc.get("value") or "").strip()
        typ = str(ioc.get("type") or "unknown")
        if not val:
            continue
        key = (ioc_types.canonical(typ) or typ, ioc_types.refang(val).strip())
        if key not in ioc_obs_ids:
            obs_node = _uco_observable_for_ioc(case_uuid, typ, val)
            ioc_obs_ids[key] = obs_node["@id"]
            graph_objects.append(obs_node)
            inv_object_refs.append({"@id": obs_node["@id"]})

    for finding in approved_findings:
        raw_iocs = finding.get("iocs")
        if isinstance(raw_iocs, list):
            for entry in raw_iocs:
                if isinstance(entry, dict):
                    val = str(entry.get("value") or "").strip()
                    typ = str(entry.get("type") or "unknown")
                elif isinstance(entry, str):
                    val, typ = entry.strip(), "unknown"
                else:
                    continue
                if not val:
                    continue
                key = (ioc_types.canonical(typ) or typ, ioc_types.refang(val).strip())
                if key not in ioc_obs_ids:
                    obs_node = _uco_observable_for_ioc(case_uuid, typ, val)
                    ioc_obs_ids[key] = obs_node["@id"]
                    graph_objects.append(obs_node)
                    inv_object_refs.append({"@id": obs_node["@id"]})

    # 5. Cited Audit Steps -> InvestigativeAction
    cited_aids: set[str] = set()
    for item in approved_findings + approved_timeline:
        aids = item.get("audit_ids")
        if isinstance(aids, list):
            cited_aids.update(str(a) for a in aids if isinstance(a, str) and a)
    audit_index = load_audit_index(cdir, cited_aids) if cited_aids else {}
    audit_action_ids: dict[str, str] = {}
    for aid in sorted(cited_aids):
        aentry = audit_index.get(aid)
        if not isinstance(aentry, dict):
            continue
        act_id = _uco_id(f"{case_uuid}:audit:{aid}", "investigative-action")
        audit_action_ids[aid] = act_id
        act_node: dict[str, Any] = {
            "@id": act_id,
            "@type": "case-investigation:InvestigativeAction",
            "uco-core:name": str(aentry.get("tool") or "forensic_action"),
            "uco-core:description": f"Audit ID {aid}",
            "uco-action:startTime": {
                "@type": "xsd:dateTime",
                "@value": _iso_utc(aentry.get("ts"), created_iso),
            },
            "uco-action:instrument": {"@id": tool_id},
        }
        ex = str(aentry.get("examiner") or "")
        if ex in examiner_ids:
            act_node["uco-action:performer"] = {"@id": examiner_ids[ex]}
        graph_objects.append(act_node)
        inv_object_refs.append({"@id": act_id})

    # 6. Approved Findings & Timeline -> ProvenanceRecord + InvestigativeAction
    for f in approved_findings:
        fid = str(f.get("id") or "F-unknown")
        res_prov_id = _uco_id(f"{case_uuid}:finding:{fid}", "provenance-record")
        input_refs: list[dict[str, str]] = []
        raw_arts = f.get("artifacts")
        for art in raw_arts if isinstance(raw_arts, list) else []:
            if isinstance(art, dict):
                for r in roots_of(art):
                    rpath = str(r.get("path") or "")
                    if rpath in evidence_prov_by_path:
                        input_refs.append({"@id": evidence_prov_by_path[rpath]})
        raw_fiocs = f.get("iocs")
        for entry in raw_fiocs if isinstance(raw_fiocs, list) else []:
            if isinstance(entry, dict):
                val = str(entry.get("value") or "").strip()
                typ = str(entry.get("type") or "unknown")
            elif isinstance(entry, str):
                val, typ = entry.strip(), "unknown"
            else:
                continue
            key = (ioc_types.canonical(typ) or typ, ioc_types.refang(val).strip())
            if key in ioc_obs_ids:
                input_refs.append({"@id": ioc_obs_ids[key]})
        raw_aids = f.get("audit_ids")
        for aid in raw_aids if isinstance(raw_aids, list) else []:
            if isinstance(aid, str) and aid in audit_action_ids:
                input_refs.append({"@id": audit_action_ids[aid]})

        prov_rec: dict[str, Any] = {
            "@id": res_prov_id,
            "@type": "case-investigation:ProvenanceRecord",
            "case-investigation:exhibitNumber": fid,
            "uco-core:name": str(f.get("title") or fid),
            "uco-core:description": (
                f"Observation: {f.get('observation', '')} | "
                f"Interpretation: {f.get('interpretation', '')} | "
                f"Confidence: {f.get('confidence', '')}"
            ),
            "uco-core:objectCreatedTime": {
                "@type": "xsd:dateTime",
                "@value": _iso_utc(f.get("approved_at"), now_iso),
            },
        }
        if input_refs:
            prov_rec["uco-core:object"] = input_refs
        graph_objects.append(prov_rec)
        inv_object_refs.append({"@id": res_prov_id})

        app_act_id = _uco_id(f"{case_uuid}:approval:{fid}", "investigative-action")
        approver = str(f.get("approved_by") or "")
        app_act: dict[str, Any] = {
            "@id": app_act_id,
            "@type": "case-investigation:InvestigativeAction",
            "uco-core:name": f"Examiner Signed Approval ({fid})",
            "uco-action:startTime": {
                "@type": "xsd:dateTime",
                "@value": _iso_utc(f.get("approved_at"), now_iso),
            },
            "uco-action:instrument": {"@id": tool_id},
            "uco-action:result": [{"@id": res_prov_id}],
        }
        if input_refs:
            app_act["uco-action:object"] = input_refs
        if approver in examiner_ids:
            app_act["uco-action:performer"] = {"@id": examiner_ids[approver]}
        graph_objects.append(app_act)
        inv_object_refs.append({"@id": app_act_id})

    for t in approved_timeline:
        tid = str(t.get("id") or "T-unknown")
        t_prov_id = _uco_id(f"{case_uuid}:timeline:{tid}", "provenance-record")
        t_prov: dict[str, Any] = {
            "@id": t_prov_id,
            "@type": "case-investigation:ProvenanceRecord",
            "case-investigation:exhibitNumber": tid,
            "uco-core:name": f"Timeline Event {tid}",
            "uco-core:description": f"{t.get('timestamp', '')}: {t.get('description', '')}",
            "uco-core:objectCreatedTime": {
                "@type": "xsd:dateTime",
                "@value": _iso_utc(t.get("approved_at"), now_iso),
            },
        }
        graph_objects.append(t_prov)
        inv_object_refs.append({"@id": t_prov_id})

        t_act_id = _uco_id(f"{case_uuid}:approval:{tid}", "investigative-action")
        t_approver = str(t.get("approved_by") or "")
        t_act: dict[str, Any] = {
            "@id": t_act_id,
            "@type": "case-investigation:InvestigativeAction",
            "uco-core:name": f"Examiner Signed Timeline Approval ({tid})",
            "uco-action:startTime": {
                "@type": "xsd:dateTime",
                "@value": _iso_utc(t.get("approved_at"), now_iso),
            },
            "uco-action:instrument": {"@id": tool_id},
            "uco-action:result": [{"@id": t_prov_id}],
        }
        if t_approver in examiner_ids:
            t_act["uco-action:performer"] = {"@id": examiner_ids[t_approver]}
        graph_objects.append(t_act)
        inv_object_refs.append({"@id": t_act_id})

    # 7. Root Investigation node
    investigation_node: dict[str, Any] = {
        "@id": _uco_id(f"{case_uuid}:investigation", "investigation"),
        "@type": "case-investigation:Investigation",
        "uco-core:name": str(meta.get("name") or case_id),
        "uco-core:description": str(
            meta.get("description") or f"Valhuntir Case {case_id}"
        ),
        "case-investigation:investigationForm": "incident",
        "case-investigation:investigationStatus": str(meta.get("status") or "open"),
        "uco-core:startTime": {
            "@type": "xsd:dateTime",
            "@value": created_iso,
        },
        "uco-core:object": inv_object_refs,
    }
    graph_objects.insert(0, investigation_node)

    return {
        "@context": {
            "kb": kb_prefix,
            "case-investigation": "https://ontology.caseontology.org/case/investigation/",
            "uco-action": "https://ontology.unifiedcyberontology.org/uco/action/",
            "uco-configuration": "https://ontology.unifiedcyberontology.org/uco/configuration/",
            "uco-core": "https://ontology.unifiedcyberontology.org/uco/core/",
            "uco-identity": "https://ontology.unifiedcyberontology.org/uco/identity/",
            "uco-location": "https://ontology.unifiedcyberontology.org/uco/location/",
            "uco-observable": "https://ontology.unifiedcyberontology.org/uco/observable/",
            "uco-role": "https://ontology.unifiedcyberontology.org/uco/role/",
            "uco-tool": "https://ontology.unifiedcyberontology.org/uco/tool/",
            "uco-types": "https://ontology.unifiedcyberontology.org/uco/types/",
            "uco-vocabulary": "https://ontology.unifiedcyberontology.org/uco/vocabulary/",
            "rdf": "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
            "rdfs": "http://www.w3.org/2000/01/rdf-schema#",
            "xsd": "http://www.w3.org/2001/XMLSchema#",
        },
        "@id": _uco_id(f"{case_uuid}:bundle", "bundle"),
        "@type": "uco-core:Bundle",
        "uco-core:name": f"Valhuntir Case Export - {case_id}",
        "uco-core:description": "Court-verifiable CASE 1.5.0 / UCO 1.5.0 forensic provenance graph",
        "uco-core:specVersion": "UCO 1.5.0 / CASE 1.5.0",
        "uco-core:objectCreatedTime": {
            "@type": "xsd:dateTime",
            "@value": now_iso,
        },
        "uco-core:object": graph_objects,
    }


# ---------------------------------------------------------------------------
# OASIS STIX 2.1 Bundle Exporter
# ---------------------------------------------------------------------------


def _escape_stix_str(val: str) -> str:
    return val.replace("\\", "\\\\").replace("'", "\\'")


def _stix_confidence(conf: object) -> int:
    mapping = {"high": 85, "medium": 55, "low": 25}
    return mapping.get(str(conf or "").strip().lower(), 55)


def stix21_pattern_for_ioc(ioc_type: str, raw_value: str) -> str:
    """Map any of Valhuntir's 39 `ioc_types.IDS` types to a valid STIX `2.1` pattern."""
    live = ioc_types.refang(raw_value).strip() or raw_value.strip()
    esc = _escape_stix_str(live)
    ctype = ioc_types.canonical(ioc_type) or "unknown"

    direct_patterns: dict[str, str] = {
        "url": f"[url:value = '{esc}']",
        "url:path": f"[url:value LIKE '%{esc}%']",
        "email-addr": f"[email-addr:value = '{esc}']",
        "email-message:subject": f"[email-message:subject = '{esc}']",
        "email-message:message-id": f"[email-message:message_id = '{esc}']",
        "ipv4-addr": f"[ipv4-addr:value = '{esc}']",
        "ipv6-addr": f"[ipv6-addr:value = '{esc}']",
        "domain-name": f"[domain-name:value = '{esc}']",
        "hostname": f"[domain-name:value = '{esc}']",
        "user-agent": (
            f"[network-traffic:extensions.'http-request-ext'."
            f"request_header.'User-Agent' = '{esc}']"
        ),
        "mac-addr": f"[mac-addr:value = '{_escape_stix_str(live.lower())}']",
        "ja3": f"[network-traffic:extensions.'tls-ext'.ja3_hash = '{esc}']",
        "ja3s": f"[network-traffic:extensions.'tls-ext'.ja3s_hash = '{esc}']",
        "ja4": f"[network-traffic:extensions.'tls-ext'.ja4_fingerprint = '{esc}']",
        "jarm": f"[network-traffic:extensions.'tls-ext'.jarm_fingerprint = '{esc}']",
        "hassh": f"[network-traffic:extensions.'ssh-ext'.hassh = '{esc}']",
        "hassh-server": f"[network-traffic:extensions.'ssh-ext'.hassh_server = '{esc}']",
        "cryptocurrency-wallet": f"[x-cryptocurrency-wallet:address = '{esc}']",
        "file:hash:sha256": f"[file:hashes.'SHA-256' = '{_escape_stix_str(live.lower())}']",
        "file:hash:sha1": f"[file:hashes.'SHA-1' = '{_escape_stix_str(live.lower())}']",
        "file:hash:md5": f"[file:hashes.MD5 = '{_escape_stix_str(live.lower())}']",
        "file:hash:sha512": f"[file:hashes.'SHA-512' = '{_escape_stix_str(live.lower())}']",
        "file:hash:imphash": (
            f"[file:extensions.'windows-pebinary-ext'.imphash = "
            f"'{_escape_stix_str(live.lower())}']"
        ),
        "file:hash:ssdeep": f"[file:hashes.SSDEEP = '{esc}']",
        "file:hash:tlsh": f"[file:hashes.TLSH = '{esc}']",
        "file:name": f"[file:name = '{esc}']",
        "file:path": f"[file:name = '{esc}']",
        "registry-key": f"[windows-registry-key:key = '{esc}']",
        "scheduled-task": f"[x-windows-scheduled-task:name = '{esc}']",
        "process:command-line": f"[process:command_line = '{esc}']",
        "service-name": f"[process:extensions.'windows-service-ext'.service_name = '{esc}']",
        "mutex": f"[mutex:name = '{esc}']",
        "named-pipe": f"[file:name = '{esc}']",
        "windows-sid": f"[user-account:user_id = '{esc}']",
        "user-account": f"[user-account:account_login = '{esc}']",
    }
    if ctype == "x509-certificate:hash":
        h_alg = (
            "MD5" if len(live) == 32 else ("SHA-1" if len(live) == 40 else "'SHA-256'")
        )
        return f"[x509-certificate:hashes.{h_alg} = '{_escape_stix_str(live.lower())}']"
    if ctype in direct_patterns:
        return direct_patterns[ctype]
    return f"[x-vhir-ioc:value = '{esc}']"


def _is_private_address_ioc(ioc_type: str, raw_value: str) -> bool:
    ctype = ioc_types.canonical(ioc_type) or ioc_type
    if ctype not in ("ipv4-addr", "ipv6-addr"):
        return False
    scope = ioc_scope.classify_address(raw_value)
    return scope != ioc_scope.ROUTABLE


def export_stix21(
    case_dir: Path,
    *,
    tlp: str = "amber+strict",
    include_private: bool = False,
) -> dict[str, Any]:
    """Export verified `APPROVED` findings and IOCs as an OASIS STIX `2.1` bundle."""
    cdir = Path(case_dir)
    view, _ = _verified_approved_view(cdir)
    meta = load_case_meta(cdir)
    case_id = case_id_of(cdir)
    case_uuid = str(meta.get("case_uuid") or case_id)
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    created_iso = _iso_utc(meta.get("created") or meta.get("created_at"), now_iso)

    tlp_key = tlp.strip().lower()
    if tlp_key not in _TLP_V2_MARKINGS:
        raise ValueError(f"Unsupported TLP marking: {tlp!r}")
    marking_id, marking_name = _TLP_V2_MARKINGS[tlp_key]

    identity_id = _stix_id("identity", f"{case_uuid}:producer")
    examiner_name = str(meta.get("examiner") or "Valhuntir DFIR")

    marking_obj: dict[str, Any] = {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": marking_id,
        "created": "2022-10-01T00:00:00.000Z",
        "name": marking_name,
        "definition_type": "tlp",
        "definition": {"tlp": tlp_key.split("+", 1)[0]},
    }
    identity_obj: dict[str, Any] = {
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": created_iso,
        "modified": now_iso,
        "name": f"Valhuntir Examiner ({examiner_name})",
        "identity_class": "organization",
        "object_marking_refs": [marking_id],
    }

    objects: list[dict[str, Any]] = [marking_obj, identity_obj]
    report_refs: list[str] = []

    raw_sf = view.get("findings")
    approved_findings: list[dict[str, Any]] = [
        f for f in (raw_sf if isinstance(raw_sf, list) else []) if isinstance(f, dict)
    ]
    raw_si = view.get("iocs")
    approved_iocs: list[dict[str, Any]] = [
        approved_ioc_context(ioc, approved_findings)
        for ioc in (raw_si if isinstance(raw_si, list) else [])
        if isinstance(ioc, dict)
    ]

    # Collect MITRE ATT&CK attack-pattern SDOs
    attack_pattern_ids: dict[str, str] = {}

    def ensure_attack_pattern(tech_id: str) -> str:
        tid = tech_id.strip().upper()
        if tid not in attack_pattern_ids:
            ap_id = _stix_id("attack-pattern", f"mitre-attack:{tid}")
            attack_pattern_ids[tid] = ap_id
            objects.append(
                {
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": ap_id,
                    "created": created_iso,
                    "modified": now_iso,
                    "created_by_ref": identity_id,
                    "name": tid,
                    "external_references": [
                        {
                            "source_name": "mitre-attack",
                            "external_id": tid,
                        }
                    ],
                    "object_marking_refs": [marking_id],
                }
            )
            report_refs.append(ap_id)
        return attack_pattern_ids[tid]

    # Build Indicator SDOs for approved IOCs (plus routable IOCs cited in approved findings)
    indicator_by_key: dict[tuple[str, str], str] = {}
    candidate_iocs: list[dict[str, Any]] = list(approved_iocs)
    for finding in approved_findings:
        raw_iocs = finding.get("iocs")
        if isinstance(raw_iocs, list):
            f_mitre = finding.get("mitre_ids")
            if not isinstance(f_mitre, list) or not f_mitre:
                f_mitre = finding.get("mitre_techniques")
            mitre_list = [
                m.strip()
                for m in (f_mitre if isinstance(f_mitre, list) else [])
                if isinstance(m, str) and m.strip()
            ]
            for raw in raw_iocs:
                if isinstance(raw, dict) and raw.get("value"):
                    candidate_iocs.append(
                        {
                            "id": f"F-IOC-{finding.get('id')}",
                            "type": str(raw.get("type") or "unknown"),
                            "value": str(raw["value"]),
                            "description": f"Cited in approved finding {finding.get('id')}",
                            "confidence": finding.get("confidence", "MEDIUM"),
                            "mitre_techniques": mitre_list,
                            "approved_at": finding.get("approved_at"),
                        }
                    )

    for ioc in candidate_iocs:
        raw_val = str(ioc.get("value") or "").strip()
        raw_type = str(ioc.get("type") or "unknown")
        if not raw_val:
            continue
        if not include_private and _is_private_address_ioc(raw_type, raw_val):
            continue
        ctype = ioc_types.canonical(raw_type) or raw_type
        live_val = ioc_types.refang(raw_val).strip() or raw_val
        dedup_key = (ctype, live_val)
        if dedup_key in indicator_by_key:
            continue
        ind_id = _stix_id("indicator", f"{case_uuid}:{ctype}:{live_val}")
        indicator_by_key[dedup_key] = ind_id
        valid_from = _iso_utc(ioc.get("approved_at") or ioc.get("staged"), now_iso)
        ind_obj: dict[str, Any] = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": valid_from,
            "modified": now_iso,
            "created_by_ref": identity_id,
            "name": f"{ctype}: {live_val}",
            "description": str(ioc.get("description") or f"Approved {ctype} indicator"),
            "indicator_types": ["malicious-activity"],
            "pattern": stix21_pattern_for_ioc(ctype, live_val),
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "valid_from": valid_from,
            "confidence": _stix_confidence(ioc.get("confidence")),
            "object_marking_refs": [marking_id],
        }
        if ctype == "hostname":
            ind_obj["labels"] = ["hostname"]
        objects.append(ind_obj)
        report_refs.append(ind_id)

        raw_ioc_mitre = ioc.get("mitre_techniques")
        for tech in raw_ioc_mitre if isinstance(raw_ioc_mitre, list) else []:
            if isinstance(tech, str) and tech.strip():
                ap_id = ensure_attack_pattern(tech)
                rel_id = _stix_id("relationship", f"{ind_id}:indicates:{ap_id}")
                objects.append(
                    {
                        "type": "relationship",
                        "spec_version": "2.1",
                        "id": rel_id,
                        "created": valid_from,
                        "modified": now_iso,
                        "created_by_ref": identity_id,
                        "relationship_type": "indicates",
                        "source_ref": ind_id,
                        "target_ref": ap_id,
                        "object_marking_refs": [marking_id],
                    }
                )
                report_refs.append(rel_id)

    # Approved Findings -> Note SDOs
    for f in approved_findings:
        fid = str(f.get("id") or "F-unknown")
        note_id = _stix_id("note", f"{case_uuid}:finding:{fid}")
        f_time = _iso_utc(f.get("approved_at") or f.get("staged"), now_iso)
        note_refs: list[str] = [identity_id]
        raw_f_mitre = f.get("mitre_ids")
        if not isinstance(raw_f_mitre, list) or not raw_f_mitre:
            raw_f_mitre = f.get("mitre_techniques")
        for tech in raw_f_mitre if isinstance(raw_f_mitre, list) else []:
            if isinstance(tech, str) and tech.strip():
                note_refs.append(ensure_attack_pattern(tech))
        raw_f_iocs = f.get("iocs")
        for raw in raw_f_iocs if isinstance(raw_f_iocs, list) else []:
            if isinstance(raw, dict) and raw.get("value"):
                k = (
                    ioc_types.canonical(str(raw.get("type") or "unknown"))
                    or str(raw.get("type") or "unknown"),
                    ioc_types.refang(str(raw["value"])).strip(),
                )
                if k in indicator_by_key:
                    note_refs.append(indicator_by_key[k])
        objects.append(
            {
                "type": "note",
                "spec_version": "2.1",
                "id": note_id,
                "created": f_time,
                "modified": now_iso,
                "created_by_ref": identity_id,
                "abstract": f"[{fid}] {f.get('title', '')}",
                "content": (
                    f"Observation: {f.get('observation', '')}\n"
                    f"Interpretation: {f.get('interpretation', '')}"
                ),
                "authors": [str(f.get("approved_by") or examiner_name)],
                "object_refs": list(dict.fromkeys(note_refs)),
                "object_marking_refs": [marking_id],
            }
        )
        report_refs.append(note_id)

    if not report_refs:
        # STIX 2.1 §4.14 requires report.object_refs to be non-empty
        summary_note_id = _stix_id("note", f"{case_uuid}:empty-summary")
        objects.append(
            {
                "type": "note",
                "spec_version": "2.1",
                "id": summary_note_id,
                "created": now_iso,
                "modified": now_iso,
                "created_by_ref": identity_id,
                "abstract": f"Valhuntir Case {case_id}",
                "content": "Verified case bundle with zero approved indicators.",
                "object_refs": [identity_id],
                "object_marking_refs": [marking_id],
            }
        )
        report_refs.append(summary_note_id)

    objects.append(
        {
            "type": "report",
            "spec_version": "2.1",
            "id": _stix_id("report", f"{case_uuid}:report"),
            "created": created_iso,
            "modified": now_iso,
            "created_by_ref": identity_id,
            "name": f"Valhuntir Case {case_id} Approved Intelligence Report",
            "description": str(
                meta.get("description") or f"Verified intelligence export for {case_id}"
            ),
            "report_types": ["incident"],
            "published": now_iso,
            "object_refs": list(dict.fromkeys(report_refs)),
            "object_marking_refs": [marking_id],
        }
    )

    return {
        "type": "bundle",
        "id": _stix_id("bundle", f"{case_uuid}:stix21"),
        "objects": objects,
    }


export_case_uco_jsonld = export_case_uco
export_stix21_bundle = export_stix21

__all__ = [
    "ExportersWithheldError",
    "export_case_uco",
    "export_case_uco_jsonld",
    "export_stix21",
    "export_stix21_bundle",
    "stix21_pattern_for_ioc",
]
