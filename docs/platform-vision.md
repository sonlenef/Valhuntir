# Platform Vision & Product Enrichment Roadmap

Valhuntir is built on a single non-negotiable premise: **AI may accelerate forensic analysis at massive scale, but every conclusion that enters the record must trace back to an immutable primary artifact and carry a human examiner's cryptographic signature.**

With the core trust architecture established — kernel-sandboxed tool execution, mandatory `audit_id` provenance gates, Ed25519 hash-chained Ledger v5 approvals (`approved_view`), dual-examiner peer co-signing (`vhir attest-peer`), RFC 3161 trusted timestamping, OASIS STIX 2.1 and CASE/UCO 1.5.0 exports, and standalone zero-dependency verification (`vhir-verify.py`) — this roadmap outlines three strategic tiers of platform enrichment across upcoming `0.7.0`, `0.8.0`, and `1.0.0` milestones.

```mermaid
graph TB
    subgraph Core["Provenance-First + Human-Signed Ledger Core (Shipped Foundation)"]
        EV["evidence_registry<br/>SHA-256 Chain of Custody"]
        PR["Mandatory Provenance Gate<br/>MCP / HOOK / SHELL audit_id"]
        LV["Ed25519 Ledger v5 + attest-peer<br/>RFC 3161 + vhir-verify.py"]
        AV["approved_view<br/>Single Verified Source of Truth"]
        EV --> PR --> LV --> AV
    end

    subgraph T1["Tier 1 — Intelligent Forensic Command Room"]
        RB["1. Adversarial Prosecutor vs. Defense AI Debate"]
        IM["2. Cross-Case Institutional Memory"]
        TC["3. 1-Click Triage & Cloud Forensics Collectors"]
        VR["4. Visual Attack Replay & 1-Ledger / 3-Audience Reports"]
    end

    subgraph T2["Tier 2 — Sovereign Packaging"]
        AG["5. Air-Gapped Sovereign Appliance<br/>Turnkey Local-LLM + OpenSearch Box"]
    end

    subgraph T3["Tier 3 — Cross-Domain Expansion"]
        FA["Forensic Accounting & AML"]
        ED["Legal e-Discovery"]
        MC["Insurance & Medical / Pharma Auditing"]
    end

    TC --> EV
    RB --> LV
    AV --> IM
    AV --> VR
    Core --> AG
    Core --> FA
    Core --> ED
    Core --> MC
```

---

## Tier 1 — Deepening Capability into an Intelligent Command Room

Tier 1 transforms Valhuntir from an investigative workstation into an **intelligent incident command room** that actively counters cognitive bias, correlates campaigns across historical investigations, seals chain of custody at the point of collection, and translates verified findings for every stakeholder.

### 1. Adversarial Red-Blue / Prosecutor vs. Defense AI Debate

Single-agent AI workflows suffer from **confirmation bias**: once an LLM forms an intrusion hypothesis, it selectively queries logs that reinforce that narrative while overlooking benign operational explanations.

Building on Valhuntir's existing `alternatives` field and `withdrawn` candidate-finding audit records (`vhir review --withdrawn`), the Adversarial Debate pipeline orchestrates **two structurally opposed AI roles** before any finding reaches human review:

- **Prosecutor Agent (Hypothesis Builder):** Formulates the intrusion or policy-violation hypothesis and gathers primary supporting artifacts (`audit_id` citations from `opensearch-mcp`, `sift-mcp`, and `wintools-mcp`).
- **Defense / Falsification Agent (Skeptic & Alternative Explainer):** Receives the Prosecutor's draft and is tasked exclusively with **disproving or testing alternative explanations** against the raw evidence — routine administrative maintenance, software update anomalies, scanner/EDR false positives, clock-skew artifacts, or deliberate internal staging.

```mermaid
sequenceDiagram
    participant P as Prosecutor Agent
    participant GW as sift-gateway & Evidence Indices
    participant D as Defense / Falsification Agent
    participant EX as Human Examiner (/dev/tty or Portal)
    participant L5 as Ed25519 Ledger v5

    P->>GW: Query primary artifacts (EVTX, MFT, Memory, Cloud logs)
    GW-->>P: Audited results (audit_id + SHA-256 response digest)
    P->>D: Candidate finding + cited audit_id chain
    D->>GW: Independent falsification queries (baseline, patch windows, auth context)
    GW-->>D: Counter-evidence / corroborating context (audit_id)
    alt Contradicted by hard evidence
        D-->>GW: Record WITHDRAWN candidate + contradiction proof
    else Survives falsification challenge
        D-->>EX: Cross-Examination Dossier (Prosecution proof vs. Defense alternatives)
        EX->>L5: Review both sides & sign decision (approve / edit / reject / attest-peer)
    end
```

**Architectural Tie-In:** Both the Prosecutor's citations and the Defense Agent's counter-queries are recorded in `audit/*.jsonl` and bound into the finding's `artifacts` and `alternatives` structures. When the human examiner commits a decision in the Examiner Portal or via `vhir approve`, Ledger v5 signs view 3 over the complete cross-examination record.

---

### 2. Cross-Case Institutional Memory

Enterprise SOCs, national CERTs, and consulting DFIR practices investigate dozens of incidents that frequently share adversary infrastructure, loader toolchains, or lateral-movement tradecraft — yet raw case folders must remain strictly isolated by client, clearance, or legal matter.

**Cross-Case Institutional Memory** introduces a permission-scoped correlation layer over historical **verified ledgers** rather than raw unverified drafts:

- **Verified-Only Indexing:** Only items that pass `ledger_verify.verify_case` (`VALID` in `approved_view`) publish normalized behavioral fingerprints — IOCs, MITRE ATT&CK technique sequences, process-tree motifs, certificate serials, and infrastructure ASN/subnet patterns — into a dedicated institutional-memory index.
- **Zero Raw-Evidence Leakage (`Need-to-Know` Isolation):** Correlation queries evaluate cryptographic or structural matches across `case-<c12>` namespaces while enforcing role-based access control (RBAC). If an analyst lacks read access to a matching historical case, the engine surfaces a **blinded campaign match notice** (matching TTP/IOC overlap score, date window, and case owner contact) without exposing confidential hostnames, user accounts, or raw evidence.
- **Early Campaign Detection:** Low-and-slow intrusion campaigns targeting multiple business units or clients surface at intake as soon as shared tooling or behavioral chains appear.

---

### 3. 1-Click Triage Collector & Cloud Forensics

Chain-of-custody weaknesses most often occur *before* evidence reaches the forensic workstation — during ad-hoc script execution on live endpoints or manual CSV exports from cloud consoles.

The **1-Click Triage Collector & Cloud Forensics** capability extends Valhuntir's chain of custody directly to the source:

- **Lightweight Endpoint Triage Agent (Windows, Linux, macOS):** Single-binary, zero-install collector that acquires high-value volatile and non-volatile artifacts (event logs, registry hives, Prefetch/SRUM/Amcache, scheduled tasks, SSH/auth logs, persistence locations, and process metadata), computes streaming SHA-256 hashes at read time, and signs an acquisition manifest on the source host.
- **Native Cloud Control-Plane Collectors:** Direct, read-only API acquisition modules for:
  - **AWS:** CloudTrail management/data events, GuardDuty findings, IAM credential reports, and S3 server access logs.
  - **Microsoft 365 & Entra ID:** Unified Audit Log (UAL), Entra sign-in and risky-user logs, Exchange mailbox audit/transport rules, and Defender alerts.
  - **Google Workspace:** Admin, Login, Drive, Token, and Vault audit streams.
- **Sealed Streaming into `sift-gateway`:** Acquired bundles stream over mTLS / leaf-pinned HTTPS (`--cert-sha256` or CA-verified) into `sift-gateway`, automatically registering sealed source hashes in `evidence.json` (`evidence_registry`) and triggering `opensearch-mcp` ingestion and host-confirmation workflows.

---

### 4. Visual Attack Replay & Multi-Audience Reporting ("One Signed Ledger — Three Audiences")

A completed forensic investigation must communicate truth accurately to audiences with radically different needs — without ever allowing narrative drift between technical, executive, and legal deliverables.

#### Interactive Visual Attack Replay
- Renders verified `APPROVED` timeline events and host/account relationships in the Examiner Portal as an **interactive temporal attack graph**.
- Examiners and incident commanders can scrub forward and backward in time to replay initial access, credential harvesting, **lateral movement paths**, and **blast radius** across hosts and cloud tenants, clicking any edge to inspect its underlying `audit_id` and signed ledger entry.

#### "One Signed Ledger — Three Audiences"
From the exact same cryptographically verified `approved_view` (`ledger_verify.verify_case`), `vhir report` and `vhir export` deterministically synthesize three specialized deliverable packages:

| Deliverable | Target Audience | Content & Format Derived from `approved_view` |
|---|---|---|
| **1. Technical Remediation Report** | SOC Analysts, IT Operations, System & Cloud Engineers | Host-by-host eradication checklist, compromised accounts, persistence mechanisms, firewall/EDR blocklists (defanged or live STIX 2.1 via `vhir export --format stix21`), and detection engineering gaps. |
| **2. Executive & Board Briefing** | CISO, CEO, Board of Directors, Crisis Communications | Business-impact summary, confirmed dwell time, data-exposure scope, containment status, and strategic control recommendations — free of raw hex dumps while remaining 100% traceable to signed findings. |
| **3. Legal, Regulatory & Cyber-Insurance Dossier** | Outside Counsel, Law Enforcement, Courts, Cyber-Insurance Underwriters | Strict observation-vs-interpretation separation, dual-examiner `vhir attest-peer` co-signatures, `CASE 1.5.0` / `UCO 1.5.0` JSON-LD provenance graph, RFC 3161 trusted timestamps, evidence SHA-256 manifests, and standalone `vhir-verify.py` for independent third-party verification. |

Because all three outputs compile strictly from `approved_view` (and withhold generation with exit code `2` if any item fails verification), an executive summary or insurance filing can never contradict the technical record.

---

## Tier 2 — High-Security Deployment Packaging

### 5. Air-Gapped Sovereign Appliance / Turnkey Local-LLM Box

Central banks, defense commands, classified government ministries, critical-infrastructure operators (energy, telecom, aviation), and independent statutory audit teams frequently operate under strict data-sovereignty mandates where **zero bytes of telemetry or prompts may traverse external networks**.

The **Air-Gapped Sovereign Appliance** packages the complete Valhuntir stack into a self-contained, offline-first deployment artifact (bootable ISO / hardened VM appliance / ruggedized field kit):

```mermaid
graph LR
    subgraph Box["Air-Gapped Sovereign Valhuntir Appliance (Zero Internet Egress)"]
        LLM["Local Open-Weight LLM Server<br/>(/v1/responses GPU/CPU Runtime)"]
        CX["Codex / Local Web Client<br/>Managed Sandbox Controls"]
        GW["sift-gateway :4508<br/>Local CA + Bearer Auth"]
        OS["OpenSearch 3.10.1+<br/>16 Offline Parsers + Hayabusa"]
        KB["Pre-Built Offline Snapshots<br/>22K+ Forensic RAG + 2.7M Triage DB"]
        CS["Courtroom Sealing Suite<br/>Ledger v5 + Local/HSM RFC 3161<br/>CASE 1.5.0 + STIX 2.1 + vhir-verify.py"]

        CX --> LLM
        CX --> GW
        GW --> OS
        GW --> KB
        GW --> CS
    end
```

- **Zero External Network Dependency:** Pre-bundles Python `3.12+`, all MCP backends, pre-indexed `forensic-rag` embeddings, the 2.7-million-entry `windows-triage` baseline database, Hayabusa rules, OpenSearch container images, and a local open-weight LLM inference engine wired via Valhuntir's `--provider-url` / `--model` local Responses API integration.
- **Plug-and-Investigate in Minutes:** Field responders boot the appliance on-site at a compromised facility, ingest terabytes of triage collections locally, conduct AI-assisted analysis with full kernel sandboxing, and export sealed courtroom packages (`CASE 1.5.0`, `STIX 2.1`, detached head-anchor receipts, and `vhir-verify.py`) — **sensitive evidence never leaves the physical facility**.
- **Cryptographic Release Integrity:** Every appliance image ships with offline SHA-256 manifests and Ed25519 release signatures verifiable prior to deployment.

---

## Tier 3 — Cross-Domain Platform Expansion ("Provenance-First + Human-Signed Ledger" Core)

The hardest unsolved problem in enterprise AI adoption across regulated professions is not raw model capability — it is **evidentiary accountability**. Whenever an AI summarizes millions of records in a high-stakes investigation, regulators and courts ask the same three questions:

1. *Which exact primary source document proves this claim?*
2. *Was the source document altered after acquisition?*
3. *Which licensed human professional reviewed, challenged, and signed off on this conclusion — and can we prove the record was not altered afterward?*

Valhuntir's core architecture — **AI processing at scale $\rightarrow$ mandatory primary-artifact provenance gate $\rightarrow$ human review & Ed25519 hash-chained signed ledger $\rightarrow$ zero-dependency standalone verification** — forms a domain-agnostic **Accountable AI Investigation Engine** directly applicable to three adjacent regulated domains:

| Regulated Domain | Primary Evidence & Ingestion Layer | AI Analysis & Provenance Gate | Human Sign-Off & Evidentiary Deliverable |
|---|---|---|---|
| **Forensic Accounting & Anti-Money Laundering (AML)** | General-ledger journal exports, ERP audit trails, SWIFT/wire messages, corporate registry & UBO filings, crypto/fiat transaction graphs | Traces layering chains, structuring patterns, phantom vendors, and round-trip transactions; every finding must cite exact transaction IDs and SHA-256-registered statement extracts | Certified Fraud Examiner (CFE) / Compliance Officer signs findings via Ed25519 ledger (`attest-peer` four-eyes sign-off) for Suspicious Activity Reports (SAR/STR) and criminal financial prosecutions |
| **Legal e-Discovery & Litigation Readiness** | Custodial email archives (PST/MBOX), messaging exports, contract repositories, deposition transcripts, board minutes | Identifies timeline contradictions, key admissions, and privilege/responsiveness candidates while rejecting any claim lacking exact Bates-numbered document and byte-offset provenance | Reviewing attorneys sign privilege logs and fact chronologies into tamper-evident ledgers, exporting FRE 902(13)/(14) self-authenticating dossiers with `vhir-verify.py` |
| **High-Stakes Insurance Claims & Medical / Pharmaceutical Dossier Auditing** | Complex property/casualty & cyber claim files, EHR clinical records, clinical trial eCRF logs, pharmacovigilance adverse-event dossiers | Cross-checks claim timelines, policy coverage conditions, clinical protocol deviations, and lab-data integrity with mandatory primary-record citations | Licensed adjusters, medical directors, or Quality Assurance (QA) auditors co-sign regulatory and GxP / 21 CFR Part 11 audit packages with RFC 3161 trusted timestamps |

---

## Architectural Invariants Across All Roadmap Tiers

Every capability introduced across Tiers 1, 2, and 3 preserves Valhuntir's foundational security invariants:

1. **No Autonomous Finality:** AI agents — whether Prosecutor, Defense, or cross-case correlator — can never transition a record to `APPROVED`. Every authoritative decision requires an authenticated human examiner signing with their unwrapped Ed25519 key.
2. **No Citation, No Finding:** Findings without verifiable `audit_id` provenance rooted in SHA-256-registered primary evidence are structurally rejected at the tool boundary.
3. **Single Verdict Source (`approved_view`):** Every visualization, institutional-memory index, executive briefing, STIX 2.1 feed, and CASE 1.5.0 courtroom bundle derives from the same `ledger_verify.verify_case` engine and withholds output automatically if tampering or unanchored keys are detected.
4. **Independent Verification Without Vendor Lock-In:** Every closed case and courtroom export carries `vhir-verify.py`, enabling opposing counsel, regulators, auditors, or courts to re-verify every SHA-256 digest, Ed25519 signature, hash-chain link, and RFC 3161 timestamp offline using only the Python standard library.
