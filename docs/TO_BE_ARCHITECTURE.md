# Vulnivity — Target (TO-BE) Architecture

> **Document status:** Target Architecture (Design Blueprint aligned to [VULNIVITY_VISION.md](VULNIVITY_VISION.md)).  
> **Important:** This document defines the **intended long-term architecture**, not current feature completeness. See [ARCHITECTURE.md](ARCHITECTURE.md) for the verified AS-IS runtime and [TRANSITION_ARCHITECTURE.md](TRANSITION_ARCHITECTURE.md) for the incremental phases (`T1`–`T6`) bridging AS-IS to TO-BE.

---

## 1. System Context

Vulnivity is a **local-first, single-operator web application penetration testing workspace**. All core workflows—engagement management, scope enforcement, reconnaissance, attack surface mapping, automated scanning, manual HTTP investigation, finding validation, evidence storage, and PDF/structured reporting—operate locally on Windows or Linux without cloud dependencies or AI requirements.

Outbound network traffic is restricted to:
1. Explicitly authorized engagement targets passing deterministic scope and target validation.
2. Optional vulnerability intelligence lookups (NIST NVD and CISA KEV).

---

## 2. Logical Component Architecture

```mermaid
flowchart TD
    UI["Security Workspace UI (React + TypeScript)"] --> API["FastAPI /api/v1 Boundary"]
    API --> ENG["Engagement & Scope Service (RoE, Auth Profiles, Scope Policy)"]
    API --> ORCH["Composable Workflow Orchestrator"]
    API --> INV["Manual Investigation & Review Service"]
    ENG --> POLICY["Execution Policy Engine"]
    ORCH --> POLICY
    INV -->|Authorized Replay & Retest| POLICY
    POLICY -->|Scope + Rate + Technique + Limit Gates| RUN["Controlled Execution Runtime (JobManager)"]
    RUN --> REG["Tool Adapter Registry (4-State Readiness)"]
    REG --> TOOLS["External Scanners & Native Security Checks"]
    TOOLS --> INGEST["Parsing, Correlation & Normalization"]
    INGEST --> MODEL["Canonical Attack Surface & Finding Graph (SQLite)"]
    MODEL --> INV
    INV --> EVID["Evidence & Integrity Store (Redacted + SHA-256)"]
    MODEL --> REP["Reporting, Coverage & Diff Engine"]
    EVID --> REP
    MODEL -. "Permission-Filtered Read-Only Snapshot (Future)" .-> AI["Optional Future AI Analysis"]
    AI -. "Untrusted Advisory Drafts Only" .-> INV
```

---

## 3. Core Architectural Subsystems

### 3.1 Presentation Layer
The browser workspace centers on engagements rather than isolated scanner views:
- **Engagement & Scope Setup:** Target, inclusions/exclusions, rules of engagement, profile, and authorization gate.
- **Attack Surface Explorer:** Hierarchical asset inventory (`http_service`, `subdomain`, `network_service`), candidate-to-scope promotion, technology stack, and prioritized endpoints.
- **Workflow Execution & Tool Readiness:** Selective stage execution, live WebSocket + persisted activity console, and 4-state tool readiness.
- **Manual Investigation Workspace:** Raw HTTP request/response inspector, bounded in-scope repeater, hypothesis/WSTG logbook, and Burp Suite import/export.
- **Findings, Evidence & Reporting:** Consolidated findings with linked raw observations, validation/remediation/retest separation, redacted evidence, and versioned PDF/JSON/SARIF deliverables.

### 3.2 Assessment Orchestration
- Evolves from a monolithic sequential run to a **declarative stage registry** with declared inputs, prerequisites, and independent failure isolation.
- Supports running the full engagement workflow or individual approved stages (e.g., Recon only, Config only, targeted retest).
- Bounded multi-asset execution iterates over authorized `http_service` assets within profile caps rather than scanning only the initial `target_url`.

### 3.3 Tool Integration Architecture
- All external tools implement `BaseScannerAdapter` with array-only subprocess execution (`create_subprocess_exec`, `stdin=DEVNULL`, never `shell=True`).
- Single authoritative configuration in `config/tool_config.yaml` merged with `.env` executable overrides.
- Tool readiness distinguishes four states:
  1. `installed` (binary/launcher found)
  2. `configured` (valid port/path/settings)
  3. `reachable` (daemon/service responsive where applicable)
  4. `operationally_verified` (completed an actual execution with recorded exit status)

### 3.4 Asset & Endpoint Intelligence
- Canonical relational graph in SQLite: `Assessment` → `Asset` (parent/child hierarchy) → `Technology` / `Endpoint` (parameters, forms, auth boundary, risk priority score).
- Discovered subdomains/hosts start as `candidate` assets and never auto-expand authorized scope.

### 3.5 Automated Assessment & Coverage Philosophy
- Native checks and external scanners map to an explicit **Security Test Catalog** aligned to OWASP Top 10, WSTG, ASVS, and API Security.
- Coverage distinguishes `tested` (executed cleanly with 0 findings), `finding_detected`, `manual_review_required` (e.g., access control, business logic), `test_failed`, `not_assessed`, and `not_applicable`.
- CVE intelligence uses NVD CPE version bounds alongside CISA KEV and strictly emits low-confidence leads requiring validation.

### 3.6 Manual Investigation & Proxy Interoperability
- Integrates with external intercepting proxies (Burp Suite XML/JSON import, Burp Target Scope JSON export, OWASP ZAP traditional JSON import) rather than reimplementing an intercepting proxy.
- Bounded in-scope HTTP replay passes through the exact same `ExecutionPolicy` gate (scheme, scope, SSRF/metadata guard, hop-by-hop redirect check, rate limit).

### 3.7 Finding & Evidence Management
- Separates raw `Observation` records (1 per tool/check signal, preserving original payload and source) from consolidated `Finding` records (1:N observations).
- Detection `confidence` never auto-promotes `ValidationStatus.POTENTIAL` to `CONFIRMED`.
- `RemediationStatus` and `RetestStatus` remain independent.
- Secrets, cookies, tokens, and authorization headers are redacted before persistence in `Evidence`, `Observation`, `ActivityLog`, and `Report`.

### 3.8 Reporting & Comparison
- Generates Executive Summary, Full Technical PDF, JSON, and SARIF outputs strictly from persisted records.
- Discloses skipped, failed, unavailable, and unverified coverage explicitly.
- Supports targeted finding retesting and semantic assessment diffing.

### 3.9 Security Boundaries
- **Inbound:** Loopback binding (`127.0.0.1` / `[::1]`), CORS allowlist, per-IP API rate limit, HS256 JWT on HTTP routes and first-frame WebSocket auth.
- **Outbound:** `ExecutionPolicy` enforces `authorization_confirmed`, `ScopeManager`, `TargetValidator` (metadata/private-IP checks), profile `disabled_checks` (`destructive_testing`, `denial_of_service`, `brute_force`, `unrestricted_exploitation`), rate limits, and timeouts.

### 3.10 Data Architecture
- SQLite (`sqlite+aiosqlite`) managed exclusively through Alembic migrations.
- Filesystem evidence (`data/evidence/`) and reports (`data/reports/`) are path-contained and verified against stored SHA-256 digests.

### 3.11 Future AI Extensibility (Explicitly Deferred)
- Core Vulnivity has **zero AI dependencies** and remains 100% functional without AI.
- Any future AI layer must consume a read-only, permission-filtered context projection, treat all target/scanner text as untrusted (prompt-injection risk), emit advisory suggestions only, and never expand scope, execute commands, or confirm findings.
