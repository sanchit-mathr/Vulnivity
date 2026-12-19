# Vulnivity — Transition Architecture & Evolution Roadmap

> **Document status:** Approved Transition Architecture bridging AS-IS (`dev` @ `7072005`) to [TO_BE_ARCHITECTURE.md](TO_BE_ARCHITECTURE.md) and [VULNIVITY_VISION.md](VULNIVITY_VISION.md).

---

## 1. Incremental Evolution Strategy

Vulnivity evolves through **six independently deliverable, verifiable phases (`T1`–`T6`)** without rewriting the FastAPI + SQLite + React/Vite core.

```mermaid
flowchart LR
    ASIS["AS-IS (dev @ 7072005)"] --> T1["T1: Foundation Hardening & Packaging"]
    T1 --> T2["T2: Canonical Attack Surface & Multi-Asset"]
    T2 --> T3["T3: Composable Workflows & Execution Policy"]
    T3 --> T4["T4: Observation Correlation & CVE Ranges"]
    T4 --> T5["T5: Manual Investigation & Burp Interop"]
    T5 --> T6["T6: Authenticated Testing, Retest & Exports"]
    T6 -.-> FUTURE["Future Horizon: Optional AI Layer"]
```

---

## 2. Phase Milestones & Dependencies

| Phase | Milestone Title | Prerequisites | Key Deliverables & Migration Scope |
|---|---|---|---|
| **T1** | Foundation Hardening, Packaging & Silent-Defect Remediation | Baseline checkpoint | Pin `requests`/`packaging` in `requirements.txt`; fix `.env.example` `CORS_ORIGINS`; fix `CVEMatch.cve_severity` bug; consolidate `config/tool_config.yaml` + wire adapter defaults; enforce `disabled_checks` over UI Nuclei tags; wire dynamic `max_concurrent_jobs`; clear `ruff`/`mypy`/`eslint`; align docs. *(No DB migration)* |
| **T2** | Canonical Attack Surface Model & Multi-Asset Pipeline | T1 | Populate `Endpoint.asset_id` & `Technology.asset_id`; add `scope_status` (`candidate` vs `in_scope`) and endpoint `priority_score`; candidate scope promotion API; bounded multi-asset execution across Phases 3–6; Attack Surface Explorer UI. *(Alembic migration)* |
| **T3** | Composable Workflows, Policy Engine & Explicit Test Catalog | T2 | Centralize `ExecutionPolicy`; refactor `AssessmentOrchestrator` to declarative stage registry with selective stage execution; 4-state `ToolManager` readiness; explicit `test_catalog.json` driving truthful `CoverageEntry` states; archive lifecycle. *(No schema drop)* |
| **T4** | Observation Correlation, CVE Range Matching & Evidence Lineage | T2, T3 | Add `observations` table (`1:N` under `Finding`); preserve multi-tool provenance on dedup; populate `Finding.affected_asset` / FKs; activate `_version_lte()` for NVD CPE affected ranges; Observations panel in `FindingDetail`. *(Alembic migration)* |
| **T5** | Manual Investigation Workspace & Proxy Interoperability | T3, T4 | `http_exchanges` & `investigation_notes` models; bounded in-scope HTTP Repeater gated by `ExecutionPolicy` (with hop-by-hop redirect SSRF/scope checks); Burp scope JSON export & XXE-safe Burp XML import; `InvestigationWorkspace` UI. *(Alembic migration)* |
| **T6** | Authenticated Testing, Targeted Retesting & Enhanced Reporting | T4, T5 | Encrypted/isolated per-assessment `AuthProfile` headers/cookies; adapter auth propagation with strict redaction; `POST /findings/{id}/retest`; semantic comparison matching; JSON/SARIF exports alongside PDF. *(Alembic migration)* |

---

## 3. Architecture Decision Records (ADRs)

| ID | Decision | Rationale & Impact |
|---|---|---|
| **ADR-001** | Keep modular FastAPI + SQLite + React/Vite monolith | Avoids premature microservices/graph-DB complexity while supporting single-operator local execution cleanly. |
| **ADR-002** | Consolidate tool configuration into `config/tool_config.yaml` | Eliminates schema drift between root `tool_config.yaml` and `config/tool_config.yaml`. |
| **ADR-003** | Separate `Observation` from `Finding` (`1:N`) | Enables cross-tool deduplication without losing individual scanner evidence or analyst review decisions. |
| **ADR-004** | Centralize `ExecutionPolicy` for automated & manual requests | Prevents scope/SSRF/limit bypass across orchestrator stages, manual repeater, and targeted retests. |
| **ADR-005** | Keep discovered assets as `candidate` until explicit scope promotion | Enforces Vision §3.2 boundary: reconnaissance never auto-expands authorized target scope. |
| **ADR-006** | Model 4 distinct tool readiness states | Separates binary presence (`installed`) from configuration, reachability, and operational verification. |
| **ADR-007** | Exclude AI dependencies from core platform | Preserves deterministic, offline-capable operation; future AI remains an optional read-only advisory extension. |
| **ADR-008** | Enforce `ruff`, `mypy`, `eslint`, `pytest`, `npm test`, and `vite build` per phase | Prevents silent runtime errors such as `CVEMatch.severity` `AttributeError` from persisting undetected. |

---

## 4. Compatibility, Technical Debt & Risks

- **SQLite Migration Compatibility:** Every schema evolution (`T2`, `T4`, `T5`, `T6`) uses additive Alembic revisions with nullable or defaulted columns so existing `vulnivity.db` records survive upgrades without data loss.
- **Windows-First Compatibility:** Native Python fallbacks (`httpx` fallback, `endpoint_mapper` native parser, `tls_assessment.py`) remain supported alongside optional external binaries; WSL is never mandatory.
- **Key Risks:**
  1. *Multi-asset scan fan-out (`T2`)* — mitigated via strict per-profile host/URL caps and timeouts.
  2. *Manual Repeater SSRF/Redirect bypass (`T5`)* — mitigated via `follow_redirects=False` or per-hop `ScopeManager` + `TargetValidator` verification.
  3. *Test credential leakage (`T6`)* — mitigated by excluding auth headers from `configuration_snapshot`, logs, evidence, and reports.
