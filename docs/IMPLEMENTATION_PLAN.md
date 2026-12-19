# Vulnivity Implementation & Transformation Plan

> Authoritative product direction: [VULNIVITY_VISION.md](VULNIVITY_VISION.md).
> Target and evolution architecture: [TO_BE_ARCHITECTURE.md](TO_BE_ARCHITECTURE.md) · [TRANSITION_ARCHITECTURE.md](TRANSITION_ARCHITECTURE.md).

## 1. Current AS-IS Implementation Matrix

| Area | Source evidence | Verification status & known limits |
| --- | --- | --- |
| Local application, packaging & config | [FastAPI lifespan](../backend/main.py), [config.py](../backend/config.py), [config/tool_config.yaml](../config/tool_config.yaml) | Verified in local startup and tests. Phase `T1` resolved missing `requests`/`packaging` declarations, `.env.example` `CORS_ORIGINS` format, and dual `tool_config.yaml` drift. |
| Assessment, scope & authorization | [assessments.py](../backend/api/routes/assessments.py), [scope.py](../backend/api/routes/scope.py), [scope_manager.py](../backend/core/scope_manager.py) | Implemented & verified with [workflow tests](../backend/tests/integration/test_assessment_workflow.py). `PAUSED`/`ARCHIVED` enum values have no runtime transitions yet. |
| Orchestration, progress & recovery | [orchestrator.py](../backend/core/orchestrator.py), [job_manager.py](../backend/core/job_manager.py), [progress.py](../backend/api/routes/progress.py) | Sequential 8-phase runner verified locally. Secondary discovered assets are not yet fed into Phases 3–6 (`T2`); selective stage execution planned (`T3`). |
| External tool adapters | [integrations/](../backend/integrations/), [SCANNER_INTEGRATIONS.md](SCANNER_INTEGRATIONS.md) | Adapters & parsers exist with mocked/CLI-version tests; live external scanner execution remains operationally unverified in sandboxed runs. |
| Native checks & TLS inspection | [vulnerability_assessment/](../backend/modules/vulnerability_assessment/), [tls_assessment.py](../backend/modules/vulnerability_assessment/tls_assessment.py) | Headers, cookies, CORS, redirects, info disclosure, and native Python `ssl` TLS fallback implemented and tested. |
| CVE intelligence | [cve.py](../backend/api/routes/cve.py), [version_matcher.py](../backend/modules/cve_intelligence/version_matcher.py) | Phase `T1` fixed `CVEMatch.cve_severity` `AttributeError` in orchestrator. NVD CPE version-range matching (`_version_lte`) activation planned in `T4`; treat matches as unconfirmed leads. |
| Findings, evidence & PDFs | [findings.py](../backend/api/routes/findings.py), [evidence.py](../backend/api/routes/evidence.py), [reports.py](../backend/api/routes/reports.py) | Implemented & verified locally (auto-evidence, redaction, ZAP JSON import, Executive & Technical PDFs). `Observation` consolidation planned (`T4`). |
| Manual workspace & auth profiles | — | Planned (`T5` HTTP repeater/Burp interop; `T6` authenticated session profiles & targeted retesting). |
| Future AI layer | — | Explicitly deferred and excluded from core dependencies (`ADR-007`). |

---

## 2. Vision-Alignment Transformation Roadmap (Wave 2)

| Phase | Title | Status |
| --- | --- | --- |
| **PHASE-T1** | Foundation Hardening, Packaging & Silent-Defect Remediation | **IMPLEMENTED (Pending UAT)** |
| **PHASE-T2** | Canonical Attack Surface Model & Multi-Asset Pipeline | Planned |
| **PHASE-T3** | Composable Workflows, Policy Engine & Explicit Test Catalog | Planned |
| **PHASE-T4** | Observation Correlation, CVE Range Matching & Evidence Lineage | Planned |
| **PHASE-T5** | Manual Investigation Workspace & Proxy Interoperability | Planned |
| **PHASE-T6** | Authenticated Testing, Targeted Retesting & Enhanced Reporting | Planned |

---

## 3. Historical Wave-1 Milestones (Pre-Vision Stabilization)

The following notes record earlier Wave-1 stabilization milestones preserved for historical reference:
- **Wave-1 Phases 1–4 (`ea4cf98`):** Initial FastAPI/React scaffold, ScopeManager, JobManager, Recon modules, native config checks, Findings UI.
- **Wave-1 Phases 5–8 (`31d4fb0`–`7072005`):** ReportLab PDFs, security hardening tests, Nmap `-sC`, Nuclei `-tags`/`-jsonl`, Katana `-jsonl`/forms, `httpx` header normalization, `tls_assessment.py`, `dns_discovery.py`, `scan_profile_loader.py`, `tool_config_loader.py`, and ZAP `8090` separation.
