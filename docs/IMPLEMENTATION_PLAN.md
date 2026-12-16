# Vulnivity Implementation Plan

## Current implementation and verification

| Area | Source evidence | Verification and limits |
| --- | --- | --- |
| Local application and persistence | [FastAPI lifespan](../backend/main.py), [database](DATABASE.md) | See the startup and test results in the [audit](../DOCUMENTATION_AUDIT.md). |
| Assessment and scope | [Assessment routes](../backend/api/routes/assessments.py), [scope routes](../backend/api/routes/scope.py) | Implemented with [workflow tests](../backend/tests/integration/test_assessment_workflow.py). |
| Progress and job accounting | [Progress routes](../backend/api/routes/progress.py), [orchestrator](../backend/core/orchestrator.py) | Implemented with [progress authentication](../backend/tests/integration/test_progress_auth.py) and [recovery accounting](../backend/tests/integration/test_recovery_accounting.py) tests. |
| External execution | [Integrations](SCANNER_INTEGRATIONS.md) | Adapter and parsing code exists. Live execution and coverage are unverified in this audit. |
| Findings, evidence and PDFs | [Finding routes](../backend/api/routes/findings.py), [reports](REPORTS.md) | Implemented with [Phase 5 API tests](../backend/tests/integration/test_phase5_api.py) and [PDF tests](../backend/tests/unit/test_pdf_generator.py). No browser verification in this audit. |
| CVE intelligence | [CVE routes](../backend/api/routes/cve.py), [client and matching tests](../backend/tests/unit/test_cve_intelligence.py) | Partially complete. Treat candidate matches as leads requiring independent confirmation. |

## Historical milestones

The following phase checklists and test counts are historical project notes. They apply to their original milestones. The audit records the current checks and observed results.

## Phase 1: Foundation — Implemented
Backend, database models, FastAPI routes, React scaffold, dashboard, assessment CRUD.
21/21 tests.

---

## Phase 2: Scope and Assessment Management — Implemented
ScopeManager, TargetValidator, background JobManager, Orchestrator with 8-phase sequencing,
per-phase commits, progress polling, WebSocket stream, job cancellation, stale job recovery,
rate limiting middleware, token-bucket scan limiter.
50/50 tests.

---

## Phase 3: Reconnaissance and Mapping — Implemented

| Component | Status |
|-----------|--------|
| Base adapter interface (BaseScannerAdapter) | ✅ |
| httpx adapter (CLI + Python fallback) | ✅ |
| Subfinder adapter (JSONL + plaintext parsing) | ✅ |
| Nmap adapter (XML parsing, conservative defaults) | ✅ |
| Katana adapter (JSONL + dedup) | ✅ |
| Technology detection (28 signatures, header + body + tool output) | ✅ |
| Live host detection (CLI→fallback chain) | ✅ |
| Subdomain discovery (scope-validated candidates) | ✅ |
| Network service discovery (nmap) | ✅ |
| Endpoint mapper (robots.txt + sitemap.xml + Katana) | ✅ |
| Result normalizer (asset/endpoint/technology persistence) | ✅ |
| Reconnaissance API routes | ✅ |
| Reconnaissance frontend page (assets/endpoints/technologies tabs) | ✅ |
| Live-tested against ginandjuice.shop and google-gruyere.appspot.com | ✅ |
| 90/90 tests | ✅ |

---

## Phase 4: Configuration and Vulnerability Assessment — Implemented

| Component | Status |
|-----------|--------|
| Security header checks (13 rules: HSTS, CSP, XFO, XCTO, Referrer, Permissions) | ✅ |
| Cookie attribute checks (HttpOnly, Secure, SameSite — 4 rules) | ✅ |
| CORS misconfiguration checks (4 rules — arbitrary origin, null, wildcard+creds) | ✅ |
| Open redirect checks (URL parameters, HTTP→HTTPS enforcement) | ✅ |
| Information disclosure checks (sensitive paths, stack traces, debug headers) | ✅ |
| Finding normalizer (dedup, finding_code sequence, severity mapping) | ✅ |
| Phase 4 wired into orchestrator | ✅ |
| Findings page rebuilt (expandable rows, evidence display, inline validation) | ✅ |
| Live-tested: 5 real findings from ginandjuice.shop in 26 seconds | ✅ |
| 118/118 tests | ✅ |

ZAP and Nuclei adapters are referenced by the orchestrator. Runtime behavior is unverified.

---

## Phase 5: CVE Intelligence and Manual Validation — Partial

- [x] NVD client and local compressed JSON cache
- [x] CISA KEV client
- [ ] Verified affected-version range matching. Current matches are low-confidence leads.
- [x] Manual finding creation and editing of fields supported by the update API
- [x] Evidence note and file upload, list, download and delete
- [x] Retest status updates

---

## Phase 6: Reporting — Implemented

| Component | Status |
|-----------|--------|
| ReportLab PDF engine | ✅ |
| Executive Summary PDF | ✅ |
| Full Technical VAPT PDF (13 sections) | ✅ |
| Evidence embedding | ✅ |
| Report versioning + download | ✅ |
| Report API routes (generate, list, get, download, regenerate) | ✅ |

---

## Phase 7: Testing and Hardening — Implemented

| Component | Status |
|-----------|--------|
| Security test: SSRF protection via scope manager | ✅ |
| Security test: command injection prevention (no shell=True) | ✅ |
| Security test: path traversal in evidence manager | ✅ |
| Unit test: PDF generator (executive_summary + full_technical) | ✅ |
| docs/IMPLEMENTATION_PLAN.md updated | ✅ |
| README.md project status table updated | ✅ |
| docs/API.md reports endpoints documented | ✅ |
| 209 tests passing | ✅ |
