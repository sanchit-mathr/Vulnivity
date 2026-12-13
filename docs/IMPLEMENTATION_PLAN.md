# Vulnivity Implementation Plan

## Local verification on dev2

The development phases below differ from the numbered steps in the scan orchestrator.
Historical test totals refer to individual milestones. The current local suite covers
267 backend tests and five frontend tests. Run the backend suite with
`python -m pytest backend/tests -q` from the project root and run `npm test`
and `npm run build` from `frontend`.

| Phase | Evidence and limits |
| --- | --- |
| 1 | Assessment lifecycle and API tests pass. Dashboard and routes compile. |
| 2 | Scope, authorization, rate limiter and job tests pass. DNS fixtures isolate scope decisions. |
| 3 | Adapter and mapping code exists. No live reconnaissance performed in this review. |
| 4 | Configuration checks and adapter wiring exist. No live scanner verification performed. |
| 5 | Manual creation, edits, retest state, notes and file management have API coverage. CVE candidates require manual review. |
| 6 | Both PDF types pass generation, download, regeneration and original version checks. |
| 7 | Local suite includes evidence path containment, file lifecycle and validation checks. |

The API tests use a test database and override login. Frontend API tests mock fetch.
Draft, evidence and PDF persistence were verified in a browser after a local restart. Live execution remains unverified.
Remote evidence capture is disabled because user-entered URLs were fetched without scope checks.

---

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
