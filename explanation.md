# LVAPT / Vulnivity — Comprehensive Technical Documentation

> **Document scope:** This document describes the project as it exists on disk.
> Every file, function, class, and configuration key referenced here has been verified against
> the actual source code. Where something could not be fully verified or is incomplete,
> that is explicitly noted.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Complete Directory and File Structure](#2-complete-directory-and-file-structure)
3. [Backend](#3-backend)
4. [Frontend](#4-frontend)
5. [Configuration](#5-configuration)
6. [Data](#6-data)
7. [Scripts and Automation](#7-scripts-and-automation)
8. [Technical Architecture and Component Relationships](#8-technical-architecture-and-component-relationships)
9. [End-to-End Execution Walkthrough](#9-end-to-end-execution-walkthrough)
10. [Dependencies and Technology Stack](#10-dependencies-and-technology-stack)
11. [Developer Guide](#11-developer-guide)
12. [Important Technical Observations](#12-important-technical-observations)
13. [Glossary](#13-glossary)

---

## 1. Project Overview

### What is LVAPT / Vulnivity?

The project folder is named `lvapt` (Local Vulnerability Assessment and Penetration Testing) but the application running inside it is named **Vulnivity**. The application code, database file, log file, and all internal references use the name `Vulnivity`. The outer folder name `lvapt` is simply the working-directory name on this machine.

Vulnivity is a **locally-hosted, deterministic web application vulnerability assessment and penetration testing (VAPT) platform**. It is designed for security engineers, QA engineers, and developers who need to conduct structured, repeatable security assessments of authorized web applications — from their own machine, with no cloud dependency and no AI.

### What problem does it solve?

Commercial VAPT platforms are expensive and cloud-hosted. Free tools (OWASP ZAP, Nmap, Nuclei) are individually powerful but produce output in different formats that must be manually stitched together. Vulnivity provides:

- A single interface to manage the full lifecycle of an assessment.
- Integration with the best-of-breed open-source scanner tools.
- A structured finding database with severity, CVSS, OWASP mapping, and validation tracking.
- Automatic PDF report generation (executive summary and full technical).
- A scope enforcement system to prevent accidental testing of unauthorized targets.
- CVE intelligence via the NIST NVD and CISA KEV APIs.
- Zero AI, zero cloud, zero third-party services required beyond optional CVE API access.

### Who is it for?

- Junior penetration testers learning structured assessment workflows.
- Application security testers performing authorized assessments.
- QA engineers adding security checks to development workflows.
- Small teams conducting authorized internal web application assessments.

### What happens when the application runs?

1. The FastAPI backend starts on `http://127.0.0.1:8080` (configurable via `.env`).
2. The React frontend starts on `http://127.0.0.1:5173` (Vite dev server).
3. The user creates an assessment, defines its scope, and confirms authorization.
4. The user starts a scan. The backend launches an `AssessmentOrchestrator` as an `asyncio` background task.
5. The orchestrator runs assessment phases in sequence: scope validation → reconnaissance → technology detection → endpoint mapping → configuration assessment → result normalization → validation review.
6. The frontend polls the progress endpoint or subscribes via WebSocket to watch phase-by-phase progress in real time.
7. After the scan, the user reviews findings, validates or dismisses them, and generates a PDF report.

### Overall application lifecycle

```
Setup → Backend startup → Frontend startup → User creates assessment →
Scan starts → Phases execute sequentially → Findings discovered →
User validates findings → PDF report generated → Report downloaded
```

### Major components

| Component | Technology | Responsibility |
|-----------|------------|----------------|
| Backend API | FastAPI (Python) | REST API, WebSocket, business logic |
| Core services | Python asyncio | Orchestration, job management, scope validation |
| Assessment modules | Python | Reconnaissance, vuln checks, CVE intelligence |
| Scanner adapters | Python subprocess | Wraps external CLI tools (Nmap, Subfinder, httpx, Katana) |
| PDF reporting | ReportLab | Generates A4 PDF assessment reports |
| Database | SQLite + SQLAlchemy | Persistent storage for all assessment data |
| Frontend | React + TypeScript + Vite | UI, routing, real-time progress display |

---

## 2. Complete Directory and File Structure

The project root is `c:\Users\sanchit mathur\OneDrive\Desktop\lvapt\`. All application code lives inside the `Hacktivity\` subdirectory.

```
lvapt/
├── .agents/tasks/hacktivity-ph6-ph7/   ← Kiro AI agent task files (dev-time only)
│   ├── phase6-review.json
│   ├── phase6-review.md
│   ├── phase7-review.json
│   └── phase7-review.md
├── .vscode/settings.json               ← VS Code workspace settings
├── lvapt.md                            ← Original project specification document
└── Hacktivity/                         ← All application source code
    ├── .env.example                    ← Environment variable template
    ├── .gitignore                      ← Git ignore rules
    ├── LICENSE                         ← MIT license
    ├── pyproject.toml                  ← Python project metadata and tool config
    ├── requirements.txt                ← Python dependency list
    ├── run_tests.bat                   ← Windows test runner convenience script
    ├── README.md                       ← Quick-start and project summary
    │
    ├── backend/                        ← Python FastAPI application
    ├── config/                         ← YAML configuration files
    ├── data/                           ← Runtime data (databases, logs, reports, evidence)
    ├── docs/                           ← Project documentation
    ├── frontend/                       ← React + TypeScript + Vite application
    └── scripts/                        ← Setup and utility scripts
```

### 2.1 Backend

```
backend/
├── __init__.py
├── main.py               ← FastAPI application factory + lifespan hooks
├── config.py             ← All settings via pydantic-settings; reads .env
├── dependencies.py       ← FastAPI shared dependency: get_db
│
├── api/
│   ├── routes/
│   │   ├── health.py          ← GET /health
│   │   ├── assessments.py     ← CRUD for assessments
│   │   ├── scans.py           ← Start/cancel/monitor scan jobs
│   │   ├── findings.py        ← CRUD + validate/retest findings
│   │   ├── scope.py           ← Scope entry CRUD + URL validation
│   │   ├── progress.py        ← Progress polling + WebSocket push
│   │   ├── reconnaissance.py  ← Assets/endpoints/technologies results
│   │   ├── evidence.py        ← Evidence file upload/download
│   │   ├── reports.py         ← PDF report generation/download
│   │   ├── cve.py             ← NVD search + CISA KEV integration
│   │   ├── settings.py        ← Key-value app settings
│   │   └── tools.py           ← External tool availability status
│   └── schemas/
│       ├── assessment_schemas.py  ← Pydantic models for assessments
│       ├── finding_schemas.py     ← Pydantic models for findings
│       ├── common_schemas.py      ← Shared models (HealthResponse, etc.)
│       └── report_schemas.py     ← Pydantic models for reports
│
├── core/
│   ├── orchestrator.py        ← Assessment phase coordinator
│   ├── job_manager.py         ← asyncio background task manager
│   ├── scope_manager.py       ← URL-to-scope validation
│   ├── target_validator.py    ← URL/DNS/IP validation before scanning
│   ├── tool_manager.py        ← External tool availability checker
│   ├── result_normalizer.py   ← Persists recon results to DB
│   ├── finding_normalizer.py  ← Persists normalized findings to DB
│   ├── evidence_manager.py    ← Evidence file storage with SHA-256 hashing
│   ├── event_manager.py       ← Activity log writer
│   ├── rate_limiter.py        ← API rate limit middleware + scanner token bucket
│   ├── recovery.py            ← Stale job recovery on startup
│   └── logging_config.py     ← Rotating file + console logging setup
│
├── modules/
│   ├── reconnaissance/
│   │   ├── subdomain_discovery.py    ← Wraps SubfinderAdapter; scope-checks results
│   │   ├── live_host_detection.py    ← Wraps HttpxAdapter; probes HTTP reachability
│   │   ├── technology_detection.py   ← Fingerprints tech from headers/body
│   │   └── network_discovery.py      ← Wraps NmapAdapter (defined but limited use)
│   ├── mapping/
│   │   └── endpoint_mapper.py        ← robots.txt + sitemap + Katana crawler
│   ├── vulnerability_assessment/
│   │   ├── security_headers.py       ← 13 header rules (SH-001 to SH-013)
│   │   ├── cookie_assessment.py      ← Cookie attribute checks
│   │   ├── cors_assessment.py        ← CORS probe with crafted Origin headers
│   │   ├── redirect_assessment.py    ← Open redirect detection
│   │   └── information_disclosure.py ← Error pages, path disclosure, etc.
│   ├── cve_intelligence/
│   │   ├── nvd_client.py            ← NVD API v2 client with gzip cache
│   │   ├── cisa_kev_client.py       ← CISA KEV catalog download/lookup
│   │   ├── version_matcher.py       ← Matches tech versions to CVE records
│   │   └── cve_assessment.py        ← Runs CVE checks for all detected technologies
│   ├── manual_testing/              ← Directory exists but files are empty/stub
│   └── validation/                  ← Directory exists but files are empty/stub
│
├── integrations/
│   ├── base_adapter.py         ← Abstract base class for all tool adapters
│   ├── subfinder_adapter.py    ← Subfinder subdomain discovery
│   ├── httpx_adapter.py        ← projectdiscovery/httpx HTTP prober
│   ├── nmap_adapter.py         ← Nmap XML output parser
│   ├── katana_adapter.py       ← Katana JSONL crawler
│   └── (no zap_adapter.py)    ← ZAP adapter not yet implemented
│
├── reporting/
│   ├── pdf_generator.py        ← ReportLab PDF assembler
│   ├── report_generator.py     ← Full generation pipeline (data → PDF → DB record)
│   ├── report_data.py          ← Collects DB data into a ReportData dataclass
│   ├── report_validator.py     ← Validates generated PDF size and structure
│   └── templates/
│       ├── cover_page.py
│       ├── executive_summary_section.py
│       ├── scope_methodology.py
│       ├── risk_summary.py
│       ├── owasp_coverage.py
│       ├── detailed_findings.py
│       ├── remediation_roadmap.py
│       └── appendices.py
│
├── database/
│   ├── database.py                     ← SQLAlchemy engine, session factory, init_db()
│   ├── models.py                       ← All ORM models and enumerations
│   ├── repositories/
│   │   ├── assessment_repo.py          ← AssessmentRepository (CRUD + stats)
│   │   └── finding_repo.py             ← FindingRepository (CRUD + severity stats)
│   └── migrations/                     ← Alembic migrations directory (empty)
│
├── resources/
│   ├── owasp_mappings/
│   │   ├── owasp_top10_2021.json       ← OWASP Top 10 2021 category definitions
│   │   └── owasp_top10_2025.json       ← OWASP Top 10 2025 category definitions
│   ├── vulnerability_rules/
│   │   └── tech_signatures.json        ← Technology fingerprinting rules
│   ├── remediation_catalog/            ← Empty directory
│   └── schemas/                        ← Empty directory
│
└── tests/
    ├── conftest.py
    ├── fixtures/                       ← Empty directory
    ├── integration/
    │   ├── test_assessments_api.py
    │   ├── test_phase2_api.py
    │   ├── test_phase3_api.py
    │   └── test_phase5_api.py
    ├── security/
    │   ├── test_command_injection.py
    │   ├── test_path_traversal.py
    │   └── test_ssrf_protection.py
    └── unit/
        ├── test_adapters.py
        ├── test_cookie_assessment.py
        ├── test_cve_intelligence.py
        ├── test_evidence_manager.py
        ├── test_finding_normalizer.py
        ├── test_job_manager.py
        ├── test_pdf_generator.py
        ├── test_rate_limiter.py
        ├── test_scope_manager.py
        ├── test_security_headers.py
        ├── test_target_validator.py
        └── test_technology_detection.py
```

### 2.2 Configuration

```
config/
├── settings.yaml        ← Reference values (not runtime-loaded by default)
├── scan_profiles.yaml   ← Three scan profile definitions: passive / standard / comprehensive
├── severity.yaml        ← Severity scoring guidance
└── tool_config.yaml     ← External tool paths, timeouts, approved Nuclei tags
```

**Note:** The YAML files in `config/` are reference documents, not runtime-loaded configuration. The actual runtime settings are loaded by `backend/config.py` via `pydantic-settings` from environment variables or the `.env` file. The YAML files document the intended defaults.

### 2.3 Data

```
data/
├── database/
│   ├── Vulnivity.db     ← Primary SQLite database (default name from config.py)
│   ├── Hacktivity.db    ← Legacy or alternate database name (not currently referenced)
│   └── localvapt.db     ← Leftover from earlier naming; not referenced in code
├── evidence/            ← Assessment evidence files (screenshots, HTTP captures, notes)
├── logs/
│   ├── Vulnivity.log    ← Rotating application log
│   ├── Hacktivity.log   ← Legacy log file
│   └── localvapt.log    ← Legacy log file
├── reports/             ← Generated PDF reports (organized by assessment_code)
└── temporary/           ← Scratch space for in-progress operations
```

### 2.4 Docs

```
docs/
├── API.md               ← Complete REST API reference with examples
├── ARCHITECTURE.md      ← System architecture overview with component diagram
├── IMPLEMENTATION_PLAN.md ← Phase-by-phase build plan
├── INSTALLATION.md      ← Full installation guide
└── SECURITY_MODEL.md    ← Security controls, SSRF protections, safety model
```

### 2.5 Frontend

```
frontend/
├── index.html           ← Vite entry HTML
├── package.json         ← npm dependencies and scripts
├── package-lock.json    ← Locked dependency tree
├── vite.config.ts       ← Vite config: port 5173, proxy /api → localhost:8080
├── tailwind.config.js   ← Tailwind CSS configuration
├── postcss.config.js    ← PostCSS configuration
├── tsconfig.json        ← TypeScript project references config
├── tsconfig.app.json    ← TypeScript config for app source
├── tsconfig.node.json   ← TypeScript config for Vite config file
├── eslint.config.js     ← ESLint configuration
├── README.md            ← Default Vite+React README (generic)
├── dist/                ← Production build output
│   ├── index.html
│   └── assets/
│       ├── index-BzQnlHUm.js
│       └── index-Ce0IdFWv.css
├── public/vite.svg      ← Vite logo (default asset)
└── src/
    ├── main.tsx                       ← React DOM root render
    ├── App.tsx                        ← BrowserRouter + all Route definitions
    ├── App.css                        ← Minimal global overrides
    ├── index.css                      ← Tailwind directives
    ├── vite-env.d.ts                  ← Vite TypeScript env declarations
    ├── assets/react.svg               ← Default React logo asset
    ├── styles/globals.css             ← Extended Tailwind component classes
    ├── types/index.ts                 ← All TypeScript type definitions
    ├── components/
    │   ├── layout/Layout.tsx          ← Shell: Sidebar + <Outlet />
    │   ├── navigation/Sidebar.tsx     ← Left navigation bar
    │   ├── common/
    │   │   ├── EmptyState.tsx         ← Empty-state display component
    │   │   ├── LoadingSpinner.tsx     ← Spinner indicator
    │   │   ├── SeverityBadge.tsx      ← Colored severity label
    │   │   └── StatusBadge.tsx        ← Assessment/job status label
    │   ├── assessments/               ← Empty directory (unused)
    │   ├── charts/                    ← Empty directory (unused)
    │   ├── dashboard/                 ← Empty directory (unused)
    │   ├── findings/                  ← Empty directory (unused)
    │   └── reports/                   ← Empty directory (unused)
    ├── hooks/                         ← Empty directory (no custom hooks yet)
    ├── utils/                         ← Empty directory (no utilities yet)
    ├── pages/
    │   ├── Dashboard.tsx              ← Stats + recent assessments + tool status
    │   ├── Assessments.tsx            ← Assessment list + search + status filter
    │   ├── NewAssessment.tsx          ← Multi-field form to create an assessment
    │   ├── AssessmentDetails.tsx      ← Detail view + live scan progress + WebSocket
    │   ├── Reconnaissance.tsx         ← Assets / endpoints / technologies display
    │   ├── Findings.tsx               ← Finding list with filters
    │   ├── FindingDetail.tsx          ← Full finding detail + validate/retest
    │   ├── NewFinding.tsx             ← Manual finding creation form
    │   ├── Reports.tsx                ← Report list + generate + download
    │   ├── Tools.tsx                  ← External tool availability display
    │   └── Settings.tsx               ← Application settings form
    └── services/
        ├── api.ts                     ← Base fetch wrapper; throws ApiError
        ├── assessmentService.ts       ← Assessment CRUD + startScan
        ├── findingService.ts          ← Finding CRUD + severity stats
        ├── progressService.ts         ← Progress polling + WebSocket subscribe
        └── reconService.ts            ← Assets/endpoints/technologies API calls
```

### 2.6 Scripts

```
scripts/
├── setup_windows.ps1      ← Full Windows setup: venv + pip + npm + DB init + .env copy
├── setup_linux.sh         ← Full Linux setup (same as above for bash)
├── run_local.py           ← Starts uvicorn on the configured host:port
├── initialize_database.py ← Creates all tables + seeds default app_settings rows
├── check_tools.py         ← Prints a table of external tool availability using Rich
├── check_db.py            ← Quick DB dump: last 5 assessments, 15 jobs, 10 logs
└── dev_config_test.py     ← Development helper (not part of setup flow)
│   dev_probe_test.py      ← Development helper for testing HTTP probing
```

---

## 3. Backend

### 3.1 Architecture

The backend is a **single-process, async FastAPI application** built on `uvicorn`. It is single-process by design — the application is local-first and not designed for concurrent users. All database I/O is `async` via `aiosqlite`. All subprocess work (external tools) is `async` via `asyncio.create_subprocess_exec`.

The backend is structured in layers:

```
API Routes  →  Repositories  →  Database (SQLite)
    ↓                 ↑
Core Services  ←  Assessment Modules  ←  Integrations (tool adapters)
```

No route handler queries the database directly. All database access flows through repositories. Business logic lives in core services and modules; routes only handle HTTP concerns.

### 3.2 Main Entry Point

**File:** `backend/main.py`

The `create_app()` function:

1. Creates the `FastAPI` instance with metadata (`title`, `version`, `docs_url`, etc.).
2. Adds `CORSMiddleware` restricted to `cors_origins` from settings (default: `localhost:5173`).
3. Adds `RateLimitMiddleware` (300 requests per 60 seconds per IP).
4. Registers all 12 routers at the `/api/v1` prefix.
5. Registers a global exception handler that returns `500` JSON on any unhandled exception.

The `lifespan` async context manager runs at startup and shutdown:

**Startup:**
- Calls `settings.ensure_directories()` to create `data/`, `data/evidence/`, `data/reports/`, `data/logs/`, `data/temporary/`, `data/database/`.
- Calls `configure_logging()` to set up rotating file + console logging.
- Calls `init_db()` to create all SQLAlchemy tables that don't exist yet.
- Calls `recover_stale_jobs()` to mark any `RUNNING` assessments/jobs as `FAILED` (crash recovery).

**Shutdown:**
- Calls `jm.cancel_all()` on the `JobManager` singleton to cancel all running asyncio tasks.

The `app = create_app()` module-level call creates the app object that uvicorn imports.

### 3.3 Configuration

**File:** `backend/config.py`

The `Settings` class inherits from `pydantic_settings.BaseSettings`. It reads from:
1. Environment variables.
2. The `.env` file at `Hacktivity/.env` (looked up relative to `config.py`'s location: `BASE_DIR / ".env"`).

Key settings and their defaults:

| Setting | Default | Purpose |
|---------|---------|---------|
| `app_name` | `"Vulnivity"` | Application name shown in API metadata |
| `app_host` | `"127.0.0.1"` | Bind address for uvicorn |
| `app_port` | `8000` | Bind port (`.env.example` and API docs show 8080) |
| `debug` | `False` | SQLAlchemy echo + FastAPI debug mode |
| `secret_key` | `"dev-secret-key-change-in-production"` | Used by `python-jose` if auth is added |
| `database_url` | `sqlite+aiosqlite:///…/data/database/Vulnivity.db` | SQLAlchemy async DSN |
| `cors_origins` | `["http://localhost:5173", "http://127.0.0.1:5173"]` | Allowed frontend origins |
| `default_scan_profile` | `"passive"` | Default when creating an assessment |
| `max_concurrent_jobs` | `2` | Maximum parallel background scan tasks |
| `max_scan_duration_seconds` | `3600` | Hard timeout per assessment (not yet enforced in orchestrator) |
| `request_rate_limit` | `10` | Outbound HTTP requests per second per assessment |
| `max_crawl_depth` | `3` | Katana crawl depth limit |
| `max_discovered_urls` | `500` | Maximum endpoints stored per assessment |
| `nvd_api_key` | `""` | Optional NVD API key for higher rate limits |
| `cve_cache_ttl_hours` | `24` | TTL for NVD/CISA cache files |
| `log_level` | `"INFO"` | Python logging level |

**Important:** The `app_port` default in `config.py` is `8000`, but the `.env.example` file and `docs/API.md` both use `8080`. The `vite.config.ts` proxy target is `http://127.0.0.1:8080`. If the backend starts on the default port 8000, the frontend proxy will fail. The correct usage is to set `APP_PORT=8080` in `.env`.

### 3.4 Database Layer

**File:** `backend/database/database.py`

- Uses `sqlalchemy.ext.asyncio.create_async_engine` with `aiosqlite`.
- `AsyncSessionLocal` is an `async_sessionmaker` that produces `AsyncSession` objects.
- `get_db()` is a FastAPI `Depends`-compatible generator that provides one session per request, commits on success, rolls back on exception, and closes in `finally`.
- `init_db()` runs `Base.metadata.create_all` inside an engine connection — creates all tables that do not yet exist on startup.

**File:** `backend/database/models.py`

Defines all SQLAlchemy ORM models and Python enumerations. All primary keys are UUID strings generated by `str(uuid.uuid4())`. All timestamps are UTC-aware `datetime` objects.

| Table | Purpose |
|-------|---------|
| `assessments` | One row per VAPT engagement |
| `scope_entries` | Authorized domains/hosts/IPs/exclusions per assessment |
| `scan_jobs` | Records of each phase execution (one row per phase per scan) |
| `assets` | Discovered hosts, subdomains, network services |
| `endpoints` | Discovered URLs and HTTP routes |
| `technologies` | Detected software and versions |
| `findings` | Normalized vulnerability records |
| `evidence` | Evidence file metadata linked to findings |
| `remediations` | One-to-one remediation tracking per finding |
| `coverage_entries` | OWASP category coverage tracking |
| `reports` | Generated PDF report metadata and versioning |
| `activity_logs` | Structured assessment timeline events |
| `app_settings` | Key-value application configuration store |

**Files:** `backend/database/repositories/assessment_repo.py`, `finding_repo.py`

Both repositories follow the same pattern: instantiated with an `AsyncSession`, expose `create`, `get_by_id`, `get_all`, `update`, `delete`, and aggregation methods (`get_stats`, `get_severity_stats`). No raw SQL — all queries use SQLAlchemy's `select()` builder.

### 3.5 Core Services

#### JobManager (`backend/core/job_manager.py`)

A singleton (created by `get_job_manager()` on first call) that manages asyncio background tasks:

- Maintains a dict `_running: {job_id: asyncio.Task}`.
- `submit(job_id, coroutine)` — creates an asyncio task and enforces the `max_concurrent_jobs` limit. Returns `False` if the limit is reached.
- `cancel(job_id)` — calls `task.cancel()` on the asyncio task.
- `cancel_all()` — called on application shutdown; cancels every running task.
- `_run_with_cleanup(job_id, coro)` — wrapper that removes the task from `_running` in its `finally` block, so the dict stays clean regardless of success/failure/cancellation.

#### AssessmentOrchestrator (`backend/core/orchestrator.py`)

One instance per assessment run. Instantiated by `scans.py` with the assessment ID and a `db_session_factory` (the `AsyncSessionLocal` callable from `database.py`). Its `run()` method is the coroutine submitted to `JobManager`.

The orchestrator runs nine phases in a fixed sequence:

| Phase | Implementation |
|-------|---------------|
| 1. Scope Validation | `TargetValidator` + `ScopeManager`; raises `ScopeValidationError` to abort the whole assessment |
| 2. Reconnaissance | `SubdomainDiscovery` + `probe_host()` via `HttpxAdapter` |
| 3. Technology Detection | `detect_from_headers()` + `detect_from_httpx_output()` |
| 4. Endpoint Mapping | `map_endpoints()` via `robots.txt` + `sitemap.xml` + `KatanaAdapter` |
| 5. Configuration Assessment | security headers, cookies, CORS, redirects, information disclosure |
| 6. Vulnerability Assessment | **Raises `PhaseSkipped`** — ZAP/Nuclei not yet wired to the orchestrator |
| 7. Result Normalization | Counts assets, endpoints, technologies; logs summary |
| 8. Validation Review | Logs that findings are ready for manual review |
| 9. Assessment Completion | Updates assessment status to `COMPLETED` |

For each phase, the orchestrator creates a `ScanJob` row in the database, marks it `RUNNING`, calls the phase method, marks it `COMPLETED` (or `FAILED`/`SKIPPED`), and **commits after each phase** so the UI sees live progress during polling.

Cancellation is checked between phases by re-reading the assessment's `status` from the database. This allows the UI to cancel a running scan by updating the status to `CANCELED` via `POST /scans/{job_id}/cancel`.

**`PhaseSkipped` exception:** When a phase raises `PhaseSkipped`, the job is marked `SKIPPED` and execution continues to the next phase. This is how incomplete phases (like the ZAP/Nuclei phase 6) are handled gracefully.

**`ScopeValidationError` exception:** Only raised in Phase 1. This is the one "fatal" exception — it marks the job `FAILED`, logs the error, and stops the entire assessment. No other phase can abort the full run.

#### ScopeManager (`backend/core/scope_manager.py`)

Validates whether a URL is within the authorized scope for an assessment. Takes a list of scope entry dicts (from the database snapshot). Supports:

- Domain suffix matching (`example.com` matches `sub.example.com`).
- Exact hostname matching.
- IP address matching.
- CIDR range matching.
- Path exclusions.
- Explicit host exclusions.

`validate_url(url)` raises `ScopeValidationError` if out of scope; `is_in_scope(url)` returns a boolean.

The scope is "snapshotted" at scan start — changes made to scope entries during a running scan are not reflected until a new scan is started.

#### TargetValidator (`backend/core/target_validator.py`)

Validates the primary target URL structure before scanning:

- Scheme must be `http` or `https`.
- Hostname must be non-empty.
- Blocks access to cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`).
- Resolves the hostname via `socket.getaddrinfo`.
- Warns (but does not block) if the resolved IP is in a private range (RFC 1918, loopback, link-local).
- Port must be in range 1–65535.

#### RateLimitMiddleware (`backend/core/rate_limiter.py`)

Sliding-window counter keyed by client IP. Applied to all `/api/*` paths. Default: 300 requests per 60 seconds. Returns HTTP 429 if exceeded.

Also provides `ScanRateLimiter` (token bucket, per-assessment) and `ScanRateLimiterRegistry` for managing per-assessment outbound request rate. The registry is not currently wired into the adapters (future work).

#### EvidenceManager (`backend/core/evidence_manager.py`)

Handles saving evidence files to `data/evidence/{assessment_code}/{finding_id}/`. Key behaviors:

- Maximum file size: 50 MB.
- Allowed extensions: `.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`, `.txt`, `.log`, `.xml`, `.json`, `.html`, `.pcap`.
- Sanitizes filenames (strips path separators, allows only `[a-zA-Z0-9._-]`, max 100 chars).
- Avoids overwriting files by appending a numeric suffix.
- Computes SHA-256 hash and returns it for database storage.
- Path traversal protection in `get_evidence_path()`: verifies the resolved path starts with the evidence directory.

### 3.6 API Routes

All routes are registered at the `/api/v1` prefix. The interactive Swagger UI is at `/api/docs` and ReDoc at `/api/redoc`.

| Router prefix | File | Key endpoints |
|---------------|------|---------------|
| `/health` | `health.py` | `GET /health` — DB ping + version |
| `/tools/status` | `tools.py` | Lists all external tool availability |
| `/assessments` | `assessments.py` | Full CRUD; `GET /assessments/stats` |
| `/assessments/{id}/scans` | `scans.py` | `POST` starts scan; `GET` lists jobs |
| `/scans/{job_id}` | `scans.py` | `GET` status; `POST .../cancel`; `GET .../logs` |
| `/assessments/{id}/scope` | `scope.py` | Scope entry CRUD; `POST .../validate` |
| `/assessments/{id}/progress` | `progress.py` | `GET` polling; `WS /ws` WebSocket |
| `/assessments/{id}/assets` | `reconnaissance.py` | Discovered assets |
| `/assessments/{id}/endpoints` | `reconnaissance.py` | Discovered endpoints |
| `/assessments/{id}/technologies` | `reconnaissance.py` | Detected technologies |
| `/assessments/{id}/cve-summary` | `cve.py` | CVE matches for all technologies |
| `/findings` | `findings.py` | CRUD; `POST .../validate`; `POST .../retest` |
| `/findings/severity-stats` | `findings.py` | Count by severity |
| `/assessments/{id}/reports` | `reports.py` | `POST` generates report |
| `/reports` | `reports.py` | `GET` lists reports; `GET .../download`; `POST .../regenerate` |
| `/settings` | `settings.py` | `GET`/`PUT` app settings |
| `/cve/search` | `cve.py` | NVD keyword search |
| `/cve/update-kev` | `cve.py` | Trigger CISA KEV update |

### 3.7 Assessment Modules

#### Subdomain Discovery (`backend/modules/reconnaissance/subdomain_discovery.py`)

Wraps `SubfinderAdapter`. Extracts the domain from the target URL, runs Subfinder with rate limiting and timeout, parses JSONL output, and checks each discovered subdomain against the `ScopeManager`. Returns `SubdomainCandidate` dataclass instances; each has an `in_scope` flag. If Subfinder is not installed, returns an empty list with a descriptive warning (does not fail the phase).

#### Live Host Detection (`backend/modules/reconnaissance/live_host_detection.py`)

Wraps `HttpxAdapter`. Calls `probe_host(url)` which:
1. Tries the projectdiscovery/httpx CLI — if available, runs it and parses JSONL.
2. Falls back to the Python `httpx` library for a minimal HTTP GET.

Returns `LiveHostResult` dataclass with: `reachable`, `status_code`, `title`, `webserver`, `technologies`, `response_headers`, `redirect_chain`.

#### Technology Detection (`backend/modules/reconnaissance/technology_detection.py`)

Performs deterministic fingerprinting:
- `detect_from_headers(headers)` — matches against `Server`, `X-Powered-By`, `X-Generator`, and other header patterns.
- `detect_from_body(html)` — searches body text for technology signatures.
- `detect_from_httpx_output(asset)` — parses the `technologies` and `webserver` fields from httpx output.
- `deduplicate(detections)` — removes duplicate technology names.

Signatures are loaded from `backend/resources/vulnerability_rules/tech_signatures.json`.

#### Endpoint Mapper (`backend/modules/mapping/endpoint_mapper.py`)

Three discovery sources in `map_endpoints()`:
1. `_fetch_robots()` — fetches `/robots.txt` and parses `Allow:` and `Disallow:` lines.
2. `_fetch_sitemap()` — fetches `/sitemap.xml` and parses `<loc>` tags.
3. `_run_katana()` — runs `KatanaAdapter` with crawl depth and URL limits.

All discovered URLs are scope-checked before being stored. Deduplication by `{method}:{normalized_url}`.

#### Security Headers (`backend/modules/vulnerability_assessment/security_headers.py`)

Thirteen named rules, each with a unique ID (`SH-001` through `SH-013`), structured output including severity, confidence, OWASP mappings, CWE IDs, and remediation guidance:

| Rule ID | Check |
|---------|-------|
| SH-001 | Missing HSTS on HTTPS |
| SH-002 | HSTS max-age < 31536000 |
| SH-003 | Missing Content-Security-Policy |
| SH-004 | CSP allows `unsafe-inline` |
| SH-005 | CSP allows `unsafe-eval` |
| SH-006 | Missing clickjacking protection (no X-Frame-Options or CSP frame-ancestors) |
| SH-007 | Weak X-Frame-Options value |
| SH-008 | Missing X-Content-Type-Options |
| SH-009 | X-Content-Type-Options not `nosniff` |
| SH-010 | Missing Referrer-Policy |
| SH-011 | Missing Permissions-Policy |
| SH-012 | Server header discloses version (regex `\d+\.\d+`) |
| SH-013 | X-Powered-By header present |

#### CORS Assessment (`backend/modules/vulnerability_assessment/cors_assessment.py`)

Sends HTTP GET requests with crafted `Origin` headers (`https://evil.example.com`, `null`). Checks for:
- CORS-001: Wildcard ACAO + credentials (not exploitable but misconfigured).
- CORS-002: Arbitrary origin reflected with credentials (high severity).
- CORS-003: Null origin allowed with credentials.
- CORS-004: Arbitrary origin reflected without credentials (low severity).

#### CVE Intelligence

**`nvd_client.py`** — Queries NVD API v2. Results are gzip-cached at `data/cve_cache/{keyword}.json.gz`. TTL defaults to 24 hours. Falls back to stale cache if the API is unreachable. If even stale cache is unavailable, returns an empty list (never raises).

**`cisa_kev_client.py`** — Downloads the full CISA KEV catalog JSON. Cached locally at `data/cve_cache/cisa_kev.json`. TTL 24 hours. `is_known_exploited(cve_id)` does a dict lookup.

**`cve_assessment.py`** — Runs NVD searches for each detected technology, then checks each CVE against the KEV catalog. Results are `CVETechResult` objects with `CVEMatch` items. All results are tagged as requiring human validation.

### 3.8 Integrations (Tool Adapters)

All adapters inherit from `BaseScannerAdapter` in `base_adapter.py`.

**Contract:**
- `tool_name` property
- `_build_arguments(target, config) -> list[str]` — always an argument array, never `shell=True`
- `parse_output(raw: ExecutionResult) -> list[dict]`
- `normalize_findings(parsed) -> list[dict]`

**Shared `execute()` method** in `BaseScannerAdapter`:
1. Checks availability; returns failure result immediately if tool not found.
2. Calls `_build_arguments()`.
3. Runs `asyncio.create_subprocess_exec()` with `PIPE` for stdout/stderr.
4. Applies timeout via `asyncio.wait_for()`.
5. On timeout, kills the process.
6. Returns `ExecutionResult(success, exit_code, stdout, stderr, duration_seconds)`.

| Adapter | Tool | Output format | Notes |
|---------|------|--------------|-------|
| `SubfinderAdapter` | Subfinder | JSONL / plain text | Extracts `host`, `source` fields |
| `HttpxAdapter` | projectdiscovery/httpx | JSONL | Has Python-library fallback; detects wrong httpx binary |
| `NmapAdapter` | Nmap | XML (`-oX -`) | Parses with `xml.etree.ElementTree` |
| `KatanaAdapter` | Katana | JSONL | Hard cap at depth=5, max_urls=1000; excludes logout/delete patterns |

**ZAP adapter:** No implementation file exists. The `tool_config.yaml` and `ToolManager` reference OWASP ZAP, but `backend/integrations/` has no `zap_adapter.py`. Phase 6 of the orchestrator explicitly raises `PhaseSkipped("ZAP/Nuclei scanner integration not yet implemented")`.

### 3.9 Reporting

**`report_generator.py`** orchestrates the full pipeline:
1. Creates a `Report` DB row with status `GENERATING`.
2. Calls `build_report_data()` to collect all assessment data from the database into a `ReportData` dataclass.
3. Determines the output path: `data/reports/{assessment_code}/{report_code}_v{N}.pdf`.
4. Calls `generate_pdf(report_data, output_path)`.
5. Calls `validate_report()` to verify the PDF size and structure.
6. Computes SHA-256 hash and updates the `Report` row to status `COMPLETED`.

**`pdf_generator.py`** uses ReportLab's `BaseDocTemplate` with two page templates:
- `Cover` — full-page, no header/footer.
- `Body` — with running header (dark navy bar, report code, classification) and footer (classification, organization, page number).

Report structure for `full_technical`:
1. Cover page
2. Table of Contents (auto-generated from heading styles)
3. Executive Summary
4. Scope and Methodology
5. Risk Summary (table of findings by severity)
6. OWASP Coverage
7. Detailed Findings (one section per finding)
8. Remediation Roadmap
9. Appendices

For `executive_summary`: cover, TOC, executive summary, risk summary, remediation roadmap.

The PDF uses `multiBuild()` (two passes) so the TOC can reference correct page numbers.

### 3.10 Error Handling

- Route handlers return `HTTPException` with specific status codes for expected errors (404, 409, 403, 422).
- A global `@app.exception_handler(Exception)` catches everything else and returns `{"detail": "An internal error occurred. Check server logs for details."}` with status 500. The full traceback is logged.
- Database session failures trigger rollback in `get_db()`'s exception handler.
- Tool adapter failures return an `ExecutionResult(success=False, error=...)` — never raise. Callers decide what to do with failures.
- Phase failures in the orchestrator are caught, logged, and stored as `JobStatus.FAILED` on the scan job. The assessment reaches `COMPLETED` even if individual phases fail (except `ScopeValidationError` in Phase 1 which is fatal).

---

## 4. Frontend

### 4.1 Architecture and Technologies

| Technology | Version | Role |
|-----------|---------|------|
| React | 18.3.1 | UI framework |
| TypeScript | 5.6.2 | Type safety |
| Vite | 5.4.10 | Build tool and dev server |
| Tailwind CSS | 3.4.19 | Utility-first styling |
| React Router DOM | 7.18.6 | Client-side routing |
| Lucide React | 1.77.0 | Icon library |
| Axios | 1.21.1 | Listed as dependency but `api.ts` uses native `fetch` |

### 4.2 Entry Point and Routing

**`src/main.tsx`** renders `<App />` in `React.StrictMode` to the `#root` div in `index.html`.

**`src/App.tsx`** defines all routes inside a `<BrowserRouter>`:

```
/                    → Dashboard
/assessments         → Assessments list
/assessments/new     → NewAssessment form
/assessments/:id     → AssessmentDetails (progress + scan control)
/assessments/:id/recon → Reconnaissance results
/findings            → Findings list
/findings/new        → NewFinding form
/findings/:id        → FindingDetail
/reports             → Reports list
/tools               → Tools availability
/settings            → Application settings
```

All routes are wrapped in `<Layout />` which renders `<Sidebar />` on the left and `<Outlet />` (the current page) on the right.

### 4.3 Layout and Navigation

**`Layout.tsx`** — `flex h-screen` container with the `<Sidebar />` on the left and a scrollable `<main>` with `p-6` padding on the right.

**`Sidebar.tsx`** — fixed-width left navigation with links to all pages. Uses `lucide-react` icons. The active route is highlighted using React Router's `NavLink`.

### 4.4 Pages

**`Dashboard.tsx`** — Fetches assessment stats (`/assessments/stats`), severity stats (`/findings/severity-stats`), recent assessments, recent findings, and tool availability. Displays count cards and tables. If no assessments exist, shows a "Create First Assessment" empty state.

**`Assessments.tsx`** — Paginated list of assessments with status filter. Each row links to `AssessmentDetails`.

**`NewAssessment.tsx`** — Multi-field form. Submits to `assessmentService.create()`. Key fields: name, organization, target URL (validated to start with `http://` or `https://`), environment, scan profile, description, authorization checkbox, OWASP standards, scope entries.

**`AssessmentDetails.tsx`** — The most complex page. Displays:
- Assessment metadata (target, environment, profile, authorization status).
- Start Scan / Cancel Scan / Refresh buttons.
- Authorization warning if `authorization_confirmed` is false.
- Live scan progress panel (phase progress bar, per-job status dots, activity log).
- Authorized scope entries.

Uses both polling (`progressService.get()`) and WebSocket (`progressService.subscribe()`). The WebSocket is opened automatically when the assessment status is `running`. On WebSocket close (terminal status reached), it falls back to `loadAssessment()` and `loadProgress()`.

**`Reconnaissance.tsx`** — Displays assets, endpoints, and technologies discovered for an assessment. Fetches from `/assets`, `/endpoints`, `/technologies`.

**`Findings.tsx`** — Filterable list (by assessment, severity, validation status). Links to `FindingDetail`.

**`FindingDetail.tsx`** — Full finding display with validate, retest, and status update actions.

**`Reports.tsx`** — Lists reports, provides generate form (report type, prepared by, classification), and download button.

**`Tools.tsx`** — Fetches `GET /tools/status` and displays a table of tool availability, version, and platform notes.

**`Settings.tsx`** — Fetches `GET /settings` and allows updating values via `PUT /settings/{key}`.

### 4.5 Services Layer

**`src/services/api.ts`** — Base wrapper around `fetch`. All requests go to `/api/v1` (relative URL, proxied by Vite). Throws `ApiError(status, detail)` on non-2xx responses.

**`assessmentService.ts`** — Wraps assessment CRUD endpoints and `startScan`.

**`findingService.ts`** — Wraps finding CRUD and severity stats.

**`progressService.ts`** — `get()` returns a `ProgressSnapshot`. `subscribe()` opens a WebSocket to `ws://127.0.0.1:8080/api/v1/assessments/{id}/ws` and returns a cleanup function.

**`reconService.ts`** — Wraps assets/endpoints/technologies endpoints.

### 4.6 Type System

**`src/types/index.ts`** — Defines TypeScript interfaces that mirror the backend Pydantic schemas: `Assessment`, `Finding`, `ScopeEntry`, `ToolStatus`, `HealthResponse`, etc. All enumerations (`AssessmentStatus`, `Severity`, etc.) are defined as TypeScript union types.

### 4.7 Styling

Tailwind CSS with a custom dark theme. Custom CSS classes (`.btn-primary`, `.btn-secondary`, `.btn-danger`, `.card`, etc.) are defined in `src/styles/globals.css`. The theme uses `surface-*` colors (custom Tailwind palette) and `text-accent` for highlights.

### 4.8 Build

```bash
cd frontend
npm run build        # tsc -b && vite build
```

Output goes to `frontend/dist/`. The built assets are a single `index-*.js` and `index-*.css` bundle. The backend does **not** currently serve the built frontend — in production deployment, a reverse proxy (nginx) or manual serving would be required. For development, the Vite dev server handles all frontend requests.

---

## 5. Configuration

### 5.1 `.env` and `backend/config.py`

The only runtime configuration source the backend reads is environment variables and the `.env` file at `Hacktivity/.env`. Copy `.env.example` to `.env` and edit it.

**Critical configuration that must be set for a working installation:**

```ini
APP_PORT=8080            # Must match vite.config.ts proxy target port
SECRET_KEY=<long-random-string>   # Change from the insecure default
DATABASE_URL=sqlite+aiosqlite:///./data/database/Vulnivity.db
NVD_API_KEY=             # Optional; leave blank for anonymous NVD access (rate-limited)
```

**Tool paths** — Leave blank to find the tool in `PATH`. Set if tools are installed in non-standard locations:

```ini
NMAP_EXECUTABLE=
SUBFINDER_EXECUTABLE=
HTTPX_EXECUTABLE=
KATANA_EXECUTABLE=
ZAP_EXECUTABLE=
NUCLEI_EXECUTABLE=
TESTSSL_EXECUTABLE=
```

### 5.2 `config/scan_profiles.yaml`

Documents the three scan profiles. The orchestrator does not currently read this file at runtime — the allowed modules listed here represent the intended behavior once all phases are implemented. The rate limits and durations are expressed in `config.py` Settings defaults.

### 5.3 `config/tool_config.yaml`

Documents tool executable names, version-check arguments, default flags, and approved/excluded Nuclei tags. Not runtime-loaded — the `ToolManager` class has this information hardcoded in its `_TOOL_REGISTRY` list.

### 5.4 `config/settings.yaml`

Documents default values for key settings. Not runtime-loaded — these same values are expressed as Python defaults in `config.py`.

### 5.5 Vite proxy (`frontend/vite.config.ts`)

The Vite dev server proxies all requests starting with `/api` to `http://127.0.0.1:8080`. This proxy only operates during development (`npm run dev`). It means the frontend can call `/api/v1/assessments` and Vite will forward it to `http://127.0.0.1:8080/api/v1/assessments`.

The WebSocket client in `progressService.ts` connects directly to `ws://127.0.0.1:8080/api/v1/assessments/{id}/ws` — the WebSocket URL is hardcoded rather than relative. This means the backend port must match.

### 5.6 `pyproject.toml`

Configures:
- `pytest` test path (`backend/tests`), asyncio mode (`auto`).
- `ruff` linter (Python 3.12, line length 100, selected rules E/W/F/I/UP/B/S, ignores S101/S603/S607).
- `mypy` type checker (Python 3.12, non-strict, `ignore_missing_imports=true`).

---

## 6. Data

### 6.1 Database (SQLite)

The database file is `Hacktivity/data/database/Vulnivity.db`. It is created automatically by `init_db()` on first startup if it does not exist. Schema management is `create_all` (not Alembic migrations). The `migrations/` directory exists but contains no migration files — schema changes require manual table alterations or database recreation.

Three database files exist on disk:
- `Vulnivity.db` — The active database (matches `config.py` default URL).
- `Hacktivity.db` — From an earlier naming iteration; not referenced in current code.
- `localvapt.db` — From the original project name; not referenced in current code.

### 6.2 Evidence Files

Stored at `data/evidence/{assessment_code}/{finding_id}/{filename}`. Organized by assessment code, then by finding ID. The `evidence_manager.py` returns a relative path that is stored in the `Evidence.file_path` DB column. The absolute path is reconstructed by prepending `settings.evidence_dir`.

### 6.3 Reports

Stored at `data/reports/{assessment_code}/{report_code}_v{N}.pdf`. The `Report.file_path` DB column stores the absolute path. PDF files are served via `StreamingResponse` from the `/reports/{id}/download` endpoint.

### 6.4 Logs

Log file: `data/logs/Vulnivity.log`. Rotated at 10 MB, keeping 5 backups. The `logging_config.py` formats each line as:

```
2025-01-15T10:00:00 | INFO     | Vulnivity.core.orchestrator | Assessment 'name' started
```

Third-party loggers (`uvicorn.access`, `sqlalchemy.engine`) are suppressed to `WARNING` level.

### 6.5 CVE Cache

Located at `data/cve_cache/`:
- `cisa_kev.json` — Full CISA KEV catalog as downloaded JSON.
- `{keyword}.json.gz` — NVD search results per keyword, gzip-compressed.

TTL defaults to 24 hours for both. The cache directory is created on demand by both CVE client modules.

### 6.6 Data Flow Summary

```
HTTP Response Headers/Body
        ↓
Technology Detection (detect_from_headers, detect_from_body)
        ↓
result_normalizer.persist_technology() → technologies table

Subfinder Output (JSONL)
        ↓
SubdomainCandidate objects
        ↓
result_normalizer.persist_subdomain_candidate() → assets table

Katana/robots.txt/sitemap.xml
        ↓
DiscoveredEndpoint objects
        ↓
result_normalizer.persist_endpoint() → endpoints table

Security header / CORS / cookie checks
        ↓
NormalizedFinding objects
        ↓
finding_normalizer.persist_finding() → findings table (finding_code = VAPT-NNN)

findings table → report_data.py → pdf_generator.py → data/reports/...pdf
```

---

## 7. Scripts and Automation

### `scripts/setup_windows.ps1`

**Purpose:** One-shot Windows setup.
**Triggered by:** Manual execution (`.\scripts\setup_windows.ps1` from project root).
**What it does:**
1. Checks Python 3.12+ is in `PATH`.
2. Checks Node.js 18+ is in `PATH`.
3. Creates `.venv` with `python -m venv .venv` if it doesn't exist.
4. Installs Python dependencies: `.venv\Scripts\pip.exe install -r requirements.txt`.
5. Installs Node.js dependencies: `cd frontend && npm install --legacy-peer-deps`.
6. Initializes the database: `.venv\Scripts\python.exe scripts\initialize_database.py`.
7. Copies `.env.example` to `.env` if `.env` doesn't exist.
**Outputs:** A configured environment ready to run.
**Dependencies:** Python 3.12+, Node.js 18+.

### `scripts/setup_linux.sh`

**Purpose:** One-shot Linux/macOS setup.
**Triggered by:** Manual execution (`bash scripts/setup_linux.sh`).
**What it does:** Same as `setup_windows.ps1` but uses bash and `python3` / `.venv/bin/pip`.
**Outputs:** A configured environment ready to run.

### `scripts/run_local.py`

**Purpose:** Start the backend server.
**Triggered by:** Manual execution (`.venv\Scripts\python.exe scripts\run_local.py [--port 8080] [--reload]`).
**What it does:**
- Adds the project root to `sys.path`.
- Parses `--host`, `--port`, `--reload` CLI arguments.
- Calls `uvicorn.run("backend.main:app", ...)`.
**Inputs:** Optional `--port` (defaults to `settings.app_port`), `--reload` flag.
**Outputs:** Running backend server.
**Dependencies:** `uvicorn`, `backend.main:app`.

### `scripts/initialize_database.py`

**Purpose:** Create all database tables and seed default `app_settings` rows.
**Triggered by:** Setup scripts, or manually.
**What it does:**
1. Calls `settings.ensure_directories()` to create data directories.
2. Calls `init_db()` to run `Base.metadata.create_all`.
3. Seeds 10 default `AppSettings` rows (theme, scan profile, rate limits, etc.) if they don't already exist.
**Outputs:** `data/database/Vulnivity.db` with schema and seed data.
**Dependencies:** All backend models must be importable.

### `scripts/check_tools.py`

**Purpose:** Pre-flight check for external security tools.
**Triggered by:** Manual execution before starting the application.
**What it does:** Instantiates `ToolManager`, calls `check_all_tools()`, and prints a formatted `rich` table showing tool name, availability status, version or error, and platform notes.
**Outputs:** Console table.
**Dependencies:** `rich` library, all external tools optionally.

### `scripts/check_db.py`

**Purpose:** Quick debugging inspection of the live database.
**Triggered by:** Manual execution during debugging.
**What it does:** Runs three raw SQL queries and prints results: last 5 assessments, last 15 scan jobs (with error messages), last 10 activity logs.
**Outputs:** Console text.

### `run_tests.bat`

**Purpose:** Windows convenience wrapper for the test suite.
**Triggered by:** Manual execution (`run_tests.bat`).
**What it does:** `cd /d "%~dp0"` then `.venv\Scripts\python.exe -m pytest backend\tests\ %*`
**Note:** Any pytest arguments (e.g., `-v`, `-k test_name`) can be appended.

### `scripts/dev_config_test.py` and `scripts/dev_probe_test.py`

These files exist in the scripts directory but are development helpers used during the build phases, not part of the documented setup or deployment flow. They appear to be retained scripts from development iterations rather than maintained utilities.

---

## 8. Technical Architecture and Component Relationships

### 8.1 High-Level System Architecture

```mermaid
graph TB
    User["User (Browser)"]
    FE["Frontend\nReact + TypeScript\nlocalhost:5173"]
    BE["Backend\nFastAPI + uvicorn\nlocalhost:8080"]
    DB["SQLite\nVulnivity.db"]
    FS["Local Filesystem\ndata/evidence\ndata/reports\ndata/logs"]
    NVD["NVD API\nnvd.nist.gov"]
    KEV["CISA KEV\ncisa.gov"]
    Tools["External Tools\nnmap / subfinder\nhttpx / katana\nzap / nuclei"]

    User -->|"HTTP"| FE
    FE -->|"HTTP /api/v1 (proxied)"| BE
    FE -->|"WebSocket ws://…/ws"| BE
    BE -->|"SQL (async)"| DB
    BE -->|"file I/O"| FS
    BE -->|"HTTPS (optional)"| NVD
    BE -->|"HTTPS (optional)"| KEV
    BE -->|"subprocess"| Tools
```

### 8.2 Frontend and Backend Interaction

```mermaid
sequenceDiagram
    participant U as User
    participant FE as React Frontend (5173)
    participant VE as Vite Proxy
    participant BE as FastAPI Backend (8080)
    participant DB as SQLite

    U->>FE: Navigate to /assessments/new
    FE->>VE: POST /api/v1/assessments
    VE->>BE: POST /api/v1/assessments
    BE->>DB: INSERT assessment + scope_entries
    DB-->>BE: Assessment record
    BE-->>VE: 201 AssessmentResponse JSON
    VE-->>FE: 201 AssessmentResponse JSON
    FE->>U: Redirect to /assessments/:id

    U->>FE: Click "Start Scan"
    FE->>VE: POST /api/v1/assessments/:id/scans
    VE->>BE: POST /api/v1/assessments/:id/scans
    BE->>DB: INSERT scan_job (orchestrator)
    BE->>BE: JobManager.submit(orchestrator.run())
    BE-->>FE: 202 { job_id, status: "running" }

    FE->>BE: WS /api/v1/assessments/:id/ws
    loop Every 2 seconds while running
        BE->>DB: SELECT scan_jobs, activity_logs
        BE-->>FE: ProgressSnapshot JSON push
        FE->>U: Update progress UI
    end

    BE->>BE: Orchestrator runs phases
    BE->>DB: INSERT assets, endpoints, findings
    BE-->>FE: Final snapshot (status: "completed")
    FE->>BE: Close WebSocket
```

### 8.3 Backend Internal Architecture

```mermaid
graph LR
    Routes["API Routes\n12 routers"]
    Schemas["Pydantic Schemas\nrequest/response validation"]
    Repos["Repositories\nAssessmentRepo\nFindingRepo"]
    Models["ORM Models\n12 SQLAlchemy tables"]
    DB["SQLite"]

    Routes -->|"validate with"| Schemas
    Routes -->|"query via"| Repos
    Repos -->|"use"| Models
    Models -->|"persisted in"| DB

    Routes -->|"start scan"| JM["JobManager\nasyncio tasks"]
    JM -->|"runs"| Orch["AssessmentOrchestrator\n8 phases"]

    Orch -->|"Phase 1"| TV["TargetValidator"]
    Orch -->|"Phase 1"| SM["ScopeManager"]
    Orch -->|"Phase 2"| SD["SubdomainDiscovery\n→ SubfinderAdapter"]
    Orch -->|"Phase 2,3"| LH["LiveHostDetection\n→ HttpxAdapter"]
    Orch -->|"Phase 3"| TD["TechnologyDetection"]
    Orch -->|"Phase 4"| EM["EndpointMapper\n→ KatanaAdapter"]
    Orch -->|"Phase 5"| SH["SecurityHeaders"]
    Orch -->|"Phase 5"| CA["CookieAssessment\nCORSAssessment\nRedirectAssessment\nInfoDisclosure"]

    Orch -->|"persist via"| RN["ResultNormalizer"]
    Orch -->|"persist via"| FN["FindingNormalizer\nVAPT-NNN codes"]
    Orch -->|"log via"| EVT["EventManager\nActivityLog rows"]

    Routes -->|"generate"| RG["ReportGenerator"]
    RG -->|"build data"| RD["ReportData"]
    RD -->|"query"| Repos
    RG -->|"generate PDF"| PG["PDFGenerator\nReportLab"]
```

### 8.4 Data Flow Diagram

```mermaid
flowchart TD
    TGT["Target URL"]
    TV["TargetValidator\nDNS resolution + scheme check"]
    SM["ScopeManager\nscope snapshot"]
    SD["Subfinder\nsubdomain candidates"]
    HTTP["httpx probe\nLiveHostResult"]
    TD["Technology Detection\nheader/body fingerprinting"]
    KAT["Katana + robots.txt + sitemap\nDiscoveredEndpoints"]
    SHCK["Config Checks\nsecurity headers, cookies, CORS, redirects"]
    NVD["NVD API / cache\nCVE records"]
    ASSETS["assets table"]
    EPS["endpoints table"]
    TECHS["technologies table"]
    FINDINGS["findings table\nVAPT-NNN"]
    COVERAGE["coverage_entries table"]
    REPORTS["PDF report\ndata/reports/"]

    TGT --> TV
    TV -->|"valid"| SM
    SM -->|"in-scope check"| SD
    SD -->|"persist_subdomain_candidate"| ASSETS
    SM -->|"probe"| HTTP
    HTTP -->|"persist_live_host"| ASSETS
    HTTP -->|"headers/body"| TD
    TD -->|"persist_technology"| TECHS
    SM -->|"crawl"| KAT
    KAT -->|"persist_endpoint"| EPS
    HTTP -->|"headers"| SHCK
    SHCK -->|"persist_findings_batch"| FINDINGS
    TECHS -->|"name + version"| NVD
    NVD -->|"CVE matches"| FINDINGS
    FINDINGS --> REPORTS
    TECHS --> REPORTS
    ASSETS --> REPORTS
    EPS --> REPORTS
    COVERAGE --> REPORTS
```

### 8.5 Application Startup and Execution Flow

```mermaid
flowchart TD
    START["uvicorn starts backend/main.py:app"]
    DIRS["settings.ensure_directories()\ncreate data directories"]
    LOG["configure_logging()\nrotating file + console"]
    INITDB["init_db()\nBase.metadata.create_all"]
    RECOVER["recover_stale_jobs()\nmark RUNNING → FAILED"]
    READY["FastAPI app ready\nlistening on 127.0.0.1:8080"]

    NPMD["npm run dev\nVite dev server on :5173"]
    PROXY["Vite proxies /api → :8080"]
    BROWSER["User opens browser\nhttp://127.0.0.1:5173"]

    START --> DIRS --> LOG --> INITDB --> RECOVER --> READY
    NPMD --> PROXY
    PROXY --> READY
    BROWSER --> PROXY

    SHUTDOWN["SIGINT / Ctrl+C"]
    CANCEL["jm.cancel_all()\ncancel asyncio tasks"]
    DONE["uvicorn stops"]
    SHUTDOWN --> CANCEL --> DONE
```

### 8.6 Script and Automation Execution Flow

```mermaid
flowchart LR
    CLONE["Clone repository\ncd Hacktivity"]
    SETUP["Run setup script\nsetup_windows.ps1 OR\nsetup_linux.sh"]
    VENV["Python venv created\n.venv/"]
    DEPS["pip install -r requirements.txt\nnpm install in frontend/"]
    INITDB["initialize_database.py\ncreates Vulnivity.db\nseeds app_settings"]
    DOTENV[".env file created\nfrom .env.example"]

    CLONE --> SETUP --> VENV --> DEPS --> INITDB --> DOTENV

    RUN_BE["run_local.py --port 8080 --reload"]
    RUN_FE["cd frontend && npm run dev"]

    DOTENV --> RUN_BE
    DOTENV --> RUN_FE

    CHECK_T["check_tools.py\nverify external tools"]
    CHECK_DB["check_db.py\ninspect database contents"]

    RUN_BE --> CHECK_T
    RUN_BE --> CHECK_DB
```

---

## 9. End-to-End Execution Walkthrough

### Step 1: Initial Setup and Prerequisites

**Prerequisites:**
- Python 3.12 or later
- Node.js 18 or later
- npm

**Optional external tools** (application runs without them, but phases will be skipped/warned):
- Subfinder (subdomain discovery)
- projectdiscovery/httpx (HTTP probing)
- Katana (web crawling)
- Nmap (network discovery)
- OWASP ZAP (not currently wired — no adapter)
- Nuclei (not currently wired — no adapter)

### Step 2: Dependency Installation

```powershell
# Windows
.\scripts\setup_windows.ps1
```

```bash
# Linux/macOS
bash scripts/setup_linux.sh
```

This creates `.venv/`, installs Python packages from `requirements.txt`, installs Node.js packages in `frontend/node_modules/`, creates `Vulnivity.db`, seeds default settings, and copies `.env.example` to `.env`.

**Edit `.env`** to set at minimum:
```ini
APP_PORT=8080
SECRET_KEY=<long-random-string>
```

### Step 3: Configuration Loading

On backend start, `backend/config.py`'s `Settings` class (inheriting from `pydantic_settings.BaseSettings`) reads `Hacktivity/.env`. The `settings` singleton is imported throughout the application via `from backend.config import settings`.

### Step 4: Application Initialization — Backend Startup

```powershell
.\.venv\Scripts\python.exe scripts\run_local.py --port 8080 --reload
```

**Execution trace:**
1. `run_local.py` → `uvicorn.run("backend.main:app", host="127.0.0.1", port=8080, reload=True)`
2. uvicorn imports `backend/main.py` and calls `create_app()`.
3. `create_app()` registers CORS, rate limiting, and all 12 routers.
4. uvicorn triggers the `lifespan` async context manager's startup block.
5. `settings.ensure_directories()` creates any missing `data/` subdirectories.
6. `configure_logging()` sets up console + rotating file handlers.
7. `init_db()` runs `Base.metadata.create_all` — creates all SQLite tables if absent.
8. `recover_stale_jobs()` queries for RUNNING assessments/jobs and marks them FAILED.
9. API is now live at `http://127.0.0.1:8080/api/v1`.

### Step 5: Frontend Startup

```powershell
cd Hacktivity\frontend
npm run dev
```

**Execution trace:**
1. `vite` starts the development server on `http://127.0.0.1:5173`.
2. Vite reads `vite.config.ts`: configures proxy (`/api` → `http://127.0.0.1:8080`).
3. TypeScript compilation begins (HMR for development).
4. `index.html` loads `src/main.tsx` via the ES module entry point.
5. React renders `<App />` which mounts `<BrowserRouter>` and `<Routes>`.

### Step 6: User Creates an Assessment

1. User navigates to `http://127.0.0.1:5173` → Dashboard.
2. Dashboard calls `GET /api/v1/assessments/stats` and `GET /api/v1/findings/severity-stats` — both proxied to the backend.
3. User clicks "New Assessment" → `Assessments.tsx` renders `NewAssessment.tsx`.
4. User fills form fields: name, organization, `https://example.com`, staging, passive scan profile, checks authorization checkbox.
5. `NewAssessment.tsx` calls `assessmentService.create(payload)` → `POST /api/v1/assessments`.
6. Backend `assessments.py::create_assessment()`:
   - Validates `AssessmentCreate` schema via Pydantic.
   - Generates `assessment_code = "VAPT-2025-ABCDEF"`.
   - Calls `AssessmentRepository.create(data)` → `INSERT INTO assessments`.
   - Creates `ScopeEntry` rows from `payload.scope_entries` (or auto-adds the target domain if no entries were given).
   - Re-fetches the full record with `selectinload` for related scope entries.
   - Returns `AssessmentResponse` JSON (HTTP 201).
7. Frontend redirects to `/assessments/{id}`.

### Step 7: User Starts a Scan

1. `AssessmentDetails.tsx` renders the detail page. If status is `pending`, shows "Start Scan" button.
2. User confirms authorization is checked, clicks "Start Scan".
3. `assessmentService.startScan(id)` → `POST /api/v1/assessments/{id}/scans`.
4. Backend `scans.py::start_scan()`:
   - Loads assessment, checks `authorization_confirmed == True`.
   - Creates a `ScanJob` row (module `"orchestrator"`, status `PENDING`).
   - Creates an `ActivityLog` row (`scan_queued`).
   - Updates assessment status to `RUNNING` before submitting (avoids race condition).
   - Instantiates `AssessmentOrchestrator(assessment_id, AsyncSessionLocal, job_id)`.
   - Calls `jm.submit(job_id, orchestrator.run())`.
   - Returns `202 { message: "Scan started", job_id }`.
5. Frontend opens WebSocket `ws://127.0.0.1:8080/api/v1/assessments/{id}/ws`.

### Step 8: Orchestrator Executes Phases

The `orchestrator.run()` coroutine runs as an asyncio background task:

**Phase 1 (Scope Validation):**
- `TargetValidator.validate("https://example.com")` resolves DNS, checks scheme, blocks metadata IPs.
- `ScopeManager.validate_url("https://example.com")` checks against scope entries.
- Saves snapshot of scope entries to `assessment.scope_snapshot`.
- Creates and marks `ScanJob` for "scope_validation" as COMPLETED.
- Commits to DB.

**Phase 2 (Reconnaissance):**
- Calls `discover_subdomains("https://example.com", scope_manager)`.
  - If Subfinder installed: runs `subfinder -d example.com -json -silent`.
  - For each result: checks `scope_manager.is_in_scope()`.
  - Calls `result_normalizer.persist_subdomain_candidate(db, assessment_id, candidate)` → `INSERT INTO assets`.
- Calls `probe_host("https://example.com")` via `HttpxAdapter`.
  - If httpx CLI installed: runs `httpx -u https://example.com -json -silent -title -tech-detect …`.
  - Falls back to Python `httpx` library.
  - Returns `LiveHostResult(reachable=True, status_code=200, title=…, webserver=…)`.
  - Calls `persist_live_host()` → `INSERT INTO assets`.
- Commits.

**Phase 3 (Technology Detection):**
- Calls `probe_host()` again to get response headers.
- Calls `detect_from_headers(headers)` and `detect_from_httpx_output(asset)`.
- For each `TechnologyDetection`: calls `persist_technology()` → `INSERT INTO technologies`.
- Commits.

**Phase 4 (Endpoint Mapping):**
- Calls `map_endpoints(target, scope_manager, depth=3, max_urls=500)`.
  - `_fetch_robots()` → `GET https://example.com/robots.txt`.
  - `_fetch_sitemap()` → `GET https://example.com/sitemap.xml`.
  - `_run_katana()` — if Katana installed: runs `katana -u https://example.com -d 3 -json …`.
- For each `DiscoveredEndpoint`: calls `persist_endpoint()` → `INSERT INTO endpoints`.
- Commits.

**Phase 5 (Configuration Assessment):**
- Calls `probe_host()` and fetches the response body with `httpx.AsyncClient.get(target)`.
- Runs all five check functions on headers and body:
  - `check_security_headers(headers, target, is_https)` → up to 13 `HeaderFinding` objects.
  - `check_cookies(headers, target, is_https)`.
  - `await check_cors(target)` — sends crafted Origin probes.
  - `await check_redirects(target)`.
  - `await check_information_disclosure(target, headers, body)`.
- For each result: wraps in `NormalizedFinding` and calls `finding_normalizer.persist_finding()`.
  - Assigns `finding_code = "VAPT-001"`, `VAPT-002"`, etc.
  - Sets `validation_status = "potential"`.
  - Deduplicates by `(title, affected_endpoint)`.
- Commits.

**Phase 6 (Vulnerability Assessment):** Raises `PhaseSkipped`. Marked SKIPPED, execution continues.

**Phase 7 (Result Normalization):** Counts assets, endpoints, technologies from DB. Logs summary.

**Phase 8 (Validation Review):** Logs "findings ready for manual review."

**Assessment Completion:** Updates `assessment.status = "completed"`, `completed_at = now()`.

### Step 9: WebSocket Progress Delivery

While phases run, the backend's `progress.py::progress_websocket()` pushes a `ProgressSnapshot` JSON every 2 seconds:
- Assessment status and metadata.
- Phase labels array.
- Per-job status, duration, error.
- Last 20 activity log entries.
- `is_live` boolean from `jm.is_running(orchestrator_job_id)`.

When the assessment reaches a terminal status (`completed`, `failed`, `canceled`), the WebSocket handler closes the connection.

### Step 10: User Reviews Findings

1. User navigates to `/findings?assessment_id={id}`.
2. `findingService.list({ assessment_id })` → `GET /api/v1/findings?assessment_id={id}`.
3. Backend `findings.py::list_findings()` queries `FindingRepository.get_all()`.
4. User clicks a finding → `FindingDetail.tsx`.
5. User validates: `POST /api/v1/findings/{id}/validate?validation_status=confirmed&reviewer=Alice`.
6. Backend updates `finding.validation_status`, `finding.validated_at`, `finding.reviewer`.

### Step 11: PDF Report Generation

1. User navigates to `/reports`.
2. User fills the generate form: report type `full_technical`, prepared by, classification.
3. `POST /api/v1/assessments/{id}/reports` with `{ report_type, prepared_by, classification }`.
4. Backend `reports.py::create_report()` → calls `generate_report(db, assessment_id, ...)`.
5. `report_generator.py`:
   - Creates `Report` DB row (status `GENERATING`).
   - Calls `build_report_data()` — queries assessments, findings, technologies, assets, endpoints, coverage.
   - Calls `generate_pdf(report_data, output_path)` — ReportLab builds A4 PDF.
   - Calls `validate_report()` — checks PDF size > 0 and structure.
   - Computes SHA-256, sets `report.status = "completed"`, `report.file_path`.
6. User downloads: `GET /api/v1/reports/{id}/download` → `StreamingResponse` of the PDF file.

### Step 12: Application Shutdown

1. User presses Ctrl+C in the terminal running `run_local.py`.
2. uvicorn receives SIGINT, triggers the `lifespan` shutdown block.
3. `jm.cancel_all()` calls `task.cancel()` on every running asyncio task.
4. Any running orchestrator catches `asyncio.CancelledError`, marks its current phase/assessment as CANCELED, and commits.
5. uvicorn closes all connections and exits.

---

## 10. Dependencies and Technology Stack

### Python Backend

| Package | Version | Purpose |
|---------|---------|---------|
| `fastapi` | 0.111.0 | REST API framework; async request handling; OpenAPI generation |
| `uvicorn[standard]` | 0.29.0 | ASGI server; runs FastAPI; `[standard]` adds watchfiles for `--reload` |
| `python-multipart` | 0.0.9 | Required by FastAPI for form data and file uploads |
| `websockets` | 12.0 | WebSocket support for the progress push endpoint |
| `pydantic` | 2.7.1 | Request/response validation; schema generation; settings |
| `pydantic-settings` | 2.2.1 | Loads settings from environment variables and `.env` files |
| `sqlalchemy` | 2.0.30 | ORM and async session management |
| `alembic` | 1.13.1 | Database migration tool (installed but no migrations written) |
| `aiosqlite` | 0.20.0 | Async SQLite driver used by SQLAlchemy |
| `httpx` | 0.27.0 | Async HTTP client used for all outbound probing (Python fallback) |
| `reportlab` | 4.2.0 | PDF generation (A4 layout, tables, TOC, headers/footers) |
| `Pillow` | 10.3.0 | Image handling dependency of ReportLab |
| `argon2-cffi` | 23.1.0 | Argon2id password hashing (imported in `requirements.txt`; not yet used in routes) |
| `python-jose[cryptography]` | 3.3.0 | JWT handling (imported; not yet used for auth routes) |
| `python-dotenv` | 1.0.1 | `.env` file loading (used by `pydantic-settings`) |
| `pyyaml` | 6.0.1 | YAML parsing (for future YAML config loading) |
| `click` | 8.1.7 | CLI argument handling (used by uvicorn) |
| `rich` | 13.7.1 | Terminal formatting (used by `check_tools.py`) |
| `tenacity` | 8.3.0 | Retry logic (imported; not currently used) |
| `pytest` | 8.2.0 | Test runner |
| `pytest-asyncio` | 0.23.6 | Async test support |
| `pytest-cov` | 5.0.0 | Test coverage measurement |
| `ruff` | 0.4.4 | Fast Python linter |
| `mypy` | 1.10.0 | Static type checker |

### JavaScript / Frontend

| Package | Version | Purpose |
|---------|---------|---------|
| `react` | 18.3.1 | UI component framework |
| `react-dom` | 18.3.1 | React DOM renderer |
| `react-router-dom` | 7.18.6 | Client-side routing |
| `tailwindcss` | 3.4.19 | Utility-first CSS framework |
| `autoprefixer` | 10.7.0 | CSS vendor prefix automation (PostCSS plugin) |
| `postcss` | 8.5.33 | CSS transformation pipeline |
| `lucide-react` | 1.77.0 | Icon components |
| `axios` | 1.21.1 | HTTP client (listed as dependency; `api.ts` uses `fetch` instead) |
| `vite` | 5.4.10 | Build tool, dev server, HMR |
| `typescript` | 5.6.2 | TypeScript compiler |
| `@vitejs/plugin-react` | 4.3.3 | Vite plugin for React Fast Refresh |
| `eslint` | 9.13.0 | JavaScript/TypeScript linter |

### Runtime Requirements

| Requirement | Version | Notes |
|------------|---------|-------|
| Python | 3.12+ | `match` statements and `str | None` union syntax |
| Node.js | 18+ | ESM module support |
| npm | (bundled with Node.js) | |
| SQLite | (bundled with Python) | No external database server needed |

### External Security Tools (Optional)

| Tool | Version | Platform | Purpose |
|------|---------|----------|---------|
| Subfinder | Latest | Win/Linux/macOS | Passive subdomain discovery |
| httpx (projectdiscovery) | Latest | Win/Linux/macOS | HTTP probing and technology detection |
| Katana | Latest | Win/Linux/macOS | Web crawling and endpoint discovery |
| Nmap | 7.x+ | Win/Linux/macOS | Network and port discovery |
| OWASP ZAP | 2.14+ | Win/Linux (requires Java) | Web application scanning (not yet wired) |
| Nuclei | Latest | Win/Linux/macOS | Template-based vulnerability detection (not yet wired) |
| testssl.sh | Latest | Linux/WSL2 (bash) | TLS configuration assessment (not yet implemented) |

---

## 11. Developer Guide

### Prerequisites

Verify before setup:

```powershell
python --version    # Must be 3.12.x or higher
node --version      # Must be 18.x or higher
npm --version
```

### Initial Setup

**Windows:**
```powershell
cd c:\Users\sanchit mathur\OneDrive\Desktop\lvapt\Hacktivity
.\scripts\setup_windows.ps1
```

**Linux:**
```bash
cd /path/to/lvapt/Hacktivity
bash scripts/setup_linux.sh
```

Both scripts create `.venv`, install Python and Node.js dependencies, initialize the database, and create `.env`.

### Environment Configuration

Edit `Hacktivity/.env`:

```ini
APP_PORT=8080            # Must match vite.config.ts proxy target
SECRET_KEY=replace-with-long-random-string
LOG_LEVEL=INFO           # DEBUG for verbose output
NVD_API_KEY=             # Optional: get from https://nvd.nist.gov/developers/request-an-api-key
```

### How to Run the Backend

```powershell
# From Hacktivity/ directory:
.\.venv\Scripts\python.exe scripts\run_local.py --port 8080 --reload
```

The `--reload` flag enables auto-reload on file changes (development only).

Backend is available at: `http://127.0.0.1:8080`
API documentation: `http://127.0.0.1:8080/api/docs`

### How to Run the Frontend

In a separate terminal:

```powershell
cd Hacktivity\frontend
npm run dev
```

Frontend is available at: `http://127.0.0.1:5173`

### How to Execute Important Scripts

```powershell
# Check external tool availability
.\.venv\Scripts\python.exe scripts\check_tools.py

# Inspect the database (debugging)
.\.venv\Scripts\python.exe scripts\check_db.py

# Re-initialize the database (creates tables + reseeds defaults, non-destructive)
.\.venv\Scripts\python.exe scripts\initialize_database.py
```

### How to Run Tests

```powershell
# All backend tests
.\.venv\Scripts\python.exe -m pytest backend\tests\ -v

# Or use the convenience batch file:
run_tests.bat -v

# Specific test module:
.\.venv\Scripts\python.exe -m pytest backend\tests\unit\test_scope_manager.py -v

# With coverage:
.\.venv\Scripts\python.exe -m pytest backend\tests\ --cov=backend --cov-report=term-missing
```

```powershell
# Frontend type check
cd frontend
npx tsc --noEmit

# Frontend linting
npm run lint
```

### How to Build the Frontend (Production)

```powershell
cd Hacktivity\frontend
npm run build
# Output: frontend/dist/
```

The production build produces `frontend/dist/index.html` and minified assets. The backend does not currently serve these files — a reverse proxy or separate static file server would be needed for a production deployment.

### Troubleshooting Common Issues

**Backend starts but frontend cannot reach the API:**
- Confirm `APP_PORT=8080` is set in `.env`.
- Confirm `vite.config.ts` proxy target is `http://127.0.0.1:8080`.
- Verify the backend is running: `curl http://127.0.0.1:8080/api/v1/health`.

**WebSocket connection fails:**
- Check the `progressService.ts` hardcoded URL: `ws://127.0.0.1:8080/api/v1/assessments/{id}/ws`.
- Confirm the backend port matches.

**Scan never starts (403 Forbidden):**
- Confirm `authorization_confirmed: true` on the assessment. The UI shows a warning banner if not confirmed.

**Scan starts but Phase 2 completes instantly with no assets:**
- Subfinder and httpx CLI are not installed. The phase still completes — it logs "Subfinder not installed — subdomain discovery skipped."
- Run `check_tools.py` to see which tools are available.

**Phase 6 is always SKIPPED:**
- This is expected. ZAP/Nuclei integration is not implemented yet. Phase 6 raises `PhaseSkipped` unconditionally.

**PDF generation fails:**
- ReportLab requires that the target file path be writable. Check permissions on `data/reports/`.
- Inspect the `data/logs/Vulnivity.log` for the specific error.

**`DATABASE_URL` warnings in logs:**
- The `.env.example` uses `sqlite:///./data/database/Vulnivity.db` (non-async DSN). The code requires `sqlite+aiosqlite:///…`. Ensure `DATABASE_URL` in `.env` uses the `+aiosqlite` driver prefix.

**Multiple `.db` files in `data/database/`:**
- `Hacktivity.db` and `localvapt.db` are unused legacy files. Only `Vulnivity.db` is active.

---

## 12. Important Technical Observations

### Verified Issues

**Port mismatch in defaults:**
`config.py` defaults `app_port` to `8000`, but `vite.config.ts` proxies to `8080`, the `.env.example` uses `8080`, and `docs/API.md` documents `8080`. If a developer starts the backend without setting `APP_PORT=8080`, the frontend proxy will fail silently (the fetch calls will return network errors). This is confusing for new developers. The `.env.example` already has the correct value; the `config.py` default should match it.

**ZAP and Nuclei adapters not wired:**
`tool_config.yaml`, `ToolManager`, the scan profiles, and `README.md` all reference OWASP ZAP and Nuclei as supported integrations. No `zap_adapter.py` or `nuclei_adapter.py` exists in `backend/integrations/`. Phase 6 of the orchestrator unconditionally raises `PhaseSkipped`. The assessment reaches `COMPLETED` but the most significant automated vulnerability scanning never occurs.

**Alembic not used:**
The `alembic` package is installed and an empty `migrations/` directory exists. All schema management uses `Base.metadata.create_all` on startup. This means schema changes require either manually dropping/recreating the database or writing Alembic migrations by hand. For a local tool this is manageable, but schema drift between versions is a real risk.

**Three SQLite database files:**
`Hacktivity.db` and `localvapt.db` both exist in `data/database/` from earlier naming iterations. Neither is referenced in current code. They may contain leftover test data and should be deleted to avoid confusion.

**Hardcoded WebSocket URL in `progressService.ts`:**
The URL `ws://127.0.0.1:8080/api/v1/assessments/{id}/ws` is hardcoded. If the backend port changes, the WebSocket stops working while the REST API (which uses the Vite proxy) continues to work. This creates an asymmetric failure mode.

**`axios` declared but unused:**
`axios` is listed in `package.json` dependencies and installed, but `api.ts` uses native `fetch`. The axios package adds ~50 KB to the bundle for no reason.

**Empty component and utility directories:**
`frontend/src/components/assessments/`, `charts/`, `dashboard/`, `findings/`, `reports/`, `hooks/`, and `utils/` are all empty directories. This suggests planned but unimplemented decomposition — currently all logic is inlined into the page components.

**`argon2-cffi` and `python-jose` imported but unused:**
Both packages are in `requirements.txt` and installed. The application has no authentication routes, no JWT issuance, and no password hashing in the current codebase. The `secret_key` setting exists but is not used anywhere in the application logic.

**`tenacity` imported but unused:**
Listed in `requirements.txt` but not imported in any application module.

**`modules/manual_testing/` and `modules/validation/` are empty:**
These directories exist but contain no Python files. The original specification described manual finding management and validation workflows, but they were not implemented.

**`resources/remediation_catalog/` and `resources/schemas/` are empty:**
Referenced in the directory structure documentation and original spec, but no content files were created.

**`scan_rate_limiter` not wired:**
`rate_limiter.py` implements a `ScanRateLimiterRegistry` for per-assessment outbound rate limiting. The `settings.request_rate_limit` value is passed to `discover_subdomains()` and `map_endpoints()` as a config parameter, but the token bucket `ScanRateLimiter` class is not actually used in the adapters.

### Potential Risks

**`verify=False` in HTTP client calls:**
Several places in the code (e.g., `cors_assessment.py`, `endpoint_mapper.py`, `configuration_assessment` in the orchestrator) use `httpx.AsyncClient(verify=False)` to disable TLS certificate verification. This is acceptable for a local security testing tool where the target may have self-signed certificates, but it means the tool cannot detect certain TLS issues and suppresses SSL-related findings from those code paths. The code adds `# noqa: S501` comments to acknowledge this.

**No authentication on any API endpoint:**
The backend has no authentication middleware. Any process on the same machine that knows the port can read and modify all assessments and findings. This is acceptable for a localhost-only tool but should be documented clearly. `python-jose` and `argon2-cffi` are installed, suggesting authentication was planned.

**Secret key is hardcoded in `config.py`:**
The default `secret_key = "dev-secret-key-change-in-production"` is a well-known string. If authentication is added later, this must be rotated. A startup warning when the default key is in use would be helpful.

**No input validation on `scope_value`:**
`ScopeEntryCreate.scope_value` is validated as `Annotated[str, Field(min_length=1, max_length=1024)]` — only length is checked. A malicious or misconfigured scope entry with an invalid IP or domain will only fail at scan time when `ScopeManager` tries to parse it (and logs a warning). No validation at creation time prevents garbage entries.

**No CSRF protection:**
Since there is no session-based authentication, CSRF is not applicable for the current codebase. If authentication is added using cookies, CSRF tokens will be needed.

**`scan_duration_seconds` timeout not enforced:**
`settings.max_scan_duration_seconds = 3600` is passed into the scope snapshot but the orchestrator does not check elapsed time between phases. A stuck tool subprocess can hold the assessment in RUNNING state indefinitely. Subprocess timeouts are enforced at the adapter level (DEFAULT_TIMEOUT per adapter) but not at the orchestrator level.

---

## 13. Glossary

| Term | Definition |
|------|-----------|
| **VAPT** | Vulnerability Assessment and Penetration Testing. The practice of identifying and exploiting security weaknesses in a system under explicit authorization. |
| **Assessment** | A single VAPT engagement in Vulnivity. One assessment has one primary target URL, a scope, one scan profile, and may produce many findings and reports. |
| **Assessment Code** | Unique human-readable identifier for an assessment. Format: `VAPT-{YEAR}-{6-HEX}` (e.g., `VAPT-2025-A3F9C1`). Generated by `assessments.py::_generate_code()`. |
| **Finding Code** | Unique sequential identifier for a finding within an assessment. Format: `VAPT-NNN` (e.g., `VAPT-001`, `VAPT-042`). Assigned by `finding_normalizer.py::_next_code()`. |
| **Scan Profile** | Configuration that controls what the assessment does. Three profiles: `passive` (read-only observation), `standard` (controlled active testing), `comprehensive` (expanded active testing). |
| **Scope** | The set of authorized targets for an assessment. Defined as `ScopeEntry` records with types: `domain`, `hostname`, `ip_address`, `cidr`, `url_path`, `exclusion`. |
| **Scope Snapshot** | An immutable JSON copy of the assessment's scope entries taken at scan start. Stored in `assessment.scope_snapshot`. Prevents mid-scan scope changes from affecting a running scan. |
| **Orchestrator** | `AssessmentOrchestrator` class in `core/orchestrator.py`. Coordinates the sequential execution of all assessment phases as a single asyncio coroutine. |
| **JobManager** | `core/job_manager.py`. Application-wide singleton that tracks and manages asyncio background tasks. Enforces the `max_concurrent_jobs` limit. |
| **Phase** | One step in the assessment workflow (e.g., Reconnaissance, Technology Detection). Each phase creates one `ScanJob` DB row. |
| **ScanJob** | A `ScanJob` database record tracking the execution of one assessment phase. Has status (pending/running/completed/failed/skipped/canceled), timing, and an error message. |
| **NormalizedFinding** | `finding_normalizer.NormalizedFinding` dataclass. The common internal format for a finding before it is written to the database. All assessment modules produce this format. |
| **PhaseSkipped** | Python exception raised by an orchestrator phase that is intentionally not yet implemented (or not applicable). The phase is marked SKIPPED and execution continues. |
| **ScopeValidationError** | Python exception raised by `ScopeManager` or `TargetValidator` when a URL fails scope or structural validation. Only raised in Phase 1; causes the entire assessment to fail. |
| **ActivityLog** | A structured event entry written to the `activity_logs` table by `EventManager`. Each log has an `event_type`, `message`, and `severity`. Shown in the UI progress panel. |
| **LiveHostResult** | Dataclass from `live_host_detection.py`. Contains the HTTP response metadata for a probed URL: status code, title, server header, technologies, response headers. |
| **SubdomainCandidate** | Dataclass from `subdomain_discovery.py`. Represents one subdomain found by Subfinder with an `in_scope` flag. Never automatically becomes an authorized target. |
| **DiscoveredEndpoint** | Dataclass from `endpoint_mapper.py`. Represents one URL discovered by crawling, robots.txt, or sitemap. Has URL, path, method, status code, discovery source. |
| **TechnologyDetection** | Dataclass from `technology_detection.py`. One detected technology with name, version, confidence, evidence, and detection source. |
| **Executive Summary** | A short PDF report type (`executive_summary`) containing: cover, TOC, executive summary, risk table, and remediation roadmap. No detailed finding sections. |
| **Full Technical** | The complete PDF report type (`full_technical`) with all sections including per-finding details, OWASP coverage, and appendices. |
| **KEV** | CISA Known Exploited Vulnerabilities catalog. A list maintained by the US Cybersecurity and Infrastructure Security Agency of CVEs that have been actively exploited in the wild. |
| **NVD** | National Vulnerability Database. NIST's authoritative database of CVE records with CVSS scores. Accessed via `https://services.nvd.nist.gov/rest/json/cves/2.0`. |
| **CVSS** | Common Vulnerability Scoring System. A numerical score (0–10) indicating vulnerability severity. Vulnivity uses CVSS v3.1 from NVD data when available. |
| **CWE** | Common Weakness Enumeration. A categorization of software weaknesses. Stored as a list of strings (e.g., `["CWE-693"]`) in findings. |
| **OWASP Top 10** | OWASP's list of the top ten most critical web application security risks. Vulnivity maps findings to OWASP categories (e.g., `"A02:2025"`). Two versions are supported: 2021 and 2025. |
| **Validation Status** | Per-finding status set by a human reviewer: `potential` → `under_investigation` → `confirmed` / `false_positive` / `not_reproducible` / `accepted_risk`. |
| **Remediation Status** | Per-finding tracking of fix progress: `open` → `in_progress` → `fixed` / `partially_fixed` / `wont_fix` / `deferred`. |
| **Retest Status** | After a fix is claimed: `not_retested` → `fixed` / `still_vulnerable` / `partially_fixed` / `not_reproducible`. |
| **Evidence** | A file or text note attached to a finding. Stored on disk at `data/evidence/{assessment_code}/{finding_id}/`. SHA-256 hashed. |
| **Report Code** | Unique identifier for a generated report. Format: `RPT-{ASSESSMENT_CODE}-{TYPE_ABBR}` (e.g., `RPT-VAPT-2025-A3F9C1-FULL`). |
| **Vulnivity** | The name of the application. The project folder is `lvapt` and an earlier internal name was `Hacktivity`, but all code and UI uses `Vulnivity`. |
| **Hacktivity** | The subdirectory that contains all application source code. The name appears in log file names (`Hacktivity.log`) and an unused database file (`Hacktivity.db`). |
| **LVAPT** | Local Vulnerability Assessment and Penetration Testing — the working name for the overall project folder (`lvapt/`). Not used inside the application code. |
| **pydantic-settings** | Python library that reads environment variables and `.env` files into a Pydantic model. Used by `backend/config.py`. |
| **aiosqlite** | Python library providing async access to SQLite. Required by SQLAlchemy's async engine for SQLite databases. |
| **asyncio** | Python's built-in async I/O framework. All background jobs, database queries, and tool subprocess calls run as async coroutines. |
| **Token bucket** | Rate limiting algorithm used by `ScanRateLimiter`. Tokens are added at a fixed rate; each request consumes one token. Requests block when tokens are exhausted. |
| **Sliding window** | Rate limiting algorithm used by `RateLimitMiddleware`. Tracks request timestamps in a deque; evicts timestamps older than the window. |
| **JSONL** | JSON Lines format. One JSON object per line. Used by Subfinder, httpx, and Katana for their output. Vulnivity parses these line-by-line in adapter `parse_output()` methods. |
| **multiBuild** | ReportLab's two-pass PDF build method. Required to generate a table of contents with correct page numbers (the first pass collects entries; the second renders them). |
| **SSRF** | Server-Side Request Forgery. An attack where an adversary causes the server to make requests to unintended targets. Vulnivity's `ScopeManager` and `TargetValidator` provide SSRF protection. |
| **Cloud metadata endpoint** | A special IP address (`169.254.169.254`) that cloud VMs use to retrieve instance metadata. Vulnivity's `TargetValidator` explicitly blocks requests to this address. |
| **shell=False** | In Python's `subprocess` / `asyncio.create_subprocess_exec`, using an argument list instead of a shell string. Prevents shell injection. All tool adapters use this. |
