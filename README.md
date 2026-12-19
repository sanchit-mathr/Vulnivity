# Vulnivity

### Local-First Web Application Vulnerability Assessment and Penetration Testing Workspace

Vulnivity is a local-first, integrated workspace for conducting structured, authorized web application security assessments—from initial scope definition and reconnaissance through attack-surface mapping, controlled security testing, manual validation, evidence collection, and professional reporting.

Rather than reinventing established security scanners or acting as a QA automation suite, Vulnivity integrates tools behind a consistent scope-enforced architecture, connects their outputs into traceable findings, and preserves evidence for human investigation.

<p align="center"><strong>Local-first · Scope-aware · Evidence-driven · No AI/LLM dependency</strong></p>

------------------------------------------------------------------------

## Table of Contents

-   [Overview](#overview)
-   [Engagement Workflow](#engagement-workflow)
-   [Capabilities & Roadmap Alignment](#capabilities--roadmap-alignment)
-   [Scan Profiles](#scan-profiles)
-   [Technology Stack](#technology-stack)
-   [External Tools](#external-tools)
-   [Architecture](#architecture)
-   [Installation](#installation)
-   [Running Vulnivity](#running-vulnivity)
-   [Running Checks](#running-checks)
-   [Project Structure](#project-structure)
-   [What Can I Rely On?](#what-can-i-rely-on)
-   [Security and Responsible Use](#security-and-responsible-use)
-   [Current Status & Limitations](#current-status--limitations)
-   [Documentation](#documentation)
-   [License](#license)

------------------------------------------------------------------------

## Overview

Penetration testers and application security practitioners frequently lose context switching between CLI utilities, intercepting proxies, browser sessions, spreadsheets, and document templates. Vulnivity brings engagement configuration, target scoping, reconnaissance, security checks, finding review, evidence integrity, and PDF reporting into one local interface.

Its core differentiation is continuity across the engagement: a discovered asset becomes part of an attack surface; an endpoint becomes a candidate for investigation; an observation becomes a reviewable finding; and validated evidence becomes part of a deliverable report.

The platform is built for:

-   Web application penetration testers and VAPT consultants.
-   Application security engineers performing authorized assessments.
-   Authorized bug bounty researchers and controlled lab practitioners (e.g., OWASP Juice Shop, DVWA).

Vulnivity is **not** designed as a QA automation product, a compliance checklist, a SIEM, or an autonomous exploitation framework.

**Vulnivity does not require an AI model or hosted LLM.** Core assessment logic relies on deterministic application checks and integrated security tools. Any future AI assistance (see [Product Vision](docs/VULNIVITY_VISION.md)) will remain strictly optional, advisory-only, and governed by the same deterministic scope and execution boundaries.

------------------------------------------------------------------------

## Engagement Workflow

```mermaid
flowchart LR
    A[Engagement and scope] --> B[Reconnaissance]
    B --> C[Attack surface mapping]
    C --> D[Prioritization]
    D --> E[Security testing]
    E --> F[Manual investigation and validation]
    F --> G[Evidence and findings]
    G --> H[Reporting and retesting]
    F --> C
    H --> D
```

1.  **Create an assessment & confirm authorization**\
    Record the engagement metadata, target URL, environment, OWASP standard, and explicit authorization confirmation.

2.  **Define scope**\
    Specify authorized domains, hostnames, IP/CIDR ranges, URL path prefixes, and explicit exclusions. Scope is enforced before network execution; discovered subdomains never auto-expand authorized scope.

3.  **Choose a scan profile**\
    Select `passive`, `standard`, or `comprehensive` to govern crawl depth, URL limits, rate limits, Nmap execution, ZAP active scanning, Nuclei tags, and CVE matching.

4.  **Run & monitor the assessment**\
    The backend executes the assessment asynchronously via `JobManager` and `AssessmentOrchestrator`, streaming progress over authenticated WebSockets and persisting `ScanJob` + `ActivityLog` history across restarts.

5.  **Review reconnaissance & attack surface**\
    Inspect discovered subdomains, resolved DNS records, live HTTP services, Nmap network services, fingerprinted technologies, and mapped endpoints/forms/JS/API routes.

6.  **Inspect detections & separate validation from confidence**\
    Automated findings start as `potential`. Detection `confidence`, `severity`, `validation_status`, `remediation_status`, and `retest_status` are tracked independently.

7.  **Manage redacted evidence & review history**\
    Attach screenshots, HTTP captures, or manual notes alongside auto-persisted sanitized scanner evidence, all tracked with SHA-256 hashes and finding-level audit logs.

8.  **Generate reports & compare assessments**\
    Export versioned Executive Summary or Full Technical PDFs built strictly from persisted records, disclose skipped or unavailable checks, and compare two assessments to track remediated, new, or regressed findings.

------------------------------------------------------------------------

## Capabilities & Roadmap Alignment

### Implemented Foundation (AS-IS)

| Domain | Implemented Capabilities |
| --- | --- |
| **Assessment & Scope** | Assessment CRUD, immutable `scope_snapshot` & `configuration_snapshot`, `ScopeManager` + `TargetValidator` (SSRF/metadata/scheme/exclusion enforcement), explicit `authorization_confirmed` gate, background `JobManager` with dynamic concurrency limits and startup stale-job recovery. |
| **Reconnaissance & Mapping** | Subfinder subdomain candidate discovery, bounded DNS resolution, `httpx` live host probing (+ Python fallback), Nmap service/NSE script discovery (`standard`/`comprehensive`), header/body/banner technology detection, and endpoint mapping (`robots.txt`, `sitemap.xml`, HTML forms/links, JS API patterns, OpenAPI/GraphQL probes, Katana `-jsonl` + forms). |
| **Security Checks & Intel** | Native checks for security headers, cookies, CORS, open redirects, information disclosure, and native Python `ssl` TLS inspection fallback; adapters for OWASP ZAP (passive + context-scoped active), Nuclei (`-jsonl`, tag policy + `disabled_checks` enforcement), and `testssl.sh`; NVD & CISA KEV CVE matching. |
| **Finding & Evidence Management** | Deduplicated `VAPT-NNN` findings, independent `validation_status` (`potential`, `under_investigation`, `confirmed`, `false_positive`, `not_reproducible`, `accepted_risk`), `remediation_status`, and `retest_status`; rationale enforcement on dismissal/acceptance; manual findings & ZAP JSON report import; SHA-256-hashed, secret-redacted `Evidence` storage. |
| **Observability & Reporting** | Authenticated WebSocket progress stream, paginated `ActivityLog` filtering, per-scanner `scanner_records` outcome accounting, versioned Executive & Full Technical ReportLab PDFs with SHA-256 download checks, and assessment comparison (`/assessments/compare`). |

### Planned Evolution (`PHASE-T2`–`T6`)

In line with [Product Vision](docs/VULNIVITY_VISION.md) and [Transition Architecture](docs/TRANSITION_ARCHITECTURE.md), upcoming phases will evolve the foundation into the full target workspace:

-   **`PHASE-T2` — Canonical Attack Surface & Multi-Asset Pipeline:** Link `Asset` → `Endpoint` → `Technology` foreign keys, add explicit candidate-to-scope promotion, prioritize endpoints by exposure/risk, and scan bounded secondary in-scope assets.
-   **`PHASE-T3` — Composable Workflows & Explicit Test Catalog:** Centralize `ExecutionPolicy`, support selective stage/module runs, expose 4-state tool readiness (`installed`, `configured`, `reachable`, `verified`), and map an explicit OWASP/WSTG test catalog.
-   **`PHASE-T4` — Observation Correlation & CVE Range Matching:** Separate raw `Observation` records (`1:N`) from consolidated `Finding` records and activate NVD CPE affected-version range evaluation.
-   **`PHASE-T5` — Manual Investigation Workspace & Proxy Interop:** Add a raw HTTP request/response inspector, scope-gated in-scope Repeater, hypothesis/WSTG logbook, and Burp Suite XML/JSON import + scope export.
-   **`PHASE-T6` — Authenticated Testing, Targeted Retesting & Rich Exports:** Add isolated per-assessment session auth profiles, targeted finding retesting, semantic diffing, and JSON/SARIF exports.

------------------------------------------------------------------------

## Scan Profiles

Profiles are defined in [config/scan_profiles.yaml](config/scan_profiles.yaml) and snapshotted onto each assessment run at scan start:

| Profile | Enforced Defaults & Behavior |
| --- | --- |
| **Passive** (`passive`) | `5 RPS` max, crawl depth `2`, up to `100` URLs. Passive HTTP/header/cookie/TLS checks, ZAP passive scan, and safe Nuclei tags (`exposure`, `misconfiguration`, `tech`, `info`). Skips Nmap, active CORS/redirect probes, ZAP active scan, and CVE matching. |
| **Standard** (`standard`) | `10 RPS`, crawl depth `3`, up to `300` URLs. Adds Nmap `-sV -sC`, active CORS/redirect checks, API doc probes, ZAP context-scoped active scan, approved Nuclei tags, and CVE matching. |
| **Comprehensive** (`comprehensive`) | `10 RPS`, crawl depth `4`, up to `500` URLs. Expanded crawl/discovery limits plus all `standard` checks. |

Always disabled regardless of profile (`disabled_checks`): `destructive_testing`, `denial_of_service`, `brute_force`, `unrestricted_exploitation`, and `automated_cve_exploitation`.

------------------------------------------------------------------------

## Technology Stack

| Layer | Technology |
| --- | --- |
| **Backend** | Python 3.12+, FastAPI, Uvicorn |
| **Validation & Config** | Pydantic v2, `pydantic-settings`, PyYAML |
| **Database & Migrations** | SQLite (`aiosqlite`), SQLAlchemy (async), Alembic |
| **Auth & Security** | HS256 JWT (`python-jose`), Argon2 (`argon2-cffi`), secret/PII redaction |
| **Frontend** | React 18, TypeScript, Vite, Tailwind CSS, Lucide icons |
| **PDF Reporting** | ReportLab, Pillow |
| **Verification & Tooling** | Pytest, `pytest-asyncio`, Ruff, Mypy, ESLint, Node test runner |

------------------------------------------------------------------------

## External Tools

All external tools are optional integrations behind `BaseScannerAdapter` (array-only `create_subprocess_exec`, never `shell=True`) and configured via [config/tool_config.yaml](config/tool_config.yaml) and `.env`:

| Tool | Intended Purpose | Notes |
| --- | --- | --- |
| [OWASP ZAP](https://www.zaproxy.org/) | Passive & context-scoped active scanning | REST API daemon mode (default `ZAP_PORT=8090`); requires Java. |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | Template-based vulnerability checks | Uses `-jsonl`, `-duc`, rate limits, and enforced `-etags`. |
| [Nmap](https://nmap.org/) | Port & service discovery (`-sV -sC`) | Enabled in `standard`/`comprehensive`; requires Npcap on Windows. |
| [Subfinder](https://github.com/projectdiscovery/subfinder) | Passive subdomain discovery | Output stays candidate-only until scope-validated. |
| [httpx](https://github.com/projectdiscovery/httpx) | Live HTTP/HTTPS probing & metadata | Falls back to Python `httpx` client if CLI is absent. |
| [Katana](https://github.com/projectdiscovery/katana) | Web crawling & form/JS discovery | Uses `-jsonl`, `-fx`, `-jc`, and destructive-path exclusions. |
| [testssl.sh](https://testssl.sh/) | Deep TLS/SSL assessment | Optional via WSL2/Git Bash on Windows; native Python `ssl` TLS inspection runs automatically when absent. |

Adapter presence or tool availability does not verify live scan coverage against a target. Always inspect `ScanJob` execution records and `ActivityLog` outcomes.

------------------------------------------------------------------------

## Architecture

```mermaid
flowchart TD
    Browser["React + Vite UI"] -->|Bearer JWT + WS Auth| API["FastAPI /api/v1 (14 Routers)"]
    API --> Auth["auth.py (Admin JWT)"]
    API --> Jobs["JobManager + AssessmentOrchestrator"]
    Jobs --> Scope["ScopeManager + TargetValidator"]
    Jobs --> Modules["Recon, Mapping, Config, TLS & CVE Modules"]
    Modules --> Adapters["7 Tool Adapters (Subprocess / ZAP REST)"]
    Jobs --> Storage["SQLAlchemy + SQLite (13 Tables)"]
    API --> Storage
    API --> Files["Evidence & ReportLab PDFs (SHA-256)"]
```

See [AS-IS Architecture](docs/ARCHITECTURE.md), [TO-BE Architecture](docs/TO_BE_ARCHITECTURE.md), and [Transition Architecture](docs/TRANSITION_ARCHITECTURE.md) for detailed component, execution, and data-flow diagrams and ADRs.

------------------------------------------------------------------------

## Installation

### Prerequisites

-   Git 2.x
-   Python 3.12+
-   Node.js 22+ and npm

### 1. Clone and Run Setup

```powershell
git clone https://github.com/sanchit-mathr/Vulnivity.git
cd Vulnivity
```

**Windows PowerShell:**

```powershell
.\scripts\setup_windows.ps1
```

**Linux:**

```bash
bash scripts/setup_linux.sh
```

The setup script creates `.venv`, installs pinned dependencies from [requirements.txt](requirements.txt) and `frontend/package.json`, applies Alembic migrations, and copies [.env.example](.env.example) to `.env` if absent. See [Installation Guide](docs/INSTALLATION.md) for full details and port configuration.

------------------------------------------------------------------------

## Running Vulnivity

### Recommended on Windows (Single Launcher)

From the `vulnivity/` root:

```powershell
.\start.ps1 -Check
.\start.ps1
```

-   `.\start.ps1 -Check` runs isolated pre-flight checks against temporary SQLite/artifact directories and verifies `STARTUP-READY`.
-   `.\start.ps1` starts the backend API and Vite dev server (default UI: `http://127.0.0.1:5173`). Press `Ctrl+C` in PowerShell to stop both services cleanly.

### Separate Development Terminals

**Terminal 1 — Backend (`vulnivity/`):**

```powershell
.\.venv\Scripts\python.exe scripts\run_local.py --reload
```

Default direct API base: `http://[::1]:8000/api/v1` (OpenAPI docs at `http://[::1]:8000/api/docs`).

**Terminal 2 — Frontend (`vulnivity/frontend/`):**

```bash
npm run dev
```

------------------------------------------------------------------------

## Running Checks

Run backend commands from the `vulnivity/` repository root and frontend commands from `vulnivity/frontend/`:

```powershell
# Backend tests, linter, and type checker
.\.venv\Scripts\python.exe -m pytest backend/tests -q
.\.venv\Scripts\python.exe -m ruff check backend
.\.venv\Scripts\python.exe -m mypy backend

# Frontend lint, tests, and production build
Push-Location frontend
npm run lint
npm test
npm run build
Pop-Location
```

------------------------------------------------------------------------

## Project Structure

```text
vulnivity/
├── backend/
│   ├── api/                 # FastAPI routes (14 modules) & Pydantic schemas
│   ├── core/                # Orchestrator, JobManager, ScopeManager, Policy/Normalizers
│   ├── database/            # SQLAlchemy models (13 tables), repos, Alembic migrations
│   ├── integrations/        # BaseScannerAdapter & 7 external tool adapters
│   ├── modules/             # Recon, endpoint mapping, native checks, TLS, CVE intel
│   ├── reporting/           # ReportData assembler, ReportLab PDF engine & templates
│   ├── resources/           # OWASP Top 10 2021/2025 mappings & tech signatures
│   └── tests/               # Unit, integration & security test suites
├── config/                  # scan_profiles.yaml, tool_config.yaml, settings.yaml, severity.yaml
├── docs/                    # Vision, AS-IS/TO-BE/Transition architecture, API, guides
├── frontend/                # React + TypeScript + Vite workspace UI & Node tests
├── scripts/                 # Setup, local launcher, DB init & tool check utilities
├── .env.example             # Environment configuration template
├── alembic.ini              # Alembic migration configuration
├── pyproject.toml           # Python metadata, pytest, ruff & mypy settings
├── requirements.txt         # Pinned Python dependencies
├── start.ps1                # Windows combined launcher
└── README.md
```

------------------------------------------------------------------------

## What Can I Rely On?

| Question | Evidence to Inspect |
| --- | --- |
| Did the application start? | Both health endpoints return `status: "ok"`, `database: "ok"`, and the launcher prints `STARTUP-READY`. |
| What work actually ran? | Inspect `ScanJob` states, `scanner_records` / operation outcomes, and `ActivityLog` together. |
| Is a finding confirmed? | Check `validation_status` separately from `confidence` and `severity`, alongside attached evidence and review history. |
| Was a fix verified? | Read `retest_status` separately from `remediation_status`. |
| Can I deliver the report? | Open the downloaded PDF, verify its version/SHA-256 integrity, and reconcile coverage gaps with the saved assessment. |

------------------------------------------------------------------------

## Security and Responsible Use

**Only use Vulnivity against systems for which you hold explicit authorization.**

-   Keep the application bound to loopback (`127.0.0.1` / `[::1]`) on a trusted single-operator machine.
-   Change default credentials (`admin` / `vulnivity`) and `SECRET_KEY` in `.env` for non-disposable local use.
-   Never commit `.env`, SQLite databases, uploaded evidence, logs, or generated PDFs.
-   Treat scope enforcement as a software boundary alongside written authorization, testing windows, and exclusions—never as a substitute for permission.

------------------------------------------------------------------------

## Current Status & Limitations

-   **Local verification (`PHASE-T1`):** Core backend/frontend automated tests, static checks (`ruff`, `mypy`, `eslint`), Vite build, and isolated `start_local.py --check` pass locally.
-   **External tool execution:** Live scanning against external targets with `OWASP ZAP`, `Nuclei`, `Katana`, `Subfinder`, `Nmap`, and `testssl.sh` depends on local installation/configuration and is not certified by mocked tests.
-   **Unfinished vision capabilities:** Multi-asset orchestrator fan-out, endpoint prioritization, `Observation` correlation, manual HTTP replay/Burp interop, and authenticated session profiles are scheduled across `PHASE-T2`–`T6`.
-   **Manual testing remains essential:** Automated checks cannot prove an application is secure or reliably cover business logic and broken access control without human investigation.

------------------------------------------------------------------------

## Documentation

| Goal | Guide |
| --- | --- |
| Product direction & long-term vision | [Product vision](docs/VULNIVITY_VISION.md) |
| Locate the right checkout directory | [Workspace layout](WORKSPACE_README.md) |
| Install, configure, or diagnose startup | [Installation](docs/INSTALLATION.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) |
| Conduct or review an assessment | [User guide](docs/USER_GUIDE.md) · [Report checks](docs/REPORTS.md) |
| Present saved or disposable records | [Read-only walkthrough](docs/DEMO_WALKTHROUGH.md) · [Technical demo](docs/TECHNICAL_DEMO_SCRIPT.md) |
| Understand architecture & roadmap | [AS-IS architecture](docs/ARCHITECTURE.md) · [TO-BE architecture](docs/TO_BE_ARCHITECTURE.md) · [Transition architecture](docs/TRANSITION_ARCHITECTURE.md) |
| Inspect data, APIs & integrations | [Database](docs/DATABASE.md) · [API reference](docs/API.md) · [Scanner integrations](docs/SCANNER_INTEGRATIONS.md) |
| Review security & local boundaries | [Security model](docs/SECURITY_MODEL.md) |
| Develop, verify & track transformation | [Developer guide](docs/DEVELOPER_GUIDE.md) · [Implementation plan](docs/IMPLEMENTATION_PLAN.md) |

For the complete guide map, see the [documentation index](docs/INDEX.md).

------------------------------------------------------------------------

## License

This project is distributed under the terms in [LICENSE](LICENSE).
