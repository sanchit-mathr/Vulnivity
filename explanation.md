# LVAPT / Vulnivity â€” Comprehensive Technical Documentation

> Historical technical walkthrough. Configuration, routes and commands below describe an earlier implementation. Use the [current documentation index](docs/INDEX.md) for installation, API behavior, storage and verification on `dev2`.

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

Vulnivity is a **locally-hosted, deterministic web application vulnerability assessment and penetration testing (VAPT) platform**. It is designed for security engineers, QA engineers, and developers who need to conduct structured, repeatable security assessments of authorized web applications â€” from their own machine, with no cloud dependency and no AI.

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

1. The FastAPI backend starts on `http://[::1]:8000` (configurable via `.env`).
2. The React frontend starts on `http://127.0.0.1:5173` (Vite dev server).
3. The user creates an assessment, defines its scope, and confirms authorization.
4. The user starts a scan. The backend launches an `AssessmentOrchestrator` as an `asyncio` background task.
5. The orchestrator runs assessment phases in sequence: scope validation â†’ reconnaissance â†’ technology detection â†’ endpoint mapping â†’ configuration assessment â†’ result normalization â†’ validation review.
6. The frontend polls the progress endpoint or subscribes via WebSocket to watch phase-by-phase progress in real time.
7. After the scan, the user reviews findings, validates or dismisses them, and generates a PDF report.

### Overall application lifecycle

```
Setup â†’ Backend startup â†’ Frontend startup â†’ User creates assessment â†’
Scan starts â†’ Phases execute sequentially â†’ Findings discovered â†’
User validates findings â†’ PDF report generated â†’ Report downloaded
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
â”œâ”€â”€ .agents/tasks/hacktivity-ph6-ph7/   â† Kiro AI agent task files (dev-time only)
â”‚   â”œâ”€â”€ phase6-review.json
â”‚   â”œâ”€â”€ phase6-review.md
â”‚   â”œâ”€â”€ phase7-review.json
â”‚   â””â”€â”€ phase7-review.md
â”œâ”€â”€ .vscode/settings.json               â† VS Code workspace settings
â”œâ”€â”€ lvapt.md                            â† Original project specification document
â””â”€â”€ Hacktivity/                         â† All application source code
    â”œâ”€â”€ .env.example                    â† Environment variable template
    â”œâ”€â”€ .gitignore                      â† Git ignore rules
    â”œâ”€â”€ LICENSE                         â† MIT license
    â”œâ”€â”€ pyproject.toml                  â† Python project metadata and tool config
    â”œâ”€â”€ requirements.txt                â† Python dependency list
    â”œâ”€â”€ run_tests.bat                   â† Windows test runner convenience script
    â”œâ”€â”€ README.md                       â† Quick-start and project summary
    â”‚
    â”œâ”€â”€ backend/                        â† Python FastAPI application
    â”œâ”€â”€ config/                         â† YAML configuration files
    â”œâ”€â”€ data/                           â† Runtime data (databases, logs, reports, evidence)
    â”œâ”€â”€ docs/                           â† Project documentation
    â”œâ”€â”€ frontend/                       â† React + TypeScript + Vite application
    â””â”€â”€ scripts/                        â† Setup and utility scripts
```

### 2.1 Backend

```
backend/
â”œâ”€â”€ __init__.py
â”œâ”€â”€ main.py               â† FastAPI application factory + lifespan hooks
â”œâ”€â”€ config.py             â† All settings via pydantic-settings; reads .env
â”œâ”€â”€ dependencies.py       â† FastAPI shared dependency: get_db
â”‚
â”œâ”€â”€ api/
â”‚   â”œâ”€â”€ routes/
â”‚   â”‚   â”œâ”€â”€ health.py          â† GET /health
â”‚   â”‚   â”œâ”€â”€ assessments.py     â† CRUD for assessments
â”‚   â”‚   â”œâ”€â”€ scans.py           â† Start/cancel/monitor scan jobs
â”‚   â”‚   â”œâ”€â”€ findings.py        â† CRUD + validate/retest findings
â”‚   â”‚   â”œâ”€â”€ scope.py           â† Scope entry CRUD + URL validation
â”‚   â”‚   â”œâ”€â”€ progress.py        â† Progress polling + WebSocket push
â”‚   â”‚   â”œâ”€â”€ reconnaissance.py  â† Assets/endpoints/technologies results
â”‚   â”‚   â”œâ”€â”€ evidence.py        â† Evidence file upload/download
â”‚   â”‚   â”œâ”€â”€ reports.py         â† PDF report generation/download
â”‚   â”‚   â”œâ”€â”€ cve.py             â† NVD search + CISA KEV integration
â”‚   â”‚   â”œâ”€â”€ settings.py        â† Key-value app settings
â”‚   â”‚   â””â”€â”€ tools.py           â† External tool availability status
â”‚   â””â”€â”€ schemas/
â”‚       â”œâ”€â”€ assessment_schemas.py  â† Pydantic models for assessments
â”‚       â”œâ”€â”€ finding_schemas.py     â† Pydantic models for findings
â”‚       â”œâ”€â”€ common_schemas.py      â† Shared models (HealthResponse, etc.)
â”‚       â””â”€â”€ report_schemas.py     â† Pydantic models for reports
â”‚
â”œâ”€â”€ core/
â”‚   â”œâ”€â”€ orchestrator.py        â† Assessment phase coordinator
â”‚   â”œâ”€â”€ job_manager.py         â† asyncio background task manager
â”‚   â”œâ”€â”€ scope_manager.py       â† URL-to-scope validation
â”‚   â”œâ”€â”€ target_validator.py    â† URL/DNS/IP validation before scanning
â”‚   â”œâ”€â”€ tool_manager.py        â† External tool availability checker
â”‚   â”œâ”€â”€ result_normalizer.py   â† Persists recon results to DB
â”‚   â”œâ”€â”€ finding_normalizer.py  â† Persists normalized findings to DB
â”‚   â”œâ”€â”€ evidence_manager.py    â† Evidence file storage with SHA-256 hashing
â”‚   â”œâ”€â”€ event_manager.py       â† Activity log writer
â”‚   â”œâ”€â”€ rate_limiter.py        â† API rate limit middleware + scanner token bucket
â”‚   â”œâ”€â”€ recovery.py            â† Stale job recovery on startup
â”‚   â””â”€â”€ logging_config.py     â† Rotating file + console logging setup
â”‚
â”œâ”€â”€ modules/
â”‚   â”œâ”€â”€ reconnaissance/
â”‚   â”‚   â”œâ”€â”€ subdomain_discovery.py    â† Wraps SubfinderAdapter; scope-checks results
â”‚   â”‚   â”œâ”€â”€ live_host_detection.py    â† Wraps HttpxAdapter; probes HTTP reachability
â”‚   â”‚   â”œâ”€â”€ technology_detection.py   â† Fingerprints tech from headers/body
â”‚   â”‚   â””â”€â”€ network_discovery.py      â† Wraps NmapAdapter (defined but limited use)
â”‚   â”œâ”€â”€ mapping/
â”‚   â”‚   â””â”€â”€ endpoint_mapper.py        â† robots.txt + sitemap + Katana crawler
â”‚   â”œâ”€â”€ vulnerability_assessment/
â”‚   â”‚   â”œâ”€â”€ security_headers.py       â† 13 header rules (SH-001 to SH-013)
â”‚   â”‚   â”œâ”€â”€ cookie_assessment.py      â† Cookie attribute checks
â”‚   â”‚   â”œâ”€â”€ cors_assessment.py        â† CORS probe with crafted Origin headers
â”‚   â”‚   â”œâ”€â”€ redirect_assessment.py    â† Open redirect detection
â”‚   â”‚   â””â”€â”€ information_disclosure.py â† Error pages, path disclosure, etc.
â”‚   â”œâ”€â”€ cve_intelligence/
â”‚   â”‚   â”œâ”€â”€ nvd_client.py            â† NVD API v2 client with gzip cache
â”‚   â”‚   â”œâ”€â”€ cisa_kev_client.py       â† CISA KEV catalog download/lookup
â”‚   â”‚   â”œâ”€â”€ version_matcher.py       â† Matches tech versions to CVE records
â”‚   â”‚   â””â”€â”€ cve_assessment.py        â† Runs CVE checks for all detected technologies
â”‚   â”œâ”€â”€ manual_testing/              â† Directory exists but files are empty/stub
â”‚   â””â”€â”€ validation/                  â† Directory exists but files are empty/stub
â”‚
â”œâ”€â”€ integrations/
â”‚   â”œâ”€â”€ base_adapter.py         â† Abstract base class for all tool adapters
â”‚   â”œâ”€â”€ subfinder_adapter.py    â† Subfinder subdomain discovery
â”‚   â”œâ”€â”€ httpx_adapter.py        â† projectdiscovery/httpx HTTP prober
â”‚   â”œâ”€â”€ nmap_adapter.py         â† Nmap XML output parser
â”‚   â”œâ”€â”€ katana_adapter.py       â† Katana JSONL crawler
â”‚   â””â”€â”€ (no zap_adapter.py)    â† ZAP adapter not yet implemented
â”‚
â”œâ”€â”€ reporting/
â”‚   â”œâ”€â”€ pdf_generator.py        â† ReportLab PDF assembler
â”‚   â”œâ”€â”€ report_generator.py     â† Full generation pipeline (data â†’ PDF â†’ DB record)
â”‚   â”œâ”€â”€ report_data.py          â† Collects DB data into a ReportData dataclass
â”‚   â”œâ”€â”€ report_validator.py     â† Validates generated PDF size and structure
â”‚   â””â”€â”€ templates/
â”‚       â”œâ”€â”€ cover_page.py
â”‚       â”œâ”€â”€ executive_summary_section.py
â”‚       â”œâ”€â”€ scope_methodology.py
â”‚       â”œâ”€â”€ risk_summary.py
â”‚       â”œâ”€â”€ owasp_coverage.py
â”‚       â”œâ”€â”€ detailed_findings.py
â”‚       â”œâ”€â”€ remediation_roadmap.py
â”‚       â””â”€â”€ appendices.py
â”‚
â”œâ”€â”€ database/
â”‚   â”œâ”€â”€ database.py                     â† SQLAlchemy engine, session factory, init_db()
â”‚   â”œâ”€â”€ models.py                       â† All ORM models and enumerations
â”‚   â”œâ”€â”€ repositories/
â”‚   â”‚   â”œâ”€â”€ assessment_repo.py          â† AssessmentRepository (CRUD + stats)
â”‚   â”‚   â””â”€â”€ finding_repo.py             â† FindingRepository (CRUD + severity stats)
â”‚   â””â”€â”€ migrations/                     â† Alembic migrations directory (empty)
â”‚
â”œâ”€â”€ resources9ó-¢G§²ÚîÆ­yØXÚÙ[™ØÛÜ™KÜ˜]WÛ[Z]\‹œX
B‚”ÛY[™Ë]Ú[™İÈÛİ[\ˆÙ^YYHÛY[Tˆ\YYÈ[Ø\KÊ˜]ËˆY˜][ˆÌ™\]Y\İÈ\ˆŒÙXÛÛ™Ëˆ™]\›œÈHYˆ^ÙYYY‚‚[ÛÈ›İšY\ÈØØ[”˜]S[Z]\˜
ÚÙ[ˆXÚÙ]\‹X\ÜÙ\ÜÛY[
H[™ØØ[”˜]S[Z]\”™YÚ\İX›ÜˆX[˜YÚ[™È\‹X\ÜÙ\ÜÛY[İ]›İ[™™\]Y\İ˜]KˆH™YÚ\İH\È›İİ\œ™[HÚ\™Y[ÈHY\\œÈ
]\™HÛÜšÊK‚‚ˆÈÈÈÈ]šY[˜ÙSX[˜YÙ\ˆ
˜XÚÙ[™ØÛÜ™KÙ]šY[˜ÙWÛX[˜YÙ\‹œX
B‚’[™\ÈØ]š[™È]šY[˜ÙHš[\ÈÈ]KÙ]šY[˜ÙKŞØ\ÜÙ\ÜÛY[ØÛÙ_KŞÙš[™[™×ÚYKØˆÙ^H™Z]š[ÜœÎ‚‚‹HX^[][Hš[HÚ^™NˆLP‹‚‹H[İÙY^[œÚ[ÛœÎˆœ™ØšœØšœYØ™ÚY˜ÙXœ›ÙØ[šœÛÛ˜š[œØ\‚‹HØ[š]^™\Èš[[˜[Y\È
İš\È]Ù\\˜]ÜœË[İÜÈÛ›HØK^KVŒNK—ËWXX^LÚ\œÊK‚‹H]›ÚYÈİ™\Üš][™Èš[\ÈH\[™[™ÈH[Y\šXÈİY™š^‚‹HÛÛ\]\ÈÒKLMˆ\Ú[™™]\›œÈ]›Üˆ]X˜\ÙHİÜ˜YÙK‚‹H]˜]™\œØ[›İXİ[Ûˆ[ˆÙ]Ù]šY[˜ÙWÜ]

Xˆ™\šYšY\ÈH™\ÛÛ™Y]İ\ÈÚ]H]šY[˜ÙH\™XİÜK‚‚ˆÈÈÈËˆTH›İ]\Â‚[›İ]\È\™H™YÚ\İ\™Y]HØ\KİŒX™Yš^ˆH[\˜Xİ]™HİØYÙÙ\ˆRH\È]Ø\KÙØÜØ[™™QØÈ]Ø\KÜ™YØØ‚‚Ÿ›İ]\ˆ™Yš^š[HÙ^H[™Ú[ÈŸKKKKKKKKKKKKKK_KKKKK_KKKKKKKKKKKKKK_ŸÚX[X[œXÑUÚX[8 %ˆ[™È
È™\œÚ[ÛˆŸİÛÛËÜİ]\ØÛÛËœX\İÈ[^\›˜[ÛÛ]˜Z[Xš[]HŸØ\ÜÙ\ÜÛY[Ø\ÜÙ\ÜÛY[ËœX[Ô•QÈÑUØ\ÜÙ\ÜÛY[ËÜİ]ØŸØ\ÜÙ\ÜÛY[ËŞÚYKÜØØ[œØØØ[œËœXÔÕİ\ÈØØ[ÈÑU\İÈ›ØœÈŸÜØØ[œËŞÚ›Ø—ÚYXØØ[œËœXÑUİ]\ÎÈÔÕ‹‹‹ØØ[˜Ù[ÈÑU‹‹‹ÛÙÜØŸØ\ÜÙ\ÜÛY[ËŞÚYKÜØÛÜXØÛÜKœXØÛÜH[HÔ•QÈÔÕ‹‹‹İ˜[Y]XŸØ\ÜÙ\ÜÛY[ËŞÚYKÜ›ÙÜ™\ÜØ›ÙÜ™\ÜËœXÑUÛ[™ÎÈÔÈİÜØÙX”ÛØÚÙ]ŸØ\ÜÙ\ÜÛY[ËŞÚYKØ\ÜÙ]Ø™XÛÛ›˜Z\ÜØ[˜ÙKœX\ØÛİ™\™Y\ÜÙ]ÈŸØ\ÜÙ\ÜÛY[ËŞÚYKÙ[™Ú[Ø™XÛÛ›˜Z\ÜØ[˜ÙKœX\ØÛİ™\™Y[™Ú[ÈŸØ\ÜÙ\ÜÛY[ËŞÚYKİXÚ›ÛÙÚY\Ø™XÛÛ›˜Z\ÜØ[˜ÙKœX]XİYXÚ›ÛÙÚY\ÈŸØ\ÜÙ\ÜÛY[ËŞÚYKØİ™K\İ[[X\Xİ™KœXÕ‘HX]Ú\È›Üˆ[XÚ›ÛÙÚY\ÈŸÙš[™[™ÜØš[™[™ÜËœXÔ•QÈÔÕ‹‹‹İ˜[Y]XÈÔÕ‹‹‹Ü™]\İŸÙš[™[™ÜËÜÙ]™\š]K\İ]Øš[™[™ÜËœXÛİ[HÙ]™\š]HŸØ\ÜÙ\ÜÛY[ËŞÚYKÜ™\ÜØ™\ÜËœXÔÕÙ[™\˜]\È™\ÜŸÜ™\ÜØ™\ÜËœXÑU\İÈ™\ÜÎÈÑU‹‹‹ÙİÛ›ØYÈÔÕ‹‹‹Ü™YÙ[™\˜]XŸÜÙ][™ÜØÙ][™ÜËœXÑUØU\Ù][™ÜÈŸØİ™KÜÙX\˜Úİ™KœX•‘Ù^]ÛÜ™ÙX\˜ÚŸØİ™Kİ\]KZÙ]˜İ™KœXšYÙÙ\ˆÒTĞHÑUˆ\]H‚ˆÈÈÈËÈ\ÜÙ\ÜÛY[[Ù[\Â‚ˆÈÈÈÈİX™ÛXZ[ˆ\ØÛİ™\H
˜XÚÙ[™Û[Ù[\ËÜ™XÛÛ›˜Z\ÜØ[˜ÙKÜİX™ÛXZ[—Ù\ØÛİ™\KœX
B‚•Ü˜\ÈİX™š[™\Y\\˜ˆ^˜XİÈHÛXZ[ˆœ›ÛHH\™Ù]T“[œÈİX™š[™\ˆÚ]˜]H[Z][™È[™[Y[İ]\œÙ\È”ÓÓ“İ]][™ÚXÚÜÈXXÚ\ØÛİ™\™YİX™ÛXZ[ˆYØZ[œİHØÛÜSX[˜YÙ\˜ˆ™]\›œÈİX™ÛXZ[Ø[™Y]X]XÛ\ÜÈ[œİ[˜Ù\ÎÈXXÚ\È[ˆ[—ÜØÛÜX›YËˆYˆİX™š[™\ˆ\È›İ[œİ[Y™]\›œÈ[ˆ[\H\İÚ]H\ØÜš\]™HØ\›š[™È
Ù\È›İ˜Z[H\ÙJK‚‚ˆÈÈÈÈ]™HÜİ]Xİ[Ûˆ
˜XÚÙ[™Û[Ù[\ËÜ™XÛÛ›˜Z\ÜØ[˜ÙKÛ]™WÚÜİÙ]Xİ[Û‹œX
B‚•Ü˜\ÈY\\˜ˆØ[È›Ø™WÚÜİ
\›
XÚXÚ‚ŒKˆšY\ÈH›Ú™Xİ\ØÛİ™\KÚÓH8 %Yˆ]˜Z[X›K[œÈ][™\œÙ\È”ÓÓ“‚Œ‹ˆ˜[È˜XÚÈÈH]ÛˆXœ˜\H›ÜˆHZ[š[X[ÑU‚‚”™]\›œÈ]™RÜİ™\İ[]XÛ\ÜÈÚ]ˆ™XXÚX›Xİ]\×ØÛÙX]XÙXœÙ\™\˜XÚ›ÛÙÚY\Ø™\ÜÛœÙWÚXY\œØ™Y\™XİØÚZ[˜‚‚ˆÈÈÈÈXÚ›ÛÙŞH]Xİ[Ûˆ
˜XÚÙ[™Û[Ù[\ËÜ™XÛÛ›˜Z\ÜØ[˜ÙKİXÚ›ÛÙŞWÙ]Xİ[Û‹œX
B‚”\™›Ü›\È]\›Z[š\İXÈš[™Ù\œš[[™Î‚‹H]XİÙœ›ÛWÚXY\œÊXY\œÊX8 %X]Ú\ÈYØZ[œİÙ\™\˜TİÙ\™YPXQÙ[™\˜]Ü˜[™İ\ˆXY\ˆ]\›œË‚‹H]XİÙœ›ÛWØ›ÙJ[
X8 %ÙX\˜Ú\È›ÙH^›ÜˆXÚ›ÛÙŞHÚYÛ˜]\™\Ë‚‹H]XİÙœ›ÛWÚÛİ]]
\ÜÙ]
X8 %\œÙ\ÈHXÚ›ÛÙÚY\Ø[™ÙXœÙ\™\˜šY[Èœ›ÛHİ]]‚‹HY\XØ]J]Xİ[ÛœÊX8 %™[[İ™\È\XØ]HXÚ›ÛÙŞH˜[Y\Ë‚‚”ÚYÛ˜]\™\È\™HØYYœ›ÛH˜XÚÙ[™Ü™\Ûİ\˜Ù\Ëİ[™\˜Xš[]WÜ[\ËİXÚÜÚYÛ˜]\™\ËšœÛÛ˜‚‚ˆÈÈÈÈ[™Ú[X\\ˆ
˜XÚÙ[™Û[Ù[\ËÛX\[™ËÙ[™Ú[ÛX\\‹œX
B‚•™YH\ØÛİ™\HÛİ\˜Ù\È[ˆX\Ù[™Ú[Ê
X‚ŒKˆÙ™]ÚÜ›Ø›İÊ
X8 %™]Ú\ÈÜ›Ø›İË[™\œÙ\È[İÎ˜[™\Ø[İÎ˜[™\Ë‚Œ‹ˆÙ™]ÚÜÚ][X\

X8 %™]Ú\ÈÜÚ][X\[[™\œÙ\ÈØÏ˜YÜË‚ŒËˆÜ[—ÚØ][˜J
X8 %[œÈØ][˜PY\\˜Ú]Ü˜]Û\[™T“[Z]Ë‚‚[\ØÛİ™\™YT“È\™HØÛÜKXÚXÚÙY™Y›Ü™H™Z[™ÈİÜ™YˆY\XØ][ÛˆHÛY]ÙNÛ›Ü›X[^™Yİ\›X‚‚ˆÈÈÈÈÙXİ\š]HXY\œÈ
˜XÚÙ[™Û[Ù[\Ëİ[™\˜Xš[]WØ\ÜÙ\ÜÛY[ÜÙXİ\š]WÚXY\œËœX
B‚•\Y[ˆ˜[YY[\ËXXÚÚ]H[š\]YHQ
ÒLX›İYÚÒLLØ
KİXİ\™Yİ]][˜ÛY[™ÈÙ]™\š]KÛÛ™šY[˜ÙKÕĞTÔX\[™ÜËÕÑHQË[™™[YYX][ÛˆİZY[˜ÙN‚‚Ÿ[HQÚXÚÈŸKKKKKKKK_KKKKKK_ŸÒLHZ\ÜÚ[™ÈÕÈÛˆÈŸÒLˆÕÈX^XYÙHÌMLÍŒŸÒLÈZ\ÜÚ[™ÈÛÛ[TÙXİ\š]KTÛXŞHŸÒLÔÔ[İÜÈ[œØY™KZ[›[™XŸÒLHÔÔ[İÜÈ[œØY™KY]˜[ŸÒLˆZ\ÜÚ[™ÈÛXÚÚ˜XÚÚ[™È›İXİ[Ûˆ
›ÈQœ˜[YKSÜ[ÛœÈÜˆÔÔœ˜[YKX[˜Ù\İÜœÊHŸÒLÈÙXZÈQœ˜[YKSÜ[ÛœÈ˜[YHŸÒLZ\ÜÚ[™ÈPÛÛ[U\KSÜ[ÛœÈŸÒLHPÛÛ[U\KSÜ[ÛœÈ›İ›ÜÛšY™˜ŸÒLLZ\ÜÚ[™È™Y™\œ™\‹TÛXŞHŸÒLLHZ\ÜÚ[™È\›Z\ÜÚ[ÛœËTÛXŞHŸÒLLˆÙ\™\ˆXY\ˆ\ØÛÜÙ\È™\œÚ[Ûˆ
™YÙ^
×—
Ø
HŸÒLLÈTİÙ\™YPHXY\ˆ™\Ù[‚ˆÈÈÈÈÓÔ”È\ÜÙ\ÜÛY[
˜XÚÙ[™Û[Ù[\Ëİ[™\˜Xš[]WØ\ÜÙ\ÜÛY[ØÛÜœ×Ø\ÜÙ\ÜÛY[œX
B‚”Ù[™ÈÑU™\]Y\İÈÚ]Ü˜YYÜšYÚ[˜XY\œÈ
Î‹ËÙ]š[™^[\K˜ÛÛX[
KˆÚXÚÜÈ›Ü‚‹HÓÔ”ËLNˆÚ[Ø\™PĞSÈ
ÈÜ™Y[X[È
›İ^Ú]X›H]Z\ØÛÛ™šYİ\™Y
K‚‹HÓÔ”ËLˆ\˜š]˜\HÜšYÚ[ˆ™Y›XİYÚ]Ü™Y[X[È
YÚÙ]™\š]JK‚‹HÓÔ”ËLÎˆ[ÜšYÚ[ˆ[İÙYÚ]Ü™Y[X[Ë‚‹HÓÔ”ËLˆ\˜š]˜\HÜšYÚ[ˆ™Y›XİYÚ]İ]Ü™Y[X[È
İÈÙ]™\š]JK‚‚ˆÈÈÈÈÕ‘H[[YÙ[˜ÙB‚ŠŠ˜™ØÛY[œX
Šˆ8 %]Y\šY\È•‘THŒ‹ˆ™\İ[È\™HŞš\XØXÚY]]KØİ™WØØXÚKŞÚÙ^]ÛÜ™KšœÛÛ‹™Ş˜ˆY˜][ÈÈİ\œËˆ˜[È˜XÚÈÈİ[HØXÚHYˆHTH\È[œ™XXÚX›KˆYˆ]™[ˆİ[HØXÚH\È[˜]˜Z[X›K™]\›œÈ[ˆ[\H\İ
™]™\ˆ˜Z\Ù\ÊK‚‚ŠŠ˜Ú\ØWÚÙ]—ØÛY[œX
Šˆ8 %İÛ›ØYÈH[ÒTĞHÑUˆØ][ÙÈ”ÓÓ‹ˆØXÚYØØ[H]]KØİ™WØØXÚKØÚ\ØWÚÙ]‹šœÛÛ˜ˆİ\œËˆ\×ÚÛ›İÛ—Ù^Ú]Y
İ™WÚY
XÙ\ÈHXİÛÚİ\‚‚ŠŠ˜İ™WØ\ÜÙ\ÜÛY[œX
Šˆ8 %[œÈ•‘ÙX\˜Ú\È›ÜˆXXÚ]XİYXÚ›ÛÙŞK[ˆÚXÚÜÈXXÚÕ‘HYØZ[œİHÑUˆØ][ÙËˆ™\İ[È\™HÕ‘UXÚ™\İ[Øš™XİÈÚ]Õ‘SX]Ú][\Ëˆ[™\İ[È\™HYÙÙY\È™\]Z\š[™È[X[ˆ˜[Y][Û‹‚‚ˆÈÈÈË[YÜ˜][ÛœÈ
ÛÛY\\œÊB‚[Y\\œÈ[š\š]œ›ÛH˜\ÙTØØ[›™\Y\\˜[ˆ˜\ÙWØY\\‹œX‚‚ŠŠÛÛ˜XİŠŠ‚‹HÛÛÛ˜[YX›Ü\B‹HØZ[Ø\™İ[Y[Ê\™Ù]ÛÛ™šYÊHOˆ\İÜİ—X8 %[Ø^\È[ˆ\™İ[Y[\œ˜^K™]™\ˆÚ[UYX‹H\œÙWÛİ]]
˜]Îˆ^Xİ][Û”™\İ[
HOˆ\İÙXİX‹H›Ü›X[^™WÙš[™[™ÜÊ\œÙY
HOˆ\İÙXİX‚ŠŠ”Ú\™Y^Xİ]J
XY]Ù
Šˆ[ˆ˜\ÙTØØ[›™\Y\\˜‚ŒKˆÚXÚÜÈ]˜Z[Xš[]NÈ™]\›œÈ˜Z[\™H™\İ[[[YYX][HYˆÛÛ›İ›İ[™‚Œ‹ˆØ[ÈØZ[Ø\™İ[Y[Ê
X‚ŒËˆ[œÈ\Ş[˜Ú[Ë˜Ü™X]WÜİXœ›ØÙ\Ü×Ù^XÊ
XÚ]TX›Üˆİİ]Üİ\œ‹‚ˆ\Y\È[Y[İ]šXH\Ş[˜Ú[ËØZ]Ù›ÜŠ
X‚KˆÛˆ[Y[İ]Ú[ÈH›ØÙ\ÜË‚‹ˆ™]\›œÈ^Xİ][Û”™\İ[
İXØÙ\ÜË^]ØÛÙKİİ]İ\œ‹\˜][Û—ÜÙXÛÛ™ÊX‚‚ŸY\\ˆÛÛİ]]›Ü›X]›İ\ÈŸKKKKKKKK_KKKKK_KKKKKKKKKKKKK_KKKKKK_ŸİX™š[™\Y\\˜İX™š[™\ˆ”ÓÓ“ÈZ[ˆ^^˜XİÈÜİÛİ\˜ÙXšY[ÈŸY\\˜›Ú™Xİ\ØÛİ™\KÚ”ÓÓ“\È]Û‹[Xœ˜\H˜[˜XÚÎÈ]XİÈÜ›Û™Èš[˜\HŸ›X\Y\\˜›X\S
[ÖX
H\œÙ\ÈÚ][™]™YK‘[[Y[™YXŸØ][˜PY\\˜Ø][˜H”ÓÓ“\™Ø\]\MKX^İ\›ÏLLÈ^ÛY\ÈÙÛİ]Ù[]H]\›œÈ‚ŠŠ–TY\\ŠŠˆ›È[\[Y[][Ûˆš[H^\İËˆHÛÛØÛÛ™šYËX[[[™ÛÛX[˜YÙ\˜™Y™\™[˜ÙHÕĞTÔT]˜XÚÙ[™Ú[YÜ˜][ÛœËØ\È›È˜\ØY\\‹œXˆ\ÙHˆÙˆHÜ˜Ú\İ˜]Üˆ^XÚ]H˜Z\Ù\È\ÙTÚÚ\Y
–TÓXÛZHØØ[›™\ˆ[YÜ˜][Ûˆ›İY][\[Y[YŠX‚‚ˆÈÈÈËH™\Ü[™Â‚ŠŠ˜™\ÜÙÙ[™\˜]Ü‹œX
ŠˆÜ˜Ú\İ˜]\ÈH[\[[™N‚ŒKˆÜ™X]\ÈH™\Üˆ›İÈÚ]İ]\ÈÑS‘TUS‘Ø‚Œ‹ˆØ[ÈZ[Ü™\ÜÙ]J
XÈÛÛXİ[\ÜÙ\ÜÛY[]Hœ›ÛHH]X˜\ÙH[ÈH™\Ü]X]XÛ\ÜË‚ŒËˆ]\›Z[™\ÈHİ]]]ˆ]KÜ™\ÜËŞØ\ÜÙ\ÜÛY[ØÛÙ_KŞÜ™\ÜØÛÙ_WİÓŸKœ˜‚ˆØ[ÈÙ[™\˜]WÜŠ™\ÜÙ]Kİ]]Ü]
X‚KˆØ[È˜[Y]WÜ™\Ü

XÈ™\šYHHˆÚ^™H[™İXİ\™K‚‹ˆÛÛ\]\ÈÒKLMˆ\Ú[™\]\ÈH™\Ü›İÈÈİ]\ÈÓÓTUQ‚‚ŠŠ˜—ÙÙ[™\˜]Ü‹œX
Šˆ\Ù\È™\ÜX‰ÜÈ˜\ÙQØÕ[\]XÚ]ÛÈYÙH[\]\Î‚‹HÛİ™\˜8 %[\YÙK›ÈXY\‹Ù›Ûİ\‹‚‹H›ÙX8 %Ú][›š[™ÈXY\ˆ
\šÈ˜]H˜\‹™\ÜÛÙKÛ\ÜÚYšXØ][ÛŠH[™›Ûİ\ˆ
Û\ÜÚYšXØ][Û‹Ü™Ø[š^˜][Û‹YÙH[X™\ŠK‚‚”™\ÜİXİ\™H›Üˆ[İXÚšXØ[‚ŒKˆÛİ™\ˆYÙBŒ‹ˆX›HÙˆÛÛ[È
]]ËYÙ[™\˜]Yœ›ÛHXY[™Èİ[\ÊBŒËˆ^Xİ]]™Hİ[[X\BˆØÛÜH[™Y]ÙÛÙŞBKˆš\ÚÈİ[[X\H
X›HÙˆš[™[™ÜÈHÙ]™\š]JB‹ˆÕĞTÔÛİ™\˜YÙBËˆ]Z[Yš[™[™ÜÈ
Û™HÙXİ[Ûˆ\ˆš[™[™ÊBˆ™[YYX][Ûˆ›ØYX\Kˆ\[™XÙ\Â‚‘›Üˆ^Xİ]]™WÜİ[[X\XˆÛİ™\‹ĞË^Xİ]]™Hİ[[X\Kš\ÚÈİ[[X\K™[YYX][Ûˆ›ØYX\‚‚•Hˆ\Ù\È][PZ[

X
ÛÈ\ÜÙ\ÊHÛÈHĞÈØ[ˆ™Y™\™[˜ÙHÛÜœ™XİYÙH[X™\œË‚‚ˆÈÈÈËŒL\œ›Üˆ[™[™Â‚‹H›İ]H[™\œÈ™]\›ˆ^Ù\[Û˜Ú]ÜXÚYšXÈİ]\ÈÛÙ\È›Üˆ^XİY\œ›ÜœÈ
KËŒŠK‚‹HHÛØ˜[\™^Ù\[Û—Ú[™\Š^Ù\[ÛŠXØ]Ú\È]™\][™È[ÙH[™™]\›œÈÈ™]Z[ˆ[ˆ[\›˜[\œ›ÜˆØØİ\œ™YˆÚXÚÈÙ\™\ˆÙÜÈ›Üˆ]Z[ËˆŸXÚ]İ]\ÈLˆH[˜XÙX˜XÚÈ\ÈÙÙÙY‚‹H]X˜\ÙHÙ\ÜÚ[Ûˆ˜Z[\™\ÈšYÙÙ\ˆ›Û˜XÚÈ[ˆÙ]ÙŠ
X	ÜÈ^Ù\[Ûˆ[™\‹‚‹HÛÛY\\ˆ˜Z[\™\È™]\›ˆ[ˆ^Xİ][Û”™\İ[
İXØÙ\ÜÏQ˜[ÙK\œ›ÜK‹‹ŠX8 %™]™\ˆ˜Z\ÙKˆØ[\œÈXÚYHÚ]ÈÈÚ]˜Z[\™\Ë‚‹H\ÙH˜Z[\™\È[ˆHÜ˜Ú\İ˜]Üˆ\™HØ]YÚÙÙÙY[™İÜ™Y\È›Ø”İ]\Ë‘RSQÛˆHØØ[ˆ›Ø‹ˆH\ÜÙ\ÜÛY[™XXÚ\ÈÓÓTUQ]™[ˆYˆ[™]šYX[\Ù\È˜Z[
^Ù\ØÛÜU˜[Y][Û‘\œ›Ü˜[ˆ\ÙHHÚXÚ\È˜][
K‚‚‹KKB‚ˆÈÈˆœ›Û[™‚ˆÈÈÈŒH\˜Ú]Xİ\™H[™XÚ›ÛÙÚY\Â‚ŸXÚ›ÛÙŞH™\œÚ[Ûˆ›ÛHŸKKKKKKKKKK_KKKKKKKK_KKKKK_Ÿ™XXİNŒËŒHRHœ˜[Y]ÛÜšÈŸ\TØÜš\K‹Œˆ\HØY™]HŸš]HKŒLZ[ÛÛ[™]ˆÙ\™\ˆŸZ[Ú[™ÔÔÈËŒNH][]KYš\œİİ[[™ÈŸ™XXİ›İ]\ˆÓHËŒNˆÛY[\ÚYH›İ][™ÈŸXÚYH™XXİKÍËŒXÛÛˆXœ˜\HŸ^[ÜÈKŒŒKŒH\İY\È\[™[˜ŞH]\KØ\Ù\È˜]]™H™]Ú‚ˆÈÈÈŒˆ[HÚ[[™›İ][™Â‚ŠŠ˜Ü˜ËÛXZ[‹Ş
Šˆ™[™\œÈ\Ï˜[ˆ™XXİ”İšXİ[ÙXÈHÜ›Ûİ]ˆ[ˆ[™^š[‚‚ŠŠ˜Ü˜ËĞ\Ş
ŠˆYš[™\È[›İ]\È[œÚYHHœ›İÜÙ\”›İ]\˜‚‚˜‹È8¡¤ˆ\Ú›Ø\™‹Ø\ÜÙ\ÜÛY[È8¡¤ˆ\ÜÙ\ÜÛY[È\İ‹Ø\ÜÙ\ÜÛY[ËÛ™]È8¡¤ˆ™]Ğ\ÜÙ\ÜÛY[›Ü›B‹Ø\ÜÙ\ÜÛY[ËÎšY8¡¤ˆ\ÜÙ\ÜÛY[]Z[È
›ÙÜ™\ÜÈ
ÈØØ[ˆÛÛ›Û
B‹Ø\ÜÙ\ÜÛY[ËÎšYÜ™XÛÛˆ8¡¤ˆ™XÛÛ›˜Z\ÜØ[˜ÙH™\İ[Â‹Ùš[™[™ÜÈ8¡¤ˆš[™[™ÜÈ\İ‹Ùš[™[™ÜËÛ™]È8¡¤ˆ™]Ñš[™[™È›Ü›B‹Ùš[™[™ÜËÎšY8¡¤ˆš[™[™Ñ]Z[‹Ü™\ÜÈ8¡¤ˆ™\ÜÈ\İ‹İÛÛÈ8¡¤ˆÛÛÈ]˜Z[Xš[]B‹ÜÙ][™ÜÈ8¡¤ˆ\XØ][ÛˆÙ][™ÜÂ˜‚[›İ]\È\™HÜ˜\Y[ˆ^[İ]Ï˜ÚXÚ™[™\œÈÚYX˜\ˆÏ˜ÛˆHY[™İ]]Ï˜
Hİ\œ™[YÙJHÛˆHšYÚ‚‚ˆÈÈÈŒÈ^[İ][™˜]šYØ][Û‚‚ŠŠ˜^[İ]Ş
Šˆ8 %›^\ØÜ™Y[˜ÛÛZ[™\ˆÚ]HÚYX˜\ˆÏ˜ÛˆHY[™HØÜ›ÛX›HXZ[˜Ú]M˜Y[™ÈÛˆHšYÚ‚‚ŠŠ˜ÚYX˜\‹Ş
Šˆ8 %š^Y]ÚYY˜]šYØ][ÛˆÚ][šÜÈÈ[YÙ\Ëˆ\Ù\ÈXÚYK\™XXİXÛÛœËˆHXİ]™H›İ]H\ÈYÚYÚY\Ú[™È™XXİ›İ]\‰ÜÈ˜]“[šØ‚‚ˆÈÈÈYÙ\Â‚ŠŠ˜\Ú›Ø\™Ş
Šˆ8 %™]Ú\È\ÜÙ\ÜÛY[İ]È
Ø\ÜÙ\ÜÛY[ËÜİ]Ø
KÙ]™\š]Hİ]È
Ùš[™[™ÜËÜÙ]™\š]K\İ]Ø
K™XÙ[\ÜÙ\ÜÛY[Ë™XÙ[š[™[™ÜË[™ÛÛ]˜Z[Xš[]Kˆ\Ü^\ÈÛİ[Ø\™È[™X›\ËˆYˆ›È\ÜÙ\ÜÛY[È^\İÚİÜÈHÜ™X]Hš\œİ\ÜÙ\ÜÛY[ˆ[\Hİ]K‚‚ŠŠ˜\ÜÙ\ÜÛY[ËŞ
Šˆ8 %YÚ[˜]Y\İÙˆ\ÜÙ\ÜÛY[ÈÚ]İ]\Èš[\‹ˆXXÚ›İÈ[šÜÈÈ\ÜÙ\ÜÛY[]Z[Ø‚‚ŠŠ˜™]Ğ\ÜÙ\ÜÛY[Ş
Šˆ8 %][KYšY[›Ü›KˆİX›Z]ÈÈ\ÜÙ\ÜÛY[Ù\šXÙK˜Ü™X]J
XˆÙ^HšY[Îˆ˜[YKÜ™Ø[š^˜][Û‹\™Ù]T“
˜[Y]YÈİ\Ú]‹ËØÜˆÎ‹ËØ
K[š\›Û›Y[ØØ[ˆ›Ùš[K\ØÜš\[Û‹]]Üš^˜][ÛˆÚXÚØ›ŞÕĞTÔİ[™\™ËØÛÜH[šY\Ë‚‚ŠŠ˜\ÜÙ\ÜÛY[]Z[ËŞ
Šˆ8 %H[ÜİÛÛ\^YÙKˆ\Ü^\Î‚‹H\ÜÙ\ÜÛY[Y]Y]H
\™Ù][š\›Û›Y[›Ùš[K]]Üš^˜][Ûˆİ]\ÊK‚‹Hİ\ØØ[ˆÈØ[˜Ù[ØØ[ˆÈ™Yœ™\Ú]ÛœË‚‹H]]Üš^˜][ÛˆØ\›š[™ÈYˆ]]Üš^˜][Û—ØÛÛ™š\›YY\È˜[ÙK‚‹H]™HØØ[ˆ›ÙÜ™\ÜÈ[™[
\ÙH›ÙÜ™\ÜÈ˜\‹\‹Z›Øˆİ]\ÈİËXİ]š]HÙÊK‚‹H]]Üš^™YØÛÜH[šY\Ë‚‚•\Ù\È›İÛ[™È
›ÙÜ™\ÜÔÙ\šXÙK™Ù]

X
H[™ÙX”ÛØÚÙ]
›ÙÜ™\ÜÔÙ\šXÙKœİXœØÜšX™J
X
KˆHÙX”ÛØÚÙ]\ÈÜ[™Y]]ÛX]XØ[HÚ[ˆH\ÜÙ\ÜÛY[İ]\È\È[›š[™ØˆÛˆÙX”ÛØÚÙ]ÛÜÙH
\›Z[˜[İ]\È™XXÚY
K]˜[È˜XÚÈÈØY\ÜÙ\ÜÛY[

X[™ØY›ÙÜ™\ÜÊ
X‚‚ŠŠ˜™XÛÛ›˜Z\ÜØ[˜ÙKŞ
Šˆ8 %\Ü^\È\ÜÙ]Ë[™Ú[Ë[™XÚ›ÛÙÚY\È\ØÛİ™\™Y›Üˆ[ˆ\ÜÙ\ÜÛY[ˆ™]Ú\Èœ›ÛHØ\ÜÙ]ØÙ[™Ú[ØİXÚ›ÛÙÚY\Ø‚‚ŠŠ˜š[™[™ÜËŞ
Šˆ8 %š[\˜X›H\İ
H\ÜÙ\ÜÛY[Ù]™\š]K˜[Y][Ûˆİ]\ÊKˆ[šÜÈÈš[™[™Ñ]Z[‚‚ŠŠ˜š[™[™Ñ]Z[Ş
Šˆ8 %[š[™[™È\Ü^HÚ]˜[Y]K™]\İ[™İ]\È\]HXİ[ÛœË‚‚ŠŠ˜™\ÜËŞ
Šˆ8 %\İÈ™\ÜË›İšY\ÈÙ[™\˜]H›Ü›H
™\Ü\K™\\™YKÛ\ÜÚYšXØ][ÛŠK[™İÛ›ØY]Û‹‚‚ŠŠ˜ÛÛËŞ
Šˆ8 %™]Ú\ÈÑUİÛÛËÜİ]\Ø[™\Ü^\ÈHX›HÙˆÛÛ]˜Z[Xš[]K™\œÚ[Û‹[™]›Ü›H›İ\Ë‚‚ŠŠ˜Ù][™ÜËŞ
Šˆ8 %™]Ú\ÈÑUÜÙ][™ÜØ[™[İÜÈ\][™È˜[Y\ÈšXHUÜÙ][™ÜËŞÚÙ^_X‚‚ˆÈÈÈHÙ\šXÙ\È^Y\‚‚ŠŠ˜Ü˜ËÜÙ\šXÙ\ËØ\KØ
Šˆ8 %˜\ÙHÜ˜\\ˆ\›İ[™™]Úˆ[™\]Y\İÈÛÈÈØ\KİŒX
™[]]™HT“›ŞYYHš]JKˆ›İÜÈ\Q\œ›ÜŠİ]\Ë]Z[
XÛˆ›Û‹L™\ÜÛœÙ\Ë‚‚ŠŠ˜\ÜÙ\ÜÛY[Ù\šXÙKØ
Šˆ8 %Ü˜\È\ÜÙ\ÜÛY[Ô•Q[™Ú[È[™İ\ØØ[˜‚‚ŠŠ˜š[™[™ÔÙ\šXÙKØ
Šˆ8 %Ü˜\Èš[™[™ÈÔ•Q[™Ù]™\š]Hİ]Ë‚‚ŠŠ˜›ÙÜ™\ÜÔÙ\šXÙKØ
Šˆ\Ù\ÈHœ›İÜÙ\ˆÜİ›ÜˆH›ÙÜ™\ÜÈÙX”ÛØÚÙ]›İYÚHš]H›ŞK‚‚ŠŠ˜™XÛÛ”Ù\šXÙKØ
Šˆ8 %Ü˜\È\ÜÙ]ËÙ[™Ú[ËİXÚ›ÛÙÚY\È[™Ú[Ë‚‚ˆÈÈÈˆ\HŞ\İ[B‚ŠŠ˜Ü˜Ëİ\\ËÚ[™^Ø
Šˆ8 %Yš[™\È\TØÜš\[\™˜XÙ\È]Z\œ›ÜˆH˜XÚÙ[™Y[XÈØÚ[X\Îˆ\ÜÙ\ÜÛY[š[™[™ØØÛÜQ[XÛÛİ]\ØX[™\ÜÛœÙX]Ëˆ[[[Y\˜][ÛœÈ
\ÜÙ\ÜÛY[İ]\ØÙ]™\š]X]ËŠH\™HYš[™Y\È\TØÜš\[š[Ûˆ\\Ë‚‚ˆÈÈÈÈİ[[™Â‚•Z[Ú[™ÔÔÈÚ]Hİ\İÛH\šÈ[YKˆİ\İÛHÔÔÈÛ\ÜÙ\È
˜‹\š[X\X˜‹\ÙXÛÛ™\X˜‹Y[™Ù\˜˜Ø\™]ËŠH\™HYš[™Y[ˆÜ˜ËÜİ[\ËÙÛØ˜[Ë˜ÜÜØˆH[YH\Ù\Èİ\™˜XÙKJ˜ÛÛÜœÈ
İ\İÛHZ[Ú[™[]JH[™^XXØÙ[›ÜˆYÚYÚË‚‚ˆÈÈÈZ[‚˜˜\Ú˜Ùœ›Û[™›œH[ˆZ[ÈØÈXˆ	‰ˆš]HZ[˜‚“İ]]ÛÙ\ÈÈœ›Û[™Ù\İØˆHZ[\ÜÙ]È\™HHÚ[™ÛH[™^J‹šœØ[™[™^J‹˜ÜÜØ[™KˆH˜XÚÙ[™Ù\È
Š››İ
Šˆİ\œ™[HÙ\™HHZ[œ›Û[™8 %[ˆ›ÙXİ[Ûˆ\Ş[Y[H™]™\œÙH›ŞH
™Ú[
HÜˆX[X[Ù\š[™ÈÛİ[™H™\]Z\™Yˆ›Üˆ]™[ÜY[Hš]H]ˆÙ\™\ˆ[™\È[œ›Û[™™\]Y\İË‚‚‹KKB‚ˆÈÈKˆÛÛ™šYİ\˜][Û‚‚ˆÈÈÈKŒH™[˜[™˜XÚÙ[™ØÛÛ™šYËœX‚•HÛ›H[[YHÛÛ™šYİ\˜][ÛˆÛİ\˜ÙHH˜XÚÙ[™™XYÈ\È[š\›Û›Y[˜\šXX›\È[™H™[˜š[H]XÚİ]š]KË™[˜ˆÛÜH™[‹™^[\XÈ™[˜[™Y]]‚‚ŠŠÜš]XØ[ÛÛ™šYİ\˜][Ûˆ]]\İ™HÙ]›ÜˆHÛÜšÚ[™È[œİ[][ÛŠŠ‚‚˜[šBTÔÔ•NÈ]\İX]Úš]K˜ÛÛ™šYËÈ›ŞH\™Ù]Ü”ÑPÔ‘UÒÑVOOÛ™Ë\˜[™ÛK\İš[™ÏˆÈÚ[™ÙHœ›ÛHH[œÙXİ\™HY˜][‘UPTÑWÕT“\Ü[]JØZ[ÜÜ[]N‹ËËË‹Ù]KÙ]X˜\ÙKÕ[š]š]K™‚“•‘ĞTWÒÑVOHÈÜ[Û˜[ÈX]™H›[šÈ›Üˆ[›Û[[İ\È•‘XØÙ\ÜÈ
˜]K[[Z]Y
B˜‚ŠŠ•ÛÛ]ÊŠˆ8 %X]™H›[šÈÈš[™HÛÛ[ˆUˆÙ]YˆÛÛÈ\™H[œİ[Y[ˆ›Û‹\İ[™\™ØØ][ÛœÎ‚‚˜[šB““PTÑVPÕUP“OB”ÕP‘’S‘T—ÑVPÕUP“OB’ÑVPÕUP“OB’ĞUSWÑVPÕUP“OB–TÑVPÕUP“OB“•PÓRWÑVPÕUP“OB•TÕÔÓÑVPÕUP“OB˜‚ˆÈÈÈKŒˆÛÛ™šYËÜØØ[—Ü›Ùš[\ËX[[‚‘Øİ[Y[ÈH™YHØØ[ˆ›Ùš[\ËˆHÜ˜Ú\İ˜]ÜˆÙ\È›İİ\œ™[H™XY\Èš[H][[YH8 %H[İÙY[Ù[\È\İY\™H™\™\Ù[H[[™Y™Z]š[ÜˆÛ˜ÙH[\Ù\È\™H[\[Y[YˆH˜]H[Z]È[™\˜][ÛœÈ\™H^™\ÜÙY[ˆÛÛ™šYËœXÙ][™ÜÈY˜][Ë‚‚ˆÈÈÈKŒÈÛÛ™šYËİÛÛØÛÛ™šYËX[[‚‘Øİ[Y[ÈÛÛ^Xİ]X›H˜[Y\Ë™\œÚ[Û‹XÚXÚÈ\™İ[Y[ËY˜][›YÜË[™\›İ™YÙ^ÛYYXÛZHYÜËˆ›İ[[YK[ØYY8 %HÛÛX[˜YÙ\˜Û\ÜÈ\È\È[™›Ü›X][Ûˆ\™ÛÙY[ˆ]ÈÕÓÓÔ‘QÒTÕ–X\İ‚‚ˆÈÈÈKÛÛ™šYËÜÙ][™ÜËX[[‚‘Øİ[Y[ÈY˜][˜[Y\È›ÜˆÙ^HÙ][™ÜËˆ›İ[[YK[ØYY8 %\ÙHØ[YH˜[Y\È\™H^™\ÜÙY\È]ÛˆY˜][È[ˆÛÛ™šYËœX‚‚ˆÈÈÈKHš]H›ŞH
œ›Û[™İš]K˜ÛÛ™šYËØ
B‚•Hš]H]ˆÙ\™\ˆ›ŞY\È[™\]Y\İÈİ\[™ÈÚ]Ø\XÈ‹ËÖÎŒWNˆ\È›ŞHÛ›HÜ\˜]\È\š[™È]™[ÜY[
œH[ˆ]˜
Kˆ]YX[œÈHœ›Û[™Ø[ˆØ[Ø\KİŒKØ\ÜÙ\ÜÛY[Ø[™š]HÚ[›ÜØ\™]È‹ËÖÎŒWNØ\KİŒKØ\ÜÙ\ÜÛY[Ø‚‚•HÙX”ÛØÚÙ]ÛY[\Ù\ÈHØ[YH›ŞH\ÈH‘TÕTK‚‚ˆÈÈÈKˆ\›Ú™XİÛ[‚ÛÛ™šYİ\™\Î‚‹H]\İ\İ]
˜XÚÙ[™İ\İØ
K\Ş[˜Ú[È[ÙH
]]Ø
K‚‹HY™˜[\ˆ
]ÛˆËŒL‹[™H[™İLÙ[XİY[\ÈKÕËÑ‹ÒKÕTĞ‹ÔËYÛ›Ü™\ÈÌLKÔÍŒËÔÍŒÊK‚‹H^\X\HÚXÚÙ\ˆ
]ÛˆËŒL‹›Û‹\İšXİYÛ›Ü™WÛZ\ÜÚ[™×Ú[\ÜÏ]YX
K‚‚‹KKB‚ˆÈÈ‹ˆ]B‚ˆÈÈÈ‹ŒH]X˜\ÙH
ÔS]JB‚•H]X˜\ÙHš[H\ÈXÚİ]š]KÙ]KÙ]X˜\ÙKÕ[š]š]K™˜ˆ]\ÈÜ™X]Y]]ÛX]XØ[HH[š]ÙŠ
XÛˆš\œİİ\\Yˆ]Ù\È›İ^\İˆØÚ[XHX[˜YÙ[Y[\ÈÜ™X]WØ[
›İ[[XšXÈZYÜ˜][ÛœÊKˆHZYÜ˜][ÛœËØ\™XİÜH^\İÈ]ÛÛZ[œÈ›ÈZYÜ˜][Ûˆš[\È8 %ØÚ[XHÚ[™Ù\È™\]Z\™HX[X[X›H[\˜][ÛœÈÜˆ]X˜\ÙH™XÜ™X][Û‹‚‚•™YH]X˜\ÙHš[\È^\İÛˆ\ÚÎ‚‹H[š]š]K™˜8 %HXİ]™H]X˜\ÙH
X]Ú\ÈÛÛ™šYËœXY˜][T“
K‚‹HXÚİ]š]K™˜8 %œ›ÛH[ˆX\›Y\ˆ˜[Z[™È]\˜][ÛÈ›İ™Y™\™[˜ÙY[ˆİ\œ™[ÛÙK‚‹HØØ[˜\™˜8 %œ›ÛHHÜšYÚ[˜[›Ú™Xİ˜[YNÈ›İ™Y™\™[˜ÙY[ˆİ\œ™[ÛÙK‚‚ˆÈÈÈ‹Œˆ]šY[˜ÙHš[\Â‚”İÜ™Y]]KÙ]šY[˜ÙKŞØ\ÜÙ\ÜÛY[ØÛÙ_KŞÙš[™[™×ÚYKŞÙš[[˜[Y_XˆÜ™Ø[š^™YH\ÜÙ\ÜÛY[ÛÙK[ˆHš[™[™ÈQˆH]šY[˜ÙWÛX[˜YÙ\‹œX™]\›œÈH™[]]™H]]\ÈİÜ™Y[ˆH]šY[˜ÙK™š[WÜ]ˆÛÛ[[‹ˆHXœÛÛ]H]\È™XÛÛœİXİYH™\[™[™ÈÙ][™ÜË™]šY[˜ÙWÙ\˜‚‚ˆÈÈÈ‹ŒÈ™\ÜÂ‚”İÜ™Y]]KÜ™\ÜËŞØ\ÜÙ\ÜÛY[ØÛÙ_KŞÜ™\ÜØÛÙ_WİÓŸKœ˜ˆH™\Ü™š[WÜ]ˆÛÛ[[ˆİÜ™\ÈHXœÛÛ]H]ˆˆš[\È\™HÙ\™YšXHİ™X[Z[™Ô™\ÜÛœÙXœ›ÛHHÜ™\ÜËŞÚYKÙİÛ›ØY[™Ú[‚‚ˆÈÈÈ‹ÙÜÂ‚“ÙÈš[Nˆ]KÛÙÜËÕ[š]š]K›ÙØˆ›İ]Y]LP‹ÙY\[™ÈH˜XÚİ\ËˆHÙÙÚ[™×ØÛÛ™šYËœX›Ü›X]ÈXXÚ[™H\Î‚‚˜ŒŒKLKLMULŒŒS‘“È[š]š]K˜ÛÜ™K›Ü˜Ú\İ˜]Üˆ\ÜÙ\ÜÛY[	Û˜[YIÈİ\Y˜‚•\™\\HÙÙÙ\œÈ
]šXÛÜ›‹˜XØÙ\ÜØÜ[[Ú[^K™[™Ú[™X
H\™Hİ\™\ÜÙYÈĞT“’S‘Ø]™[‚‚ˆÈÈÈ‹HÕ‘HØXÚB‚“ØØ]Y]]KØİ™WØØXÚKØ‚‹HÚ\ØWÚÙ]‹šœÛÛ˜8 %[ÒTĞHÑUˆØ][ÙÈ\ÈİÛ›ØYY”ÓÓ‹‚‹HÚÙ^]ÛÜ™KšœÛÛ‹™Ş˜8 %•‘ÙX\˜Ú™\İ[È\ˆÙ^]ÛÜ™Şš\XÛÛ\™\ÜÙY‚‚•Y˜][ÈÈİ\œÈ›Üˆ›İˆHØXÚH\™XİÜH\ÈÜ™X]YÛˆ[X[™H›İÕ‘HÛY[[Ù[\Ë‚‚ˆÈÈÈ‹ˆ]H›İÈİ[[X\B‚˜’™\ÜÛœÙHXY\œËĞ›ÙBˆ8¡¤Â•XÚ›ÛÙŞH]Xİ[Ûˆ
]XİÙœ›ÛWÚXY\œË]XİÙœ›ÛWØ›ÙJBˆ8¡¤Âœ™\İ[Û›Ü›X[^™\‹œ\œÚ\İİXÚ›ÛÙŞJ
H8¡¤ˆXÚ›ÛÙÚY\ÈX›B‚”İX™š[™\ˆİ]]
”ÓÓ“
Bˆ8¡¤Â”İX™ÛXZ[Ø[™Y]HØš™XİÂˆ8¡¤Âœ™\İ[Û›Ü›X[^™\‹œ\œÚ\İÜİX™ÛXZ[—ØØ[™Y]J
H8¡¤ˆ\ÜÙ]ÈX›B‚’Ø][˜KÜ›Ø›İËÜÚ][X\[ˆ8¡¤Â‘\ØÛİ™\™Y[™Ú[Øš™XİÂˆ8¡¤Âœ™\İ[Û›Ü›X[^™\‹œ\œÚ\İÙ[™Ú[

H8¡¤ˆ[™Ú[ÈX›B‚”ÙXİ\š]HXY\ˆÈÓÔ”ÈÈÛÛÚÚYHÚXÚÜÂˆ8¡¤Â“›Ü›X[^™Yš[™[™ÈØš™XİÂˆ8¡¤Â™š[™[™×Û›Ü›X[^™\‹œ\œÚ\İÙš[™[™Ê
H8¡¤ˆš[™[™ÜÈX›H
š[™[™×ØÛÙHHTS““ŠB‚™š[™[™ÜÈX›H8¡¤ˆ™\ÜÙ]KœH8¡¤ˆ—ÙÙ[™\˜]Ü‹œH8¡¤ˆ]KÜ™\ÜËË‹‹œ‚˜‚‹KKB‚ˆÈÈËˆØÜš\È[™]]ÛX][Û‚‚ˆÈÈÈØÜš\ËÜÙ]\İÚ[™İÜËœÌX‚ŠŠ”\œÜÙNŠŠˆÛ™K\ÚİÚ[™İÜÈÙ]\‚ŠŠ•šYÙÙ\™YNŠŠˆX[X[^Xİ][Ûˆ
—ØÜš\×Ù]\İÚ[™İÜËœÌXœ›ÛH›Ú™Xİ›Ûİ
K‚ŠŠ•Ú]]Ù\ÎŠŠ‚ŒKˆÚXÚÜÈ]ÛˆËŒLŠÈ\È[ˆU‚Œ‹ˆÚXÚÜÈ›ÙKšœÈN
È\È[ˆU‚ŒËˆÜ™X]\È™[˜Ú]]Ûˆ[H™[ˆ™[˜Yˆ]Ù\Û‰İ^\İ‚ˆ[œİ[È]Ûˆ\[™[˜ÚY\Îˆ™[—ØÜš\×\™^H[œİ[\ˆ™\]Z\™[Y[Ë‚Kˆ[œİ[È›ÙKšœÈ\[™[˜ÚY\ÎˆÙœ›Û[™	‰ˆœH[œİ[K[YØXŞK\Y\‹Y\Ø‚‹ˆ[š]X[^™\ÈH]X˜\ÙNˆ™[—ØÜš\×]Û‹™^HØÜš\×[š]X[^™WÙ]X˜\ÙKœX‚ËˆÛÜY\È™[‹™^[\XÈ™[˜Yˆ™[˜Ù\Û‰İ^\İ‚ŠŠ“İ]]ÎŠŠˆHÛÛ™šYİ\™Y[š\›Û›Y[™XYHÈ[‹‚ŠŠ‘\[™[˜ÚY\ÎŠŠˆ]ÛˆËŒLŠË›ÙKšœÈN
Ë‚‚ˆÈÈÈØÜš\ËÜÙ]\Û[^œÚ‚ŠŠ”\œÜÙNŠŠˆÛ™K\Úİ[^ÛXXÓÔÈÙ]\‚ŠŠ•šYÙÙ\™YNŠŠˆX[X[^Xİ][Ûˆ
˜\ÚØÜš\ËÜÙ]\Û[^œÚ
K‚ŠŠ•Ú]]Ù\ÎŠŠˆØ[YH\ÈÙ]\İÚ[™İÜËœÌX]\Ù\È˜\Ú[™]ÛŒØÈ™[‹Øš[‹Ü\‚ŠŠ“İ]]ÎŠŠˆHÛÛ™šYİ\™Y[š\›Û›Y[™XYHÈ[‹‚‚ˆÈÈÈØÜš\ËÜ[—ÛØØ[œX‚ŠŠ”\œÜÙNŠŠˆİ\H˜XÚÙ[™Ù\™\‹‚ŠŠ•šYÙÙ\™YNŠŠˆX[X[^Xİ][Ûˆ
™[—ØÜš\×]Û‹™^HØÜš\×[—ÛØØ[œHËK\ÜHËK\™[ØYX
K‚ŠŠ•Ú]]Ù\ÎŠŠ‚‹HYÈH›Ú™Xİ›ÛİÈŞ\Ëœ]‚‹H\œÙ\ÈKZÜİK\ÜK\™[ØYÓH\™İ[Y[Ë‚‹HØ[È]šXÛÜ›‹œ[Š˜˜XÚÙ[™›XZ[˜\‹‹‹ŠX‚ŠŠ’[œ]ÎŠŠˆÜ[Û˜[K\Ü
Y˜][ÈÈÙ][™ÜË˜\ÜÜ
KK\™[ØY›YË‚ŠŠ“İ]]ÎŠŠˆ[›š[™È˜XÚÙ[™Ù\™\‹‚ŠŠ‘\[™[˜ÚY\ÎŠŠˆ]šXÛÜ›˜˜XÚÙ[™›XZ[˜\‚‚ˆÈÈÈØÜš\ËÚ[š]X[^™WÙ]X˜\ÙKœX‚ŠŠ”\œÜÙNŠŠˆÜ™X]H[]X˜\ÙHX›\È[™ÙYYY˜][\ÜÙ][™ÜØ›İÜË‚ŠŠ•šYÙÙ\™YNŠŠˆÙ]\ØÜš\ËÜˆX[X[K‚ŠŠ•Ú]]Ù\ÎŠŠ‚ŒKˆØ[ÈÙ][™ÜË™[œİ\™WÙ\™XİÜšY\Ê
XÈÜ™X]H]H\™XİÜšY\Ë‚Œ‹ˆØ[È[š]ÙŠ
XÈ[ˆ˜\ÙK›Y]Y]K˜Ü™X]WØ[‚ŒËˆÙYYÈLY˜][\Ù][™ÜØ›İÜÈ
[YKØØ[ˆ›Ùš[K˜]H[Z]Ë]ËŠHYˆ^HÛ‰İ[™XYH^\İ‚ŠŠ“İ]]ÎŠŠˆ]KÙ]X˜\ÙKÕ[š]š]K™˜Ú]ØÚ[XH[™ÙYY]K‚ŠŠ‘\[™[˜ÚY\ÎŠŠˆ[˜XÚÙ[™[Ù[È]\İ™H[\ÜX›K‚‚ˆÈÈÈØÜš\ËØÚXÚ×İÛÛËœX‚ŠŠ”\œÜÙNŠŠˆ™KY›YÚÚXÚÈ›Üˆ^\›˜[ÙXİ\š]HÛÛË‚ŠŠ•šYÙÙ\™YNŠŠˆX[X[^Xİ][Ûˆ™Y›Ü™Hİ\[™ÈH\XØ][Û‹‚ŠŠ•Ú]]Ù\ÎŠŠˆ[œİ[X]\ÈÛÛX[˜YÙ\˜Ø[ÈÚXÚ×Ø[İÛÛÊ
X[™š[ÈH›Ü›X]YšXÚX›HÚİÚ[™ÈÛÛ˜[YK]˜Z[Xš[]Hİ]\Ë™\œÚ[ÛˆÜˆ\œ›Ü‹[™]›Ü›H›İ\Ë‚ŠŠ“İ]]ÎŠŠˆÛÛœÛÛHX›K‚ŠŠ‘\[™[˜ÚY\ÎŠŠˆšXÚXœ˜\K[^\›˜[ÛÛÈÜ[Û˜[K‚‚ˆÈÈÈØÜš\ËØÚXÚ×Ù‹œX‚ŠŠ”\œÜÙNŠŠˆ]ZXÚÈXYÙÚ[™È[œÜXİ[ÛˆÙˆH]™H]X˜\ÙK‚ŠŠ•šYÙÙ\™YNŠŠˆX[X[^Xİ][Ûˆ\š[™ÈXYÙÚ[™Ë‚ŠŠ•Ú]]Ù\ÎŠŠˆ[œÈ™YH˜]ÈÔS]Y\šY\È[™š[È™\İ[Îˆ\İH\ÜÙ\ÜÛY[Ë\İMHØØ[ˆ›ØœÈ
Ú]\œ›ÜˆY\ÜØYÙ\ÊK\İLXİ]š]HÙÜË‚ŠŠ“İ]]ÎŠŠˆÛÛœÛÛH^‚‚ˆÈÈÈ[—İ\İË˜˜]‚ŠŠ”\œÜÙNŠŠˆÚ[™İÜÈÛÛ™[šY[˜ÙHÜ˜\\ˆ›ÜˆH\İİZ]K‚ŠŠ•šYÙÙ\™YNŠŠˆX[X[^Xİ][Ûˆ
[—İ\İË˜˜]
K‚ŠŠ•Ú]]Ù\ÎŠŠˆÙÙ‰_™˜[ˆ™[—ØÜš\×]Û‹™^H[H]\İ˜XÚÙ[™\İ×	J˜ŠŠ“›İNŠŠˆ[H]\İ\™İ[Y[È
K™Ë‹]˜ZÈ\İÛ˜[YX
HØ[ˆ™H\[™Y‚‚ˆÈÈÈØÜš\ËÙ]—ØÛÛ™šY×İ\İœX[™ØÜš\ËÙ]—Ü›Ø™Wİ\İœX‚•\ÙHš[\È^\İ[ˆHØÜš\È\™XİÜH]\™H]™[ÜY[[\œÈ\ÙY\š[™ÈHZ[\Ù\Ë›İ\ÙˆHØİ[Y[YÙ]\Üˆ\Ş[Y[›İËˆ^H\X\ˆÈ™H™]Z[™YØÜš\Èœ›ÛH]™[ÜY[]\˜][ÛœÈ˜]\ˆ[ˆXZ[Z[™Y][]Y\Ë‚‚‹KKB‚ˆÈÈˆXÚšXØ[\˜Ú]Xİ\™H[™ÛÛ\Û™[™[][ÛœÚ\Â‚ˆÈÈÈŒHYÚS]™[Ş\İ[H\˜Ú]Xİ\™B‚˜Y\›XZY™Ü˜\‚ˆ\Ù\–È•\Ù\ˆ
œ›İÜÙ\ŠH—Bˆ‘VÈ‘œ›Û[™”™XXİ
È\TØÜš\›ØØ[ÜİLMÌÈ—Bˆ‘VÈ˜XÚÙ[™‘˜\İTH
È]šXÛÜ›—–ÎŒWN—Bˆ–È”ÔS]W•[š]š]K™ˆ—Bˆ”ÖÈ“ØØ[š[\Ş\İ[W™]KÙ]šY[˜ÙW™]KÜ™\Ü×™]KÛÙÜÈ—Bˆ•‘È“•‘TW›™›š\İ™Ûİˆ—BˆÑU–ÈÒTĞHÑU—˜Ú\ØK™Ûİˆ—BˆÛÛÖÈ‘^\›˜[ÛÛ×››X\ÈİX™š[™\—šÈØ][˜W˜\ÈXÛZH—B‚ˆ\Ù\ˆKOŸ’Ÿ‘Bˆ‘HKOŸ’Ø\KİŒH
›ŞYY
HŸ‘Bˆ‘HKOŸ•ÙX”ÛØÚÙ]ÜÎ‹Ëø )‹İÜÈŸ‘Bˆ‘HKOŸ”ÔS
\Ş[˜ÊHŸ‚ˆ‘HKOŸ™š[HKÓÈŸ”Âˆ‘HKOŸ’È
Ü[Û˜[
HŸ•‘ˆ‘HKOŸ’È
Ü[Û˜[
HŸÑU‚ˆ‘HKOŸœİXœ›ØÙ\ÜÈŸÛÛÂ˜‚ˆÈÈÈŒˆœ›Û[™[™˜XÚÙ[™[\˜Xİ[Û‚‚˜Y\›XZYœÙ\]Y[˜ÙQXYÜ˜[Bˆ\XÚ\[H\È\Ù\‚ˆ\XÚ\[‘H\È™XXİœ›Û[™
LMÌÊBˆ\XÚ\[‘H\Èš]H›ŞBˆ\XÚ\[‘H\È˜\İTH˜XÚÙ[™

Bˆ\XÚ\[ˆ\ÈÔS]B‚ˆKO‘‘Nˆ˜]šYØ]HÈØ\ÜÙ\ÜÛY[ËÛ™]Âˆ‘KO•‘NˆÔÕØ\KİŒKØ\ÜÙ\ÜÛY[Âˆ‘KO‘NˆÔÕØ\KİŒKØ\ÜÙ\ÜÛY[Âˆ‘KO‘ˆS”ÑT•\ÜÙ\ÜÛY[
ÈØÛÜWÙ[šY\Âˆ‹KO‘Nˆ\ÜÙ\ÜÛY[™XÛÜ™ˆ‘KKO•‘NˆŒH\ÜÙ\ÜÛY[™\ÜÛœÙH”ÓÓ‚ˆ‘KKO‘‘NˆŒH\ÜÙ\ÜÛY[™\ÜÛœÙH”ÓÓ‚ˆ‘KO•Nˆ™Y\™XİÈØ\ÜÙ\ÜÛY[ËÎšY‚ˆKO‘‘NˆÛXÚÈ”İ\ØØ[ˆ‚ˆ‘KO•‘NˆÔÕØ\KİŒKØ\ÜÙ\ÜÛY[ËÎšYÜØØ[œÂˆ‘KO‘NˆÔÕØ\KİŒKØ\ÜÙ\ÜÛY[ËÎšYÜØØ[œÂˆ‘KO‘ˆS”ÑT•ØØ[—Ú›Øˆ
Ü˜Ú\İ˜]ÜŠBˆ‘KO‘Nˆ›Ø“X[˜YÙ\‹œİX›Z]
Ü˜Ú\İ˜]Ü‹œ[Š
JBˆ‘KKO‘‘NˆŒˆÈ›Ø—ÚYİ]\Îˆœ[›š[™ÈˆB‚ˆ‘KO‘NˆÔÈØ\KİŒKØ\ÜÙ\ÜÛY[ËÎšYİÜÂˆÛÜ]™\HˆÙXÛÛ™ÈÚ[H[›š[™Âˆ‘KO‘ˆÑSPÕØØ[—Ú›ØœËXİ]š]WÛÙÜÂˆ‘KKO‘‘Nˆ›ÙÜ™\ÜÔÛ˜\Úİ”ÓÓˆ\Úˆ‘KO•Nˆ\]H›ÙÜ™\ÜÈRBˆ[™‚ˆ‘KO‘NˆÜ˜Ú\İ˜]Üˆ[œÈ\Ù\Âˆ‘KO‘ˆS”ÑT•\ÜÙ]Ë[™Ú[Ëš[™[™ÜÂˆ‘KKO‘‘Nˆš[˜[Û˜\Úİ
İ]\Îˆ˜ÛÛ\]YŠBˆ‘KO‘NˆÛÜÙHÙX”ÛØÚÙ]˜‚ˆÈÈÈŒÈ˜XÚÙ[™[\›˜[\˜Ú]Xİ\™B‚˜Y\›XZY™Ü˜\‚ˆ›İ]\ÖÈTH›İ]\×ŒLˆ›İ]\œÈ—BˆØÚ[X\ÖÈ”Y[XÈØÚ[X\×œ™\]Y\İÜ™\ÜÛœÙH˜[Y][Ûˆ—Bˆ™\ÜÖÈ”™\ÜÚ]ÜšY\×\ÜÙ\ÜÛY[™\×‘š[™[™Ô™\È—Bˆ[Ù[ÖÈ“Ô“H[Ù[×ŒLˆÔS[Ú[^HX›\È—Bˆ–È”ÔS]H—B‚ˆ›İ]\ÈKOŸ˜[Y]HÚ]ŸØÚ[X\Âˆ›İ]\ÈKOŸœ]Y\HšXHŸ™\ÜÂˆ™\ÜÈKOŸ\ÙHŸ[Ù[Âˆ[Ù[ÈKOŸœ\œÚ\İY[ˆŸ‚‚ˆ›İ]\ÈKOŸœİ\ØØ[ˆŸ“VÈ’›Ø“X[˜YÙ\—˜\Ş[˜Ú[È\ÚÜÈ—Bˆ“HKOŸœ[œÈŸÜ˜ÚÈ\ÜÙ\ÜÛY[Ü˜Ú\İ˜]Ü—\Ù\È—B‚ˆÜ˜ÚKOŸ”\ÙHHŸ–È•\™Ù]˜[Y]Üˆ—BˆÜ˜ÚKOŸ”\ÙHHŸÓVÈ”ØÛÜSX[˜YÙ\ˆ—BˆÜ˜ÚKOŸ”\ÙHˆŸÑÈ”İX™ÛXZ[‘\ØÛİ™\W¸¡¤ˆİX™š[™\Y\\ˆ—BˆÜ˜ÚKOŸ”\ÙH‹ÈŸÈ“]™RÜİ]Xİ[Û—¸¡¤ˆY\\ˆ—BˆÜ˜ÚKOŸ”\ÙHÈŸÈ•XÚ›ÛÙŞQ]Xİ[Ûˆ—BˆÜ˜ÚKOŸ”\ÙHŸSVÈ‘[™Ú[X\\—¸¡¤ˆØ][˜PY\\ˆ—BˆÜ˜ÚKOŸ”\ÙHHŸÒÈ”ÙXİ\š]RXY\œÈ—BˆÜ˜ÚKOŸ”\ÙHHŸĞVÈÛÛÚÚYP\ÜÙ\ÜÛY[ÓÔ”Ğ\ÜÙ\ÜÛY[”™Y\™Xİ\ÜÙ\ÜÛY[’[™›Ñ\ØÛÜİ\™H—B‚ˆÜ˜ÚKOŸœ\œÚ\İšXHŸ“–È”™\İ[›Ü›X[^™\ˆ—BˆÜ˜ÚKOŸœ\œÚ\İšXHŸ“–È‘š[™[™Ó›Ü›X[^™\—•TS““ˆÛÙ\È—BˆÜ˜ÚKOŸ›ÙÈšXHŸU•È‘]™[X[˜YÙ\—Xİ]š]SÙÈ›İÜÈ—B‚ˆ›İ]\ÈKOŸ™Ù[™\˜]HŸ‘ÖÈ”™\ÜÙ[™\˜]Üˆ—Bˆ‘ÈKOŸ˜Z[]HŸ‘È”™\Ü]H—Bˆ‘KOŸœ]Y\HŸ™\ÜÂˆ‘ÈKOŸ™Ù[™\˜]HˆŸÖÈ”‘Ù[™\˜]Ü—”™\ÜXˆ—B˜‚ˆÈÈÈ]H›İÈXYÜ˜[B‚˜Y\›XZY™›İØÚ\ˆÕÈ•\™Ù]T“—Bˆ–È•\™Ù]˜[Y]Ü—‘”È™\ÛÛ][Ûˆ
ÈØÚ[YHÚXÚÈ—BˆÓVÈ”ØÛÜSX[˜YÙ\—œØÛÜHÛ˜\Úİ—BˆÑÈ”İX™š[™\—œİX™ÛXZ[ˆØ[™Y]\È—BˆÈš›Ø™W“]™RÜİ™\İ[—BˆÈ•XÚ›ÛÙŞH]Xİ[Û—šXY\‹Ø›ÙHš[™Ù\œš[[™È—BˆĞUÈ’Ø][˜H
È›Ø›İË
ÈÚ][X\‘\ØÛİ™\™Y[™Ú[È—BˆÒÒÖÈÛÛ™šYÈÚXÚÜ×œÙXİ\š]HXY\œËÛÛÚÚY\ËÓÔ”Ë™Y\™XİÈ—Bˆ•‘È“•‘THÈØXÚWÕ‘H™XÛÜ™È—BˆTÔÑUÖÈ˜\ÜÙ]ÈX›H—BˆTÖÈ™[™Ú[ÈX›H—BˆPÒÖÈXÚ›ÛÙÚY\ÈX›H—Bˆ’S‘S‘ÔÖÈ™š[™[™ÜÈX›W•TS““ˆ—BˆÓÕ‘TQÑVÈ˜Ûİ™\˜YÙWÙ[šY\ÈX›H—Bˆ‘TÔ•ÖÈ”ˆ™\Ü™]KÜ™\ÜËÈ—B‚ˆÕKOˆ‚ˆˆKOŸ˜[YŸÓBˆÓHKOŸš[‹\ØÛÜHÚXÚÈŸÑˆÑKOŸœ\œÚ\İÜİX™ÛXZ[—ØØ[™Y]HŸTÔÑUÂˆÓHKOŸœ›Ø™HŸˆKOŸœ\œÚ\İÛ]™WÚÜİŸTÔÑUÂˆKOŸšXY\œËØ›ÙHŸˆKOŸœ\œÚ\İİXÚ›ÛÙŞHŸPÒÂˆÓHKOŸ˜Ü˜]ÛŸĞUˆĞUKOŸœ\œÚ\İÙ[™Ú[ŸTÂˆKOŸšXY\œÈŸÒÒÂˆÒÒÈKOŸœ\œÚ\İÙš[™[™Ü×Ø˜]ÚŸ’S‘S‘ÔÂˆPÒÈKOŸ›˜[YH
È™\œÚ[ÛˆŸ•‘ˆ•‘KOŸÕ‘HX]Ú\ÈŸ’S‘S‘ÔÂˆ’S‘S‘ÔÈKOˆ‘TÔ•ÂˆPÒÈKOˆ‘TÔ•ÂˆTÔÑUÈKOˆ‘TÔ•ÂˆTÈKOˆ‘TÔ•ÂˆÓÕ‘TQÑHKOˆ‘TÔ•Â˜‚ˆÈÈÈH\XØ][Ûˆİ\\[™^Xİ][Ûˆ›İÂ‚˜Y\›XZY™›İØÚ\ˆÕT•È]šXÛÜ›ˆİ\È˜XÚÙ[™ÛXZ[‹œN˜\—BˆT”ÖÈœÙ][™ÜË™[œİ\™WÙ\™XİÜšY\Ê
W˜Ü™X]H]H\™XİÜšY\È—BˆÑÖÈ˜ÛÛ™šYİ\™WÛÙÙÚ[™Ê
Wœ›İ][™Èš[H
ÈÛÛœÛÛH—BˆS’U–Èš[š]ÙŠ
W˜\ÙK›Y]Y]K˜Ü™X]WØ[—Bˆ‘PÓÕ‘T–Èœ™XÛİ™\—Üİ[WÚ›ØœÊ
W›X\šÈ•S“’S‘È8¡¤ˆRSQ—Bˆ‘PQVÈ‘˜\İTH\™XYW›\İ[š[™ÈÛˆÎŒWN—B‚ˆ”QÈ›œH[ˆ]—•š]H]ˆÙ\™\ˆÛˆLMÌÈ—Bˆ“ÖVÈ•š]H›ŞY\ÈØ\H8¡¤ˆ—Bˆ”“ÕÔÑT–È•\Ù\ˆÜ[œÈœ›İÜÙ\—š‹ËÌLËŒŒŒNLMÌÈ—B‚ˆÕT•KOˆT”ÈKOˆÑÈKOˆS’UˆKOˆ‘PÓÕ‘TˆKOˆ‘PQBˆ”QKOˆ“ÖBˆ“ÖHKOˆ‘PQBˆ”“ÕÔÑTˆKOˆ“ÖB‚ˆÒUÕÓ–È”ÒQÒS•Èİ›
ĞÈ—BˆĞSÑSÈš›K˜Ø[˜Ù[Ø[

W˜Ø[˜Ù[\Ş[˜Ú[È\ÚÜÈ—BˆÓ‘VÈ]šXÛÜ›ˆİÜÈ—BˆÒUÕÓˆKOˆĞSÑSKOˆÓ‘B˜‚ˆÈÈÈˆØÜš\[™]]ÛX][Ûˆ^Xİ][Ûˆ›İÂ‚˜Y\›XZY™›İØÚ\‚ˆÓÓ‘VÈÛÛ™H™\ÜÚ]ÜW˜ÙXÚİ]š]H—BˆÑUTÈ”[ˆÙ]\ØÜš\œÙ]\İÚ[™İÜËœÌHÔ—œÙ]\Û[^œÚ—Bˆ‘S•–È”]Ûˆ™[ˆÜ™X]Y‹™[‹È—BˆTÖÈœ\[œİ[\ˆ™\]Z\™[Y[Ë›œH[œİ[[ˆœ›Û[™È—BˆS’U–Èš[š]X[^™WÙ]X˜\ÙKœW˜Ü™X]\È[š]š]K™—œÙYYÈ\ÜÙ][™ÜÈ—BˆÕS•–È‹™[ˆš[HÜ™X]Y™œ›ÛH™[‹™^[\H—B‚ˆÓÓ‘HKOˆÑUTKOˆ‘S•ˆKOˆTÈKOˆS’UˆKOˆÕS•‚‚ˆ•S—Ğ‘VÈœ[—ÛØØ[œHK\ÜK\™[ØY—Bˆ•S—Ñ‘VÈ˜Ùœ›Û[™	‰ˆœH[ˆ]ˆ—B‚ˆÕS•ˆKOˆ•S—Ğ‘BˆÕS•ˆKOˆ•S—Ñ‘B‚ˆÒPÒ×ÕÈ˜ÚXÚ×İÛÛËœW™\šYH^\›˜[ÛÛÈ—BˆÒPÒ×Ñ–È˜ÚXÚ×Ù‹œWš[œÜXİ]X˜\ÙHÛÛ[È—B‚ˆ•S—Ğ‘HKOˆÒPÒ×Õˆ•S—Ğ‘HKOˆÒPÒ×Ñ‚˜‚‹KKB‚ˆÈÈKˆ[™]ËQ[™^Xİ][ÛˆØ[İ›İYÚ‚ˆÈÈÈİ\Nˆ[š]X[Ù]\[™™\™\]Z\Ú]\Â‚ŠŠ”™\™\]Z\Ú]\ÎŠŠ‚‹H]ÛˆËŒLˆÜˆ]\‚‹H›ÙKšœÈNÜˆ]\‚‹HœB‚ŠŠ“Ü[Û˜[^\›˜[ÛÛÊŠˆ
\XØ][Ûˆ[œÈÚ]İ][K]\Ù\ÈÚ[™HÚÚ\YİØ\›™Y
N‚‹HİX™š[™\ˆ
İX™ÛXZ[ˆ\ØÛİ™\JB‹H›Ú™Xİ\ØÛİ™\KÚ
›Øš[™ÊB‹HØ][˜H
ÙXˆÜ˜]Û[™ÊB‹H›X\
™]ÛÜšÈ\ØÛİ™\JB‹HÕĞTÔT
›İİ\œ™[HÚ\™Y8 %›ÈY\\ŠB‹HXÛZH
›İİ\œ™[HÚ\™Y8 %›ÈY\\ŠB‚ˆÈÈÈİ\ˆ\[™[˜ŞH[œİ[][Û‚‚˜İÙ\œÚ[ˆÈÚ[™İÜÂ‹—ØÜš\×Ù]\İÚ[™İÜËœÌB˜‚˜˜\ÚˆÈ[^ÛXXÓÔÂ˜˜\ÚØÜš\ËÜÙ]\Û[^œÚ˜‚•\ÈÜ™X]\È™[‹Ø[œİ[È]ÛˆXÚØYÙ\Èœ›ÛH™\]Z\™[Y[Ë[œİ[È›ÙKšœÈXÚØYÙ\È[ˆœ›Û[™Û›ÙWÛ[Ù[\ËØÜ™X]\È[š]š]K™˜ÙYYÈY˜][Ù][™ÜË[™ÛÜY\È™[‹™^[\XÈ™[˜‚‚ŠŠ‘Y]™[˜
ŠˆÈÙ]]Z[š[][N‚˜[šBTÔÔ•N”ÑPÔ‘UÒÑVOOÛ™Ë\˜[™ÛK\İš[™Ï‚˜‚ˆÈÈÈİ\ÎˆÛÛ™šYİ\˜][ÛˆØY[™Â‚“Ûˆ˜XÚÙ[™İ\˜XÚÙ[™ØÛÛ™šYËœX	ÜÈÙ][™ÜØÛ\ÜÈ
[š\š][™Èœ›ÛHY[X×ÜÙ][™ÜË˜\ÙTÙ][™ÜØ
H™XYÈXÚİ]š]KË™[˜ˆHÙ][™ÜØÚ[™Û]Ûˆ\È[\ÜY›İYÚİ]H\XØ][ÛˆšXHœ›ÛH˜XÚÙ[™˜ÛÛ™šYÈ[\ÜÙ][™ÜØ‚‚ˆÈÈÈİ\ˆ\XØ][Ûˆ[š]X[^˜][Ûˆ8 %˜XÚÙ[™İ\\‚˜İÙ\œÚ[‹—™[—ØÜš\×]Û‹™^HØÜš\×[—ÛØØ[œHK\ÜK\™[ØY˜‚ŠŠ‘^Xİ][Ûˆ˜XÙNŠŠ‚ŒKˆ[—ÛØØ[œX8¡¤ˆ]šXÛÜ›‹œ[Š˜˜XÚÙ[™›XZ[˜\‹ÜİHŒH‹ÜN™[ØYUYJXŒ‹ˆ]šXÛÜ›ˆ[\ÜÈ˜XÚÙ[™ÛXZ[‹œX[™Ø[ÈÜ™X]WØ\

X‚ŒËˆÜ™X]WØ\

X™YÚ\İ\œÈÓÔ”Ë˜]H[Z][™Ë[™[Lˆ›İ]\œË‚ˆ]šXÛÜ›ˆšYÙÙ\œÈHY™\Ü[˜\Ş[˜ÈÛÛ^X[˜YÙ\‰ÜÈİ\\›ØÚË‚KˆÙ][™ÜË™[œİ\™WÙ\™XİÜšY\Ê
XÜ™X]\È[HZ\ÜÚ[™È]KØİX™\™XİÜšY\Ë‚‹ˆÛÛ™šYİ\™WÛÙÙÚ[™Ê
XÙ]È\ÛÛœÛÛH
È›İ][™Èš[H[™\œË‚Ëˆ[š]ÙŠ
X[œÈ˜\ÙK›Y]Y]K˜Ü™X]WØ[8 %Ü™X]\È[ÔS]HX›\ÈYˆXœÙ[‚ˆ™XÛİ™\—Üİ[WÚ›ØœÊ
X]Y\šY\È›Üˆ•S“’S‘È\ÜÙ\ÜÛY[ËÚ›ØœÈ[™X\šÜÈ[HRSQ‚KˆTH\È›İÈ]™H]‹ËÖÎŒWNØ\KİŒX‚‚ˆÈÈÈİ\Nˆœ›Û[™İ\\‚˜İÙ\œÚ[˜ÙXÚİ]š]Wœ›Û[™›œH[ˆ]‚˜‚ŠŠ‘^Xİ][Ûˆ˜XÙNŠŠ‚ŒKˆš]Xİ\ÈH]™[ÜY[Ù\™\ˆÛˆ‹ËÌLËŒŒŒNLMÌØ‚Œ‹ˆš]H™XYÈš]K˜ÛÛ™šYËØˆÛÛ™šYİ\™\È›ŞH
Ø\X8¡¤ˆ‹ËÖÎŒWN
K‚ŒËˆ\TØÜš\ÛÛ\[][Ûˆ™YÚ[œÈ
Tˆ›Üˆ]™[ÜY[
K‚ˆ[™^š[ØYÈÜ˜ËÛXZ[‹ŞšXHHTÈ[Ù[H[HÚ[‚Kˆ™XXİ™[™\œÈ\Ï˜ÚXÚ[İ[Èœ›İÜÙ\”›İ]\˜[™›İ]\Ï˜‚‚ˆÈÈÈİ\ˆ\Ù\ˆÜ™X]\È[ˆ\ÜÙ\ÜÛY[‚ŒKˆ\Ù\ˆ˜]šYØ]\ÈÈ‹ËÌLËŒŒŒNLMÌØ8¡¤ˆ\Ú›Ø\™‚Œ‹ˆ\Ú›Ø\™Ø[ÈÑUØ\KİŒKØ\ÜÙ\ÜÛY[ËÜİ]Ø[™ÑUØ\KİŒKÙš[™[™ÜËÜÙ]™\š]K\İ]Ø8 %›İ›ŞYYÈH˜XÚÙ[™‚ŒËˆ\Ù\ˆÛXÚÜÈ“™]È\ÜÙ\ÜÛY[ˆ8¡¤ˆ\ÜÙ\ÜÛY[ËŞ™[™\œÈ™]Ğ\ÜÙ\ÜÛY[Ş‚ˆ\Ù\ˆš[È›Ü›HšY[Îˆ˜[YKÜ™Ø[š^˜][Û‹Î‹ËÙ^[\K˜ÛÛXİYÚ[™Ë\ÜÚ]™HØØ[ˆ›Ùš[KÚXÚÜÈ]]Üš^˜][ÛˆÚXÚØ›Ş‚Kˆ™]Ğ\ÜÙ\ÜÛY[ŞØ[È\ÜÙ\ÜÛY[Ù\šXÙK˜Ü™X]J^[ØY
X8¡¤ˆÔÕØ\KİŒKØ\ÜÙ\ÜÛY[Ø‚‹ˆ˜XÚÙ[™\ÜÙ\ÜÛY[ËœN˜Ü™X]WØ\ÜÙ\ÜÛY[

X‚ˆH˜[Y]\È\ÜÙ\ÜÛY[Ü™X]XØÚ[XHšXHY[XË‚ˆHÙ[™\˜]\È\ÜÙ\ÜÛY[ØÛÙHH•TLŒKPPÑQˆ˜‚ˆHØ[È\ÜÙ\ÜÛY[™\ÜÚ]ÜK˜Ü™X]J]JX8¡¤ˆS”ÑT•S•È\ÜÙ\ÜÛY[Ø‚ˆHÜ™X]\ÈØÛÜQ[X›İÜÈœ›ÛH^[ØYœØÛÜWÙ[šY\Ø
Üˆ]]ËXYÈH\™Ù]ÛXZ[ˆYˆ›È[šY\ÈÙ\™HÚ]™[ŠK‚ˆH™KY™]Ú\ÈH[™XÛÜ™Ú]Ù[Xİ[›ØY›Üˆ™[]YØÛÜH[šY\Ë‚ˆH™]\›œÈ\ÜÙ\ÜÛY[™\ÜÛœÙX”ÓÓˆ
ŒJK‚Ëˆœ›Û[™™Y\™XİÈÈØ\ÜÙ\ÜÛY[ËŞÚYX‚‚ˆÈÈÈİ\Îˆ\Ù\ˆİ\ÈHØØ[‚‚ŒKˆ\ÜÙ\ÜÛY[]Z[ËŞ™[™\œÈH]Z[YÙKˆYˆİ]\È\È[™[™ØÚİÜÈ”İ\ØØ[ˆˆ]Û‹‚Œ‹ˆ\Ù\ˆÛÛ™š\›\È]]Üš^˜][Ûˆ\ÈÚXÚÙYÛXÚÜÈ”İ\ØØ[ˆ‹‚ŒËˆ\ÜÙ\ÜÛY[Ù\šXÙKœİ\ØØ[ŠY
X8¡¤ˆÔÕØ\KİŒKØ\ÜÙ\ÜÛY[ËŞÚYKÜØØ[œØ‚ˆ˜XÚÙ[™ØØ[œËœNœİ\ÜØØ[Š
X‚ˆHØYÈ\ÜÙ\ÜÛY[ÚXÚÜÈ]]Üš^˜][Û—ØÛÛ™š\›YYOHYX‚ˆHÜ™X]\ÈHØØ[’›Ø˜›İÈ
[Ù[H›Ü˜Ú\İ˜]Üˆ˜İ]\ÈS‘S‘Ø
K‚ˆHÜ™X]\È[ˆXİ]š]SÙØ›İÈ
ØØ[—Ü]Y]YY
K‚ˆH\]\È\ÜÙ\ÜÛY[İ]\ÈÈ•S“’S‘Ø™Y›Ü™HİX›Z][™È
]›ÚYÈ˜XÙHÛÛ™][ÛŠK‚ˆH[œİ[X]\È\ÜÙ\ÜÛY[Ü˜Ú\İ˜]ÜŠ\ÜÙ\ÜÛY[ÚY\Ş[˜ÔÙ\ÜÚ[Û“ØØ[›Ø—ÚY
X‚ˆHØ[È›KœİX›Z]
›Ø—ÚYÜ˜Ú\İ˜]Ü‹œ[Š
JX‚ˆH™]\›œÈŒˆÈY\ÜØYÙNˆ”ØØ[ˆİ\Y‹›Ø—ÚYX‚Kˆœ›Û[™Ü[œÈH›ÙÜ™\ÜÈÙX”ÛØÚÙ]›İYÚHš]H›ŞK‚‚ˆÈÈÈİ\ˆÜ˜Ú\İ˜]Üˆ^Xİ]\È\Ù\Â‚•HÜ˜Ú\İ˜]Ü‹œ[Š
XÛÜ›İ][™H[œÈ\È[ˆ\Ş[˜Ú[È˜XÚÙÜ›İ[™\ÚÎ‚‚ŠŠ”\ÙHH
ØÛÜH˜[Y][ÛŠNŠŠ‚‹H\™Ù]˜[Y]Ü‹˜[Y]JšÎ‹ËÙ^[\K˜ÛÛHŠX™\ÛÛ™\È”ËÚXÚÜÈØÚ[YK›ØÚÜÈY]Y]HTË‚‹HØÛÜSX[˜YÙ\‹˜[Y]Wİ\›
šÎ‹ËÙ^[\K˜ÛÛHŠXÚXÚÜÈYØZ[œİØÛÜH[šY\Ë‚‹HØ]™\ÈÛ˜\ÚİÙˆØÛÜH[šY\ÈÈ\ÜÙ\ÜÛY[œØÛÜWÜÛ˜\Úİ‚‹HÜ™X]\È[™X\šÜÈØØ[’›Ø˜›ÜˆœØÛÜWİ˜[Y][Ûˆˆ\ÈÓÓTUQ‚‹HÛÛ[Z]ÈÈ‹‚‚ŠŠ”\ÙHˆ
™XÛÛ›˜Z\ÜØ[˜ÙJNŠŠ‚‹HØ[È\ØÛİ™\—ÜİX™ÛXZ[œÊšÎ‹ËÙ^[\K˜ÛÛH‹ØÛÜWÛX[˜YÙ\ŠX‚ˆHYˆİX™š[™\ˆ[œİ[Yˆ[œÈİX™š[™\ˆY^[\K˜ÛÛHZœÛÛˆ\Ú[[‚ˆH›ÜˆXXÚ™\İ[ˆÚXÚÜÈØÛÜWÛX[˜YÙ\‹š\×Ú[—ÜØÛÜJ
X‚ˆHØ[È™\İ[Û›Ü›X[^™\‹œ\œÚ\İÜİX™ÛXZ[—ØØ[™Y]J‹\ÜÙ\ÜÛY[ÚYØ[™Y]JX8¡¤ˆS”ÑT•S•È\ÜÙ]Ø‚‹HØ[È›Ø™WÚÜİ
šÎ‹ËÙ^[\K˜ÛÛHŠXšXHY\\˜‚ˆHYˆÓH[œİ[Yˆ[œÈ]HÎ‹ËÙ^[\K˜ÛÛHZœÛÛˆ\Ú[[]]H]XÚY]Xİ8 )˜‚ˆH˜[È˜XÚÈÈ]ÛˆXœ˜\K‚ˆH™]\›œÈ]™RÜİ™\İ[
™XXÚX›OUYKİ]\×ØÛÙOLŒ]Ox )‹ÙXœÙ\™\x )ŠX‚ˆHØ[È\œÚ\İÛ]™WÚÜİ

X8¡¤ˆS”ÑT•S•È\ÜÙ]Ø‚‹HÛÛ[Z]Ë‚‚ŠŠ”\ÙHÈ
XÚ›ÛÙŞH]Xİ[ÛŠNŠŠ‚‹HØ[È›Ø™WÚÜİ

XYØZ[ˆÈÙ]™\ÜÛœÙHXY\œË‚‹HØ[È]XİÙœ›ÛWÚXY\œÊXY\œÊX[™]XİÙœ›ÛWÚÛİ]]
\ÜÙ]
X‚‹H›ÜˆXXÚXÚ›ÛÙŞQ]Xİ[Û˜ˆØ[È\œÚ\İİXÚ›ÛÙŞJ
X8¡¤ˆS”ÑT•S•ÈXÚ›ÛÙÚY\Ø‚‹HÛÛ[Z]Ë‚‚ŠŠ”\ÙH
[™Ú[X\[™ÊNŠŠ‚‹HØ[ÈX\Ù[™Ú[Ê\™Ù]ØÛÜWÛX[˜YÙ\‹\LËX^İ\›ÏML
X‚ˆHÙ™]ÚÜ›Ø›İÊ
X8¡¤ˆÑUÎ‹ËÙ^[\K˜ÛÛKÜ›Ø›İË‚ˆHÙ™]ÚÜÚ][X\

X8¡¤ˆÑUÎ‹ËÙ^[\K˜ÛÛKÜÚ][X\[‚ˆHÜ[—ÚØ][˜J
X8 %YˆØ][˜H[œİ[Yˆ[œÈØ][˜H]HÎ‹ËÙ^[\K˜ÛÛHYÈZœÛÛˆ8 )˜‚‹H›ÜˆXXÚ\ØÛİ™\™Y[™Ú[ˆØ[È\œÚ\İÙ[™Ú[

X8¡¤ˆS”ÑT•S•È[™Ú[Ø‚‹HÛÛ[Z]Ë‚‚ŠŠ”\ÙHH
ÛÛ™šYİ\˜][Ûˆ\ÜÙ\ÜÛY[
NŠŠ‚‹HØ[È›Ø™WÚÜİ

X[™™]Ú\ÈH™\ÜÛœÙH›ÙHÚ]\Ş[˜ĞÛY[™Ù]
\™Ù]
X‚‹H[œÈ[š]™HÚXÚÈ[˜İ[ÛœÈÛˆXY\œÈ[™›ÙN‚ˆHÚXÚ×ÜÙXİ\š]WÚXY\œÊXY\œË\™Ù]\×ÚÊX8¡¤ˆ\ÈLÈXY\‘š[™[™ØØš™XİË‚ˆHÚXÚ×ØÛÛÚÚY\ÊXY\œË\™Ù]\×ÚÊX‚ˆH]ØZ]ÚXÚ×ØÛÜœÊ\™Ù]
X8 %Ù[™ÈÜ˜YYÜšYÚ[ˆ›Ø™\Ë‚ˆH]ØZ]ÚXÚ×Ü™Y\™XİÊ\™Ù]
X‚ˆH]ØZ]ÚXÚ×Ú[™›Ü›X][Û—Ù\ØÛÜİ\™J\™Ù]XY\œË›ÙJX‚‹H›ÜˆXXÚ™\İ[ˆÜ˜\È[ˆ›Ü›X[^™Yš[™[™Ø[™Ø[Èš[™[™×Û›Ü›X[^™\‹œ\œÚ\İÙš[™[™Ê
X‚ˆH\ÜÚYÛœÈš[™[™×ØÛÙHH•TLH˜TLˆ˜]Ë‚ˆHÙ]È˜[Y][Û—Üİ]\ÈHœİ[X[˜‚ˆHY\XØ]\ÈH
]KY™™XİYÙ[™Ú[
X‚‹HÛÛ[Z]Ë‚‚ŠŠ”\ÙHˆ
[™\˜Xš[]H\ÜÙ\ÜÛY[
NŠŠˆ˜Z\Ù\È\ÙTÚÚ\YˆX\šÙYÒÒTQ^Xİ][ÛˆÛÛ[Y\Ë‚‚ŠŠ”\ÙHÈ
™\İ[›Ü›X[^˜][ÛŠNŠŠˆÛİ[È\ÜÙ]Ë[™Ú[ËXÚ›ÛÙÚY\Èœ›ÛH‹ˆÙÜÈİ[[X\K‚‚ŠŠ”\ÙH
˜[Y][Ûˆ™]šY]ÊNŠŠˆÙÜÈ™š[™[™ÜÈ™XYH›ÜˆX[X[™]šY]Ëˆ‚‚ŠŠ\ÜÙ\ÜÛY[ÛÛ\][ÛŠŠˆ\]\È\ÜÙ\ÜÛY[œİ]\ÈH˜ÛÛ\]Y˜ÛÛ\]YØ]H›İÊ
X‚‚ˆÈÈÈİ\NˆÙX”ÛØÚÙ]›ÙÜ™\ÜÈ[]™\B‚•Ú[H\Ù\È[‹H˜XÚÙ[™	ÜÈ›ÙÜ™\ÜËœNœ›ÙÜ™\Ü×İÙXœÛØÚÙ]

X\Ú\ÈH›ÙÜ™\ÜÔÛ˜\Úİ”ÓÓˆ]™\HˆÙXÛÛ™Î‚‹H\ÜÙ\ÜÛY[İ]\È[™Y]Y]K‚‹H\ÙHX™[È\œ˜^K‚‹H\‹Z›Øˆİ]\Ë\˜][Û‹\œ›Ü‹‚‹H\İŒXİ]š]HÙÈ[šY\Ë‚‹H\×Û]™X›ÛÛX[ˆœ›ÛH›Kš\×Ü[›š[™ÊÜ˜Ú\İ˜]Ü—Ú›Ø—ÚY
X‚‚•Ú[ˆH\ÜÙ\ÜÛY[™XXÚ\ÈH\›Z[˜[İ]\È
ÛÛ\]Y˜Z[YØ[˜Ù[Y
KHÙX”ÛØÚÙ][™\ˆÛÜÙ\ÈHÛÛ›™Xİ[Û‹‚‚ˆÈÈÈİ\Lˆ\Ù\ˆ™]šY]ÜÈš[™[™ÜÂ‚ŒKˆ\Ù\ˆ˜]šYØ]\ÈÈÙš[™[™ÜÏØ\ÜÙ\ÜÛY[ÚY^ÚYX‚Œ‹ˆš[™[™ÔÙ\šXÙK›\İ
È\ÜÙ\ÜÛY[ÚYJX8¡¤ˆÑUØ\KİŒKÙš[™[™ÜÏØ\ÜÙ\ÜÛY[ÚY^ÚYX‚ŒËˆ˜XÚÙ[™š[™[™ÜËœN›\İÙš[™[™ÜÊ
X]Y\šY\Èš[™[™Ô™\ÜÚ]ÜK™Ù]Ø[

X‚ˆ\Ù\ˆÛXÚÜÈHš[™[™È8¡¤ˆš[™[™Ñ]Z[Ş‚Kˆ\Ù\ˆ˜[Y]\ÎˆÔÕØ\KİŒKÙš[™[™ÜËŞÚYKİ˜[Y]Oİ˜[Y][Û—Üİ]\ÏXÛÛ™š\›YY	œ™]šY]Ù\P[XÙX‚‹ˆ˜XÚÙ[™\]\Èš[™[™Ë˜[Y][Û—Üİ]\Øš[™[™Ë˜[Y]YØ]š[™[™Ëœ™]šY]Ù\˜‚‚ˆÈÈÈİ\LNˆˆ™\ÜÙ[™\˜][Û‚‚ŒKˆ\Ù\ˆ˜]šYØ]\ÈÈÜ™\ÜØ‚Œ‹ˆ\Ù\ˆš[ÈHÙ[™\˜]H›Ü›Nˆ™\Ü\H[İXÚšXØ[™\\™YKÛ\ÜÚYšXØ][Û‹‚ŒËˆÔÕØ\KİŒKØ\ÜÙ\ÜÛY[ËŞÚYKÜ™\ÜØÚ]È™\Üİ\K™\\™YØKÛ\ÜÚYšXØ][ÛˆX‚ˆ˜XÚÙ[™™\ÜËœN˜Ü™X]WÜ™\Ü

X8¡¤ˆØ[ÈÙ[™\˜]WÜ™\Ü
‹\ÜÙ\ÜÛY[ÚY‹‹ŠX‚Kˆ™\ÜÙÙ[™\˜]Ü‹œX‚ˆHÜ™X]\È™\Üˆ›İÈ
İ]\ÈÑS‘TUS‘Ø
K‚ˆHØ[ÈZ[Ü™\ÜÙ]J
X8 %]Y\šY\È\ÜÙ\ÜÛY[Ëš[™[™ÜËXÚ›ÛÙÚY\Ë\ÜÙ]Ë[™Ú[ËÛİ™\˜YÙK‚ˆHØ[ÈÙ[™\˜]WÜŠ™\ÜÙ]Kİ]]Ü]
X8 %™\ÜXˆZ[ÈM‹‚ˆHØ[È˜[Y]WÜ™\Ü

X8 %ÚXÚÜÈˆÚ^™Hˆ[™İXİ\™K‚ˆHÛÛ\]\ÈÒKLM‹Ù]È™\Üœİ]\ÈH˜ÛÛ\]Y˜™\Ü™š[WÜ]‚‹ˆ\Ù\ˆİÛ›ØYÎˆÑUØ\KİŒKÜ™\ÜËŞÚYKÙİÛ›ØY8¡¤ˆİ™X[Z[™Ô™\ÜÛœÙXÙˆHˆš[K‚‚ˆÈÈÈİ\Lˆ\XØ][ÛˆÚ]İÛ‚‚ŒKˆ\Ù\ˆ™\ÜÙ\Èİ›
ĞÈ[ˆH\›Z[˜[[›š[™È[—ÛØØ[œX‚Œ‹ˆ]šXÛÜ›ˆ™XÙZ]™\ÈÒQÒS•šYÙÙ\œÈHY™\Ü[˜Ú]İÛˆ›ØÚË‚ŒËˆ›K˜Ø[˜Ù[Ø[

XØ[È\ÚË˜Ø[˜Ù[

XÛˆ]™\H[›š[™È\Ş[˜Ú[È\ÚË‚ˆ[H[›š[™ÈÜ˜Ú\İ˜]ÜˆØ]Ú\È\Ş[˜Ú[ËØ[˜Ù[Y\œ›Ü˜X\šÜÈ]Èİ\œ™[\ÙKØ\ÜÙ\ÜÛY[\ÈĞSÑSQ[™ÛÛ[Z]Ë‚Kˆ]šXÛÜ›ˆÛÜÙ\È[ÛÛ›™Xİ[ÛœÈ[™^]Ë‚‚‹KKB‚ˆÈÈLˆ\[™[˜ÚY\È[™XÚ›ÛÙŞHİXÚÂ‚ˆÈÈÈ]Ûˆ˜XÚÙ[™‚ŸXÚØYÙH™\œÚ[Ûˆ\œÜÙHŸKKKKKKKK_KKKKKKKK_KKKKKKKK_Ÿ˜\İ\XŒLLKŒ‘TÕTHœ˜[Y]ÛÜšÎÈ\Ş[˜È™\]Y\İ[™[™ÎÈÜ[THÙ[™\˜][ÛˆŸ]šXÛÜ›–Üİ[™\™XŒKŒTÑÒHÙ\™\È[œÈ˜\İTNÈÜİ[™\™XYÈØ]Úš[\È›ÜˆK\™[ØYŸ]Û‹[][\\ŒH™\]Z\™YH˜\İTH›Üˆ›Ü›H]H[™š[H\ØYÈŸÙXœÛØÚÙ]ØL‹ŒÙX”ÛØÚÙ]İ\Ü›ÜˆH›ÙÜ™\ÜÈ\Ú[™Ú[ŸY[XØ‹ËŒH™\]Y\İÜ™\ÜÛœÙH˜[Y][ÛÈØÚ[XHÙ[™\˜][ÛÈÙ][™ÜÈŸY[XË\Ù][™ÜØ‹Œ‹ŒHØYÈÙ][™ÜÈœ›ÛH[š\›Û›Y[˜\šXX›\È[™™[˜š[\ÈŸÜ[[Ú[^X‹ŒŒÌÔ“H[™\Ş[˜ÈÙ\ÜÚ[ÛˆX[˜YÙ[Y[Ÿ[[XšXØKŒLËŒH]X˜\ÙHZYÜ˜][ÛˆÛÛ
[œİ[Y]›ÈZYÜ˜][ÛœÈÜš][ŠHŸZ[ÜÜ[]XŒŒŒ\Ş[˜ÈÔS]Hš]™\ˆ\ÙYHÔS[Ú[^HŸŒËŒ\Ş[˜ÈÛY[\ÙY›Üˆ[İ]›İ[™›Øš[™È
]Ûˆ˜[˜XÚÊHŸ™\ÜX˜Œ‹ŒˆÙ[™\˜][Ûˆ
M^[İ]X›\ËĞËXY\œËÙ›Ûİ\œÊHŸ[İØLŒËŒ[XYÙH[™[™È\[™[˜ŞHÙˆ™\ÜXˆŸ\™ÛÛŒ‹XÙ™šXŒËŒKŒ\™ÛÛŒšY\ÜİÛÜ™\Ú[™È
[\ÜY[ˆ™\]Z\™[Y[ËÈ›İY]\ÙY[ˆ›İ]\ÊHŸ]Û‹Z›ÜÙVØÜ\ÙÜ˜\WXËŒËŒ•Õ[™[™È
[\ÜYÈ›İY]\ÙY›Üˆ]]›İ]\ÊHŸ]Û‹Yİ[˜KŒŒH™[˜š[HØY[™È
\ÙYHY[XË\Ù][™ÜØ
HŸ^X[[‹ŒŒHPSS\œÚ[™È
›Üˆ]\™HPSSÛÛ™šYÈØY[™ÊHŸÛXÚØŒKÈÓH\™İ[Y[[™[™È
\ÙYH]šXÛÜ›ŠHŸšXÚLËËŒH\›Z[˜[›Ü›X][™È
\ÙYHÚXÚ×İÛÛËœX
HŸ[˜XÚ]XŒËŒ™]HÙÚXÈ
[\ÜYÈ›İİ\œ™[H\ÙY
HŸ]\İŒ‹Œ\İ[›™\ˆŸ]\İX\Ş[˜Ú[ØŒŒËˆ\Ş[˜È\İİ\ÜŸ]\İXÛİ˜KŒŒ\İÛİ™\˜YÙHYX\İ\™[Y[ŸY™˜˜\İ]Ûˆ[\ˆŸ^\XKŒLŒİ]XÈ\HÚXÚÙ\ˆ‚ˆÈÈÈ˜]˜TØÜš\Èœ›Û[™‚ŸXÚØYÙH™\œÚ[Ûˆ\œÜÙHŸKKKKKKKK_KKKKKKKK_KKKKKKKK_Ÿ™XXİNŒËŒHRHÛÛ\Û™[œ˜[Y]ÛÜšÈŸ™XXİYÛXNŒËŒH™XXİÓH™[™\™\ˆŸ™XXİ\›İ]\‹YÛXËŒNˆÛY[\ÚYH›İ][™ÈŸZ[Ú[™ÜÜØËŒNH][]KYš\œİÔÔÈœ˜[Y]ÛÜšÈŸ]]Ü™Yš^\˜LËŒÔÔÈ™[™Üˆ™Yš^]]ÛX][Ûˆ
ÜİÔÔÈYÚ[ŠHŸÜİÜÜØKŒÌÈÔÔÈ˜[œÙ›Ü›X][Ûˆ\[[™HŸXÚYK\™XXİKÍËŒXÛÛˆÛÛ\Û™[ÈŸ^[ÜØKŒŒKŒHÛY[
\İY\È\[™[˜ŞNÈ\KØ\Ù\È™]Ú[œİXY
HŸš]XKŒLZ[ÛÛ]ˆÙ\™\‹TˆŸ\\ØÜš\K‹Œˆ\TØÜš\ÛÛ\[\ˆŸš]ZœËÜYÚ[‹\™XXİŒËŒÈš]HYÚ[ˆ›Üˆ™XXİ˜\İ™Yœ™\ÚŸ\Û[KŒLËŒ˜]˜TØÜš\Õ\TØÜš\[\ˆ‚ˆÈÈÈ[[YH™\]Z\™[Y[Â‚Ÿ™\]Z\™[Y[™\œÚ[Ûˆ›İ\ÈŸKKKKKKKKKKK_KKKKKKKK_KKKKKK_Ÿ]ÛˆËŒLŠÈX]Úİ][Y[È[™İˆ›Û™X[š[ÛˆŞ[^Ÿ›ÙKšœÈN
ÈTÓH[Ù[Hİ\ÜŸœH
[™YÚ]›ÙKšœÊHŸÔS]H
[™YÚ]]ÛŠH›È^\›˜[]X˜\ÙHÙ\™\ˆ™YYY‚ˆÈÈÈ^\›˜[ÙXİ\š]HÛÛÈ
Ü[Û˜[
B‚ŸÛÛ™\œÚ[Ûˆ]›Ü›H\œÜÙHŸKKKKK_KKKKKKKK_KKKKKKKKK_KKKKKKKK_ŸİX™š[™\ˆ]\İÚ[‹Ó[^ÛXXÓÔÈ\ÜÚ]™HİX™ÛXZ[ˆ\ØÛİ™\HŸ
›Ú™Xİ\ØÛİ™\JH]\İÚ[‹Ó[^ÛXXÓÔÈ›Øš[™È[™XÚ›ÛÙŞH]Xİ[ÛˆŸØ][˜H]\İÚ[‹Ó[^ÛXXÓÔÈÙXˆÜ˜]Û[™È[™[™Ú[\ØÛİ™\HŸ›X\Ë
ÈÚ[‹Ó[^ÛXXÓÔÈ™]ÛÜšÈ[™Ü\ØÛİ™\HŸÕĞTÔT‹ŒM
ÈÚ[‹Ó[^
™\]Z\™\È˜]˜JHÙXˆ\XØ][ÛˆØØ[›š[™È
›İY]Ú\™Y
HŸXÛZH]\İÚ[‹Ó[^ÛXXÓÔÈ[\]KX˜\ÙY[™\˜Xš[]H]Xİ[Ûˆ
›İY]Ú\™Y
HŸ\İÜÛœÚ]\İ[^ÕÔÓˆ
˜\Ú
HÈÛÛ™šYİ\˜][Ûˆ\ÜÙ\ÜÛY[
›İY][\[Y[Y
H‚‹KKB‚ˆÈÈLKˆ]™[Ü\ˆİZYB‚ˆÈÈÈ™\™\]Z\Ú]\Â‚•™\šYH™Y›Ü™HÙ]\‚‚˜İÙ\œÚ[œ]ÛˆK]™\œÚ[ÛˆÈ]\İ™HËŒL‹ÜˆYÚ\‚››ÙHK]™\œÚ[ÛˆÈ]\İ™HNÜˆYÚ\‚›œHK]™\œÚ[Û‚˜‚ˆÈÈÈ[š]X[Ù]\‚ŠŠ•Ú[™İÜÎŠŠ‚˜İÙ\œÚ[˜ÙÎ—\Ù\œ×Ø[˜Ú]X]\—Û™Qš]™W\ÚİÜ˜\XÚİ]š]B‹—ØÜš\×Ù]\İÚ[™İÜËœÌB˜‚ŠŠ“[^ŠŠ‚˜˜\Ú˜ÙÜ]İËÛ˜\ÒXÚİ]š]B˜˜\ÚØÜš\ËÜÙ]\Û[^œÚ˜‚›İØÜš\ÈÜ™X]H™[˜[œİ[]Ûˆ[™›ÙKšœÈ\[™[˜ÚY\Ë[š]X[^™HH]X˜\ÙK[™Ü™X]H™[˜‚‚ˆÈÈÈ[š\›Û›Y[ÛÛ™šYİ\˜][Û‚‚‘Y]XÚİ]š]KË™[˜‚‚˜[šBTÔÔ•NÈ]\İX]Úš]K˜ÛÛ™šYËÈ›ŞH\™Ù]”ÑPÔ‘UÒÑVO\™\XÙK]Ú][Û™Ë\˜[™ÛK\İš[™Â“Ñ×ÓU‘SRS‘“ÈÈP•QÈ›Üˆ™\˜›ÜÙHİ]]“•‘ĞTWÒÑVOHÈÜ[Û˜[ˆÙ]œ›ÛHÎ‹ËÛ™›š\İ™Ûİ‹Ù]™[Ü\œËÜ™\]Y\İX[‹X\KZÙ^B˜‚ˆÈÈÈİÈÈ[ˆH˜XÚÙ[™‚˜İÙ\œÚ[ˆÈœ›ÛHXÚİ]š]KÈ\™XİÜN‚‹—™[—ØÜš\×]Û‹™^HØÜš\×[—ÛØØ[œHK\ÜK\™[ØY˜‚•HK\™[ØY›YÈ[˜X›\È]]Ë\™[ØYÛˆš[HÚ[™Ù\È
]™[ÜY[Û›JK‚‚˜XÚÙ[™\È]˜Z[X›H]ˆ‹ËÖÎŒWNTHØİ[Y[][Ûˆ‹ËÖÎŒWNØ\KÙØÜØ‚ˆÈÈÈİÈÈ[ˆHœ›Û[™‚’[ˆHÙ\\˜]H\›Z[˜[‚‚˜İÙ\œÚ[˜ÙXÚİ]š]Wœ›Û[™›œH[ˆ]‚˜‚‘œ›Û[™\È]˜Z[X›H]ˆ‹ËÌLËŒŒŒNLMÌØ‚ˆÈÈÈİÈÈ^Xİ]H[\Ü[ØÜš\Â‚˜İÙ\œÚ[ˆÈÚXÚÈ^\›˜[ÛÛ]˜Z[Xš[]B‹—™[—ØÜš\×]Û‹™^HØÜš\×ÚXÚ×İÛÛËœB‚ˆÈ[œÜXİH]X˜\ÙH
XYÙÚ[™ÊB‹—™[—ØÜš\×]Û‹™^HØÜš\×ÚXÚ×Ù‹œB‚ˆÈ™KZ[š]X[^™HH]X˜\ÙH
Ü™X]\ÈX›\È
È™\ÙYYÈY˜][Ë›Û‹Y\İXİ]™JB‹—™[—ØÜš\×]Û‹™^HØÜš\×[š]X[^™WÙ]X˜\ÙKœB˜‚ˆÈÈÈİÈÈ[ˆ\İÂ‚˜İÙ\œÚ[ˆÈ[˜XÚÙ[™\İÂ‹—™[—ØÜš\×]Û‹™^H[H]\İ˜XÚÙ[™\İ×]‚‚ˆÈÜˆ\ÙHHÛÛ™[šY[˜ÙH˜]Úš[N‚œ[—İ\İË˜˜]]‚‚ˆÈÜXÚYšXÈ\İ[Ù[N‚‹—™[—ØÜš\×]Û‹™^H[H]\İ˜XÚÙ[™\İ×[š]\İÜØÛÜWÛX[˜YÙ\‹œH]‚‚ˆÈÚ]Ûİ™\˜YÙN‚‹—™[—ØÜš\×]Û‹™^H[H]\İ˜XÚÙ[™\İ×KXÛİX˜XÚÙ[™KXÛİ‹\™\Ü]\›K[Z\ÜÚ[™Â˜‚˜İÙ\œÚ[ˆÈœ›Û[™\HÚXÚÂ˜Ùœ›Û[™›œØÈK[›Ñ[Z]‚ˆÈœ›Û[™[[™Â›œH[ˆ[˜‚ˆÈÈÈİÈÈZ[Hœ›Û[™
›ÙXİ[ÛŠB‚˜İÙ\œÚ[˜ÙXÚİ]š]Wœ›Û[™›œH[ˆZ[ˆÈİ]]ˆœ›Û[™Ù\İÂ˜‚•H›ÙXİ[ÛˆZ[›ÙXÙ\Èœ›Û[™Ù\İÚ[™^š[[™Z[šYšYY\ÜÙ]ËˆH˜XÚÙ[™Ù\È›İİ\œ™[HÙ\™H\ÙHš[\È8 %H™]™\œÙH›ŞHÜˆÙ\\˜]Hİ]XÈš[HÙ\™\ˆÛİ[™H™YYY›ÜˆH›ÙXİ[Ûˆ\Ş[Y[‚‚ˆÈÈÈ›İX›\ÚÛİ[™ÈÛÛ[[Ûˆ\ÜİY\Â‚ŠŠ˜XÚÙ[™İ\È]œ›Û[™Ø[››İ™XXÚHTNŠŠ‚‹HÛÛ™š\›HTÔÔ•N\ÈÙ][ˆ™[˜‚‹HÛÛ™š\›Hš]K˜ÛÛ™šYËØ›ŞH\™Ù]\È‹ËÖÎŒWN‚‹H™\šYHH˜XÚÙ[™\È[›š[™Îˆİ\›‹ËÖÎŒWNØ\KİŒKÚX[‚‚ŠŠ•ÙX”ÛØÚÙ]ÛÛ›™Xİ[Ûˆ˜Z[ÎŠŠ‚‹HÚXÚÈ]Hš]H›ŞH›ÜØ\™ÈÙX”ÛØÚÙ]Ë‚‹HÛÛ™š\›HH˜XÚÙ[™ÜX]Ú\Ë‚‚ŠŠ”ØØ[ˆ™]™\ˆİ\È
È›Ü˜šY[ŠNŠŠ‚‹HÛÛ™š\›H]]Üš^˜][Û—ØÛÛ™š\›YYˆYXÛˆH\ÜÙ\ÜÛY[ˆHRHÚİÜÈHØ\›š[™È˜[›™\ˆYˆ›İÛÛ™š\›YY‚‚ŠŠ”ØØ[ˆİ\È]\ÙHˆÛÛ\]\È[œİ[HÚ]›È\ÜÙ]ÎŠŠ‚‹HİX™š[™\ˆ[™ÓH\™H›İ[œİ[YˆH\ÙHİ[ÛÛ\]\È8 %]ÙÜÈ”İX™š[™\ˆ›İ[œİ[Y8 %İX™ÛXZ[ˆ\ØÛİ™\HÚÚ\Yˆ‚‹H[ˆÚXÚ×İÛÛËœXÈÙYHÚXÚÛÛÈ\™H]˜Z[X›K‚‚ŠŠ”\ÙHˆ\È[Ø^\ÈÒÒTQŠŠ‚‹H\È\È^XİYˆTÓXÛZH[YÜ˜][Ûˆ\È›İ[\[Y[YY]ˆ\ÙHˆ˜Z\Ù\È\ÙTÚÚ\Y[˜ÛÛ™][Û˜[K‚‚ŠŠ”ˆÙ[™\˜][Ûˆ˜Z[ÎŠŠ‚‹H™\ÜXˆ™\]Z\™\È]H\™Ù]š[H]™HÜš]X›KˆÚXÚÈ\›Z\ÜÚ[ÛœÈÛˆ]KÜ™\ÜËØ‚‹H[œÜXİH]KÛÙÜËÕ[š]š]K›ÙØ›ÜˆHÜXÚYšXÈ\œ›Ü‹‚‚ŠŠ˜UPTÑWÕT“Ø\›š[™ÜÈ[ˆÙÜÎŠŠ‚‹HH™[‹™^[\X\Ù\ÈÜ[]N‹ËËË‹Ù]KÙ]X˜\ÙKÕ[š]š]K™˜
›Û‹X\Ş[˜ÈÓŠKˆHÛÙH™\]Z\™\ÈÜ[]JØZ[ÜÜ[]N‹ËËø )˜ˆ[œİ\™HUPTÑWÕT“[ˆ™[˜\Ù\ÈH
ØZ[ÜÜ[]Xš]™\ˆ™Yš^‚‚ŠŠ“][\H™˜š[\È[ˆ]KÙ]X˜\ÙKØŠŠ‚‹HXÚİ]š]K™˜[™ØØ[˜\™˜\™H[\ÙYYØXŞHš[\ËˆÛ›H[š]š]K™˜\ÈXİ]™K‚‚‹KKB‚ˆÈÈL‹ˆ[\Ü[XÚšXØ[ØœÙ\˜][ÛœÂ‚ˆÈÈÈ™\šYšYY\ÜİY\Â‚ŠŠ˜XÚÙ[™Y™\ÜÎŠŠ‚’ÙY\HÛÛ™šYİ\™Y˜XÚÙ[™Üİ[™Ü[YÛ™YÚ]H›ŞH\™Ù]‚‚ŠŠ–T[™XÛZHY\\œÈ›İÚ\™YŠŠ‚˜ÛÛØÛÛ™šYËX[[ÛÛX[˜YÙ\˜HØØ[ˆ›Ùš[\Ë[™‘PQQK›Y[™Y™\™[˜ÙHÕĞTÔT[™XÛZH\Èİ\ÜY[YÜ˜][ÛœËˆ›È˜\ØY\\‹œXÜˆXÛZWØY\\‹œX^\İÈ[ˆ˜XÚÙ[™Ú[YÜ˜][ÛœËØˆ\ÙHˆÙˆHÜ˜Ú\İ˜]Üˆ[˜ÛÛ™][Û˜[H˜Z\Ù\È\ÙTÚÚ\YˆH\ÜÙ\ÜÛY[™XXÚ\ÈÓÓTUQ]H[ÜİÚYÛšYšXØ[]]ÛX]Y[™\˜Xš[]HØØ[›š[™È™]™\ˆØØİ\œË‚‚ŠŠ[[XšXÈ›İ\ÙYŠŠ‚•H[[XšXØXÚØYÙH\È[œİ[Y[™[ˆ[\HZYÜ˜][ÛœËØ\™XİÜH^\İËˆ[ØÚ[XHX[˜YÙ[Y[\Ù\È˜\ÙK›Y]Y]K˜Ü™X]WØ[Ûˆİ\\ˆ\ÈYX[œÈØÚ[XHÚ[™Ù\È™\]Z\™HZ]\ˆX[X[H›Ü[™ËÜ™XÜ™X][™ÈH]X˜\ÙHÜˆÜš][™È[[XšXÈZYÜ˜][ÛœÈH[™ˆ›ÜˆHØØ[ÛÛ\È\ÈX[˜YÙXX›K]ØÚ[XHšY™]ÙY[ˆ™\œÚ[ÛœÈ\ÈH™X[š\ÚË‚‚ŠŠ•™YHÔS]H]X˜\ÙHš[\ÎŠŠ‚˜XÚİ]š]K™˜[™ØØ[˜\™˜›İ^\İ[ˆ]KÙ]X˜\ÙKØœ›ÛHX\›Y\ˆ˜[Z[™È]\˜][ÛœËˆ™Z]\ˆ\È™Y™\™[˜ÙY[ˆİ\œ™[ÛÙKˆ^HX^HÛÛZ[ˆYİ™\ˆ\İ]H[™Úİ[™H[]YÈ]›ÚYÛÛ™\Ú[Û‹‚‚ŠŠ”›ÙÜ™\ÜÈÛÛ›™Xİ[ÛŠŠ‚•Hœ›Û[™\Ù\ÈHYÙHÜİ›ÜˆÙX”ÛØÚÙ]Ëˆ™\Ù\™HÙX”ÛØÚÙ]›ÜØ\™[™ÈÚ[ˆÚ[™Ú[™ÈH›ŞK‚‚ŠŠ˜^[ÜØXÛ\™Y][\ÙYŠŠ‚˜^[ÜØ\È\İY[ˆXÚØYÙKšœÛÛ˜\[™[˜ÚY\È[™[œİ[Y]\KØ\Ù\È˜]]™H™]ÚˆH^[ÜÈXÚØYÙHYÈLĞˆÈH[™H›Üˆ›È™X\ÛÛ‹‚‚ŠŠ‘[\HÛÛ\Û™[[™][]H\™XİÜšY\ÎŠŠ‚˜œ›Û[™ÜÜ˜ËØÛÛ\Û™[ËØ\ÜÙ\ÜÛY[ËØÚ\ËØ\Ú›Ø\™Øš[™[™ÜËØ™\ÜËØÛÚÜËØ[™][ËØ\™H[[\H\™XİÜšY\Ëˆ\ÈİYÙÙ\İÈ[›™Y][š[\[Y[YXÛÛ\ÜÚ][Ûˆ8 %İ\œ™[H[ÙÚXÈ\È[›[™Y[ÈHYÙHÛÛ\Û™[Ë‚‚ŠŠ˜\™ÛÛŒ‹XÙ™šX[™]Û‹Z›ÜÙX[\ÜY][\ÙYŠŠ‚›İXÚØYÙ\È\™H[ˆ™\]Z\™[Y[Ë[™[œİ[YˆH\XØ][Ûˆ\È›È]][XØ][Ûˆ›İ]\Ë›È•Õ\ÜİX[˜ÙK[™›È\ÜİÛÜ™\Ú[™È[ˆHİ\œ™[ÛÙX˜\ÙKˆHÙXÜ™]ÚÙ^XÙ][™È^\İÈ]\È›İ\ÙY[]Ú\™H[ˆH\XØ][ÛˆÙÚXË‚‚ŠŠ˜[˜XÚ]X[\ÜY][\ÙYŠŠ‚“\İY[ˆ™\]Z\™[Y[Ë]›İ[\ÜY[ˆ[H\XØ][Ûˆ[Ù[K‚‚ŠŠ˜[Ù[\ËÛX[X[İ\İ[™ËØ[™[Ù[\Ëİ˜[Y][Û‹Ø\™H[\NŠŠ‚•\ÙH\™XİÜšY\È^\İ]ÛÛZ[ˆ›È]Ûˆš[\ËˆHÜšYÚ[˜[ÜXÚYšXØ][Ûˆ\ØÜšX™YX[X[š[™[™ÈX[˜YÙ[Y[[™˜[Y][ÛˆÛÜšÙ›İÜË]^HÙ\™H›İ[\[Y[Y‚‚ŠŠ˜™\Ûİ\˜Ù\ËÜ™[YYX][Û—ØØ][ÙËØ[™™\Ûİ\˜Ù\ËÜØÚ[X\ËØ\™H[\NŠŠ‚”™Y™\™[˜ÙY[ˆH\™XİÜHİXİ\™HØİ[Y[][Ûˆ[™ÜšYÚ[˜[ÜXË]›ÈÛÛ[š[\ÈÙ\™HÜ™X]Y‚‚ŠŠ˜ØØ[—Ü˜]WÛ[Z]\˜›İÚ\™YŠŠ‚˜˜]WÛ[Z]\‹œX[\[Y[ÈHØØ[”˜]S[Z]\”™YÚ\İX›Üˆ\‹X\ÜÙ\ÜÛY[İ]›İ[™˜]H[Z][™ËˆHÙ][™ÜËœ™\]Y\İÜ˜]WÛ[Z]˜[YH\È\ÜÙYÈ\ØÛİ™\—ÜİX™ÛXZ[œÊ
X[™X\Ù[™Ú[Ê
X\ÈHÛÛ™šYÈ\˜[Y]\‹]HÚÙ[ˆXÚÙ]ØØ[”˜]S[Z]\˜Û\ÜÈ\È›İXİX[H\ÙY[ˆHY\\œË‚‚ˆÈÈÈİ[X[š\ÚÜÂ‚ŠŠ˜™\šYOQ˜[ÙX[ˆÛY[Ø[ÎŠŠ‚”Ù]™\˜[XÙ\È[ˆHÛÙH
K™Ë‹ÛÜœ×Ø\ÜÙ\ÜÛY[œX[™Ú[ÛX\\‹œXÛÛ™šYİ\˜][Û—Ø\ÜÙ\ÜÛY[[ˆHÜ˜Ú\İ˜]ÜŠH\ÙH\Ş[˜ĞÛY[
™\šYOQ˜[ÙJXÈ\ØX›HÈÙ\YšXØ]H™\šYšXØ][Û‹ˆ\È\ÈXØÙ\X›H›ÜˆHØØ[ÙXİ\š]H\İ[™ÈÛÛÚ\™HH\™Ù]X^H]™HÙ[‹\ÚYÛ™YÙ\YšXØ]\Ë]]YX[œÈHÛÛØ[››İ]XİÙ\Z[ˆÈ\ÜİY\È[™İ\™\ÜÙ\ÈÔÓ\™[]Yš[™[™ÜÈœ›ÛHÜÙHÛÙH]ËˆHÛÙHYÈÈ›ÜXNˆÍLXÛÛ[Y[ÈÈXÚÛ›İÛYÙH\Ë‚‚ŠŠ“›È]][XØ][ÛˆÛˆ[HTH[™Ú[ŠŠ‚•H˜XÚÙ[™\È›È]][XØ][ÛˆZY]Ø\™Kˆ[H›ØÙ\ÜÈÛˆHØ[YHXXÚ[™H]Û›İÜÈHÜØ[ˆ™XY[™[ÙYH[\ÜÙ\ÜÛY[È[™š[™[™ÜËˆ\È\ÈXØÙ\X›H›ÜˆHØØ[Üİ[Û›HÛÛ]Úİ[™HØİ[Y[YÛX\›Kˆ]Û‹Z›ÜÙX[™\™ÛÛŒ‹XÙ™šX\™H[œİ[YİYÙÙ\İ[™È]][XØ][ÛˆØ\È[›™Y‚‚ŠŠ”ÙXÜ™]Ù^H\È\™ÛÙY[ˆÛÛ™šYËœXŠŠ‚•HY˜][ÙXÜ™]ÚÙ^HH™]‹\ÙXÜ™]ZÙ^KXÚ[™ÙKZ[‹\›ÙXİ[Ûˆ˜\ÈHÙ[ZÛ›İÛˆİš[™ËˆYˆ]][XØ][Ûˆ\ÈYY]\‹\È]\İ™H›İ]YˆHİ\\Ø\›š[™ÈÚ[ˆHY˜][Ù^H\È[ˆ\ÙHÛİ[™H[[‚‚ŠŠ“›È[œ]˜[Y][ÛˆÛˆØÛÜWİ˜[YXŠŠ‚˜ØÛÜQ[PÜ™X]KœØÛÜWİ˜[YX\È˜[Y]Y\È[››İ]YÜİ‹šY[
Z[—Û[™İLKX^Û[™İLL
WX8 %Û›H[™İ\ÈÚXÚÙYˆHX[XÚ[İ\ÈÜˆZ\ØÛÛ™šYİ\™YØÛÜH[HÚ][ˆ[˜[YTÜˆÛXZ[ˆÚ[Û›H˜Z[]ØØ[ˆ[YHÚ[ˆØÛÜSX[˜YÙ\˜šY\ÈÈ\œÙH]
[™ÙÜÈHØ\›š[™ÊKˆ›È˜[Y][Ûˆ]Ü™X][Ûˆ[YH™]™[ÈØ\˜˜YÙH[šY\Ë‚‚ŠŠ“›ÈÔÔ‘ˆ›İXİ[ÛŠŠ‚”Ú[˜ÙH\™H\È›ÈÙ\ÜÚ[Û‹X˜\ÙY]][XØ][Û‹ÔÔ‘ˆ\È›İ\XØX›H›ÜˆHİ\œ™[ÛÙX˜\ÙKˆYˆ]][XØ][Ûˆ\ÈYY\Ú[™ÈÛÛÚÚY\ËÔÔ‘ˆÚÙ[œÈÚ[™H™YYY‚‚ŠŠ˜ØØ[—Ù\˜][Û—ÜÙXÛÛ™Ø[Y[İ]›İ[™›Ü˜ÙYŠŠ‚˜Ù][™ÜË›X^ÜØØ[—Ù\˜][Û—ÜÙXÛÛ™ÈHÍŒ\È\ÜÙY[ÈHØÛÜHÛ˜\Úİ]HÜ˜Ú\İ˜]ÜˆÙ\È›İÚXÚÈ[\ÙY[YH™]ÙY[ˆ\Ù\ËˆHİXÚÈÛÛİXœ›ØÙ\ÜÈØ[ˆÛH\ÜÙ\ÜÛY[[ˆ•S“’S‘Èİ]H[™Yš[š][KˆİXœ›ØÙ\ÜÈ[Y[İ]È\™H[™›Ü˜ÙY]HY\\ˆ]™[
QUSÕSQSÕU\ˆY\\ŠH]›İ]HÜ˜Ú\İ˜]Üˆ]™[‚‚‹KKB‚ˆÈÈLËˆÛÜÜØ\B‚Ÿ\›HYš[š][ÛˆŸKKKKK_KKKKKKKKKK_Ÿ
Š•T
Šˆ[™\˜Xš[]H\ÜÙ\ÜÛY[[™[™]˜][Ûˆ\İ[™ËˆH˜XİXÙHÙˆY[YZ[™È[™^Ú][™ÈÙXİ\š]HÙXZÛ™\ÜÙ\È[ˆHŞ\İ[H[™\ˆ^XÚ]]]Üš^˜][Û‹ˆŸ
Š\ÜÙ\ÜÛY[
ŠˆHÚ[™ÛHT[™ØYÙ[Y[[ˆ[š]š]KˆÛ™H\ÜÙ\ÜÛY[\ÈÛ™Hš[X\H\™Ù]T“HØÛÜKÛ™HØØ[ˆ›Ùš[K[™X^H›ÙXÙHX[Hš[™[™ÜÈ[™™\ÜËˆŸ
Š\ÜÙ\ÜÛY[ÛÙJŠˆ[š\]YH[X[‹\™XYX›HY[YšY\ˆ›Üˆ[ˆ\ÜÙ\ÜÛY[ˆ›Ü›X]ˆT^ÖQPTŸK^Í‹RVX
K™Ë‹TLŒKPLÑPÌX
KˆÙ[™\˜]YH\ÜÙ\ÜÛY[ËœN—ÙÙ[™\˜]WØÛÙJ
XˆŸ
Š‘š[™[™ÈÛÙJŠˆ[š\]YHÙ\]Y[X[Y[YšY\ˆ›ÜˆHš[™[™ÈÚ][ˆ[ˆ\ÜÙ\ÜÛY[ˆ›Ü›X]ˆTS““˜
K™Ë‹TLXTL˜
Kˆ\ÜÚYÛ™YHš[™[™×Û›Ü›X[^™\‹œN—Û™^ØÛÙJ
XˆŸ
Š”ØØ[ˆ›Ùš[JŠˆÛÛ™šYİ\˜][Ûˆ]ÛÛ›ÛÈÚ]H\ÜÙ\ÜÛY[Ù\Ëˆ™YH›Ùš[\Îˆ\ÜÚ]™X
™XY[Û›HØœÙ\˜][ÛŠKİ[™\™
ÛÛ›ÛYXİ]™H\İ[™ÊKÛÛ\™Z[œÚ]™X
^[™YXİ]™H\İ[™ÊKˆŸ
Š”ØÛÜJŠˆHÙ]Ùˆ]]Üš^™Y\™Ù]È›Üˆ[ˆ\ÜÙ\ÜÛY[ˆYš[™Y\ÈØÛÜQ[X™XÛÜ™ÈÚ]\\ÎˆÛXZ[˜Üİ˜[YX\ØY™\ÜØÚY˜\›Ü]^Û\Ú[Û˜ˆŸ
Š”ØÛÜHÛ˜\Úİ
Šˆ[ˆ[[]]X›H”ÓÓˆÛÜHÙˆH\ÜÙ\ÜÛY[	ÜÈØÛÜH[šY\ÈZÙ[ˆ]ØØ[ˆİ\ˆİÜ™Y[ˆ\ÜÙ\ÜÛY[œØÛÜWÜÛ˜\Úİˆ™]™[ÈZY\ØØ[ˆØÛÜHÚ[™Ù\Èœ›ÛHY™™Xİ[™ÈH[›š[™ÈØØ[‹ˆŸ
Š“Ü˜Ú\İ˜]ÜŠŠˆ\ÜÙ\ÜÛY[Ü˜Ú\İ˜]Ü˜Û\ÜÈ[ˆÛÜ™KÛÜ˜Ú\İ˜]Ü‹œXˆÛÛÜ™[˜]\ÈHÙ\]Y[X[^Xİ][ÛˆÙˆ[\ÜÙ\ÜÛY[\Ù\È\ÈHÚ[™ÛH\Ş[˜Ú[ÈÛÜ›İ][™KˆŸ
Š’›Ø“X[˜YÙ\ŠŠˆÛÜ™KÚ›Ø—ÛX[˜YÙ\‹œXˆ\XØ][Û‹]ÚYHÚ[™Û]Ûˆ]˜XÚÜÈ[™X[˜YÙ\È\Ş[˜Ú[È˜XÚÙÜ›İ[™\ÚÜËˆ[™›Ü˜Ù\ÈHX^ØÛÛ˜İ\œ™[Ú›ØœØ[Z]ˆŸ
Š”\ÙJŠˆÛ™Hİ\[ˆH\ÜÙ\ÜÛY[ÛÜšÙ›İÈ
K™Ë‹™XÛÛ›˜Z\ÜØ[˜ÙKXÚ›ÛÙŞH]Xİ[ÛŠKˆXXÚ\ÙHÜ™X]\ÈÛ™HØØ[’›Ø˜ˆ›İËˆŸ
Š”ØØ[’›ØŠŠˆHØØ[’›Ø˜]X˜\ÙH™XÛÜ™˜XÚÚ[™ÈH^Xİ][ÛˆÙˆÛ™H\ÜÙ\ÜÛY[\ÙKˆ\Èİ]\È
[™[™ËÜ[›š[™ËØÛÛ\]YÙ˜Z[YÜÚÚ\YØØ[˜Ù[Y
K[Z[™Ë[™[ˆ\œ›ÜˆY\ÜØYÙKˆŸ
Š“›Ü›X[^™Yš[™[™ÊŠˆš[™[™×Û›Ü›X[^™\‹“›Ü›X[^™Yš[™[™Ø]XÛ\ÜËˆHÛÛ[[Ûˆ[\›˜[›Ü›X]›ÜˆHš[™[™È™Y›Ü™H]\ÈÜš][ˆÈH]X˜\ÙKˆ[\ÜÙ\ÜÛY[[Ù[\È›ÙXÙH\È›Ü›X]ˆŸ
Š”\ÙTÚÚ\Y
Šˆ]Ûˆ^Ù\[Ûˆ˜Z\ÙYH[ˆÜ˜Ú\İ˜]Üˆ\ÙH]\È[[[Û˜[H›İY][\[Y[Y
Üˆ›İ\XØX›JKˆH\ÙH\ÈX\šÙYÒÒTQ[™^Xİ][ÛˆÛÛ[Y\ËˆŸ
Š”ØÛÜU˜[Y][Û‘\œ›ÜŠŠˆ]Ûˆ^Ù\[Ûˆ˜Z\ÙYHØÛÜSX[˜YÙ\˜Üˆ\™Ù]˜[Y]Ü˜Ú[ˆHT“˜Z[ÈØÛÜHÜˆİXİ\˜[˜[Y][Û‹ˆÛ›H˜Z\ÙY[ˆ\ÙHNÈØ]\Ù\ÈH[\™H\ÜÙ\ÜÛY[È˜Z[ˆŸ
ŠXİ]š]SÙÊŠˆHİXİ\™Y]™[[HÜš][ˆÈHXİ]š]WÛÙÜØX›HH]™[X[˜YÙ\˜ˆXXÚÙÈ\È[ˆ]™[İ\XY\ÜØYÙX[™Ù]™\š]XˆÚİÛˆ[ˆHRH›ÙÜ™\ÜÈ[™[ˆŸ
Š“]™RÜİ™\İ[
Šˆ]XÛ\ÜÈœ›ÛH]™WÚÜİÙ]Xİ[Û‹œXˆÛÛZ[œÈH™\ÜÛœÙHY]Y]H›ÜˆH›Ø™YT“ˆİ]\ÈÛÙK]KÙ\™\ˆXY\‹XÚ›ÛÙÚY\Ë™\ÜÛœÙHXY\œËˆŸ
Š”İX™ÛXZ[Ø[™Y]JŠˆ]XÛ\ÜÈœ›ÛHİX™ÛXZ[—Ù\ØÛİ™\KœXˆ™\™\Ù[ÈÛ™HİX™ÛXZ[ˆ›İ[™HİX™š[™\ˆÚ][ˆ[—ÜØÛÜX›YËˆ™]™\ˆ]]ÛX]XØ[H™XÛÛY\È[ˆ]]Üš^™Y\™Ù]ˆŸ
Š‘\ØÛİ™\™Y[™Ú[
Šˆ]XÛ\ÜÈœ›ÛH[™Ú[ÛX\\‹œXˆ™\™\Ù[ÈÛ™HT“\ØÛİ™\™YHÜ˜]Û[™Ë›Ø›İËÜˆÚ][X\ˆ\ÈT“]Y]Ùİ]\ÈÛÙK\ØÛİ™\HÛİ\˜ÙKˆŸ
Š•XÚ›ÛÙŞQ]Xİ[ÛŠŠˆ]XÛ\ÜÈœ›ÛHXÚ›ÛÙŞWÙ]Xİ[Û‹œXˆÛ™H]XİYXÚ›ÛÙŞHÚ]˜[YK™\œÚ[Û‹ÛÛ™šY[˜ÙK]šY[˜ÙK[™]Xİ[ÛˆÛİ\˜ÙKˆŸ
Š‘^Xİ]]™Hİ[[X\JŠˆHÚÜˆ™\Ü\H
^Xİ]]™WÜİ[[X\X
HÛÛZ[š[™ÎˆÛİ™\‹ĞË^Xİ]]™Hİ[[X\Kš\ÚÈX›K[™™[YYX][Ûˆ›ØYX\ˆ›È]Z[Yš[™[™ÈÙXİ[ÛœËˆŸ
Š‘[XÚšXØ[
ŠˆHÛÛ\]Hˆ™\Ü\H
[İXÚšXØ[
HÚ][ÙXİ[ÛœÈ[˜ÛY[™È\‹Yš[™[™È]Z[ËÕĞTÔÛİ™\˜YÙK[™\[™XÙ\ËˆŸ
Š’ÑUŠŠˆÒTĞHÛ›İÛˆ^Ú]Y[™\˜Xš[]Y\ÈØ][ÙËˆH\İXZ[Z[™YHHTÈŞX™\œÙXİ\š]H[™[™œ˜\İXİ\™HÙXİ\š]HYÙ[˜ŞHÙˆÕ‘\È]]™H™Y[ˆXİ]™[H^Ú]Y[ˆHÚ[ˆŸ
Š“•‘
Šˆ˜][Û˜[[™\˜Xš[]H]X˜\ÙKˆ’TÕ	ÜÈ]]Üš]]]™H]X˜\ÙHÙˆÕ‘H™XÛÜ™ÈÚ]Õ”ÔÈØÛÜ™\ËˆXØÙ\ÜÙYšXHÎ‹ËÜÙ\šXÙ\Ë›™›š\İ™Ûİ‹Ü™\İÚœÛÛ‹Øİ™\ËÌ‹ŒˆŸ
ŠÕ”ÔÊŠˆÛÛ[[Ûˆ[™\˜Xš[]HØÛÜš[™ÈŞ\İ[KˆH[Y\šXØ[ØÛÜ™H
8 $ÌL
H[™XØ][™È[™\˜Xš[]HÙ]™\š]Kˆ[š]š]H\Ù\ÈÕ”ÔÈŒËŒHœ›ÛH•‘]HÚ[ˆ]˜Z[X›KˆŸ
ŠÕÑJŠˆÛÛ[[ÛˆÙXZÛ™\ÜÈ[[Y\˜][Û‹ˆHØ]YÛÜš^˜][ÛˆÙˆÛÙØ\™HÙXZÛ™\ÜÙ\ËˆİÜ™Y\ÈH\İÙˆİš[™ÜÈ
K™Ë‹ÈÕÑKMLÈ—X
H[ˆš[™[™ÜËˆŸ
Š“ÕĞTÔÜL
ŠˆÕĞTÔ	ÜÈ\İÙˆHÜ[ˆ[ÜİÜš]XØ[ÙXˆ\XØ][ÛˆÙXİ\š]Hš\ÚÜËˆ[š]š]HX\Èš[™[™ÜÈÈÕĞTÔØ]YÛÜšY\È
K™Ë‹LŒŒH˜
KˆÛÈ™\œÚ[ÛœÈ\™Hİ\ÜYˆŒŒH[™ŒKˆŸ
Š•˜[Y][Ûˆİ]\ÊŠˆ\‹Yš[™[™Èİ]\ÈÙ]HH[X[ˆ™]šY]Ù\ˆİ[X[8¡¤ˆ[™\—Ú[™\İYØ][Û˜8¡¤ˆÛÛ™š\›YYÈ˜[ÙWÜÜÚ]]™XÈ›İÜ™\›ÙXÚX›XÈXØÙ\YÜš\ÚØˆŸ
Š”™[YYX][Ûˆİ]\ÊŠˆ\‹Yš[™[™È˜XÚÚ[™ÈÙˆš^›ÙÜ™\ÜÎˆÜ[˜8¡¤ˆ[—Ü›ÙÜ™\ÜØ8¡¤ˆš^YÈ\X[WÙš^YÈÛÛÙš^ÈY™\œ™YˆŸ
Š”™]\İİ]\ÊŠˆY\ˆHš^\ÈÛZ[YYˆ›İÜ™]\İY8¡¤ˆš^YÈİ[İ[™\˜X›XÈ\X[WÙš^YÈ›İÜ™\›ÙXÚX›XˆŸ
Š‘]šY[˜ÙJŠˆHš[HÜˆ^›İH]XÚYÈHš[™[™ËˆİÜ™YÛˆ\ÚÈ]]KÙ]šY[˜ÙKŞØ\ÜÙ\ÜÛY[ØÛÙ_KŞÙš[™[™×ÚYKØˆÒKLMˆ\ÚYˆŸ
Š”™\ÜÛÙJŠˆ[š\]YHY[YšY\ˆ›ÜˆHÙ[™\˜]Y™\Üˆ›Ü›X]ˆ”^ĞTÔÑTÔÓQS•ĞÓÑ_K^ÕTWĞP”ŸX
K™Ë‹”UTLŒKPLÑPÌKQ•S
KˆŸ
Š•[š]š]JŠˆH˜[YHÙˆH\XØ][Û‹ˆH›Ú™Xİ›Û\ˆ\È˜\[™[ˆX\›Y\ˆ[\›˜[˜[YHØ\ÈXÚİ]š]X][ÛÙH[™RH\Ù\È[š]š]XˆŸ
Š’XÚİ]š]JŠˆHİX™\™XİÜH]ÛÛZ[œÈ[\XØ][ÛˆÛİ\˜ÙHÛÙKˆH˜[YH\X\œÈ[ˆÙÈš[H˜[Y\È
XÚİ]š]K›ÙØ
H[™[ˆ[\ÙY]X˜\ÙHš[H
XÚİ]š]K™˜
KˆŸ
Š“T
ŠˆØØ[[™\˜Xš[]H\ÜÙ\ÜÛY[[™[™]˜][Ûˆ\İ[™È8 %HÛÜšÚ[™È˜[YH›ÜˆHİ™\˜[›Ú™Xİ›Û\ˆ
˜\Ø
Kˆ›İ\ÙY[œÚYHH\XØ][ÛˆÛÙKˆŸ
ŠœY[XË\Ù][™ÜÊŠˆ]ÛˆXœ˜\H]™XYÈ[š\›Û›Y[˜\šXX›\È[™™[˜š[\È[ÈHY[XÈ[Ù[ˆ\ÙYH˜XÚÙ[™ØÛÛ™šYËœXˆŸ
Š˜Z[ÜÜ[]JŠˆ]ÛˆXœ˜\H›İšY[™È\Ş[˜ÈXØÙ\ÜÈÈÔS]Kˆ™\]Z\™YHÔS[Ú[^IÜÈ\Ş[˜È[™Ú[™H›ÜˆÔS]H]X˜\Ù\ËˆŸ
Š˜\Ş[˜Ú[ÊŠˆ]Û‰ÜÈZ[Z[ˆ\Ş[˜ÈKÓÈœ˜[Y]ÛÜšËˆ[˜XÚÙÜ›İ[™›ØœË]X˜\ÙH]Y\šY\Ë[™ÛÛİXœ›ØÙ\ÜÈØ[È[ˆ\È\Ş[˜ÈÛÜ›İ][™\ËˆŸ
Š•ÚÙ[ˆXÚÙ]
Šˆ˜]H[Z][™È[ÛÜš]H\ÙYHØØ[”˜]S[Z]\˜ˆÚÙ[œÈ\™HYY]Hš^Y˜]NÈXXÚ™\]Y\İÛÛœİ[Y\ÈÛ™HÚÙ[‹ˆ™\]Y\İÈ›ØÚÈÚ[ˆÚÙ[œÈ\™H^]\İYˆŸ
Š”ÛY[™ÈÚ[™İÊŠˆ˜]H[Z][™È[ÛÜš]H\ÙYH˜]S[Z]ZY]Ø\™Xˆ˜XÚÜÈ™\]Y\İ[Y\İ[\È[ˆH\]YNÈ]šXİÈ[Y\İ[\ÈÛ\ˆ[ˆHÚ[™İËˆŸ
Š’”ÓÓ“
Šˆ”ÓÓˆ[™\È›Ü›X]ˆÛ™H”ÓÓˆØš™Xİ\ˆ[™Kˆ\ÙYHİX™š[™\‹[™Ø][˜H›ÜˆZ\ˆİ]]ˆ[š]š]H\œÙ\È\ÙH[™KXK[[™H[ˆY\\ˆ\œÙWÛİ]]

XY]ÙËˆŸ
Š›][PZ[
Šˆ™\ÜX‰ÜÈÛË\\ÜÈˆZ[Y]Ùˆ™\]Z\™YÈÙ[™\˜]HHX›HÙˆÛÛ[ÈÚ]ÛÜœ™XİYÙH[X™\œÈ
Hš\œİ\ÜÈÛÛXİÈ[šY\ÎÈHÙXÛÛ™™[™\œÈ[JKˆŸ
Š”ÔÔ‘ŠŠˆÙ\™\‹TÚYH™\]Y\İ›Ü™Ù\Kˆ[ˆ]XÚÈÚ\™H[ˆY™\œØ\HØ]\Ù\ÈHÙ\™\ˆÈXZÙH™\]Y\İÈÈ[š[[™Y\™Ù]Ëˆ[š]š]IÜÈØÛÜSX[˜YÙ\˜[™\™Ù]˜[Y]Ü˜›İšYHÔÔ‘ˆ›İXİ[Û‹ˆŸ
ŠÛİYY]Y]H[™Ú[
ŠˆHÜXÚX[TY™\ÜÈ
MKŒMŒMKŒM
H]ÛİY“\È\ÙHÈ™]šY]™H[œİ[˜ÙHY]Y]Kˆ[š]š]IÜÈ\™Ù]˜[Y]Ü˜^XÚ]H›ØÚÜÈ™\]Y\İÈÈ\ÈY™\ÜËˆŸ
ŠœÚ[Q˜[ÙJŠˆ[ˆ]Û‰ÜÈİXœ›ØÙ\ÜØÈ\Ş[˜Ú[Ë˜Ü™X]WÜİXœ›ØÙ\Ü×Ù^XØ\Ú[™È[ˆ\™İ[Y[\İ[œİXYÙˆHÚ[İš[™Ëˆ™]™[ÈÚ[[š™Xİ[Û‹ˆ[ÛÛY\\œÈ\ÙH\Ëˆ