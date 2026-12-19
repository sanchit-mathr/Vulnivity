# LVAPT / Vulnivity — Historical Technical Documentation (Archived)

> **ARCHIVED HISTORICAL DOCUMENT:** This walkthrough describes an earlier implementation (`Hacktivity/` / `lvapt.md`) and is preserved solely for historical reference. Use the [current documentation index](../INDEX.md) for current architecture, installation, API behavior, storage, and verification.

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
â”œâ”€â”€ .agents/tasks/hacktivity-ph6-ph7/   â†� Kiro AI agent task files (dev-time only)
â”‚   â”œâ”€â”€ phase6-review.json
â”‚   â”œâ”€â”€ phase6-review.md
â”‚   â”œâ”€â”€ phase7-review.json
â”‚   â””â”€â”€ phase7-review.md
â”œâ”€â”€ .vscode/settings.json               â†� VS Code workspace settings
â”œâ”€â”€ lvapt.md                            â†� Original project specification document
â””â”€â”€ Hacktivity/                         â†� All application source code
    â”œâ”€â”€ .env.example                    â†� Environment variable template
    â”œâ”€â”€ .gitignore                      â†� Git ignore rules
    â”œâ”€â”€ LICENSE                         â†� MIT license
    â”œâ”€â”€ pyproject.toml                  â†� Python project metadata and tool config
    â”œâ”€â”€ requirements.txt                â†� Python dependency list
    â”œâ”€â”€ run_tests.bat                   â†� Windows test runner convenience script
    â”œâ”€â”€ README.md                       â†� Quick-start and project summary
    â”‚
    â”œâ”€â”€ backend/                        â†� Python FastAPI application
    â”œâ”€â”€ config/                         â†� YAML configuration files
    â”œâ”€â”€ data/                           â†� Runtime data (databases, logs, reports, evidence)
    â”œâ”€â”€ docs/                           â†� Project documentation
    â”œâ”€â”€ frontend/                       â†� React + TypeScript + Vite application
    â””â”€â”€ scripts/                        â†� Setup and utility scripts
```

### 2.1 Backend

```
backend/
â”œâ”€â”€ __init__.py
â”œâ”€â”€ main.py               â†� FastAPI application factory + lifespan hooks
â”œâ”€â”€ config.py             â†� All settings via pydantic-settings; reads .env
â”œâ”€â”€ dependencies.py       â†� FastAPI shared dependency: get_db
â”‚
â”œâ”€â”€ api/
â”‚   â”œâ”€â”€ routes/
â”‚   â”‚   â”œâ”€â”€ health.py          â†� GET /health
â”‚   â”‚   â”œâ”€â”€ assessments.py     â†� CRUD for assessments
â”‚   â”‚   â”œâ”€â”€ scans.py           â†� Start/cancel/monitor scan jobs
â”‚   â”‚   â”œâ”€â”€ findings.py        â†� CRUD + validate/retest findings
â”‚   â”‚   â”œâ”€â”€ scope.py           â†� Scope entry CRUD + URL validation
â”‚   â”‚   â”œâ”€â”€ progress.py        â†� Progress polling + WebSocket push
â”‚   â”‚   â”œâ”€â”€ reconnaissance.py  â†� Assets/endpoints/technologies results
â”‚   â”‚   â”œâ”€â”€ evidence.py        â†� Evidence file upload/download
â”‚   â”‚   â”œâ”€â”€ reports.py         â†� PDF report generation/download
â”‚   â”‚   â”œâ”€â”€ cve.py             â†� NVD search + CISA KEV integration
â”‚   â”‚   â”œâ”€â”€ settings.py        â†� Key-value app settings
â”‚   â”‚   â””â”€â”€ tools.py           â†� External tool availability status
â”‚   â””â”€â”€ schemas/
â”‚       â”œâ”€â”€ assessment_schemas.py  â†� Pydantic models for assessments
â”‚       â”œâ”€â”€ finding_schemas.py     â†� Pydantic models for findings
â”‚       â”œâ”€â”€ common_schemas.py      â†� Shared models (HealthResponse, etc.)
â”‚       â””â”€â”€ report_schemas.py     â†� Pydantic models for reports
â”‚
â”œâ”€â”€ core/
â”‚   â”œâ”€â”€ orchestrator.py        â†� Assessment phase coordinator
â”‚   â”œâ”€â”€ job_manager.py         â†� asyncio background task manager
â”‚   â”œâ”€â”€ scope_manager.py       â†� URL-to-scope validation
â”‚   â”œâ”€â”€ target_validator.py    â†� URL/DNS/IP validation before scanning
â”‚   â”œâ”€â”€ tool_manager.py        â†� External tool availability checker
â”‚   â”œâ”€â”€ result_normalizer.py   â†� Persists recon results to DB
â”‚   â”œâ”€â”€ finding_normalizer.py  â†� Persists normalized findings to DB
â”‚   â”œâ”€â”€ evidence_manager.py    â†� Evidence file storage with SHA-256 hashing
â”‚   â”œâ”€â”€ event_manager.py       â†� Activity log writer
â”‚   â”œâ”€â”€ rate_limiter.py        â†� API rate limit middleware + scanner token bucket
â”‚   â”œâ”€â”€ recovery.py            â†� Stale job recovery on startup
â”‚   â””â”€â”€ logging_config.py     â†� Rotating file + console logging setup
â”‚
â”œâ”€â”€ modules/
â”‚   â”œâ”€â”€ reconnaissance/
â”‚   â”‚   â”œâ”€â”€ subdomain_discovery.py    â†� Wraps SubfinderAdapter; scope-checks results
â”‚   â”‚   â”œâ”€â”€ live_host_detection.py    â†� Wraps HttpxAdapter; probes HTTP reachability
â”‚   â”‚   â”œâ”€â”€ technology_detection.py   â†� Fingerprints tech from headers/body
â”‚   â”‚   â””â”€â”€ network_discovery.py      â†� Wraps NmapAdapter (defined but limited use)
â”‚   â”œâ”€â”€ mapping/
â”‚   â”‚   â””â”€â”€ endpoint_mapper.py        â†� robots.txt + sitemap + Katana crawler
â”‚   â”œâ”€â”€ vulnerability_assessment/
â”‚   â”‚   â”œâ”€â”€ security_headers.py       â†� 13 header rules (SH-001 to SH-013)
â”‚   â”‚   â”œâ”€â”€ cookie_assessment.py      â†� Cookie attribute checks
â”‚   â”‚   â”œâ”€â”€ cors_assessment.py        â†� CORS probe with crafted Origin headers
â”‚   â”‚   â”œâ”€â”€ redirect_assessment.py    â†� Open redirect detection
â”‚   â”‚   â””â”€â”€ information_disclosure.py â†� Error pages, path disclosure, etc.
â”‚   â”œâ”€â”€ cve_intelligence/
â”‚   â”‚   â”œâ”€â”€ nvd_client.py            â†� NVD API v2 client with gzip cache
â”‚   â”‚   â”œâ”€â”€ cisa_kev_client.py       â†� CISA KEV catalog download/lookup
â”‚   â”‚   â”œâ”€â”€ version_matcher.py       â†� Matches tech versions to CVE records
â”‚   â”‚   â””â”€â”€ cve_assessment.py        â†� Runs CVE checks for all detected technologies
â”‚   â”œâ”€â”€ manual_testing/              â†� Directory exists but files are empty/stub
â”‚   â””â”€â”€ validation/                  â†� Directory exists but files are empty/stub
â”‚
â”œâ”€â”€ integrations/
â”‚   â”œâ”€â”€ base_adapter.py         â†� Abstract base class for all tool adapters
â”‚   â”œâ”€â”€ subfinder_adapter.py    â†� Subfinder subdomain discovery
â”‚   â”œâ”€â”€ httpx_adapter.py        â†� projectdiscovery/httpx HTTP prober
â”‚   â”œâ”€â”€ nmap_adapter.py         â†� Nmap XML output parser
â”‚   â”œâ”€â”€ katana_adapter.py       â†� Katana JSONL crawler
â”‚   â””â”€â”€ (no zap_adapter.py)    â†� ZAP adapter not yet implemented
â”‚
â”œâ”€â”€ reporting/
â”‚   â”œâ”€â”€ pdf_generator.py        â†� ReportLab PDF assembler
â”‚   â”œâ”€â”€ report_generator.py     â†� Full generation pipeline (data â†’ PDF â†’ DB record)
â”‚   â”œâ”€â”€ report_data.py          â†� Collects DB data into a ReportData dataclass
â”‚   â”œâ”€â”€ report_validator.py     â†� Validates generated PDF size and structure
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
â”‚   â”œâ”€â”€ database.py                     â†� SQLAlchemy engine, session factory, init_db()
â”‚   â”œâ”€â”€ models.py                       â†� All ORM models and enumerations
â”‚   â”œâ”€â”€ repositories/
â”‚   â”‚   â”œâ”€â”€ assessment_repo.py          â†� AssessmentRepository (CRUD + stats)
â”‚   â”‚   â””â”€â”€ finding_repo.py             â†� FindingRepository (CRUD + severity stats)
â”‚   â””â”€â”€ migrations/                     â†� Alembic migrations directory (empty)
â”‚
â”œâ”€â”€ resources9ó�-¢G§²Úî�Æ­yØXÚÙ[™ØÛÜ™KÜ˜]WÛ[Z]\‹œX
B‚”ÛY[™Ë]Ú[™ÝÈÛÝ[�\ˆÙ^YYžHÛY[�Tˆ\YYÈ[Ø\KÊ˜]ËˆY˜][ˆÌ™\]Y\ÝÈ\ˆŒÙXÛÛ™Ëˆ™]\›œÈŽHYˆ^ÙYYY‚‚�[ÛÈ›ÝšY\ÈØØ[”˜]S[Z]\˜
ÚÙ[ˆ�XÚÙ]\‹X\ÜÙ\ÜÛY[�
H[™ØØ[”˜]S[Z]\”™YÚ\ÝžX›ÜˆX[˜YÚ[™È\‹X\ÜÙ\ÜÛY[�Ý]›Ý[™™\]Y\Ý˜]KˆH™YÚ\ÝžH\È›ÝÝ\œ™[�HÚ\™Y[�ÈHY\\œÈ
�]\™HÛÜšÊK‚‚ˆÈÈÈÈ]šY[˜ÙSX[˜YÙ\ˆ
˜XÚÙ[™ØÛÜ™KÙ]šY[˜ÙWÛX[˜YÙ\‹œX
B‚’[™\ÈØ]š[™È]šY[˜ÙHš[\ÈÈ]KÙ]šY[˜ÙKÞØ\ÜÙ\ÜÛY[�ØÛÙ_KÞÙš[™[™×ÚYKØˆÙ^H™Z]š[ÜœÎ‚‚‹HX^[][Hš[HÚ^™NˆLP‹‚‹H[ÝÙY^[œÚ[ÛœÎˆœ™ØšœØšœYØ™ÚY˜�ÙXœ�›ÙØž[šœÛÛ˜š[œØ\‚‹HØ[š]^™\Èš[[˜[Y\È
Ýš\È]Ù\\˜]ÜœË[ÝÜÈÛ›HØK^�KVŒNK—ËWXX^LÚ\œÊK‚‹H]›ÚYÈÝ™\�Üš][™Èš[\ÈžH\[™[™ÈH�[Y\šXÈÝY™š^‚‹HÛÛ\]\ÈÒKL�Mˆ\Ú[™™]\›œÈ]›Üˆ]X˜\ÙHÝÜ˜YÙK‚‹H]˜]™\œØ[›ÝXÝ[Ûˆ[ˆÙ]Ù]šY[˜ÙWÜ]

Xˆ™\šYšY\ÈH™\ÛÛ™Y]Ý\�ÈÚ]H]šY[˜ÙH\™XÝÜžK‚‚ˆÈÈÈË�ˆTH›Ý]\Â‚�[›Ý]\È\™H™YÚ\Ý\™Y]HØ\KÝŒX™Yš^ˆH[�\˜XÝ]™HÝØYÙÙ\ˆRH\È]Ø\KÙØÜØ[™™QØÈ]Ø\KÜ™YØØ‚‚Ÿ›Ý]\ˆ™Yš^š[HÙ^H[™Ú[�ÈŸKKKKKKKKKKKKKK_KKKKK_KKKKKKKKKKKKKK_ŸÚX[X[œXÑUÚX[8 %ˆ[™È
È™\œÚ[ÛˆŸÝÛÛËÜÝ]\ØÛÛËœX\ÝÈ[^\›˜[ÛÛ]˜Z[Xš[]HŸØ\ÜÙ\ÜÛY[�Ø\ÜÙ\ÜÛY[�ËœX�[Ô•QÈÑUØ\ÜÙ\ÜÛY[�ËÜÝ]ØŸØ\ÜÙ\ÜÛY[�ËÞÚYKÜØØ[œØØØ[œËœXÔÕÝ\�ÈØØ[ŽÈÑU\ÝÈ›ØœÈŸÜØØ[œËÞÚ›Ø—ÚYXØØ[œËœXÑUÝ]\ÎÈÔÕ‹‹‹ØØ[˜Ù[ÈÑU‹‹‹ÛÙÜØŸØ\ÜÙ\ÜÛY[�ËÞÚYKÜØÛÜXØÛÜKœXØÛÜH[�žHÔ•QÈÔÕ‹‹‹Ý˜[Y]XŸØ\ÜÙ\ÜÛY[�ËÞÚYKÜ›ÙÜ™\ÜØ›ÙÜ™\ÜËœXÑUÛ[™ÎÈÔÈÝÜØÙX”ÛØÚÙ]ŸØ\ÜÙ\ÜÛY[�ËÞÚYKØ\ÜÙ]Ø™XÛÛ›˜Z\ÜØ[˜ÙKœX\ØÛÝ™\™Y\ÜÙ]ÈŸØ\ÜÙ\ÜÛY[�ËÞÚYKÙ[™Ú[�Ø™XÛÛ›˜Z\ÜØ[˜ÙKœX\ØÛÝ™\™Y[™Ú[�ÈŸØ\ÜÙ\ÜÛY[�ËÞÚYKÝXÚ›ÛÙÚY\Ø™XÛÛ›˜Z\ÜØ[˜ÙKœX]XÝYXÚ›ÛÙÚY\ÈŸØ\ÜÙ\ÜÛY[�ËÞÚYKØÝ™K\Ý[[X\žXÝ™KœXÕ‘HX]Ú\È›Üˆ[XÚ›ÛÙÚY\ÈŸÙš[™[™ÜØš[™[™ÜËœXÔ•QÈÔÕ‹‹‹Ý˜[Y]XÈÔÕ‹‹‹Ü™]\ÝŸÙš[™[™ÜËÜÙ]™\š]K\Ý]Øš[™[™ÜËœXÛÝ[�žHÙ]™\š]HŸØ\ÜÙ\ÜÛY[�ËÞÚYKÜ™\Ü�Ø™\Ü�ËœXÔÕÙ[™\˜]\È™\Ü�ŸÜ™\Ü�Ø™\Ü�ËœXÑU\ÝÈ™\Ü�ÎÈÑU‹‹‹ÙÝÛ›ØYÈÔÕ‹‹‹Ü™YÙ[™\˜]XŸÜÙ][™ÜØÙ][™ÜËœXÑUØU\Ù][™ÜÈŸØÝ™KÜÙX\˜ÚÝ™KœX•‘Ù^]ÛÜ™ÙX\˜ÚŸØÝ™KÝ\]KZÙ]˜Ý™KœXšYÙÙ\ˆÒTÐHÑUˆ\]H‚ˆÈÈÈË�È\ÜÙ\ÜÛY[�[Ù[\Â‚ˆÈÈÈÈÝX™ÛXZ[ˆ\ØÛÝ™\žH
˜XÚÙ[™Û[Ù[\ËÜ™XÛÛ›˜Z\ÜØ[˜ÙKÜÝX™ÛXZ[—Ù\ØÛÝ™\žKœX
B‚•Ü˜\ÈÝX™š[™\�Y\\˜ˆ^˜XÝÈHÛXZ[ˆœ›ÛHH\™Ù]T“�[œÈÝX™š[™\ˆÚ]˜]H[Z][™È[™[Y[Ý]\œÙ\È”ÓÓ“Ý]][™ÚXÚÜÈXXÚ\ØÛÝ™\™YÝX™ÛXZ[ˆYØZ[œÝHØÛÜSX[˜YÙ\˜ˆ™]\›œÈÝX™ÛXZ[�Ø[™Y]X]XÛ\ÜÈ[œÝ[˜Ù\ÎÈXXÚ\È[ˆ[—ÜØÛÜX›YËˆYˆÝX™š[™\ˆ\È›Ý[œÝ[Y™]\›œÈ[ˆ[\H\ÝÚ]H\ØÜš\]™HØ\›š[™È
Ù\È›Ý˜Z[H\ÙJK‚‚ˆÈÈÈÈ]™HÜÝ]XÝ[Ûˆ
˜XÚÙ[™Û[Ù[\ËÜ™XÛÛ›˜Z\ÜØ[˜ÙKÛ]™WÚÜÝÙ]XÝ[Û‹œX
B‚•Ü˜\ÈY\\˜ˆØ[È›Ø™WÚÜÝ
\›
XÚXÚ‚ŒKˆšY\ÈH›Ú™XÝ\ØÛÝ™\žKÚÓH8 %Yˆ]˜Z[X›K�[œÈ][™\œÙ\È”ÓÓ“‚Œ‹ˆ˜[È˜XÚÈÈH]ÛˆXœ˜\žH›ÜˆHZ[š[X[ÑU‚‚”™]\›œÈ]™RÜÝ™\Ý[]XÛ\ÜÈÚ]ˆ™XXÚX›XÝ]\×ØÛÙX]XÙXœÙ\�™\˜XÚ›ÛÙÚY\Ø™\ÜÛœÙWÚXY\œØ™Y\™XÝØÚZ[˜‚‚ˆÈÈÈÈXÚ›ÛÙÞH]XÝ[Ûˆ
˜XÚÙ[™Û[Ù[\ËÜ™XÛÛ›˜Z\ÜØ[˜ÙKÝXÚ›ÛÙÞWÙ]XÝ[Û‹œX
B‚”\™›Ü›\È]\›Z[š\ÝXÈš[™Ù\œš[�[™Î‚‹H]XÝÙœ›ÛWÚXY\œÊXY\œÊX8 %X]Ú\ÈYØZ[œÝÙ\�™\˜TÝÙ\™YPžXQÙ[™\˜]Ü˜[™Ý\ˆXY\ˆ]\›œË‚‹H]XÝÙœ›ÛWØ›ÙJ[
X8 %ÙX\˜Ú\È›ÙH^›ÜˆXÚ›ÛÙÞHÚYÛ˜]\™\Ë‚‹H]XÝÙœ›ÛWÚÛÝ]]
\ÜÙ]
X8 %\œÙ\ÈHXÚ›ÛÙÚY\Ø[™ÙXœÙ\�™\˜šY[Èœ›ÛHÝ]]‚‹HY\XØ]J]XÝ[ÛœÊX8 %™[[Ý™\È\XØ]HXÚ›ÛÙÞH˜[Y\Ë‚‚”ÚYÛ˜]\™\È\™HØYYœ›ÛH˜XÚÙ[™Ü™\ÛÝ\˜Ù\ËÝ�[™\˜Xš[]WÜ�[\ËÝXÚÜÚYÛ˜]\™\ËšœÛÛ˜‚‚ˆÈÈÈÈ[™Ú[�X\\ˆ
˜XÚÙ[™Û[Ù[\ËÛX\[™ËÙ[™Ú[�ÛX\\‹œX
B‚•™YH\ØÛÝ™\žHÛÝ\˜Ù\È[ˆX\Ù[™Ú[�Ê
X‚ŒKˆÙ™]ÚÜ›Ø›ÝÊ
X8 %™]Ú\ÈÜ›Ø›ÝË�[™\œÙ\È[ÝÎ˜[™\Ø[ÝÎ˜[™\Ë‚Œ‹ˆÙ™]ÚÜÚ][X\

X8 %™]Ú\ÈÜÚ][X\ž[[™\œÙ\ÈØÏ˜YÜË‚ŒËˆÜ�[—ÚØ][˜J
X8 %�[œÈØ][˜PY\\˜Ú]Ü˜]Û\[™T“[Z]Ë‚‚�[\ØÛÝ™\™YT“È\™HØÛÜKXÚXÚÙY™Y›Ü™H™Z[™ÈÝÜ™YˆY\XØ][ÛˆžHÛY]ÙNžÛ›Ü›X[^™YÝ\›X‚‚ˆÈÈÈÈÙXÝ\š]HXY\œÈ
˜XÚÙ[™Û[Ù[\ËÝ�[™\˜Xš[]WØ\ÜÙ\ÜÛY[�ÜÙXÝ\š]WÚXY\œËœX
B‚•\�Y[ˆ˜[YY�[\ËXXÚÚ]H[š\]YHQ
ÒLX›ÝYÚÒLLØ
KÝ�XÝ\™YÝ]][˜ÛY[™ÈÙ]™\š]KÛÛ™šY[˜ÙKÕÐTÔX\[™ÜËÕÑHQË[™™[YYX][ÛˆÝZY[˜ÙN‚‚Ÿ�[HQÚXÚÈŸKKKKKKKK_KKKKKK_ŸÒLHZ\ÜÚ[™ÈÕÈÛˆÈŸÒLˆÕÈX^XYÙHÌMLÍŒŸÒLÈZ\ÜÚ[™ÈÛÛ�[�TÙXÝ\š]KTÛXÞHŸÒLÔÔ[ÝÜÈ[œØY™KZ[›[™XŸÒLHÔÔ[ÝÜÈ[œØY™KY]˜[ŸÒLˆZ\ÜÚ[™ÈÛXÚÚ˜XÚÚ[™È›ÝXÝ[Ûˆ
›ÈQœ˜[YKSÜ[ÛœÈÜˆÔÔœ˜[YKX[˜Ù\ÝÜœÊHŸÒLÈÙXZÈQœ˜[YKSÜ[ÛœÈ˜[YHŸÒLZ\ÜÚ[™ÈPÛÛ�[�U\KSÜ[ÛœÈŸÒLHPÛÛ�[�U\KSÜ[ÛœÈ›Ý›ÜÛšY™˜ŸÒLLZ\ÜÚ[™È™Y™\œ™\‹TÛXÞHŸÒLLHZ\ÜÚ[™È\›Z\ÜÚ[ÛœËTÛXÞHŸÒLLˆÙ\�™\ˆXY\ˆ\ØÛÜÙ\È™\œÚ[Ûˆ
™YÙ^
×—
Ø
HŸÒLLÈTÝÙ\™YPžHXY\ˆ™\Ù[�‚ˆÈÈÈÈÓÔ”È\ÜÙ\ÜÛY[�
˜XÚÙ[™Û[Ù[\ËÝ�[™\˜Xš[]WØ\ÜÙ\ÜÛY[�ØÛÜœ×Ø\ÜÙ\ÜÛY[�œX
B‚”Ù[™ÈÑU™\]Y\ÝÈÚ]Ü˜Y�YÜšYÚ[˜XY\œÈ
Î‹ËÙ]š[™^[\K˜ÛÛX�[
KˆÚXÚÜÈ›ÜŽ‚‹HÓÔ”ËLNˆÚ[Ø\™PÐSÈ
ÈÜ™Y[�X[È
›Ý^Ú]X›H�]Z\ØÛÛ™šYÝ\™Y
K‚‹HÓÔ”ËLŽˆ\˜š]˜\žHÜšYÚ[ˆ™Y›XÝYÚ]Ü™Y[�X[È
YÚÙ]™\š]JK‚‹HÓÔ”ËLÎˆ�[ÜšYÚ[ˆ[ÝÙYÚ]Ü™Y[�X[Ë‚‹HÓÔ”ËLˆ\˜š]˜\žHÜšYÚ[ˆ™Y›XÝYÚ]Ý]Ü™Y[�X[È
ÝÈÙ]™\š]JK‚‚ˆÈÈÈÈÕ‘H[�[YÙ[˜ÙB‚ŠŠ˜�™ØÛY[�œX
Šˆ8 %]Y\šY\È•‘THŒ‹ˆ™\Ý[È\™HÞš\XØXÚY]]KØÝ™WØØXÚKÞÚÙ^]ÛÜ™KšœÛÛ‹™Þ˜ˆY˜][ÈÈ�Ý\œËˆ˜[È˜XÚÈÈÝ[HØXÚHYˆHTH\È[œ™XXÚX›KˆYˆ]™[ˆÝ[HØXÚH\È[˜]˜Z[X›K™]\›œÈ[ˆ[\H\Ý
™]™\ˆ˜Z\Ù\ÊK‚‚ŠŠ˜Ú\ØWÚÙ]—ØÛY[�œX
Šˆ8 %ÝÛ›ØYÈH�[ÒTÐHÑUˆØ][ÙÈ”ÓÓ‹ˆØXÚYØØ[H]]KØÝ™WØØXÚKØÚ\ØWÚÙ]‹šœÛÛ˜ˆ�Ý\œËˆ\×ÚÛ›ÝÛ—Ù^Ú]Y
Ý™WÚY
XÙ\ÈHXÝÛÚÝ\‚‚ŠŠ˜Ý™WØ\ÜÙ\ÜÛY[�œX
Šˆ8 %�[œÈ•‘ÙX\˜Ú\È›ÜˆXXÚ]XÝYXÚ›ÛÙÞK[ˆÚXÚÜÈXXÚÕ‘HYØZ[œÝHÑUˆØ][ÙËˆ™\Ý[È\™HÕ‘UXÚ™\Ý[Øš™XÝÈÚ]Õ‘SX]Ú][\Ëˆ[™\Ý[È\™HYÙÙY\È™\]Z\š[™È[X[ˆ˜[Y][Û‹‚‚ˆÈÈÈËŽ[�YÜ˜][ÛœÈ
ÛÛY\\œÊB‚�[Y\\œÈ[š\š]œ›ÛH˜\ÙTØØ[›™\�Y\\˜[ˆ˜\ÙWØY\\‹œX‚‚ŠŠ�ÛÛ�˜XÝŠŠ‚‹HÛÛÛ˜[YX›Ü\�B‹HØ�Z[Ø\™Ý[Y[�Ê\™Ù]ÛÛ™šYÊHOˆ\ÝÜÝ—X8 %[Ø^\È[ˆ\™Ý[Y[�\œ˜^K™]™\ˆÚ[U�YX‹H\œÙWÛÝ]]
˜]Îˆ^XÝ][Û”™\Ý[
HOˆ\ÝÙXÝX‹H›Ü›X[^™WÙš[™[™ÜÊ\œÙY
HOˆ\ÝÙXÝX‚ŠŠ”Ú\™Y^XÝ]J
XY]Ù
Šˆ[ˆ˜\ÙTØØ[›™\�Y\\˜‚ŒKˆÚXÚÜÈ]˜Z[Xš[]NÈ™]\›œÈ˜Z[\™H™\Ý[[[YYX][HYˆÛÛ›Ý›Ý[™‚Œ‹ˆØ[ÈØ�Z[Ø\™Ý[Y[�Ê
X‚ŒËˆ�[œÈ\Þ[˜Ú[Ë˜Ü™X]WÜÝXœ›ØÙ\Ü×Ù^XÊ
XÚ]TX›ÜˆÝÝ]ÜÝ\œ‹‚�ˆ\Y\È[Y[Ý]šXH\Þ[˜Ú[Ë�ØZ]Ù›ÜŠ
X‚�KˆÛˆ[Y[Ý]Ú[ÈH›ØÙ\ÜË‚�‹ˆ™]\›œÈ^XÝ][Û”™\Ý[
ÝXØÙ\ÜË^]ØÛÙKÝÝ]Ý\œ‹\˜][Û—ÜÙXÛÛ™ÊX‚‚ŸY\\ˆÛÛÝ]]›Ü›X]›Ý\ÈŸKKKKKKKK_KKKKK_KKKKKKKKKKKKK_KKKKKK_ŸÝX™š[™\�Y\\˜ÝX™š[™\ˆ”ÓÓ“ÈZ[ˆ^^˜XÝÈÜÝÛÝ\˜ÙXšY[ÈŸY\\˜›Ú™XÝ\ØÛÝ™\žKÚ”ÓÓ“\È]Û‹[Xœ˜\žH˜[˜XÚÎÈ]XÝÈÜ›Û™Èš[˜\žHŸ›X\Y\\˜›X\S
[ÖX
H\œÙ\ÈÚ][™]™YK‘[[Y[�™YXŸØ][˜PY\\˜Ø][˜H”ÓÓ“\™Ø\]\MKX^Ý\›ÏLLÈ^ÛY\ÈÙÛÝ]Ù[]H]\›œÈ‚ŠŠ–�TY\\ŽŠŠˆ›È[\[Y[�][Ûˆš[H^\ÝËˆHÛÛØÛÛ™šYËžX[[[™ÛÛX[˜YÙ\˜™Y™\™[˜ÙHÕÐTÔ�T�]˜XÚÙ[™Ú[�YÜ˜][ÛœËØ\È›È˜\ØY\\‹œXˆ\ÙHˆÙˆHÜ˜Ú\Ý˜]Üˆ^XÚ]H˜Z\Ù\È\ÙTÚÚ\Y
–�TÓ�XÛZHØØ[›™\ˆ[�YÜ˜][Ûˆ›ÝY][\[Y[�YŠX‚‚ˆÈÈÈËŽH™\Ü�[™Â‚ŠŠ˜™\Ü�ÙÙ[™\˜]Ü‹œX
ŠˆÜ˜Ú\Ý˜]\ÈH�[\[[™N‚ŒKˆÜ™X]\ÈH™\Ü�ˆ›ÝÈÚ]Ý]\ÈÑS‘T�US‘Ø‚Œ‹ˆØ[È�Z[Ü™\Ü�Ù]J
XÈÛÛXÝ[\ÜÙ\ÜÛY[�]Hœ›ÛHH]X˜\ÙH[�ÈH™\Ü�]X]XÛ\ÜË‚ŒËˆ]\›Z[™\ÈHÝ]]]ˆ]KÜ™\Ü�ËÞØ\ÜÙ\ÜÛY[�ØÛÙ_KÞÜ™\Ü�ØÛÙ_WÝžÓŸKœ˜‚�ˆØ[ÈÙ[™\˜]WÜŠ™\Ü�Ù]KÝ]]Ü]
X‚�KˆØ[È˜[Y]WÜ™\Ü�

XÈ™\šYžHHˆÚ^™H[™Ý�XÝ\™K‚�‹ˆÛÛ\]\ÈÒKL�Mˆ\Ú[™\]\ÈH™\Ü�›ÝÈÈÝ]\ÈÓÓTUQ‚‚ŠŠ˜—ÙÙ[™\˜]Ü‹œX
Šˆ\Ù\È™\Ü�X‰ÜÈ˜\ÙQØÕ[\]XÚ]ÛÈYÙH[\]\Î‚‹HÛÝ™\˜8 %�[\YÙK›ÈXY\‹Ù›ÛÝ\‹‚‹H›ÙX8 %Ú]�[›š[™ÈXY\ˆ
\šÈ˜]žH˜\‹™\Ü�ÛÙKÛ\ÜÚYšXØ][ÛŠH[™›ÛÝ\ˆ
Û\ÜÚYšXØ][Û‹Ü™Ø[š^˜][Û‹YÙH�[X™\ŠK‚‚”™\Ü�Ý�XÝ\™H›Üˆ�[ÝXÚšXØ[‚ŒKˆÛÝ™\ˆYÙBŒ‹ˆX›HÙˆÛÛ�[�È
]]ËYÙ[™\˜]Yœ›ÛHXY[™ÈÝ[\ÊBŒËˆ^XÝ]]™HÝ[[X\žB�ˆØÛÜH[™Y]ÙÛÙÞB�Kˆš\ÚÈÝ[[X\žH
X›HÙˆš[™[™ÜÈžHÙ]™\š]JB�‹ˆÕÐTÔÛÝ™\˜YÙB�Ëˆ]Z[Yš[™[™ÜÈ
Û™HÙXÝ[Ûˆ\ˆš[™[™ÊBŽˆ™[YYX][Ûˆ›ØYX\ŽKˆ\[™XÙ\Â‚‘›Üˆ^XÝ]]™WÜÝ[[X\žXˆÛÝ™\‹ÐË^XÝ]]™HÝ[[X\žKš\ÚÈÝ[[X\žK™[YYX][Ûˆ›ØYX\‚‚•Hˆ\Ù\È][P�Z[

X
ÛÈ\ÜÙ\ÊHÛÈHÐÈØ[ˆ™Y™\™[˜ÙHÛÜœ™XÝYÙH�[X™\œË‚‚ˆÈÈÈËŒL\œ›Üˆ[™[™Â‚‹H›Ý]H[™\œÈ™]\›ˆ^Ù\[Û˜Ú]ÜXÚYšXÈÝ]\ÈÛÙ\È›Üˆ^XÝY\œ›ÜœÈ
KËŒŠK‚‹HHÛØ˜[\™^Ù\[Û—Ú[™\Š^Ù\[ÛŠXØ]Ú\È]™\ž][™È[ÙH[™™]\›œÈÈ™]Z[Žˆ�[ˆ[�\›˜[\œ›ÜˆØØÝ\œ™YˆÚXÚÈÙ\�™\ˆÙÜÈ›Üˆ]Z[ËˆŸXÚ]Ý]\ÈLˆH�[˜XÙX˜XÚÈ\ÈÙÙÙY‚‹H]X˜\ÙHÙ\ÜÚ[Ûˆ˜Z[\™\ÈšYÙÙ\ˆ›Û˜XÚÈ[ˆÙ]ÙŠ
X	ÜÈ^Ù\[Ûˆ[™\‹‚‹HÛÛY\\ˆ˜Z[\™\È™]\›ˆ[ˆ^XÝ][Û”™\Ý[
ÝXØÙ\ÜÏQ˜[ÙK\œ›Ü�K‹‹ŠX8 %™]™\ˆ˜Z\ÙKˆØ[\œÈXÚYHÚ]ÈÈÚ]˜Z[\™\Ë‚‹H\ÙH˜Z[\™\È[ˆHÜ˜Ú\Ý˜]Üˆ\™HØ]YÚÙÙÙY[™ÝÜ™Y\È›Ø”Ý]\Ë‘�RSQÛˆHØØ[ˆ›Ø‹ˆH\ÜÙ\ÜÛY[�™XXÚ\ÈÓÓTUQ]™[ˆYˆ[™]šYX[\Ù\È˜Z[
^Ù\ØÛÜU˜[Y][Û‘\œ›Ü˜[ˆ\ÙHHÚXÚ\È˜][
K‚‚‹KKB‚ˆÈÈˆœ›Û�[™‚ˆÈÈÈŒH\˜Ú]XÝ\™H[™XÚ›ÛÙÚY\Â‚ŸXÚ›ÛÙÞH™\œÚ[Ûˆ›ÛHŸKKKKKKKKKK_KKKKKKKK_KKKKK_Ÿ™XXÝNŒËŒHRHœ˜[Y]ÛÜšÈŸ\TØÜš\K�‹Œˆ\HØY™]HŸš]HK�ŒL�Z[ÛÛ[™]ˆÙ\�™\ˆŸZ[Ú[™ÔÔÈË�ŒNH][]KYš\œÝÝ[[™ÈŸ™XXÝ›Ý]\ˆÓHËŒN�ˆÛY[�\ÚYH›Ý][™ÈŸXÚYH™XXÝK�ÍËŒXÛÛˆXœ˜\žHŸ^[ÜÈKŒŒKŒH\ÝY\È\[™[˜ÞH�]\K�Ø\Ù\È˜]]™H™]Ú‚ˆÈÈÈŒˆ[�žHÚ[�[™›Ý][™Â‚ŠŠ˜Ü˜ËÛXZ[‹�Þ
Šˆ™[™\œÈ\Ï˜[ˆ™XXÝ”ÝšXÝ[ÙXÈHÜ›ÛÝ]ˆ[ˆ[™^š[‚‚ŠŠ˜Ü˜ËÐ\�Þ
ŠˆYš[™\È[›Ý]\È[œÚYHHœ›ÝÜÙ\”›Ý]\�˜‚‚˜‹È8¡¤ˆ\Ú›Ø\™‹Ø\ÜÙ\ÜÛY[�È8¡¤ˆ\ÜÙ\ÜÛY[�È\Ý‹Ø\ÜÙ\ÜÛY[�ËÛ™]È8¡¤ˆ™]Ð\ÜÙ\ÜÛY[�›Ü›B‹Ø\ÜÙ\ÜÛY[�ËÎšY8¡¤ˆ\ÜÙ\ÜÛY[�]Z[È
›ÙÜ™\ÜÈ
ÈØØ[ˆÛÛ�›Û
B‹Ø\ÜÙ\ÜÛY[�ËÎšYÜ™XÛÛˆ8¡¤ˆ™XÛÛ›˜Z\ÜØ[˜ÙH™\Ý[Â‹Ùš[™[™ÜÈ8¡¤ˆš[™[™ÜÈ\Ý‹Ùš[™[™ÜËÛ™]È8¡¤ˆ™]Ñš[™[™È›Ü›B‹Ùš[™[™ÜËÎšY8¡¤ˆš[™[™Ñ]Z[‹Ü™\Ü�È8¡¤ˆ™\Ü�È\Ý‹ÝÛÛÈ8¡¤ˆÛÛÈ]˜Z[Xš[]B‹ÜÙ][™ÜÈ8¡¤ˆ\XØ][ÛˆÙ][™ÜÂ˜‚�[›Ý]\È\™HÜ˜\Y[ˆ^[Ý]Ï˜ÚXÚ™[™\œÈÚYX˜\ˆÏ˜ÛˆHY�[™Ý]]Ï˜
HÝ\œ™[�YÙJHÛˆHšYÚ‚‚ˆÈÈÈŒÈ^[Ý][™˜]šYØ][Û‚‚ŠŠ˜^[Ý]�Þ
Šˆ8 %›^\ØÜ™Y[˜ÛÛ�Z[™\ˆÚ]HÚYX˜\ˆÏ˜ÛˆHY�[™HØÜ›ÛX›HXZ[�˜Ú]M˜Y[™ÈÛˆHšYÚ‚‚ŠŠ˜ÚYX˜\‹�Þ
Šˆ8 %š^Y]ÚYY�˜]šYØ][ÛˆÚ][šÜÈÈ[YÙ\Ëˆ\Ù\ÈXÚYK\™XXÝXÛÛœËˆHXÝ]™H›Ý]H\ÈYÚYÚY\Ú[™È™XXÝ›Ý]\‰ÜÈ˜]“[šØ‚‚ˆÈÈÈ�YÙ\Â‚ŠŠ˜\Ú›Ø\™�Þ
Šˆ8 %™]Ú\È\ÜÙ\ÜÛY[�Ý]È
Ø\ÜÙ\ÜÛY[�ËÜÝ]Ø
KÙ]™\š]HÝ]È
Ùš[™[™ÜËÜÙ]™\š]K\Ý]Ø
K™XÙ[�\ÜÙ\ÜÛY[�Ë™XÙ[�š[™[™ÜË[™ÛÛ]˜Z[Xš[]Kˆ\Ü^\ÈÛÝ[�Ø\™È[™X›\ËˆYˆ›È\ÜÙ\ÜÛY[�È^\ÝÚÝÜÈH�Ü™X]Hš\œÝ\ÜÙ\ÜÛY[�ˆ[\HÝ]K‚‚ŠŠ˜\ÜÙ\ÜÛY[�Ë�Þ
Šˆ8 %YÚ[˜]Y\ÝÙˆ\ÜÙ\ÜÛY[�ÈÚ]Ý]\Èš[\‹ˆXXÚ›ÝÈ[šÜÈÈ\ÜÙ\ÜÛY[�]Z[Ø‚‚ŠŠ˜™]Ð\ÜÙ\ÜÛY[��Þ
Šˆ8 %][KYšY[›Ü›KˆÝX›Z]ÈÈ\ÜÙ\ÜÛY[�Ù\�šXÙK˜Ü™X]J
XˆÙ^HšY[Îˆ˜[YKÜ™Ø[š^˜][Û‹\™Ù]T“
˜[Y]YÈÝ\�Ú]‹ËØÜˆÎ‹ËØ
K[�š\›Û›Y[�ØØ[ˆ›Ùš[K\ØÜš\[Û‹]]Üš^˜][ÛˆÚXÚØ›ÞÕÐTÔÝ[™\™ËØÛÜH[�šY\Ë‚‚ŠŠ˜\ÜÙ\ÜÛY[�]Z[Ë�Þ
Šˆ8 %H[ÜÝÛÛ\^YÙKˆ\Ü^\Î‚‹H\ÜÙ\ÜÛY[�Y]Y]H
\™Ù][�š\›Û›Y[�›Ùš[K]]Üš^˜][ÛˆÝ]\ÊK‚‹HÝ\�ØØ[ˆÈØ[˜Ù[ØØ[ˆÈ™Yœ™\Ú�]ÛœË‚‹H]]Üš^˜][ÛˆØ\›š[™ÈYˆ]]Üš^˜][Û—ØÛÛ™š\›YY\È˜[ÙK‚‹H]™HØØ[ˆ›ÙÜ™\ÜÈ[™[
\ÙH›ÙÜ™\ÜÈ˜\‹\‹Z›ØˆÝ]\ÈÝËXÝ]š]HÙÊK‚‹H]]Üš^™YØÛÜH[�šY\Ë‚‚•\Ù\È›ÝÛ[™È
›ÙÜ™\ÜÔÙ\�šXÙK™Ù]

X
H[™ÙX”ÛØÚÙ]
›ÙÜ™\ÜÔÙ\�šXÙKœÝXœØÜšX™J
X
KˆHÙX”ÛØÚÙ]\ÈÜ[™Y]]ÛX]XØ[HÚ[ˆH\ÜÙ\ÜÛY[�Ý]\È\È�[›š[™ØˆÛˆÙX”ÛØÚÙ]ÛÜÙH
\›Z[˜[Ý]\È™XXÚY
K]˜[È˜XÚÈÈØY\ÜÙ\ÜÛY[�

X[™ØY›ÙÜ™\ÜÊ
X‚‚ŠŠ˜™XÛÛ›˜Z\ÜØ[˜ÙK�Þ
Šˆ8 %\Ü^\È\ÜÙ]Ë[™Ú[�Ë[™XÚ›ÛÙÚY\È\ØÛÝ™\™Y›Üˆ[ˆ\ÜÙ\ÜÛY[�ˆ™]Ú\Èœ›ÛHØ\ÜÙ]ØÙ[™Ú[�ØÝXÚ›ÛÙÚY\Ø‚‚ŠŠ˜š[™[™ÜË�Þ
Šˆ8 %š[\˜X›H\Ý
žH\ÜÙ\ÜÛY[�Ù]™\š]K˜[Y][ÛˆÝ]\ÊKˆ[šÜÈÈš[™[™Ñ]Z[‚‚ŠŠ˜š[™[™Ñ]Z[�Þ
Šˆ8 %�[š[™[™È\Ü^HÚ]˜[Y]K™]\Ý[™Ý]\È\]HXÝ[ÛœË‚‚ŠŠ˜™\Ü�Ë�Þ
Šˆ8 %\ÝÈ™\Ü�Ë›ÝšY\ÈÙ[™\˜]H›Ü›H
™\Ü�\K™\\™YžKÛ\ÜÚYšXØ][ÛŠK[™ÝÛ›ØY�]Û‹‚‚ŠŠ˜ÛÛË�Þ
Šˆ8 %™]Ú\ÈÑUÝÛÛËÜÝ]\Ø[™\Ü^\ÈHX›HÙˆÛÛ]˜Z[Xš[]K™\œÚ[Û‹[™]›Ü›H›Ý\Ë‚‚ŠŠ˜Ù][™ÜË�Þ
Šˆ8 %™]Ú\ÈÑUÜÙ][™ÜØ[™[ÝÜÈ\][™È˜[Y\ÈšXHUÜÙ][™ÜËÞÚÙ^_X‚‚ˆÈÈÈ�HÙ\�šXÙ\È^Y\‚‚ŠŠ˜Ü˜ËÜÙ\�šXÙ\ËØ\K�Ø
Šˆ8 %˜\ÙHÜ˜\\ˆ\›Ý[™™]Úˆ[™\]Y\ÝÈÛÈÈØ\KÝŒX
™[]]™HT“›ÞYYžHš]JKˆ›ÝÜÈ\Q\œ›ÜŠÝ]\Ë]Z[
XÛˆ›Û‹Lž™\ÜÛœÙ\Ë‚‚ŠŠ˜\ÜÙ\ÜÛY[�Ù\�šXÙK�Ø
Šˆ8 %Ü˜\È\ÜÙ\ÜÛY[�Ô•Q[™Ú[�È[™Ý\�ØØ[˜‚‚ŠŠ˜š[™[™ÔÙ\�šXÙK�Ø
Šˆ8 %Ü˜\Èš[™[™ÈÔ•Q[™Ù]™\š]HÝ]Ë‚‚ŠŠ˜›ÙÜ™\ÜÔÙ\�šXÙK�Ø
Šˆ\Ù\ÈHœ›ÝÜÙ\ˆÜÝ›ÜˆH›ÙÜ™\ÜÈÙX”ÛØÚÙ]›ÝYÚHš]H›ÞK‚‚ŠŠ˜™XÛÛ”Ù\�šXÙK�Ø
Šˆ8 %Ü˜\È\ÜÙ]ËÙ[™Ú[�ËÝXÚ›ÛÙÚY\È[™Ú[�Ë‚‚ˆÈÈÈ�ˆ\HÞ\Ý[B‚ŠŠ˜Ü˜ËÝ\\ËÚ[™^�Ø
Šˆ8 %Yš[™\È\TØÜš\[�\™˜XÙ\È]Z\œ›ÜˆH˜XÚÙ[™Y[�XÈØÚ[X\Îˆ\ÜÙ\ÜÛY[�š[™[™ØØÛÜQ[�žXÛÛÝ]\ØX[™\ÜÛœÙX]Ëˆ[[�[Y\˜][ÛœÈ
\ÜÙ\ÜÛY[�Ý]\ØÙ]™\š]X]ËŠH\™HYš[™Y\È\TØÜš\[š[Ûˆ\\Ë‚‚ˆÈÈÈ�ÈÝ[[™Â‚•Z[Ú[™ÔÔÈÚ]HÝ\ÝÛH\šÈ[YKˆÝ\ÝÛHÔÔÈÛ\ÜÙ\È
˜�‹\š[X\žX˜�‹\ÙXÛÛ™\žX˜�‹Y[™Ù\˜˜Ø\™]ËŠH\™HYš[™Y[ˆÜ˜ËÜÝ[\ËÙÛØ˜[Ë˜ÜÜØˆH[YH\Ù\ÈÝ\™˜XÙKJ˜ÛÛÜœÈ
Ý\ÝÛHZ[Ú[™[]JH[™^XXØÙ[�›ÜˆYÚYÚË‚‚ˆÈÈÈŽ�Z[‚˜˜\Ú˜Ùœ›Û�[™›œH�[ˆ�Z[ÈØÈXˆ	‰ˆš]H�Z[˜‚“Ý]]ÛÙ\ÈÈœ›Û�[™Ù\ÝØˆH�Z[\ÜÙ]È\™HHÚ[™ÛH[™^J‹šœØ[™[™^J‹˜ÜÜØ�[™KˆH˜XÚÙ[™Ù\È
Š››Ý
ŠˆÝ\œ™[�HÙ\�™HH�Z[œ›Û�[™8 %[ˆ›ÙXÝ[Ûˆ\Þ[Y[�H™]™\œÙH›ÞH
™Ú[ž
HÜˆX[�X[Ù\�š[™ÈÛÝ[™H™\]Z\™Yˆ›Üˆ]™[ÜY[�Hš]H]ˆÙ\�™\ˆ[™\È[œ›Û�[™™\]Y\ÝË‚‚‹KKB‚ˆÈÈKˆÛÛ™šYÝ\˜][Û‚‚ˆÈÈÈKŒH™[�˜[™˜XÚÙ[™ØÛÛ™šYËœX‚•HÛ›H�[�[YHÛÛ™šYÝ\˜][ÛˆÛÝ\˜ÙHH˜XÚÙ[™™XYÈ\È[�š\›Û›Y[�˜\šXX›\È[™H™[�˜š[H]XÚÝ]š]KË™[�˜ˆÛÜH™[�‹™^[\XÈ™[�˜[™Y]]‚‚ŠŠ�Üš]XØ[ÛÛ™šYÝ\˜][Ûˆ]]\Ý™HÙ]›ÜˆHÛÜšÚ[™È[œÝ[][ÛŽŠŠ‚‚˜[šB�TÔÔ•NÈ]\ÝX]Úš]K˜ÛÛ™šYË�È›ÞH\™Ù]Ü�”ÑPÔ‘UÒÑVOOÛ™Ë\˜[™ÛK\Ýš[™ÏˆÈÚ[™ÙHœ›ÛHH[œÙXÝ\™HY˜][‘UP�TÑWÕT“\Ü[]JØZ[ÜÜ[]N‹ËËË‹Ù]KÙ]X˜\ÙKÕ�[š]š]K™‚“•‘ÐTWÒÑVOHÈÜ[Û˜[ÈX]™H›[šÈ›Üˆ[›Ûž[[Ý\È•‘XØÙ\ÜÈ
˜]K[[Z]Y
B˜‚ŠŠ•ÛÛ]ÊŠˆ8 %X]™H›[šÈÈš[™HÛÛ[ˆUˆÙ]YˆÛÛÈ\™H[œÝ[Y[ˆ›Û‹\Ý[™\™ØØ][ÛœÎ‚‚˜[šB““PTÑVPÕUP“OB”ÕP‘’S‘T—ÑVPÕUP“OB’ÑVPÕUP“OB’ÐUS�WÑVPÕUP“OB–�TÑVPÕUP“OB“•PÓRWÑVPÕUP“OB•TÕÔÓÑVPÕUP“OB˜‚ˆÈÈÈKŒˆÛÛ™šYËÜØØ[—Ü›Ùš[\ËžX[[‚‘ØÝ[Y[�ÈH™YHØØ[ˆ›Ùš[\ËˆHÜ˜Ú\Ý˜]ÜˆÙ\È›ÝÝ\œ™[�H™XY\Èš[H]�[�[YH8 %H[ÝÙY[Ù[\È\ÝY\™H™\™\Ù[�H[�[™Y™Z]š[ÜˆÛ˜ÙH[\Ù\È\™H[\[Y[�YˆH˜]H[Z]È[™\˜][ÛœÈ\™H^™\ÜÙY[ˆÛÛ™šYËœXÙ][™ÜÈY˜][Ë‚‚ˆÈÈÈKŒÈÛÛ™šYËÝÛÛØÛÛ™šYËžX[[‚‘ØÝ[Y[�ÈÛÛ^XÝ]X›H˜[Y\Ë™\œÚ[Û‹XÚXÚÈ\™Ý[Y[�ËY˜][›YÜË[™\›Ý™YÙ^ÛYY�XÛZHYÜËˆ›Ý�[�[YK[ØYY8 %HÛÛX[˜YÙ\˜Û\ÜÈ\È\È[™›Ü›X][Ûˆ\™ÛÙY[ˆ]ÈÕÓÓÔ‘QÒTÕ–X\Ý‚‚ˆÈÈÈK�ÛÛ™šYËÜÙ][™ÜËžX[[‚‘ØÝ[Y[�ÈY˜][˜[Y\È›ÜˆÙ^HÙ][™ÜËˆ›Ý�[�[YK[ØYY8 %\ÙHØ[YH˜[Y\È\™H^™\ÜÙY\È]ÛˆY˜][È[ˆÛÛ™šYËœX‚‚ˆÈÈÈK�Hš]H›ÞH
œ›Û�[™Ýš]K˜ÛÛ™šYË�Ø
B‚•Hš]H]ˆÙ\�™\ˆ›ÞY\È[™\]Y\ÝÈÝ\�[™ÈÚ]Ø\XÈ‹ËÖÎŽŒWNŽˆ\È›ÞHÛ›HÜ\˜]\È\š[™È]™[ÜY[�
œH�[ˆ]˜
Kˆ]YX[œÈHœ›Û�[™Ø[ˆØ[Ø\KÝŒKØ\ÜÙ\ÜÛY[�Ø[™š]HÚ[›Ü�Ø\™]È‹ËÖÎŽŒWNŽØ\KÝŒKØ\ÜÙ\ÜÛY[�Ø‚‚•HÙX”ÛØÚÙ]ÛY[�\Ù\ÈHØ[YH›ÞH\ÈH‘TÕTK‚‚ˆÈÈÈK�ˆ\›Ú™XÝ�Û[‚�ÛÛ™šYÝ\™\Î‚‹H]\Ý\Ý]
˜XÚÙ[™Ý\ÝØ
K\Þ[˜Ú[È[ÙH
]]Ø
K‚‹H�Y™˜[�\ˆ
]ÛˆËŒL‹[™H[™ÝLÙ[XÝY�[\ÈKÕËÑ‹ÒKÕTÐ‹ÔËYÛ›Ü™\ÈÌLKÔÍŒËÔÍŒÊK‚‹H^\X\HÚXÚÙ\ˆ
]ÛˆËŒL‹›Û‹\ÝšXÝYÛ›Ü™WÛZ\ÜÚ[™×Ú[\Ü�Ï]�YX
K‚‚‹KKB‚ˆÈÈ‹ˆ]B‚ˆÈÈÈ‹ŒH]X˜\ÙH
ÔS]JB‚•H]X˜\ÙHš[H\ÈXÚÝ]š]KÙ]KÙ]X˜\ÙKÕ�[š]š]K™˜ˆ]\ÈÜ™X]Y]]ÛX]XØ[HžH[š]ÙŠ
XÛˆš\œÝÝ\�\Yˆ]Ù\È›Ý^\ÝˆØÚ[XHX[˜YÙ[Y[�\ÈÜ™X]WØ[
›Ý[[XšXÈZYÜ˜][ÛœÊKˆHZYÜ˜][ÛœËØ\™XÝÜžH^\ÝÈ�]ÛÛ�Z[œÈ›ÈZYÜ˜][Ûˆš[\È8 %ØÚ[XHÚ[™Ù\È™\]Z\™HX[�X[X›H[\˜][ÛœÈÜˆ]X˜\ÙH™XÜ™X][Û‹‚‚•™YH]X˜\ÙHš[\È^\ÝÛˆ\ÚÎ‚‹H�[š]š]K™˜8 %HXÝ]™H]X˜\ÙH
X]Ú\ÈÛÛ™šYËœXY˜][T“
K‚‹HXÚÝ]š]K™˜8 %œ›ÛH[ˆX\›Y\ˆ˜[Z[™È]\˜][ÛŽÈ›Ý™Y™\™[˜ÙY[ˆÝ\œ™[�ÛÙK‚‹HØØ[˜\™˜8 %œ›ÛHHÜšYÚ[˜[›Ú™XÝ˜[YNÈ›Ý™Y™\™[˜ÙY[ˆÝ\œ™[�ÛÙK‚‚ˆÈÈÈ‹Œˆ]šY[˜ÙHš[\Â‚”ÝÜ™Y]]KÙ]šY[˜ÙKÞØ\ÜÙ\ÜÛY[�ØÛÙ_KÞÙš[™[™×ÚYKÞÙš[[˜[Y_XˆÜ™Ø[š^™YžH\ÜÙ\ÜÛY[�ÛÙK[ˆžHš[™[™ÈQˆH]šY[˜ÙWÛX[˜YÙ\‹œX™]\›œÈH™[]]™H]]\ÈÝÜ™Y[ˆH]šY[˜ÙK™š[WÜ]ˆÛÛ[[‹ˆHXœÛÛ]H]\È™XÛÛœÝ�XÝYžH™\[™[™ÈÙ][™ÜË™]šY[˜ÙWÙ\˜‚‚ˆÈÈÈ‹ŒÈ™\Ü�Â‚”ÝÜ™Y]]KÜ™\Ü�ËÞØ\ÜÙ\ÜÛY[�ØÛÙ_KÞÜ™\Ü�ØÛÙ_WÝžÓŸKœ˜ˆH™\Ü�™š[WÜ]ˆÛÛ[[ˆÝÜ™\ÈHXœÛÛ]H]ˆˆš[\È\™HÙ\�™YšXHÝ™X[Z[™Ô™\ÜÛœÙXœ›ÛHHÜ™\Ü�ËÞÚYKÙÝÛ›ØY[™Ú[�‚‚ˆÈÈÈ‹�ÙÜÂ‚“ÙÈš[Nˆ]KÛÙÜËÕ�[š]š]K›ÙØˆ›Ý]Y]LP‹ÙY\[™ÈH˜XÚÝ\ËˆHÙÙÚ[™×ØÛÛ™šYËœX›Ü›X]ÈXXÚ[™H\Î‚‚˜ŒŒ�KLKLMULŒŒS‘“È�[š]š]K˜ÛÜ™K›Ü˜Ú\Ý˜]Üˆ\ÜÙ\ÜÛY[�	Û˜[YIÈÝ\�Y˜‚•\™\\�HÙÙÙ\œÈ
]šXÛÜ›‹˜XØÙ\ÜØÜ[[Ú[^K™[™Ú[™X
H\™HÝ\™\ÜÙYÈÐT“’S‘Ø]™[‚‚ˆÈÈÈ‹�HÕ‘HØXÚB‚“ØØ]Y]]KØÝ™WØØXÚKØ‚‹HÚ\ØWÚÙ]‹šœÛÛ˜8 %�[ÒTÐHÑUˆØ][ÙÈ\ÈÝÛ›ØYY”ÓÓ‹‚‹HÚÙ^]ÛÜ™KšœÛÛ‹™Þ˜8 %•‘ÙX\˜Ú™\Ý[È\ˆÙ^]ÛÜ™Þš\XÛÛ\™\ÜÙY‚‚•Y˜][ÈÈ�Ý\œÈ›Üˆ›ÝˆHØXÚH\™XÝÜžH\ÈÜ™X]YÛˆ[X[™žH›ÝÕ‘HÛY[�[Ù[\Ë‚‚ˆÈÈÈ‹�ˆ]H›ÝÈÝ[[X\žB‚˜’™\ÜÛœÙHXY\œËÐ›ÙBˆ8¡¤Â•XÚ›ÛÙÞH]XÝ[Ûˆ
]XÝÙœ›ÛWÚXY\œË]XÝÙœ›ÛWØ›ÙJBˆ8¡¤Âœ™\Ý[Û›Ü›X[^™\‹œ\œÚ\ÝÝXÚ›ÛÙÞJ
H8¡¤ˆXÚ›ÛÙÚY\ÈX›B‚”ÝX™š[™\ˆÝ]]
”ÓÓ“
Bˆ8¡¤Â”ÝX™ÛXZ[�Ø[™Y]HØš™XÝÂˆ8¡¤Âœ™\Ý[Û›Ü›X[^™\‹œ\œÚ\ÝÜÝX™ÛXZ[—ØØ[™Y]J
H8¡¤ˆ\ÜÙ]ÈX›B‚’Ø][˜KÜ›Ø›ÝË�ÜÚ][X\ž[ˆ8¡¤Â‘\ØÛÝ™\™Y[™Ú[�Øš™XÝÂˆ8¡¤Âœ™\Ý[Û›Ü›X[^™\‹œ\œÚ\ÝÙ[™Ú[�

H8¡¤ˆ[™Ú[�ÈX›B‚”ÙXÝ\š]HXY\ˆÈÓÔ”ÈÈÛÛÚÚYHÚXÚÜÂˆ8¡¤Â“›Ü›X[^™Yš[™[™ÈØš™XÝÂˆ8¡¤Â™š[™[™×Û›Ü›X[^™\‹œ\œÚ\ÝÙš[™[™Ê
H8¡¤ˆš[™[™ÜÈX›H
š[™[™×ØÛÙHH�TS““ŠB‚™š[™[™ÜÈX›H8¡¤ˆ™\Ü�Ù]KœH8¡¤ˆ—ÙÙ[™\˜]Ü‹œH8¡¤ˆ]KÜ™\Ü�ËË‹‹œ‚˜‚‹KKB‚ˆÈÈËˆØÜš\È[™]]ÛX][Û‚‚ˆÈÈÈØÜš\ËÜÙ]\ÝÚ[™ÝÜËœÌX‚ŠŠ”\œÜÙNŠŠˆÛ™K\ÚÝÚ[™ÝÜÈÙ]\‚ŠŠ•šYÙÙ\™YžNŠŠˆX[�X[^XÝ][Ûˆ
—ØÜš\×Ù]\ÝÚ[™ÝÜËœÌXœ›ÛH›Ú™XÝ›ÛÝ
K‚ŠŠ•Ú]]Ù\ÎŠŠ‚ŒKˆÚXÚÜÈ]ÛˆËŒLŠÈ\È[ˆU‚Œ‹ˆÚXÚÜÈ›ÙKšœÈN
È\È[ˆU‚ŒËˆÜ™X]\È�™[�˜Ú]]Ûˆ[H™[�ˆ�™[�˜Yˆ]Ù\Û‰Ý^\Ý‚�ˆ[œÝ[È]Ûˆ\[™[˜ÚY\Îˆ�™[�—ØÜš\×\™^H[œÝ[\ˆ™\]Z\™[Y[�Ë�‚�Kˆ[œÝ[È›ÙKšœÈ\[™[˜ÚY\ÎˆÙœ›Û�[™	‰ˆœH[œÝ[K[YØXÞK\Y\‹Y\Ø‚�‹ˆ[š]X[^™\ÈH]X˜\ÙNˆ�™[�—ØÜš\×]Û‹™^HØÜš\×[š]X[^™WÙ]X˜\ÙKœX‚�ËˆÛÜY\È™[�‹™^[\XÈ™[�˜Yˆ™[�˜Ù\Û‰Ý^\Ý‚ŠŠ“Ý]]ÎŠŠˆHÛÛ™šYÝ\™Y[�š\›Û›Y[�™XYHÈ�[‹‚ŠŠ‘\[™[˜ÚY\ÎŠŠˆ]ÛˆËŒLŠË›ÙKšœÈN
Ë‚‚ˆÈÈÈØÜš\ËÜÙ]\Û[�^œÚ‚ŠŠ”\œÜÙNŠŠˆÛ™K\ÚÝ[�^ÛXXÓÔÈÙ]\‚ŠŠ•šYÙÙ\™YžNŠŠˆX[�X[^XÝ][Ûˆ
˜\ÚØÜš\ËÜÙ]\Û[�^œÚ
K‚ŠŠ•Ú]]Ù\ÎŠŠˆØ[YH\ÈÙ]\ÝÚ[™ÝÜËœÌX�]\Ù\È˜\Ú[™]ÛŒØÈ�™[�‹Øš[‹Ü\‚ŠŠ“Ý]]ÎŠŠˆHÛÛ™šYÝ\™Y[�š\›Û›Y[�™XYHÈ�[‹‚‚ˆÈÈÈØÜš\ËÜ�[—ÛØØ[œX‚ŠŠ”\œÜÙNŠŠˆÝ\�H˜XÚÙ[™Ù\�™\‹‚ŠŠ•šYÙÙ\™YžNŠŠˆX[�X[^XÝ][Ûˆ
�™[�—ØÜš\×]Û‹™^HØÜš\×�[—ÛØØ[œHËK\Ü�HËK\™[ØYX
K‚ŠŠ•Ú]]Ù\ÎŠŠ‚‹HYÈH›Ú™XÝ›ÛÝÈÞ\Ëœ]‚‹H\œÙ\ÈKZÜÝK\Ü�K\™[ØYÓH\™Ý[Y[�Ë‚‹HØ[È]šXÛÜ›‹œ�[Š˜˜XÚÙ[™›XZ[Ž˜\‹‹‹ŠX‚ŠŠ’[œ]ÎŠŠˆÜ[Û˜[K\Ü�
Y˜][ÈÈÙ][™ÜË˜\ÜÜ�
KK\™[ØY›YË‚ŠŠ“Ý]]ÎŠŠˆ�[›š[™È˜XÚÙ[™Ù\�™\‹‚ŠŠ‘\[™[˜ÚY\ÎŠŠˆ]šXÛÜ›˜˜XÚÙ[™›XZ[Ž˜\‚‚ˆÈÈÈØÜš\ËÚ[š]X[^™WÙ]X˜\ÙKœX‚ŠŠ”\œÜÙNŠŠˆÜ™X]H[]X˜\ÙHX›\È[™ÙYYY˜][\ÜÙ][™ÜØ›ÝÜË‚ŠŠ•šYÙÙ\™YžNŠŠˆÙ]\ØÜš\ËÜˆX[�X[K‚ŠŠ•Ú]]Ù\ÎŠŠ‚ŒKˆØ[ÈÙ][™ÜË™[œÝ\™WÙ\™XÝÜšY\Ê
XÈÜ™X]H]H\™XÝÜšY\Ë‚Œ‹ˆØ[È[š]ÙŠ
XÈ�[ˆ˜\ÙK›Y]Y]K˜Ü™X]WØ[‚ŒËˆÙYYÈLY˜][\Ù][™ÜØ›ÝÜÈ
[YKØØ[ˆ›Ùš[K˜]H[Z]Ë]ËŠHYˆ^HÛ‰Ý[™XYH^\Ý‚ŠŠ“Ý]]ÎŠŠˆ]KÙ]X˜\ÙKÕ�[š]š]K™˜Ú]ØÚ[XH[™ÙYY]K‚ŠŠ‘\[™[˜ÚY\ÎŠŠˆ[˜XÚÙ[™[Ù[È]\Ý™H[\Ü�X›K‚‚ˆÈÈÈØÜš\ËØÚXÚ×ÝÛÛËœX‚ŠŠ”\œÜÙNŠŠˆ™KY›YÚÚXÚÈ›Üˆ^\›˜[ÙXÝ\š]HÛÛË‚ŠŠ•šYÙÙ\™YžNŠŠˆX[�X[^XÝ][Ûˆ™Y›Ü™HÝ\�[™ÈH\XØ][Û‹‚ŠŠ•Ú]]Ù\ÎŠŠˆ[œÝ[�X]\ÈÛÛX[˜YÙ\˜Ø[ÈÚXÚ×Ø[ÝÛÛÊ
X[™š[�ÈH›Ü›X]YšXÚX›HÚÝÚ[™ÈÛÛ˜[YK]˜Z[Xš[]HÝ]\Ë™\œÚ[ÛˆÜˆ\œ›Ü‹[™]›Ü›H›Ý\Ë‚ŠŠ“Ý]]ÎŠŠˆÛÛœÛÛHX›K‚ŠŠ‘\[™[˜ÚY\ÎŠŠˆšXÚXœ˜\žK[^\›˜[ÛÛÈÜ[Û˜[K‚‚ˆÈÈÈØÜš\ËØÚXÚ×Ù‹œX‚ŠŠ”\œÜÙNŠŠˆ]ZXÚÈX�YÙÚ[™È[œÜXÝ[ÛˆÙˆH]™H]X˜\ÙK‚ŠŠ•šYÙÙ\™YžNŠŠˆX[�X[^XÝ][Ûˆ\š[™ÈX�YÙÚ[™Ë‚ŠŠ•Ú]]Ù\ÎŠŠˆ�[œÈ™YH˜]ÈÔS]Y\šY\È[™š[�È™\Ý[Îˆ\ÝH\ÜÙ\ÜÛY[�Ë\ÝMHØØ[ˆ›ØœÈ
Ú]\œ›ÜˆY\ÜØYÙ\ÊK\ÝLXÝ]š]HÙÜË‚ŠŠ“Ý]]ÎŠŠˆÛÛœÛÛH^‚‚ˆÈÈÈ�[—Ý\ÝË˜˜]‚ŠŠ”\œÜÙNŠŠˆÚ[™ÝÜÈÛÛ�™[šY[˜ÙHÜ˜\\ˆ›ÜˆH\ÝÝZ]K‚ŠŠ•šYÙÙ\™YžNŠŠˆX[�X[^XÝ][Ûˆ
�[—Ý\ÝË˜˜]
K‚ŠŠ•Ú]]Ù\ÎŠŠˆÙÙ‰_™˜[ˆ�™[�—ØÜš\×]Û‹™^H[H]\Ý˜XÚÙ[™\Ý×	J˜ŠŠ“›ÝNŠŠˆ[žH]\Ý\™Ý[Y[�È
K™Ë‹]˜ZÈ\ÝÛ˜[YX
HØ[ˆ™H\[™Y‚‚ˆÈÈÈØÜš\ËÙ]—ØÛÛ™šY×Ý\ÝœX[™ØÜš\ËÙ]—Ü›Ø™WÝ\ÝœX‚•\ÙHš[\È^\Ý[ˆHØÜš\È\™XÝÜžH�]\™H]™[ÜY[�[\œÈ\ÙY\š[™ÈH�Z[\Ù\Ë›Ý\�ÙˆHØÝ[Y[�YÙ]\Üˆ\Þ[Y[�›ÝËˆ^H\X\ˆÈ™H™]Z[™YØÜš\Èœ›ÛH]™[ÜY[�]\˜][ÛœÈ˜]\ˆ[ˆXZ[�Z[™Y][]Y\Ë‚‚‹KKB‚ˆÈÈˆXÚšXØ[\˜Ú]XÝ\™H[™ÛÛ\Û™[�™[][ÛœÚ\Â‚ˆÈÈÈŒHYÚS]™[Þ\Ý[H\˜Ú]XÝ\™B‚˜Y\›XZY™Ü˜\‚ˆ\Ù\–È•\Ù\ˆ
œ›ÝÜÙ\ŠH—Bˆ‘VÈ‘œ›Û�[™”™XXÝ
È\TØÜš\›ØØ[ÜÝ�LMÌÈ—Bˆ‘VÈ�˜XÚÙ[™‘˜\ÝTH
È]šXÛÜ›—–ÎŽŒWNŽ—Bˆ–È”ÔS]W•�[š]š]K™ˆ—Bˆ”ÖÈ“ØØ[š[\Þ\Ý[W™]KÙ]šY[˜ÙW™]KÜ™\Ü�×™]KÛÙÜÈ—Bˆ•‘È“•‘TW›�™›š\Ý™ÛÝˆ—BˆÑU–È�ÒTÐHÑU—˜Ú\ØK™ÛÝˆ—BˆÛÛÖÈ‘^\›˜[ÛÛ×››X\ÈÝX™š[™\—šÈØ][˜Wž˜\È�XÛZH—B‚ˆ\Ù\ˆKOŸ’Ÿ‘Bˆ‘HKOŸ’Ø\KÝŒH
›ÞYY
HŸ‘Bˆ‘HKOŸ•ÙX”ÛØÚÙ]ÜÎ‹Ëø )‹ÝÜÈŸ‘Bˆ‘HKOŸ”ÔS
\Þ[˜ÊHŸ‚ˆ‘HKOŸ™š[HKÓÈŸ”Âˆ‘HKOŸ’È
Ü[Û˜[
HŸ•‘ˆ‘HKOŸ’È
Ü[Û˜[
HŸÑU‚ˆ‘HKOŸœÝXœ›ØÙ\ÜÈŸÛÛÂ˜‚ˆÈÈÈŒˆœ›Û�[™[™˜XÚÙ[™[�\˜XÝ[Û‚‚˜Y\›XZYœÙ\]Y[˜ÙQXYÜ˜[Bˆ\�XÚ\[�H\È\Ù\‚ˆ\�XÚ\[�‘H\È™XXÝœ›Û�[™
LMÌÊBˆ\�XÚ\[�‘H\Èš]H›ÞBˆ\�XÚ\[�‘H\È˜\ÝTH˜XÚÙ[™

Bˆ\�XÚ\[�ˆ\ÈÔS]B‚ˆKO�‘‘Nˆ˜]šYØ]HÈØ\ÜÙ\ÜÛY[�ËÛ™]Âˆ‘KO�•‘NˆÔÕØ\KÝŒKØ\ÜÙ\ÜÛY[�Âˆ‘KO��‘NˆÔÕØ\KÝŒKØ\ÜÙ\ÜÛY[�Âˆ‘KO�‘ŽˆS”ÑT•\ÜÙ\ÜÛY[�
ÈØÛÜWÙ[�šY\Âˆ‹KO��‘Nˆ\ÜÙ\ÜÛY[�™XÛÜ™ˆ‘KKO�•‘NˆŒH\ÜÙ\ÜÛY[�™\ÜÛœÙH”ÓÓ‚ˆ‘KKO�‘‘NˆŒH\ÜÙ\ÜÛY[�™\ÜÛœÙH”ÓÓ‚ˆ‘KO�•Nˆ™Y\™XÝÈØ\ÜÙ\ÜÛY[�ËÎšY‚ˆKO�‘‘NˆÛXÚÈ”Ý\�ØØ[ˆ‚ˆ‘KO�•‘NˆÔÕØ\KÝŒKØ\ÜÙ\ÜÛY[�ËÎšYÜØØ[œÂˆ‘KO��‘NˆÔÕØ\KÝŒKØ\ÜÙ\ÜÛY[�ËÎšYÜØØ[œÂˆ‘KO�‘ŽˆS”ÑT•ØØ[—Ú›Øˆ
Ü˜Ú\Ý˜]ÜŠBˆ‘KO��‘Nˆ›Ø“X[˜YÙ\‹œÝX›Z]
Ü˜Ú\Ý˜]Ü‹œ�[Š
JBˆ‘KKO�‘‘NˆŒˆÈ›Ø—ÚYÝ]\Îˆœ�[›š[™ÈˆB‚ˆ‘KO��‘NˆÔÈØ\KÝŒKØ\ÜÙ\ÜÛY[�ËÎšYÝÜÂˆÛÜ]™\žHˆÙXÛÛ™ÈÚ[H�[›š[™Âˆ‘KO�‘ŽˆÑSPÕØØ[—Ú›ØœËXÝ]š]WÛÙÜÂˆ‘KKO�‘‘Nˆ›ÙÜ™\ÜÔÛ˜\ÚÝ”ÓÓˆ\Úˆ‘KO�•Nˆ\]H›ÙÜ™\ÜÈRBˆ[™‚ˆ‘KO��‘NˆÜ˜Ú\Ý˜]Üˆ�[œÈ\Ù\Âˆ‘KO�‘ŽˆS”ÑT•\ÜÙ]Ë[™Ú[�Ëš[™[™ÜÂˆ‘KKO�‘‘Nˆš[˜[Û˜\ÚÝ
Ý]\Îˆ˜ÛÛ\]YŠBˆ‘KO��‘NˆÛÜÙHÙX”ÛØÚÙ]˜‚ˆÈÈÈŒÈ˜XÚÙ[™[�\›˜[\˜Ú]XÝ\™B‚˜Y\›XZY™Ü˜\‚ˆ›Ý]\ÖÈ�TH›Ý]\×ŒLˆ›Ý]\œÈ—BˆØÚ[X\ÖÈ”Y[�XÈØÚ[X\×œ™\]Y\ÝÜ™\ÜÛœÙH˜[Y][Ûˆ—Bˆ™\ÜÖÈ”™\ÜÚ]ÜšY\×�\ÜÙ\ÜÛY[�™\×‘š[™[™Ô™\È—Bˆ[Ù[ÖÈ“Ô“H[Ù[×ŒLˆÔS[Ú[^HX›\È—Bˆ–È”ÔS]H—B‚ˆ›Ý]\ÈKOŸ�˜[Y]HÚ]ŸØÚ[X\Âˆ›Ý]\ÈKOŸœ]Y\žHšXHŸ™\ÜÂˆ™\ÜÈKOŸ�\ÙHŸ[Ù[Âˆ[Ù[ÈKOŸœ\œÚ\ÝY[ˆŸ‚‚ˆ›Ý]\ÈKOŸœÝ\�ØØ[ˆŸ“VÈ’›Ø“X[˜YÙ\—˜\Þ[˜Ú[È\ÚÜÈ—Bˆ“HKOŸœ�[œÈŸÜ˜ÚÈ�\ÜÙ\ÜÛY[�Ü˜Ú\Ý˜]Ü—Ž\Ù\È—B‚ˆÜ˜ÚKOŸ”\ÙHHŸ–È•\™Ù]˜[Y]Üˆ—BˆÜ˜ÚKOŸ”\ÙHHŸÓVÈ”ØÛÜSX[˜YÙ\ˆ—BˆÜ˜ÚKOŸ”\ÙHˆŸÑÈ”ÝX™ÛXZ[‘\ØÛÝ™\žW¸¡¤ˆÝX™š[™\�Y\\ˆ—BˆÜ˜ÚKOŸ”\ÙH‹ÈŸÈ“]™RÜÝ]XÝ[Û—¸¡¤ˆY\\ˆ—BˆÜ˜ÚKOŸ”\ÙHÈŸÈ•XÚ›ÛÙÞQ]XÝ[Ûˆ—BˆÜ˜ÚKOŸ”\ÙHŸSVÈ‘[™Ú[�X\\—¸¡¤ˆØ][˜PY\\ˆ—BˆÜ˜ÚKOŸ”\ÙHHŸÒÈ”ÙXÝ\š]RXY\œÈ—BˆÜ˜ÚKOŸ”\ÙHHŸÐVÈ�ÛÛÚÚYP\ÜÙ\ÜÛY[��ÓÔ”Ð\ÜÙ\ÜÛY[�”™Y\™XÝ\ÜÙ\ÜÛY[�’[™›Ñ\ØÛÜÝ\™H—B‚ˆÜ˜ÚKOŸœ\œÚ\ÝšXHŸ“–È”™\Ý[›Ü›X[^™\ˆ—BˆÜ˜ÚKOŸœ\œÚ\ÝšXHŸ“–È‘š[™[™Ó›Ü›X[^™\—•�TS““ˆÛÙ\È—BˆÜ˜ÚKOŸ›ÙÈšXHŸU•È‘]™[�X[˜YÙ\—�XÝ]š]SÙÈ›ÝÜÈ—B‚ˆ›Ý]\ÈKOŸ™Ù[™\˜]HŸ‘ÖÈ”™\Ü�Ù[™\˜]Üˆ—Bˆ‘ÈKOŸ˜�Z[]HŸ‘È”™\Ü�]H—Bˆ‘KOŸœ]Y\žHŸ™\ÜÂˆ‘ÈKOŸ™Ù[™\˜]HˆŸÖÈ”‘Ù[™\˜]Ü—”™\Ü�Xˆ—B˜‚ˆÈÈÈ�]H›ÝÈXYÜ˜[B‚˜Y\›XZY™›ÝØÚ\�ˆÕÈ•\™Ù]T“—Bˆ–È•\™Ù]˜[Y]Ü—‘”È™\ÛÛ][Ûˆ
ÈØÚ[YHÚXÚÈ—BˆÓVÈ”ØÛÜSX[˜YÙ\—œØÛÜHÛ˜\ÚÝ—BˆÑÈ”ÝX™š[™\—œÝX™ÛXZ[ˆØ[™Y]\È—BˆÈš›Ø™W“]™RÜÝ™\Ý[—BˆÈ•XÚ›ÛÙÞH]XÝ[Û—šXY\‹Ø›ÙHš[™Ù\œš[�[™È—BˆÐUÈ’Ø][˜H
È›Ø›ÝË�
ÈÚ][X\‘\ØÛÝ™\™Y[™Ú[�È—BˆÒÒÖÈ�ÛÛ™šYÈÚXÚÜ×œÙXÝ\š]HXY\œËÛÛÚÚY\ËÓÔ”Ë™Y\™XÝÈ—Bˆ•‘È“•‘THÈØXÚW�Õ‘H™XÛÜ™È—BˆTÔÑUÖÈ˜\ÜÙ]ÈX›H—BˆTÖÈ™[™Ú[�ÈX›H—BˆPÒÖÈ�XÚ›ÛÙÚY\ÈX›H—Bˆ’S‘S‘ÔÖÈ™š[™[™ÜÈX›W•�TS““ˆ—BˆÓÕ‘T�QÑVÈ˜ÛÝ™\˜YÙWÙ[�šY\ÈX›H—Bˆ‘TÔ•ÖÈ”ˆ™\Ü�™]KÜ™\Ü�ËÈ—B‚ˆÕKOˆ‚ˆˆKOŸ�˜[YŸÓBˆÓHKOŸš[‹\ØÛÜHÚXÚÈŸÑˆÑKOŸœ\œÚ\ÝÜÝX™ÛXZ[—ØØ[™Y]HŸTÔÑUÂˆÓHKOŸœ›Ø™HŸˆKOŸœ\œÚ\ÝÛ]™WÚÜÝŸTÔÑUÂˆKOŸšXY\œËØ›ÙHŸˆKOŸœ\œÚ\ÝÝXÚ›ÛÙÞHŸPÒÂˆÓHKOŸ˜Ü˜]ÛŸÐUˆÐUKOŸœ\œÚ\ÝÙ[™Ú[�ŸTÂˆKOŸšXY\œÈŸÒÒÂˆÒÒÈKOŸœ\œÚ\ÝÙš[™[™Ü×Ø˜]ÚŸ’S‘S‘ÔÂˆPÒÈKOŸ›˜[YH
È™\œÚ[ÛˆŸ•‘ˆ•‘KOŸ�Õ‘HX]Ú\ÈŸ’S‘S‘ÔÂˆ’S‘S‘ÔÈKOˆ‘TÔ•ÂˆPÒÈKOˆ‘TÔ•ÂˆTÔÑUÈKOˆ‘TÔ•ÂˆTÈKOˆ‘TÔ•ÂˆÓÕ‘T�QÑHKOˆ‘TÔ•Â˜‚ˆÈÈÈ�H\XØ][ÛˆÝ\�\[™^XÝ][Ûˆ›ÝÂ‚˜Y\›XZY™›ÝØÚ\�ˆÕT•È�]šXÛÜ›ˆÝ\�È˜XÚÙ[™ÛXZ[‹œN˜\—BˆT”ÖÈœÙ][™ÜË™[œÝ\™WÙ\™XÝÜšY\Ê
W˜Ü™X]H]H\™XÝÜšY\È—BˆÑÖÈ˜ÛÛ™šYÝ\™WÛÙÙÚ[™Ê
Wœ›Ý][™Èš[H
ÈÛÛœÛÛH—BˆS’U–Èš[š]ÙŠ
W�˜\ÙK›Y]Y]K˜Ü™X]WØ[—Bˆ‘PÓÕ‘T–Èœ™XÛÝ™\—ÜÝ[WÚ›ØœÊ
W›X\šÈ•S“’S‘È8¡¤ˆ�RSQ—Bˆ‘PQVÈ‘˜\ÝTH\™XYW›\Ý[š[™ÈÛˆÎŽŒWNŽ—B‚ˆ”QÈ›œH�[ˆ]—•š]H]ˆÙ\�™\ˆÛˆ�LMÌÈ—Bˆ“ÖVÈ•š]H›ÞY\ÈØ\H8¡¤ˆŽ—Bˆ”“ÕÔÑT–È•\Ù\ˆÜ[œÈœ›ÝÜÙ\—š‹ËÌL�ËŒŒŒN�LMÌÈ—B‚ˆÕT•KOˆT”ÈKOˆÑÈKOˆS’UˆKOˆ‘PÓÕ‘TˆKOˆ‘PQBˆ”QKOˆ“ÖBˆ“ÖHKOˆ‘PQBˆ”“ÕÔÑTˆKOˆ“ÖB‚ˆÒUÕÓ–È”ÒQÒS•ÈÝ›
ÐÈ—BˆÐS�ÑSÈš›K˜Ø[˜Ù[Ø[

W˜Ø[˜Ù[\Þ[˜Ú[È\ÚÜÈ—BˆÓ‘VÈ�]šXÛÜ›ˆÝÜÈ—BˆÒUÕÓˆKOˆÐS�ÑSKOˆÓ‘B˜‚ˆÈÈÈ�ˆØÜš\[™]]ÛX][Ûˆ^XÝ][Ûˆ›ÝÂ‚˜Y\›XZY™›ÝØÚ\�‚ˆÓÓ‘VÈ�ÛÛ™H™\ÜÚ]ÜžW˜ÙXÚÝ]š]H—BˆÑUTÈ”�[ˆÙ]\ØÜš\œÙ]\ÝÚ[™ÝÜËœÌHÔ—œÙ]\Û[�^œÚ—Bˆ‘S•–È”]Ûˆ™[�ˆÜ™X]Y‹�™[�‹È—BˆTÖÈœ\[œÝ[\ˆ™\]Z\™[Y[�Ë�›œH[œÝ[[ˆœ›Û�[™È—BˆS’U–Èš[š]X[^™WÙ]X˜\ÙKœW˜Ü™X]\È�[š]š]K™—œÙYYÈ\ÜÙ][™ÜÈ—BˆÕS•–È‹™[�ˆš[HÜ™X]Y™œ›ÛH™[�‹™^[\H—B‚ˆÓÓ‘HKOˆÑUTKOˆ‘S•ˆKOˆTÈKOˆS’UˆKOˆÕS•‚‚ˆ•S—Ð‘VÈœ�[—ÛØØ[œHK\Ü�K\™[ØY—Bˆ•S—Ñ‘VÈ˜Ùœ›Û�[™	‰ˆœH�[ˆ]ˆ—B‚ˆÕS•ˆKOˆ•S—Ð‘BˆÕS•ˆKOˆ•S—Ñ‘B‚ˆÒPÒ×ÕÈ˜ÚXÚ×ÝÛÛËœW�™\šYžH^\›˜[ÛÛÈ—BˆÒPÒ×Ñ–È˜ÚXÚ×Ù‹œWš[œÜXÝ]X˜\ÙHÛÛ�[�È—B‚ˆ•S—Ð‘HKOˆÒPÒ×Õˆ•S—Ð‘HKOˆÒPÒ×Ñ‚˜‚‹KKB‚ˆÈÈKˆ[™]ËQ[™^XÝ][ÛˆØ[Ý›ÝYÚ‚ˆÈÈÈÝ\Nˆ[š]X[Ù]\[™™\™\]Z\Ú]\Â‚ŠŠ”™\™\]Z\Ú]\ÎŠŠ‚‹H]ÛˆËŒLˆÜˆ]\‚‹H›ÙKšœÈNÜˆ]\‚‹HœB‚ŠŠ“Ü[Û˜[^\›˜[ÛÛÊŠˆ
\XØ][Ûˆ�[œÈÚ]Ý][K�]\Ù\ÈÚ[™HÚÚ\YÝØ\›™Y
N‚‹HÝX™š[™\ˆ
ÝX™ÛXZ[ˆ\ØÛÝ™\žJB‹H›Ú™XÝ\ØÛÝ™\žKÚ
›Øš[™ÊB‹HØ][˜H
ÙXˆÜ˜]Û[™ÊB‹H›X\
™]ÛÜšÈ\ØÛÝ™\žJB‹HÕÐTÔ�T
›ÝÝ\œ™[�HÚ\™Y8 %›ÈY\\ŠB‹H�XÛZH
›ÝÝ\œ™[�HÚ\™Y8 %›ÈY\\ŠB‚ˆÈÈÈÝ\Žˆ\[™[˜ÞH[œÝ[][Û‚‚˜ÝÙ\œÚ[ˆÈÚ[™ÝÜÂ‹—ØÜš\×Ù]\ÝÚ[™ÝÜËœÌB˜‚˜˜\ÚˆÈ[�^ÛXXÓÔÂ˜˜\ÚØÜš\ËÜÙ]\Û[�^œÚ˜‚•\ÈÜ™X]\È�™[�‹Ø[œÝ[È]ÛˆXÚØYÙ\Èœ›ÛH™\]Z\™[Y[�Ë�[œÝ[È›ÙKšœÈXÚØYÙ\È[ˆœ›Û�[™Û›ÙWÛ[Ù[\ËØÜ™X]\È�[š]š]K™˜ÙYYÈY˜][Ù][™ÜË[™ÛÜY\È™[�‹™^[\XÈ™[�˜‚‚ŠŠ‘Y]™[�˜
ŠˆÈÙ]]Z[š[][N‚˜[šB�TÔÔ•N”ÑPÔ‘UÒÑVOOÛ™Ë\˜[™ÛK\Ýš[™Ï‚˜‚ˆÈÈÈÝ\ÎˆÛÛ™šYÝ\˜][ÛˆØY[™Â‚“Ûˆ˜XÚÙ[™Ý\�˜XÚÙ[™ØÛÛ™šYËœX	ÜÈÙ][™ÜØÛ\ÜÈ
[š\š][™Èœ›ÛHY[�X×ÜÙ][™ÜË�˜\ÙTÙ][™ÜØ
H™XYÈXÚÝ]š]KË™[�˜ˆHÙ][™ÜØÚ[™Û]Ûˆ\È[\Ü�Y›ÝYÚÝ]H\XØ][ÛˆšXHœ›ÛH˜XÚÙ[™˜ÛÛ™šYÈ[\Ü�Ù][™ÜØ‚‚ˆÈÈÈÝ\ˆ\XØ][Ûˆ[š]X[^˜][Ûˆ8 %˜XÚÙ[™Ý\�\‚˜ÝÙ\œÚ[‹—�™[�—ØÜš\×]Û‹™^HØÜš\×�[—ÛØØ[œHK\Ü�K\™[ØY˜‚ŠŠ‘^XÝ][Ûˆ˜XÙNŠŠ‚ŒKˆ�[—ÛØØ[œX8¡¤ˆ]šXÛÜ›‹œ�[Š˜˜XÚÙ[™›XZ[Ž˜\‹ÜÝHŽŽŒH‹Ü�N™[ØYU�YJXŒ‹ˆ]šXÛÜ›ˆ[\Ü�È˜XÚÙ[™ÛXZ[‹œX[™Ø[ÈÜ™X]WØ\

X‚ŒËˆÜ™X]WØ\

X™YÚ\Ý\œÈÓÔ”Ë˜]H[Z][™Ë[™[Lˆ›Ý]\œË‚�ˆ]šXÛÜ›ˆšYÙÙ\œÈHY™\Ü[˜\Þ[˜ÈÛÛ�^X[˜YÙ\‰ÜÈÝ\�\›ØÚË‚�KˆÙ][™ÜË™[œÝ\™WÙ\™XÝÜšY\Ê
XÜ™X]\È[žHZ\ÜÚ[™È]KØÝX™\™XÝÜšY\Ë‚�‹ˆÛÛ™šYÝ\™WÛÙÙÚ[™Ê
XÙ]È\ÛÛœÛÛH
È›Ý][™Èš[H[™\œË‚�Ëˆ[š]ÙŠ
X�[œÈ˜\ÙK›Y]Y]K˜Ü™X]WØ[8 %Ü™X]\È[ÔS]HX›\ÈYˆXœÙ[�‚Žˆ™XÛÝ™\—ÜÝ[WÚ›ØœÊ
X]Y\šY\È›Üˆ•S“’S‘È\ÜÙ\ÜÛY[�ËÚ›ØœÈ[™X\šÜÈ[H�RSQ‚ŽKˆTH\È›ÝÈ]™H]‹ËÖÎŽŒWNŽØ\KÝŒX‚‚ˆÈÈÈÝ\Nˆœ›Û�[™Ý\�\‚˜ÝÙ\œÚ[˜ÙXÚÝ]š]Wœ›Û�[™›œH�[ˆ]‚˜‚ŠŠ‘^XÝ][Ûˆ˜XÙNŠŠ‚ŒKˆš]XÝ\�ÈH]™[ÜY[�Ù\�™\ˆÛˆ‹ËÌL�ËŒŒŒN�LMÌØ‚Œ‹ˆš]H™XYÈš]K˜ÛÛ™šYË�ØˆÛÛ™šYÝ\™\È›ÞH
Ø\X8¡¤ˆ‹ËÖÎŽŒWNŽ
K‚ŒËˆ\TØÜš\ÛÛ\[][Ûˆ™YÚ[œÈ
Tˆ›Üˆ]™[ÜY[�
K‚�ˆ[™^š[ØYÈÜ˜ËÛXZ[‹�ÞšXHHTÈ[Ù[H[�žHÚ[�‚�Kˆ™XXÝ™[™\œÈ\Ï˜ÚXÚ[Ý[�Èœ›ÝÜÙ\”›Ý]\�˜[™›Ý]\Ï˜‚‚ˆÈÈÈÝ\Žˆ\Ù\ˆÜ™X]\È[ˆ\ÜÙ\ÜÛY[�‚ŒKˆ\Ù\ˆ˜]šYØ]\ÈÈ‹ËÌL�ËŒŒŒN�LMÌØ8¡¤ˆ\Ú›Ø\™‚Œ‹ˆ\Ú›Ø\™Ø[ÈÑUØ\KÝŒKØ\ÜÙ\ÜÛY[�ËÜÝ]Ø[™ÑUØ\KÝŒKÙš[™[™ÜËÜÙ]™\š]K\Ý]Ø8 %›Ý›ÞYYÈH˜XÚÙ[™‚ŒËˆ\Ù\ˆÛXÚÜÈ“™]È\ÜÙ\ÜÛY[�ˆ8¡¤ˆ\ÜÙ\ÜÛY[�Ë�Þ™[™\œÈ™]Ð\ÜÙ\ÜÛY[��Þ‚�ˆ\Ù\ˆš[È›Ü›HšY[Îˆ˜[YKÜ™Ø[š^˜][Û‹Î‹ËÙ^[\K˜ÛÛXÝYÚ[™Ë\ÜÚ]™HØØ[ˆ›Ùš[KÚXÚÜÈ]]Üš^˜][ÛˆÚXÚØ›Þ‚�Kˆ™]Ð\ÜÙ\ÜÛY[��ÞØ[È\ÜÙ\ÜÛY[�Ù\�šXÙK˜Ü™X]J^[ØY
X8¡¤ˆÔÕØ\KÝŒKØ\ÜÙ\ÜÛY[�Ø‚�‹ˆ˜XÚÙ[™\ÜÙ\ÜÛY[�ËœNŽ˜Ü™X]WØ\ÜÙ\ÜÛY[�

X‚ˆH˜[Y]\È\ÜÙ\ÜÛY[�Ü™X]XØÚ[XHšXHY[�XË‚ˆHÙ[™\˜]\È\ÜÙ\ÜÛY[�ØÛÙHH•�TLŒ�KPP�ÑQˆ˜‚ˆHØ[È\ÜÙ\ÜÛY[�™\ÜÚ]ÜžK˜Ü™X]J]JX8¡¤ˆS”ÑT•S•È\ÜÙ\ÜÛY[�Ø‚ˆHÜ™X]\ÈØÛÜQ[�žX›ÝÜÈœ›ÛH^[ØYœØÛÜWÙ[�šY\Ø
Üˆ]]ËXYÈH\™Ù]ÛXZ[ˆYˆ›È[�šY\ÈÙ\™HÚ]™[ŠK‚ˆH™KY™]Ú\ÈH�[™XÛÜ™Ú]Ù[XÝ[›ØY›Üˆ™[]YØÛÜH[�šY\Ë‚ˆH™]\›œÈ\ÜÙ\ÜÛY[�™\ÜÛœÙX”ÓÓˆ
ŒJK‚�Ëˆœ›Û�[™™Y\™XÝÈÈØ\ÜÙ\ÜÛY[�ËÞÚYX‚‚ˆÈÈÈÝ\Îˆ\Ù\ˆÝ\�ÈHØØ[‚‚ŒKˆ\ÜÙ\ÜÛY[�]Z[Ë�Þ™[™\œÈH]Z[YÙKˆYˆÝ]\È\È[™[™ØÚÝÜÈ”Ý\�ØØ[ˆˆ�]Û‹‚Œ‹ˆ\Ù\ˆÛÛ™š\›\È]]Üš^˜][Ûˆ\ÈÚXÚÙYÛXÚÜÈ”Ý\�ØØ[ˆ‹‚ŒËˆ\ÜÙ\ÜÛY[�Ù\�šXÙKœÝ\�ØØ[ŠY
X8¡¤ˆÔÕØ\KÝŒKØ\ÜÙ\ÜÛY[�ËÞÚYKÜØØ[œØ‚�ˆ˜XÚÙ[™ØØ[œËœNŽœÝ\�ÜØØ[Š
X‚ˆHØYÈ\ÜÙ\ÜÛY[�ÚXÚÜÈ]]Üš^˜][Û—ØÛÛ™š\›YYOH�YX‚ˆHÜ™X]\ÈHØØ[’›Ø˜›ÝÈ
[Ù[H›Ü˜Ú\Ý˜]Üˆ˜Ý]\ÈS‘S‘Ø
K‚ˆHÜ™X]\È[ˆXÝ]š]SÙØ›ÝÈ
ØØ[—Ü]Y]YY
K‚ˆH\]\È\ÜÙ\ÜÛY[�Ý]\ÈÈ•S“’S‘Ø™Y›Ü™HÝX›Z][™È
]›ÚYÈ˜XÙHÛÛ™][ÛŠK‚ˆH[œÝ[�X]\È\ÜÙ\ÜÛY[�Ü˜Ú\Ý˜]ÜŠ\ÜÙ\ÜÛY[�ÚY\Þ[˜ÔÙ\ÜÚ[Û“ØØ[›Ø—ÚY
X‚ˆHØ[È›KœÝX›Z]
›Ø—ÚYÜ˜Ú\Ý˜]Ü‹œ�[Š
JX‚ˆH™]\›œÈŒˆÈY\ÜØYÙNˆ”ØØ[ˆÝ\�Y‹›Ø—ÚYX‚�Kˆœ›Û�[™Ü[œÈH›ÙÜ™\ÜÈÙX”ÛØÚÙ]›ÝYÚHš]H›ÞK‚‚ˆÈÈÈÝ\ˆÜ˜Ú\Ý˜]Üˆ^XÝ]\È\Ù\Â‚•HÜ˜Ú\Ý˜]Ü‹œ�[Š
XÛÜ›Ý][™H�[œÈ\È[ˆ\Þ[˜Ú[È˜XÚÙÜ›Ý[™\ÚÎ‚‚ŠŠ”\ÙHH
ØÛÜH˜[Y][ÛŠNŠŠ‚‹H\™Ù]˜[Y]Ü‹�˜[Y]JšÎ‹ËÙ^[\K˜ÛÛHŠX™\ÛÛ™\È”ËÚXÚÜÈØÚ[YK›ØÚÜÈY]Y]HTË‚‹HØÛÜSX[˜YÙ\‹�˜[Y]WÝ\›
šÎ‹ËÙ^[\K˜ÛÛHŠXÚXÚÜÈYØZ[œÝØÛÜH[�šY\Ë‚‹HØ]™\ÈÛ˜\ÚÝÙˆØÛÜH[�šY\ÈÈ\ÜÙ\ÜÛY[�œØÛÜWÜÛ˜\ÚÝ‚‹HÜ™X]\È[™X\šÜÈØØ[’›Ø˜›ÜˆœØÛÜWÝ˜[Y][Ûˆˆ\ÈÓÓTUQ‚‹HÛÛ[Z]ÈÈ‹‚‚ŠŠ”\ÙHˆ
™XÛÛ›˜Z\ÜØ[˜ÙJNŠŠ‚‹HØ[È\ØÛÝ™\—ÜÝX™ÛXZ[œÊšÎ‹ËÙ^[\K˜ÛÛH‹ØÛÜWÛX[˜YÙ\ŠX‚ˆHYˆÝX™š[™\ˆ[œÝ[Yˆ�[œÈÝX™š[™\ˆY^[\K˜ÛÛHZœÛÛˆ\Ú[[�‚ˆH›ÜˆXXÚ™\Ý[ˆÚXÚÜÈØÛÜWÛX[˜YÙ\‹š\×Ú[—ÜØÛÜJ
X‚ˆHØ[È™\Ý[Û›Ü›X[^™\‹œ\œÚ\ÝÜÝX™ÛXZ[—ØØ[™Y]J‹\ÜÙ\ÜÛY[�ÚYØ[™Y]JX8¡¤ˆS”ÑT•S•È\ÜÙ]Ø‚‹HØ[È›Ø™WÚÜÝ
šÎ‹ËÙ^[\K˜ÛÛHŠXšXHY\\˜‚ˆHYˆÓH[œÝ[Yˆ�[œÈ]HÎ‹ËÙ^[\K˜ÛÛHZœÛÛˆ\Ú[[�]]H]XÚY]XÝ8 )˜‚ˆH˜[È˜XÚÈÈ]ÛˆXœ˜\žK‚ˆH™]\›œÈ]™RÜÝ™\Ý[
™XXÚX›OU�YKÝ]\×ØÛÙOLŒ]Ox )‹ÙXœÙ\�™\�x )ŠX‚ˆHØ[È\œÚ\ÝÛ]™WÚÜÝ

X8¡¤ˆS”ÑT•S•È\ÜÙ]Ø‚‹HÛÛ[Z]Ë‚‚ŠŠ”\ÙHÈ
XÚ›ÛÙÞH]XÝ[ÛŠNŠŠ‚‹HØ[È›Ø™WÚÜÝ

XYØZ[ˆÈÙ]™\ÜÛœÙHXY\œË‚‹HØ[È]XÝÙœ›ÛWÚXY\œÊXY\œÊX[™]XÝÙœ›ÛWÚÛÝ]]
\ÜÙ]
X‚‹H›ÜˆXXÚXÚ›ÛÙÞQ]XÝ[Û˜ˆØ[È\œÚ\ÝÝXÚ›ÛÙÞJ
X8¡¤ˆS”ÑT•S•ÈXÚ›ÛÙÚY\Ø‚‹HÛÛ[Z]Ë‚‚ŠŠ”\ÙH
[™Ú[�X\[™ÊNŠŠ‚‹HØ[ÈX\Ù[™Ú[�Ê\™Ù]ØÛÜWÛX[˜YÙ\‹\LËX^Ý\›ÏML
X‚ˆHÙ™]ÚÜ›Ø›ÝÊ
X8¡¤ˆÑUÎ‹ËÙ^[\K˜ÛÛKÜ›Ø›ÝË�‚ˆHÙ™]ÚÜÚ][X\

X8¡¤ˆÑUÎ‹ËÙ^[\K˜ÛÛKÜÚ][X\ž[‚ˆHÜ�[—ÚØ][˜J
X8 %YˆØ][˜H[œÝ[Yˆ�[œÈØ][˜H]HÎ‹ËÙ^[\K˜ÛÛHYÈZœÛÛˆ8 )˜‚‹H›ÜˆXXÚ\ØÛÝ™\™Y[™Ú[�ˆØ[È\œÚ\ÝÙ[™Ú[�

X8¡¤ˆS”ÑT•S•È[™Ú[�Ø‚‹HÛÛ[Z]Ë‚‚ŠŠ”\ÙHH
ÛÛ™šYÝ\˜][Ûˆ\ÜÙ\ÜÛY[�
NŠŠ‚‹HØ[È›Ø™WÚÜÝ

X[™™]Ú\ÈH™\ÜÛœÙH›ÙHÚ]�\Þ[˜ÐÛY[�™Ù]
\™Ù]
X‚‹H�[œÈ[š]™HÚXÚÈ�[˜Ý[ÛœÈÛˆXY\œÈ[™›ÙN‚ˆHÚXÚ×ÜÙXÝ\š]WÚXY\œÊXY\œË\™Ù]\×ÚÊX8¡¤ˆ\ÈLÈXY\‘š[™[™ØØš™XÝË‚ˆHÚXÚ×ØÛÛÚÚY\ÊXY\œË\™Ù]\×ÚÊX‚ˆH]ØZ]ÚXÚ×ØÛÜœÊ\™Ù]
X8 %Ù[™ÈÜ˜Y�YÜšYÚ[ˆ›Ø™\Ë‚ˆH]ØZ]ÚXÚ×Ü™Y\™XÝÊ\™Ù]
X‚ˆH]ØZ]ÚXÚ×Ú[™›Ü›X][Û—Ù\ØÛÜÝ\™J\™Ù]XY\œË›ÙJX‚‹H›ÜˆXXÚ™\Ý[ˆÜ˜\È[ˆ›Ü›X[^™Yš[™[™Ø[™Ø[Èš[™[™×Û›Ü›X[^™\‹œ\œÚ\ÝÙš[™[™Ê
X‚ˆH\ÜÚYÛœÈš[™[™×ØÛÙHH•�TLH˜�TLˆ˜]Ë‚ˆHÙ]È˜[Y][Û—ÜÝ]\ÈHœÝ[�X[˜‚ˆHY\XØ]\ÈžH
]KY™™XÝYÙ[™Ú[�
X‚‹HÛÛ[Z]Ë‚‚ŠŠ”\ÙHˆ
�[™\˜Xš[]H\ÜÙ\ÜÛY[�
NŠŠˆ˜Z\Ù\È\ÙTÚÚ\YˆX\šÙYÒÒTQ^XÝ][ÛˆÛÛ�[�Y\Ë‚‚ŠŠ”\ÙHÈ
™\Ý[›Ü›X[^˜][ÛŠNŠŠˆÛÝ[�È\ÜÙ]Ë[™Ú[�ËXÚ›ÛÙÚY\Èœ›ÛH‹ˆÙÜÈÝ[[X\žK‚‚ŠŠ”\ÙH
˜[Y][Ûˆ™]šY]ÊNŠŠˆÙÜÈ™š[™[™ÜÈ™XYH›ÜˆX[�X[™]šY]Ëˆ‚‚ŠŠ�\ÜÙ\ÜÛY[�ÛÛ\][ÛŽŠŠˆ\]\È\ÜÙ\ÜÛY[�œÝ]\ÈH˜ÛÛ\]Y˜ÛÛ\]YØ]H›ÝÊ
X‚‚ˆÈÈÈÝ\NˆÙX”ÛØÚÙ]›ÙÜ™\ÜÈ[]™\žB‚•Ú[H\Ù\È�[‹H˜XÚÙ[™	ÜÈ›ÙÜ™\ÜËœNŽœ›ÙÜ™\Ü×ÝÙXœÛØÚÙ]

X\Ú\ÈH›ÙÜ™\ÜÔÛ˜\ÚÝ”ÓÓˆ]™\žHˆÙXÛÛ™Î‚‹H\ÜÙ\ÜÛY[�Ý]\È[™Y]Y]K‚‹H\ÙHX™[È\œ˜^K‚‹H\‹Z›ØˆÝ]\Ë\˜][Û‹\œ›Ü‹‚‹H\ÝŒXÝ]š]HÙÈ[�šY\Ë‚‹H\×Û]™X›ÛÛX[ˆœ›ÛH›Kš\×Ü�[›š[™ÊÜ˜Ú\Ý˜]Ü—Ú›Ø—ÚY
X‚‚•Ú[ˆH\ÜÙ\ÜÛY[�™XXÚ\ÈH\›Z[˜[Ý]\È
ÛÛ\]Y˜Z[YØ[˜Ù[Y
KHÙX”ÛØÚÙ][™\ˆÛÜÙ\ÈHÛÛ›™XÝ[Û‹‚‚ˆÈÈÈÝ\Lˆ\Ù\ˆ™]šY]ÜÈš[™[™ÜÂ‚ŒKˆ\Ù\ˆ˜]šYØ]\ÈÈÙš[™[™ÜÏØ\ÜÙ\ÜÛY[�ÚY^ÚYX‚Œ‹ˆš[™[™ÔÙ\�šXÙK›\Ý
È\ÜÙ\ÜÛY[�ÚYJX8¡¤ˆÑUØ\KÝŒKÙš[™[™ÜÏØ\ÜÙ\ÜÛY[�ÚY^ÚYX‚ŒËˆ˜XÚÙ[™š[™[™ÜËœNŽ›\ÝÙš[™[™ÜÊ
X]Y\šY\Èš[™[™Ô™\ÜÚ]ÜžK™Ù]Ø[

X‚�ˆ\Ù\ˆÛXÚÜÈHš[™[™È8¡¤ˆš[™[™Ñ]Z[�Þ‚�Kˆ\Ù\ˆ˜[Y]\ÎˆÔÕØ\KÝŒKÙš[™[™ÜËÞÚYKÝ˜[Y]OÝ˜[Y][Û—ÜÝ]\ÏXÛÛ™š\›YY	œ™]šY]Ù\�P[XÙX‚�‹ˆ˜XÚÙ[™\]\Èš[™[™Ë�˜[Y][Û—ÜÝ]\Øš[™[™Ë�˜[Y]YØ]š[™[™Ëœ™]šY]Ù\˜‚‚ˆÈÈÈÝ\LNˆˆ™\Ü�Ù[™\˜][Û‚‚ŒKˆ\Ù\ˆ˜]šYØ]\ÈÈÜ™\Ü�Ø‚Œ‹ˆ\Ù\ˆš[ÈHÙ[™\˜]H›Ü›Nˆ™\Ü�\H�[ÝXÚšXØ[™\\™YžKÛ\ÜÚYšXØ][Û‹‚ŒËˆÔÕØ\KÝŒKØ\ÜÙ\ÜÛY[�ËÞÚYKÜ™\Ü�ØÚ]È™\Ü�Ý\K™\\™YØžKÛ\ÜÚYšXØ][ÛˆX‚�ˆ˜XÚÙ[™™\Ü�ËœNŽ˜Ü™X]WÜ™\Ü�

X8¡¤ˆØ[ÈÙ[™\˜]WÜ™\Ü�
‹\ÜÙ\ÜÛY[�ÚY‹‹ŠX‚�Kˆ™\Ü�ÙÙ[™\˜]Ü‹œX‚ˆHÜ™X]\È™\Ü�ˆ›ÝÈ
Ý]\ÈÑS‘T�US‘Ø
K‚ˆHØ[È�Z[Ü™\Ü�Ù]J
X8 %]Y\šY\È\ÜÙ\ÜÛY[�Ëš[™[™ÜËXÚ›ÛÙÚY\Ë\ÜÙ]Ë[™Ú[�ËÛÝ™\˜YÙK‚ˆHØ[ÈÙ[™\˜]WÜŠ™\Ü�Ù]KÝ]]Ü]
X8 %™\Ü�Xˆ�Z[ÈM‹‚ˆHØ[È˜[Y]WÜ™\Ü�

X8 %ÚXÚÜÈˆÚ^™Hˆ[™Ý�XÝ\™K‚ˆHÛÛ\]\ÈÒKL�M‹Ù]È™\Ü�œÝ]\ÈH˜ÛÛ\]Y˜™\Ü�™š[WÜ]‚�‹ˆ\Ù\ˆÝÛ›ØYÎˆÑUØ\KÝŒKÜ™\Ü�ËÞÚYKÙÝÛ›ØY8¡¤ˆÝ™X[Z[™Ô™\ÜÛœÙXÙˆHˆš[K‚‚ˆÈÈÈÝ\LŽˆ\XØ][ÛˆÚ]ÝÛ‚‚ŒKˆ\Ù\ˆ™\ÜÙ\ÈÝ›
ÐÈ[ˆH\›Z[˜[�[›š[™È�[—ÛØØ[œX‚Œ‹ˆ]šXÛÜ›ˆ™XÙZ]™\ÈÒQÒS•šYÙÙ\œÈHY™\Ü[˜Ú]ÝÛˆ›ØÚË‚ŒËˆ›K˜Ø[˜Ù[Ø[

XØ[È\ÚË˜Ø[˜Ù[

XÛˆ]™\žH�[›š[™È\Þ[˜Ú[È\ÚË‚�ˆ[žH�[›š[™ÈÜ˜Ú\Ý˜]ÜˆØ]Ú\È\Þ[˜Ú[Ë�Ø[˜Ù[Y\œ›Ü˜X\šÜÈ]ÈÝ\œ™[�\ÙKØ\ÜÙ\ÜÛY[�\ÈÐS�ÑSQ[™ÛÛ[Z]Ë‚�Kˆ]šXÛÜ›ˆÛÜÙ\È[ÛÛ›™XÝ[ÛœÈ[™^]Ë‚‚‹KKB‚ˆÈÈLˆ\[™[˜ÚY\È[™XÚ›ÛÙÞHÝXÚÂ‚ˆÈÈÈ]Ûˆ˜XÚÙ[™‚ŸXÚØYÙH™\œÚ[Ûˆ\œÜÙHŸKKKKKKKK_KKKKKKKK_KKKKKKKK_Ÿ˜\Ý\XŒLLKŒ‘TÕTHœ˜[Y]ÛÜšÎÈ\Þ[˜È™\]Y\Ý[™[™ÎÈÜ[�THÙ[™\˜][ÛˆŸ]šXÛÜ›–ÜÝ[™\™XŒŽKŒTÑÒHÙ\�™\ŽÈ�[œÈ˜\ÝTNÈÜÝ[™\™XYÈØ]Úš[\È›ÜˆK\™[ØYŸ]Û‹[][\\�ŒŽH™\]Z\™YžH˜\ÝTH›Üˆ›Ü›H]H[™š[H\ØYÈŸÙXœÛØÚÙ]ØL‹ŒÙX”ÛØÚÙ]Ý\Ü�›ÜˆH›ÙÜ™\ÜÈ\Ú[™Ú[�ŸY[�XØ‹�ËŒH™\]Y\ÝÜ™\ÜÛœÙH˜[Y][ÛŽÈØÚ[XHÙ[™\˜][ÛŽÈÙ][™ÜÈŸY[�XË\Ù][™ÜØ‹Œ‹ŒHØYÈÙ][™ÜÈœ›ÛH[�š\›Û›Y[�˜\šXX›\È[™™[�˜š[\ÈŸÜ[[Ú[^X‹ŒŒÌÔ“H[™\Þ[˜ÈÙ\ÜÚ[ÛˆX[˜YÙ[Y[�Ÿ[[XšXØKŒLËŒH]X˜\ÙHZYÜ˜][ÛˆÛÛ
[œÝ[Y�]›ÈZYÜ˜][ÛœÈÜš][ŠHŸZ[ÜÜ[]XŒŒŒ\Þ[˜ÈÔS]Hš]™\ˆ\ÙYžHÔS[Ú[^HŸŒ�ËŒ\Þ[˜ÈÛY[�\ÙY›Üˆ[Ý]›Ý[™›Øš[™È
]Ûˆ˜[˜XÚÊHŸ™\Ü�X˜Œ‹ŒˆÙ[™\˜][Ûˆ
M^[Ý]X›\ËÐËXY\œËÙ›ÛÝ\œÊHŸ[ÝØLŒËŒ[XYÙH[™[™È\[™[˜ÞHÙˆ™\Ü�XˆŸ\™ÛÛŒ‹XÙ™šXŒËŒKŒ\™ÛÛŒšY\ÜÝÛÜ™\Ú[™È
[\Ü�Y[ˆ™\]Z\™[Y[�Ë�È›ÝY]\ÙY[ˆ›Ý]\ÊHŸ]Û‹Z›ÜÙVØÜž\ÙÜ˜\WXËŒËŒ•Õ[™[™È
[\Ü�YÈ›ÝY]\ÙY›Üˆ]]›Ý]\ÊHŸ]Û‹YÝ[�˜KŒŒH™[�˜š[HØY[™È
\ÙYžHY[�XË\Ù][™ÜØ
HŸ^X[[‹ŒŒHPSS\œÚ[™È
›Üˆ�]\™HPSSÛÛ™šYÈØY[™ÊHŸÛXÚØŒK�ÈÓH\™Ý[Y[�[™[™È
\ÙYžH]šXÛÜ›ŠHŸšXÚLË�ËŒH\›Z[˜[›Ü›X][™È
\ÙYžHÚXÚ×ÝÛÛËœX
HŸ[˜XÚ]XŒËŒ™]žHÙÚXÈ
[\Ü�YÈ›ÝÝ\œ™[�H\ÙY
HŸ]\ÝŒ‹Œ\Ý�[›™\ˆŸ]\ÝX\Þ[˜Ú[ØŒŒË�ˆ\Þ[˜È\ÝÝ\Ü�Ÿ]\ÝXÛÝ˜KŒŒ\ÝÛÝ™\˜YÙHYX\Ý\™[Y[�Ÿ�Y™˜��˜\Ý]Ûˆ[�\ˆŸ^\XKŒLŒÝ]XÈ\HÚXÚÙ\ˆ‚ˆÈÈÈ˜]˜TØÜš\Èœ›Û�[™‚ŸXÚØYÙH™\œÚ[Ûˆ\œÜÙHŸKKKKKKKK_KKKKKKKK_KKKKKKKK_Ÿ™XXÝNŒËŒHRHÛÛ\Û™[�œ˜[Y]ÛÜšÈŸ™XXÝYÛXNŒËŒH™XXÝÓH™[™\™\ˆŸ™XXÝ\›Ý]\‹YÛXËŒN�ˆÛY[�\ÚYH›Ý][™ÈŸZ[Ú[™ÜÜØË�ŒNH][]KYš\œÝÔÔÈœ˜[Y]ÛÜšÈŸ]]Ü™Yš^\˜L�ËŒÔÔÈ™[™Üˆ™Yš^]]ÛX][Ûˆ
ÜÝÔÔÈYÚ[ŠHŸÜÝÜÜØ�KŒÌÈÔÔÈ˜[œÙ›Ü›X][Ûˆ\[[™HŸXÚYK\™XXÝK�ÍËŒXÛÛˆÛÛ\Û™[�ÈŸ^[ÜØKŒŒKŒHÛY[�
\ÝY\È\[™[˜ÞNÈ\K�Ø\Ù\È™]Ú[œÝXY
HŸš]XK�ŒL�Z[ÛÛ]ˆÙ\�™\‹TˆŸ\\ØÜš\K�‹Œˆ\TØÜš\ÛÛ\[\ˆŸš]ZœËÜYÚ[‹\™XXÝŒËŒÈš]HYÚ[ˆ›Üˆ™XXÝ˜\Ý™Yœ™\ÚŸ\Û[�KŒLËŒ˜]˜TØÜš\Õ\TØÜš\[�\ˆ‚ˆÈÈÈ�[�[YH™\]Z\™[Y[�Â‚Ÿ™\]Z\™[Y[�™\œÚ[Ûˆ›Ý\ÈŸKKKKKKKKKKK_KKKKKKKK_KKKKKK_Ÿ]ÛˆËŒLŠÈX]ÚÝ][Y[�È[™Ýˆ›Û™X[š[ÛˆÞ[�^Ÿ›ÙKšœÈN
ÈTÓH[Ù[HÝ\Ü�ŸœH
�[™YÚ]›ÙKšœÊHŸÔS]H
�[™YÚ]]ÛŠH›È^\›˜[]X˜\ÙHÙ\�™\ˆ™YYY‚ˆÈÈÈ^\›˜[ÙXÝ\š]HÛÛÈ
Ü[Û˜[
B‚ŸÛÛ™\œÚ[Ûˆ]›Ü›H\œÜÙHŸKKKKK_KKKKKKKK_KKKKKKKKK_KKKKKKKK_ŸÝX™š[™\ˆ]\ÝÚ[‹Ó[�^ÛXXÓÔÈ\ÜÚ]™HÝX™ÛXZ[ˆ\ØÛÝ™\žHŸ
›Ú™XÝ\ØÛÝ™\žJH]\ÝÚ[‹Ó[�^ÛXXÓÔÈ›Øš[™È[™XÚ›ÛÙÞH]XÝ[ÛˆŸØ][˜H]\ÝÚ[‹Ó[�^ÛXXÓÔÈÙXˆÜ˜]Û[™È[™[™Ú[�\ØÛÝ™\žHŸ›X\Ëž
ÈÚ[‹Ó[�^ÛXXÓÔÈ™]ÛÜšÈ[™Ü�\ØÛÝ™\žHŸÕÐTÔ�T‹ŒM
ÈÚ[‹Ó[�^
™\]Z\™\È˜]˜JHÙXˆ\XØ][ÛˆØØ[›š[™È
›ÝY]Ú\™Y
HŸ�XÛZH]\ÝÚ[‹Ó[�^ÛXXÓÔÈ[\]KX˜\ÙY�[™\˜Xš[]H]XÝ[Ûˆ
›ÝY]Ú\™Y
HŸ\ÝÜÛœÚ]\Ý[�^ÕÔÓˆ
˜\Ú
HÈÛÛ™šYÝ\˜][Ûˆ\ÜÙ\ÜÛY[�
›ÝY][\[Y[�Y
H‚‹KKB‚ˆÈÈLKˆ]™[Ü\ˆÝZYB‚ˆÈÈÈ™\™\]Z\Ú]\Â‚•™\šYžH™Y›Ü™HÙ]\‚‚˜ÝÙ\œÚ[œ]ÛˆK]™\œÚ[ÛˆÈ]\Ý™HËŒL‹žÜˆYÚ\‚››ÙHK]™\œÚ[ÛˆÈ]\Ý™HNžÜˆYÚ\‚›œHK]™\œÚ[Û‚˜‚ˆÈÈÈ[š]X[Ù]\‚ŠŠ•Ú[™ÝÜÎŠŠ‚˜ÝÙ\œÚ[˜ÙÎ—\Ù\œ×Ø[˜Ú]X]\—Û™Qš]™W\ÚÝÜ˜\XÚÝ]š]B‹—ØÜš\×Ù]\ÝÚ[™ÝÜËœÌB˜‚ŠŠ“[�^ŠŠ‚˜˜\Ú˜ÙÜ]ÝËÛ˜\ÒXÚÝ]š]B˜˜\ÚØÜš\ËÜÙ]\Û[�^œÚ˜‚�›ÝØÜš\ÈÜ™X]H�™[�˜[œÝ[]Ûˆ[™›ÙKšœÈ\[™[˜ÚY\Ë[š]X[^™HH]X˜\ÙK[™Ü™X]H™[�˜‚‚ˆÈÈÈ[�š\›Û›Y[�ÛÛ™šYÝ\˜][Û‚‚‘Y]XÚÝ]š]KË™[�˜‚‚˜[šB�TÔÔ•NÈ]\ÝX]Úš]K˜ÛÛ™šYË�È›ÞH\™Ù]”ÑPÔ‘UÒÑVO\™\XÙK]Ú][Û™Ë\˜[™ÛK\Ýš[™Â“Ñ×ÓU‘SRS‘“ÈÈP•QÈ›Üˆ™\˜›ÜÙHÝ]]“•‘ÐTWÒÑVOHÈÜ[Û˜[ˆÙ]œ›ÛHÎ‹ËÛ�™›š\Ý™ÛÝ‹Ù]™[Ü\œËÜ™\]Y\ÝX[‹X\KZÙ^B˜‚ˆÈÈÈÝÈÈ�[ˆH˜XÚÙ[™‚˜ÝÙ\œÚ[ˆÈœ›ÛHXÚÝ]š]KÈ\™XÝÜžN‚‹—�™[�—ØÜš\×]Û‹™^HØÜš\×�[—ÛØØ[œHK\Ü�K\™[ØY˜‚•HK\™[ØY›YÈ[˜X›\È]]Ë\™[ØYÛˆš[HÚ[™Ù\È
]™[ÜY[�Û›JK‚‚�˜XÚÙ[™\È]˜Z[X›H]ˆ‹ËÖÎŽŒWNŽ�THØÝ[Y[�][ÛŽˆ‹ËÖÎŽŒWNŽØ\KÙØÜØ‚ˆÈÈÈÝÈÈ�[ˆHœ›Û�[™‚’[ˆHÙ\\˜]H\›Z[˜[‚‚˜ÝÙ\œÚ[˜ÙXÚÝ]š]Wœ›Û�[™›œH�[ˆ]‚˜‚‘œ›Û�[™\È]˜Z[X›H]ˆ‹ËÌL�ËŒŒŒN�LMÌØ‚ˆÈÈÈÝÈÈ^XÝ]H[\Ü�[�ØÜš\Â‚˜ÝÙ\œÚ[ˆÈÚXÚÈ^\›˜[ÛÛ]˜Z[Xš[]B‹—�™[�—ØÜš\×]Û‹™^HØÜš\×ÚXÚ×ÝÛÛËœB‚ˆÈ[œÜXÝH]X˜\ÙH
X�YÙÚ[™ÊB‹—�™[�—ØÜš\×]Û‹™^HØÜš\×ÚXÚ×Ù‹œB‚ˆÈ™KZ[š]X[^™HH]X˜\ÙH
Ü™X]\ÈX›\È
È™\ÙYYÈY˜][Ë›Û‹Y\Ý�XÝ]™JB‹—�™[�—ØÜš\×]Û‹™^HØÜš\×[š]X[^™WÙ]X˜\ÙKœB˜‚ˆÈÈÈÝÈÈ�[ˆ\ÝÂ‚˜ÝÙ\œÚ[ˆÈ[˜XÚÙ[™\ÝÂ‹—�™[�—ØÜš\×]Û‹™^H[H]\Ý˜XÚÙ[™\Ý×]‚‚ˆÈÜˆ\ÙHHÛÛ�™[šY[˜ÙH˜]Úš[N‚œ�[—Ý\ÝË˜˜]]‚‚ˆÈÜXÚYšXÈ\Ý[Ù[N‚‹—�™[�—ØÜš\×]Û‹™^H[H]\Ý˜XÚÙ[™\Ý×[š]\ÝÜØÛÜWÛX[˜YÙ\‹œH]‚‚ˆÈÚ]ÛÝ™\˜YÙN‚‹—�™[�—ØÜš\×]Û‹™^H[H]\Ý˜XÚÙ[™\Ý×KXÛÝ�X˜XÚÙ[™KXÛÝ‹\™\Ü�]\›K[Z\ÜÚ[™Â˜‚˜ÝÙ\œÚ[ˆÈœ›Û�[™\HÚXÚÂ˜Ùœ›Û�[™›œØÈK[›Ñ[Z]‚ˆÈœ›Û�[™[�[™Â›œH�[ˆ[�˜‚ˆÈÈÈÝÈÈ�Z[Hœ›Û�[™
›ÙXÝ[ÛŠB‚˜ÝÙ\œÚ[˜ÙXÚÝ]š]Wœ›Û�[™›œH�[ˆ�Z[ˆÈÝ]]ˆœ›Û�[™Ù\ÝÂ˜‚•H›ÙXÝ[Ûˆ�Z[›ÙXÙ\Èœ›Û�[™Ù\ÝÚ[™^š[[™Z[šYšYY\ÜÙ]ËˆH˜XÚÙ[™Ù\È›ÝÝ\œ™[�HÙ\�™H\ÙHš[\È8 %H™]™\œÙH›ÞHÜˆÙ\\˜]HÝ]XÈš[HÙ\�™\ˆÛÝ[™H™YYY›ÜˆH›ÙXÝ[Ûˆ\Þ[Y[�‚‚ˆÈÈÈ›ÝX›\ÚÛÝ[™ÈÛÛ[[Ûˆ\ÜÝY\Â‚ŠŠ�˜XÚÙ[™Ý\�È�]œ›Û�[™Ø[››Ý™XXÚHTNŠŠ‚‹HÛÛ™š\›HTÔÔ•N\ÈÙ][ˆ™[�˜‚‹HÛÛ™š\›Hš]K˜ÛÛ™šYË�Ø›ÞH\™Ù]\È‹ËÖÎŽŒWNŽ‚‹H™\šYžHH˜XÚÙ[™\È�[›š[™ÎˆÝ\›‹ËÖÎŽŒWNŽØ\KÝŒKÚX[‚‚ŠŠ•ÙX”ÛØÚÙ]ÛÛ›™XÝ[Ûˆ˜Z[ÎŠŠ‚‹HÚXÚÈ]Hš]H›ÞH›Ü�Ø\™ÈÙX”ÛØÚÙ]Ë‚‹HÛÛ™š\›HH˜XÚÙ[™Ü�X]Ú\Ë‚‚ŠŠ”ØØ[ˆ™]™\ˆÝ\�È
È›Ü˜šY[ŠNŠŠ‚‹HÛÛ™š\›H]]Üš^˜][Û—ØÛÛ™š\›YYˆ�YXÛˆH\ÜÙ\ÜÛY[�ˆHRHÚÝÜÈHØ\›š[™È˜[›™\ˆYˆ›ÝÛÛ™š\›YY‚‚ŠŠ”ØØ[ˆÝ\�È�]\ÙHˆÛÛ\]\È[œÝ[�HÚ]›È\ÜÙ]ÎŠŠ‚‹HÝX™š[™\ˆ[™ÓH\™H›Ý[œÝ[YˆH\ÙHÝ[ÛÛ\]\È8 %]ÙÜÈ”ÝX™š[™\ˆ›Ý[œÝ[Y8 %ÝX™ÛXZ[ˆ\ØÛÝ™\žHÚÚ\Yˆ‚‹H�[ˆÚXÚ×ÝÛÛËœXÈÙYHÚXÚÛÛÈ\™H]˜Z[X›K‚‚ŠŠ”\ÙHˆ\È[Ø^\ÈÒÒTQŠŠ‚‹H\È\È^XÝYˆ�TÓ�XÛZH[�YÜ˜][Ûˆ\È›Ý[\[Y[�YY]ˆ\ÙHˆ˜Z\Ù\È\ÙTÚÚ\Y[˜ÛÛ™][Û˜[K‚‚ŠŠ”ˆÙ[™\˜][Ûˆ˜Z[ÎŠŠ‚‹H™\Ü�Xˆ™\]Z\™\È]H\™Ù]š[H]™HÜš]X›KˆÚXÚÈ\›Z\ÜÚ[ÛœÈÛˆ]KÜ™\Ü�ËØ‚‹H[œÜXÝH]KÛÙÜËÕ�[š]š]K›ÙØ›ÜˆHÜXÚYšXÈ\œ›Ü‹‚‚ŠŠ˜UP�TÑWÕT“Ø\›š[™ÜÈ[ˆÙÜÎŠŠ‚‹HH™[�‹™^[\X\Ù\ÈÜ[]N‹ËËË‹Ù]KÙ]X˜\ÙKÕ�[š]š]K™˜
›Û‹X\Þ[˜ÈÓŠKˆHÛÙH™\]Z\™\ÈÜ[]JØZ[ÜÜ[]N‹ËËø )˜ˆ[œÝ\™HUP�TÑWÕT“[ˆ™[�˜\Ù\ÈH
ØZ[ÜÜ[]Xš]™\ˆ™Yš^‚‚ŠŠ“][\H™˜š[\È[ˆ]KÙ]X˜\ÙKØŠŠ‚‹HXÚÝ]š]K™˜[™ØØ[˜\™˜\™H[�\ÙYYØXÞHš[\ËˆÛ›H�[š]š]K™˜\ÈXÝ]™K‚‚‹KKB‚ˆÈÈL‹ˆ[\Ü�[�XÚšXØ[ØœÙ\�˜][ÛœÂ‚ˆÈÈÈ™\šYšYY\ÜÝY\Â‚ŠŠ�˜XÚÙ[™Y™\ÜÎŠŠ‚’ÙY\HÛÛ™šYÝ\™Y˜XÚÙ[™ÜÝ[™Ü�[YÛ™YÚ]H›ÞH\™Ù]‚‚ŠŠ–�T[™�XÛZHY\\œÈ›ÝÚ\™YŠŠ‚˜ÛÛØÛÛ™šYËžX[[ÛÛX[˜YÙ\˜HØØ[ˆ›Ùš[\Ë[™‘PQQK›Y[™Y™\™[˜ÙHÕÐTÔ�T[™�XÛZH\ÈÝ\Ü�Y[�YÜ˜][ÛœËˆ›È˜\ØY\\‹œXÜˆ�XÛZWØY\\‹œX^\ÝÈ[ˆ˜XÚÙ[™Ú[�YÜ˜][ÛœËØˆ\ÙHˆÙˆHÜ˜Ú\Ý˜]Üˆ[˜ÛÛ™][Û˜[H˜Z\Ù\È\ÙTÚÚ\YˆH\ÜÙ\ÜÛY[�™XXÚ\ÈÓÓTUQ�]H[ÜÝÚYÛšYšXØ[�]]ÛX]Y�[™\˜Xš[]HØØ[›š[™È™]™\ˆØØÝ\œË‚‚ŠŠ�[[XšXÈ›Ý\ÙYŠŠ‚•H[[XšXØXÚØYÙH\È[œÝ[Y[™[ˆ[\HZYÜ˜][ÛœËØ\™XÝÜžH^\ÝËˆ[ØÚ[XHX[˜YÙ[Y[�\Ù\È˜\ÙK›Y]Y]K˜Ü™X]WØ[ÛˆÝ\�\ˆ\ÈYX[œÈØÚ[XHÚ[™Ù\È™\]Z\™HZ]\ˆX[�X[H›Ü[™ËÜ™XÜ™X][™ÈH]X˜\ÙHÜˆÜš][™È[[XšXÈZYÜ˜][ÛœÈžH[™ˆ›ÜˆHØØ[ÛÛ\È\ÈX[˜YÙXX›K�]ØÚ[XHšY�™]ÙY[ˆ™\œÚ[ÛœÈ\ÈH™X[š\ÚË‚‚ŠŠ•™YHÔS]H]X˜\ÙHš[\ÎŠŠ‚˜XÚÝ]š]K™˜[™ØØ[˜\™˜›Ý^\Ý[ˆ]KÙ]X˜\ÙKØœ›ÛHX\›Y\ˆ˜[Z[™È]\˜][ÛœËˆ™Z]\ˆ\È™Y™\™[˜ÙY[ˆÝ\œ™[�ÛÙKˆ^HX^HÛÛ�Z[ˆY�Ý™\ˆ\Ý]H[™ÚÝ[™H[]YÈ]›ÚYÛÛ™�\Ú[Û‹‚‚ŠŠ”›ÙÜ™\ÜÈÛÛ›™XÝ[ÛŽŠŠ‚•Hœ›Û�[™\Ù\ÈHYÙHÜÝ›ÜˆÙX”ÛØÚÙ]Ëˆ™\Ù\�™HÙX”ÛØÚÙ]›Ü�Ø\™[™ÈÚ[ˆÚ[™Ú[™ÈH›ÞK‚‚ŠŠ˜^[ÜØXÛ\™Y�][�\ÙYŠŠ‚˜^[ÜØ\È\ÝY[ˆXÚØYÙKšœÛÛ˜\[™[˜ÚY\È[™[œÝ[Y�]\K�Ø\Ù\È˜]]™H™]ÚˆH^[ÜÈXÚØYÙHYÈ�LÐˆÈH�[™H›Üˆ›È™X\ÛÛ‹‚‚ŠŠ‘[\HÛÛ\Û™[�[™][]H\™XÝÜšY\ÎŠŠ‚˜œ›Û�[™ÜÜ˜ËØÛÛ\Û™[�ËØ\ÜÙ\ÜÛY[�ËØÚ\�ËØ\Ú›Ø\™Øš[™[™ÜËØ™\Ü�ËØÛÚÜËØ[™][ËØ\™H[[\H\™XÝÜšY\Ëˆ\ÈÝYÙÙ\ÝÈ[›™Y�][š[\[Y[�YXÛÛ\ÜÚ][Ûˆ8 %Ý\œ™[�H[ÙÚXÈ\È[›[™Y[�ÈHYÙHÛÛ\Û™[�Ë‚‚ŠŠ˜\™ÛÛŒ‹XÙ™šX[™]Û‹Z›ÜÙX[\Ü�Y�][�\ÙYŠŠ‚�›ÝXÚØYÙ\È\™H[ˆ™\]Z\™[Y[�Ë�[™[œÝ[YˆH\XØ][Ûˆ\È›È]][�XØ][Ûˆ›Ý]\Ë›È•Õ\ÜÝX[˜ÙK[™›È\ÜÝÛÜ™\Ú[™È[ˆHÝ\œ™[�ÛÙX˜\ÙKˆHÙXÜ™]ÚÙ^XÙ][™È^\ÝÈ�]\È›Ý\ÙY[ž]Ú\™H[ˆH\XØ][ÛˆÙÚXË‚‚ŠŠ˜[˜XÚ]X[\Ü�Y�][�\ÙYŠŠ‚“\ÝY[ˆ™\]Z\™[Y[�Ë��]›Ý[\Ü�Y[ˆ[žH\XØ][Ûˆ[Ù[K‚‚ŠŠ˜[Ù[\ËÛX[�X[Ý\Ý[™ËØ[™[Ù[\ËÝ˜[Y][Û‹Ø\™H[\NŠŠ‚•\ÙH\™XÝÜšY\È^\Ý�]ÛÛ�Z[ˆ›È]Ûˆš[\ËˆHÜšYÚ[˜[ÜXÚYšXØ][Ûˆ\ØÜšX™YX[�X[š[™[™ÈX[˜YÙ[Y[�[™˜[Y][ÛˆÛÜšÙ›ÝÜË�]^HÙ\™H›Ý[\[Y[�Y‚‚ŠŠ˜™\ÛÝ\˜Ù\ËÜ™[YYX][Û—ØØ][ÙËØ[™™\ÛÝ\˜Ù\ËÜØÚ[X\ËØ\™H[\NŠŠ‚”™Y™\™[˜ÙY[ˆH\™XÝÜžHÝ�XÝ\™HØÝ[Y[�][Ûˆ[™ÜšYÚ[˜[ÜXË�]›ÈÛÛ�[�š[\ÈÙ\™HÜ™X]Y‚‚ŠŠ˜ØØ[—Ü˜]WÛ[Z]\˜›ÝÚ\™YŠŠ‚˜˜]WÛ[Z]\‹œX[\[Y[�ÈHØØ[”˜]S[Z]\”™YÚ\ÝžX›Üˆ\‹X\ÜÙ\ÜÛY[�Ý]›Ý[™˜]H[Z][™ËˆHÙ][™ÜËœ™\]Y\ÝÜ˜]WÛ[Z]˜[YH\È\ÜÙYÈ\ØÛÝ™\—ÜÝX™ÛXZ[œÊ
X[™X\Ù[™Ú[�Ê
X\ÈHÛÛ™šYÈ\˜[Y]\‹�]HÚÙ[ˆ�XÚÙ]ØØ[”˜]S[Z]\˜Û\ÜÈ\È›ÝXÝX[H\ÙY[ˆHY\\œË‚‚ˆÈÈÈÝ[�X[š\ÚÜÂ‚ŠŠ˜™\šYžOQ˜[ÙX[ˆÛY[�Ø[ÎŠŠ‚”Ù]™\˜[XÙ\È[ˆHÛÙH
K™Ë‹ÛÜœ×Ø\ÜÙ\ÜÛY[�œX[™Ú[�ÛX\\‹œXÛÛ™šYÝ\˜][Û—Ø\ÜÙ\ÜÛY[�[ˆHÜ˜Ú\Ý˜]ÜŠH\ÙH�\Þ[˜ÐÛY[�
™\šYžOQ˜[ÙJXÈ\ØX›HÈÙ\�YšXØ]H™\šYšXØ][Û‹ˆ\È\ÈXØÙ\X›H›ÜˆHØØ[ÙXÝ\š]H\Ý[™ÈÛÛÚ\™HH\™Ù]X^H]™HÙ[‹\ÚYÛ™YÙ\�YšXØ]\Ë�]]YX[œÈHÛÛØ[››Ý]XÝÙ\�Z[ˆÈ\ÜÝY\È[™Ý\™\ÜÙ\ÈÔÓ\™[]Yš[™[™ÜÈœ›ÛHÜÙHÛÙH]ËˆHÛÙHYÈÈ›ÜXNˆÍLXÛÛ[Y[�ÈÈXÚÛ›ÝÛYÙH\Ë‚‚ŠŠ“›È]][�XØ][ÛˆÛˆ[žHTH[™Ú[�ŠŠ‚•H˜XÚÙ[™\È›È]][�XØ][ÛˆZY]Ø\™Kˆ[žH›ØÙ\ÜÈÛˆHØ[YHXXÚ[™H]Û›ÝÜÈHÜ�Ø[ˆ™XY[™[ÙYžH[\ÜÙ\ÜÛY[�È[™š[™[™ÜËˆ\È\ÈXØÙ\X›H›ÜˆHØØ[ÜÝ[Û›HÛÛ�]ÚÝ[™HØÝ[Y[�YÛX\›Kˆ]Û‹Z›ÜÙX[™\™ÛÛŒ‹XÙ™šX\™H[œÝ[YÝYÙÙ\Ý[™È]][�XØ][ÛˆØ\È[›™Y‚‚ŠŠ”ÙXÜ™]Ù^H\È\™ÛÙY[ˆÛÛ™šYËœXŠŠ‚•HY˜][ÙXÜ™]ÚÙ^HH™]‹\ÙXÜ™]ZÙ^KXÚ[™ÙKZ[‹\›ÙXÝ[Ûˆ˜\ÈHÙ[ZÛ›ÝÛˆÝš[™ËˆYˆ]][�XØ][Ûˆ\ÈYY]\‹\È]\Ý™H›Ý]YˆHÝ\�\Ø\›š[™ÈÚ[ˆHY˜][Ù^H\È[ˆ\ÙHÛÝ[™H[�[‚‚ŠŠ“›È[œ]˜[Y][ÛˆÛˆØÛÜWÝ˜[YXŠŠ‚˜ØÛÜQ[�žPÜ™X]KœØÛÜWÝ˜[YX\È˜[Y]Y\È[››Ý]YÜÝ‹šY[
Z[—Û[™ÝLKX^Û[™ÝLL�
WX8 %Û›H[™Ý\ÈÚXÚÙYˆHX[XÚ[Ý\ÈÜˆZ\ØÛÛ™šYÝ\™YØÛÜH[�žHÚ][ˆ[�˜[YTÜˆÛXZ[ˆÚ[Û›H˜Z[]ØØ[ˆ[YHÚ[ˆØÛÜSX[˜YÙ\˜šY\ÈÈ\œÙH]
[™ÙÜÈHØ\›š[™ÊKˆ›È˜[Y][Ûˆ]Ü™X][Ûˆ[YH™]™[�ÈØ\˜˜YÙH[�šY\Ë‚‚ŠŠ“›ÈÔÔ‘ˆ›ÝXÝ[ÛŽŠŠ‚”Ú[˜ÙH\™H\È›ÈÙ\ÜÚ[Û‹X˜\ÙY]][�XØ][Û‹ÔÔ‘ˆ\È›Ý\XØX›H›ÜˆHÝ\œ™[�ÛÙX˜\ÙKˆYˆ]][�XØ][Ûˆ\ÈYY\Ú[™ÈÛÛÚÚY\ËÔÔ‘ˆÚÙ[œÈÚ[™H™YYY‚‚ŠŠ˜ØØ[—Ù\˜][Û—ÜÙXÛÛ™Ø[Y[Ý]›Ý[™›Ü˜ÙYŠŠ‚˜Ù][™ÜË›X^ÜØØ[—Ù\˜][Û—ÜÙXÛÛ™ÈHÍŒ\È\ÜÙY[�ÈHØÛÜHÛ˜\ÚÝ�]HÜ˜Ú\Ý˜]ÜˆÙ\È›ÝÚXÚÈ[\ÙY[YH™]ÙY[ˆ\Ù\ËˆHÝXÚÈÛÛÝXœ›ØÙ\ÜÈØ[ˆÛH\ÜÙ\ÜÛY[�[ˆ•S“’S‘ÈÝ]H[™Yš[š][KˆÝXœ›ØÙ\ÜÈ[Y[Ý]È\™H[™›Ü˜ÙY]HY\\ˆ]™[
Q�USÕSQSÕU\ˆY\\ŠH�]›Ý]HÜ˜Ú\Ý˜]Üˆ]™[‚‚‹KKB‚ˆÈÈLËˆÛÜÜØ\žB‚Ÿ\›HYš[š][ÛˆŸKKKKK_KKKKKKKKKK_Ÿ
Š•�T
Šˆ�[™\˜Xš[]H\ÜÙ\ÜÛY[�[™[™]˜][Ûˆ\Ý[™ËˆH˜XÝXÙHÙˆY[�YžZ[™È[™^Ú][™ÈÙXÝ\š]HÙXZÛ™\ÜÙ\È[ˆHÞ\Ý[H[™\ˆ^XÚ]]]Üš^˜][Û‹ˆŸ
Š�\ÜÙ\ÜÛY[�
ŠˆHÚ[™ÛH�T[™ØYÙ[Y[�[ˆ�[š]š]KˆÛ™H\ÜÙ\ÜÛY[�\ÈÛ™Hš[X\žH\™Ù]T“HØÛÜKÛ™HØØ[ˆ›Ùš[K[™X^H›ÙXÙHX[žHš[™[™ÜÈ[™™\Ü�ËˆŸ
Š�\ÜÙ\ÜÛY[�ÛÙJŠˆ[š\]YH[X[‹\™XYX›HY[�YšY\ˆ›Üˆ[ˆ\ÜÙ\ÜÛY[�ˆ›Ü›X]ˆ�T^ÖQPTŸK^Í‹RVX
K™Ë‹�TLŒ�KPLÑŽPÌX
KˆÙ[™\˜]YžH\ÜÙ\ÜÛY[�ËœNŽ—ÙÙ[™\˜]WØÛÙJ
XˆŸ
Š‘š[™[™ÈÛÙJŠˆ[š\]YHÙ\]Y[�X[Y[�YšY\ˆ›ÜˆHš[™[™ÈÚ][ˆ[ˆ\ÜÙ\ÜÛY[�ˆ›Ü›X]ˆ�TS““˜
K™Ë‹�TLX�TL˜
Kˆ\ÜÚYÛ™YžHš[™[™×Û›Ü›X[^™\‹œNŽ—Û™^ØÛÙJ
XˆŸ
Š”ØØ[ˆ›Ùš[JŠˆÛÛ™šYÝ\˜][Ûˆ]ÛÛ�›ÛÈÚ]H\ÜÙ\ÜÛY[�Ù\Ëˆ™YH›Ùš[\Îˆ\ÜÚ]™X
™XY[Û›HØœÙ\�˜][ÛŠKÝ[™\™
ÛÛ�›ÛYXÝ]™H\Ý[™ÊKÛÛ\™Z[œÚ]™X
^[™YXÝ]™H\Ý[™ÊKˆŸ
Š”ØÛÜJŠˆHÙ]Ùˆ]]Üš^™Y\™Ù]È›Üˆ[ˆ\ÜÙ\ÜÛY[�ˆYš[™Y\ÈØÛÜQ[�žX™XÛÜ™ÈÚ]\\ÎˆÛXZ[˜ÜÝ˜[YX\ØY™\ÜØÚY˜\›Ü]^Û\Ú[Û˜ˆŸ
Š”ØÛÜHÛ˜\ÚÝ
Šˆ[ˆ[[]]X›H”ÓÓˆÛÜHÙˆH\ÜÙ\ÜÛY[�	ÜÈØÛÜH[�šY\ÈZÙ[ˆ]ØØ[ˆÝ\�ˆÝÜ™Y[ˆ\ÜÙ\ÜÛY[�œØÛÜWÜÛ˜\ÚÝˆ™]™[�ÈZY\ØØ[ˆØÛÜHÚ[™Ù\Èœ›ÛHY™™XÝ[™ÈH�[›š[™ÈØØ[‹ˆŸ
Š“Ü˜Ú\Ý˜]ÜŠŠˆ\ÜÙ\ÜÛY[�Ü˜Ú\Ý˜]Ü˜Û\ÜÈ[ˆÛÜ™KÛÜ˜Ú\Ý˜]Ü‹œXˆÛÛÜ™[˜]\ÈHÙ\]Y[�X[^XÝ][ÛˆÙˆ[\ÜÙ\ÜÛY[�\Ù\È\ÈHÚ[™ÛH\Þ[˜Ú[ÈÛÜ›Ý][™KˆŸ
Š’›Ø“X[˜YÙ\ŠŠˆÛÜ™KÚ›Ø—ÛX[˜YÙ\‹œXˆ\XØ][Û‹]ÚYHÚ[™Û]Ûˆ]˜XÚÜÈ[™X[˜YÙ\È\Þ[˜Ú[È˜XÚÙÜ›Ý[™\ÚÜËˆ[™›Ü˜Ù\ÈHX^ØÛÛ˜Ý\œ™[�Ú›ØœØ[Z]ˆŸ
Š”\ÙJŠˆÛ™HÝ\[ˆH\ÜÙ\ÜÛY[�ÛÜšÙ›ÝÈ
K™Ë‹™XÛÛ›˜Z\ÜØ[˜ÙKXÚ›ÛÙÞH]XÝ[ÛŠKˆXXÚ\ÙHÜ™X]\ÈÛ™HØØ[’›Ø˜ˆ›ÝËˆŸ
Š”ØØ[’›ØŠŠˆHØØ[’›Ø˜]X˜\ÙH™XÛÜ™˜XÚÚ[™ÈH^XÝ][ÛˆÙˆÛ™H\ÜÙ\ÜÛY[�\ÙKˆ\ÈÝ]\È
[™[™ËÜ�[›š[™ËØÛÛ\]YÙ˜Z[YÜÚÚ\YØØ[˜Ù[Y
K[Z[™Ë[™[ˆ\œ›ÜˆY\ÜØYÙKˆŸ
Š“›Ü›X[^™Yš[™[™ÊŠˆš[™[™×Û›Ü›X[^™\‹“›Ü›X[^™Yš[™[™Ø]XÛ\ÜËˆHÛÛ[[Ûˆ[�\›˜[›Ü›X]›ÜˆHš[™[™È™Y›Ü™H]\ÈÜš][ˆÈH]X˜\ÙKˆ[\ÜÙ\ÜÛY[�[Ù[\È›ÙXÙH\È›Ü›X]ˆŸ
Š”\ÙTÚÚ\Y
Šˆ]Ûˆ^Ù\[Ûˆ˜Z\ÙYžH[ˆÜ˜Ú\Ý˜]Üˆ\ÙH]\È[�[�[Û˜[H›ÝY][\[Y[�Y
Üˆ›Ý\XØX›JKˆH\ÙH\ÈX\šÙYÒÒTQ[™^XÝ][ÛˆÛÛ�[�Y\ËˆŸ
Š”ØÛÜU˜[Y][Û‘\œ›ÜŠŠˆ]Ûˆ^Ù\[Ûˆ˜Z\ÙYžHØÛÜSX[˜YÙ\˜Üˆ\™Ù]˜[Y]Ü˜Ú[ˆHT“˜Z[ÈØÛÜHÜˆÝ�XÝ\˜[˜[Y][Û‹ˆÛ›H˜Z\ÙY[ˆ\ÙHNÈØ]\Ù\ÈH[�\™H\ÜÙ\ÜÛY[�È˜Z[ˆŸ
Š�XÝ]š]SÙÊŠˆHÝ�XÝ\™Y]™[�[�žHÜš][ˆÈHXÝ]š]WÛÙÜØX›HžH]™[�X[˜YÙ\˜ˆXXÚÙÈ\È[ˆ]™[�Ý\XY\ÜØYÙX[™Ù]™\š]XˆÚÝÛˆ[ˆHRH›ÙÜ™\ÜÈ[™[ˆŸ
Š“]™RÜÝ™\Ý[
Šˆ]XÛ\ÜÈœ›ÛH]™WÚÜÝÙ]XÝ[Û‹œXˆÛÛ�Z[œÈH™\ÜÛœÙHY]Y]H›ÜˆH›Ø™YT“ˆÝ]\ÈÛÙK]KÙ\�™\ˆXY\‹XÚ›ÛÙÚY\Ë™\ÜÛœÙHXY\œËˆŸ
Š”ÝX™ÛXZ[�Ø[™Y]JŠˆ]XÛ\ÜÈœ›ÛHÝX™ÛXZ[—Ù\ØÛÝ™\žKœXˆ™\™\Ù[�ÈÛ™HÝX™ÛXZ[ˆ›Ý[™žHÝX™š[™\ˆÚ][ˆ[—ÜØÛÜX›YËˆ™]™\ˆ]]ÛX]XØ[H™XÛÛY\È[ˆ]]Üš^™Y\™Ù]ˆŸ
Š‘\ØÛÝ™\™Y[™Ú[�
Šˆ]XÛ\ÜÈœ›ÛH[™Ú[�ÛX\\‹œXˆ™\™\Ù[�ÈÛ™HT“\ØÛÝ™\™YžHÜ˜]Û[™Ë›Ø›ÝË�ÜˆÚ][X\ˆ\ÈT“]Y]ÙÝ]\ÈÛÙK\ØÛÝ™\žHÛÝ\˜ÙKˆŸ
Š•XÚ›ÛÙÞQ]XÝ[ÛŠŠˆ]XÛ\ÜÈœ›ÛHXÚ›ÛÙÞWÙ]XÝ[Û‹œXˆÛ™H]XÝYXÚ›ÛÙÞHÚ]˜[YK™\œÚ[Û‹ÛÛ™šY[˜ÙK]šY[˜ÙK[™]XÝ[ÛˆÛÝ\˜ÙKˆŸ
Š‘^XÝ]]™HÝ[[X\žJŠˆHÚÜ�ˆ™\Ü�\H
^XÝ]]™WÜÝ[[X\žX
HÛÛ�Z[š[™ÎˆÛÝ™\‹ÐË^XÝ]]™HÝ[[X\žKš\ÚÈX›K[™™[YYX][Ûˆ›ØYX\ˆ›È]Z[Yš[™[™ÈÙXÝ[ÛœËˆŸ
Š‘�[XÚšXØ[
ŠˆHÛÛ\]Hˆ™\Ü�\H
�[ÝXÚšXØ[
HÚ][ÙXÝ[ÛœÈ[˜ÛY[™È\‹Yš[™[™È]Z[ËÕÐTÔÛÝ™\˜YÙK[™\[™XÙ\ËˆŸ
Š’ÑUŠŠˆÒTÐHÛ›ÝÛˆ^Ú]Y�[™\˜Xš[]Y\ÈØ][ÙËˆH\ÝXZ[�Z[™YžHHTÈÞX™\œÙXÝ\š]H[™[™œ˜\Ý�XÝ\™HÙXÝ\š]HYÙ[˜ÞHÙˆÕ‘\È]]™H™Y[ˆXÝ]™[H^Ú]Y[ˆHÚ[ˆŸ
Š“•‘
Šˆ˜][Û˜[�[™\˜Xš[]H]X˜\ÙKˆ’TÕ	ÜÈ]]Üš]]]™H]X˜\ÙHÙˆÕ‘H™XÛÜ™ÈÚ]Õ”ÔÈØÛÜ™\ËˆXØÙ\ÜÙYšXHÎ‹ËÜÙ\�šXÙ\Ë›�™›š\Ý™ÛÝ‹Ü™\ÝÚœÛÛ‹ØÝ™\ËÌ‹ŒˆŸ
Š�Õ”ÔÊŠˆÛÛ[[Ûˆ�[™\˜Xš[]HØÛÜš[™ÈÞ\Ý[KˆH�[Y\šXØ[ØÛÜ™H
8 $ÌL
H[™XØ][™È�[™\˜Xš[]HÙ]™\š]Kˆ�[š]š]H\Ù\ÈÕ”ÔÈŒËŒHœ›ÛH•‘]HÚ[ˆ]˜Z[X›KˆŸ
Š�ÕÑJŠˆÛÛ[[ÛˆÙXZÛ™\ÜÈ[�[Y\˜][Û‹ˆHØ]YÛÜš^˜][ÛˆÙˆÛÙ�Ø\™HÙXZÛ™\ÜÙ\ËˆÝÜ™Y\ÈH\ÝÙˆÝš[™ÜÈ
K™Ë‹È�ÕÑKMŽLÈ—X
H[ˆš[™[™ÜËˆŸ
Š“ÕÐTÔÜL
ŠˆÕÐTÔ	ÜÈ\ÝÙˆHÜ[ˆ[ÜÝÜš]XØ[ÙXˆ\XØ][ÛˆÙXÝ\š]Hš\ÚÜËˆ�[š]š]HX\Èš[™[™ÜÈÈÕÐTÔØ]YÛÜšY\È
K™Ë‹�LŽŒŒ�H˜
KˆÛÈ™\œÚ[ÛœÈ\™HÝ\Ü�YˆŒŒH[™Œ�KˆŸ
Š•˜[Y][ÛˆÝ]\ÊŠˆ\‹Yš[™[™ÈÝ]\ÈÙ]žHH[X[ˆ™]šY]Ù\ŽˆÝ[�X[8¡¤ˆ[™\—Ú[�™\ÝYØ][Û˜8¡¤ˆÛÛ™š\›YYÈ˜[ÙWÜÜÚ]]™XÈ›ÝÜ™\›ÙXÚX›XÈXØÙ\YÜš\ÚØˆŸ
Š”™[YYX][ÛˆÝ]\ÊŠˆ\‹Yš[™[™È˜XÚÚ[™ÈÙˆš^›ÙÜ™\ÜÎˆÜ[˜8¡¤ˆ[—Ü›ÙÜ™\ÜØ8¡¤ˆš^YÈ\�X[WÙš^YÈÛÛ�Ùš^ÈY™\œ™YˆŸ
Š”™]\ÝÝ]\ÊŠˆY�\ˆHš^\ÈÛZ[YYˆ›ÝÜ™]\ÝY8¡¤ˆš^YÈÝ[Ý�[™\˜X›XÈ\�X[WÙš^YÈ›ÝÜ™\›ÙXÚX›XˆŸ
Š‘]šY[˜ÙJŠˆHš[HÜˆ^›ÝH]XÚYÈHš[™[™ËˆÝÜ™YÛˆ\ÚÈ]]KÙ]šY[˜ÙKÞØ\ÜÙ\ÜÛY[�ØÛÙ_KÞÙš[™[™×ÚYKØˆÒKL�Mˆ\ÚYˆŸ
Š”™\Ü�ÛÙJŠˆ[š\]YHY[�YšY\ˆ›ÜˆHÙ[™\˜]Y™\Ü�ˆ›Ü›X]ˆ”^ÐTÔÑTÔÓQS•ÐÓÑ_K^ÕTWÐP�”ŸX
K™Ë‹”U�TLŒ�KPLÑŽPÌKQ•S
KˆŸ
Š•�[š]š]JŠˆH˜[YHÙˆH\XØ][Û‹ˆH›Ú™XÝ›Û\ˆ\È˜\[™[ˆX\›Y\ˆ[�\›˜[˜[YHØ\ÈXÚÝ]š]X�][ÛÙH[™RH\Ù\È�[š]š]XˆŸ
Š’XÚÝ]š]JŠˆHÝX™\™XÝÜžH]ÛÛ�Z[œÈ[\XØ][ÛˆÛÝ\˜ÙHÛÙKˆH˜[YH\X\œÈ[ˆÙÈš[H˜[Y\È
XÚÝ]š]K›ÙØ
H[™[ˆ[�\ÙY]X˜\ÙHš[H
XÚÝ]š]K™˜
KˆŸ
Š“�T
ŠˆØØ[�[™\˜Xš[]H\ÜÙ\ÜÛY[�[™[™]˜][Ûˆ\Ý[™È8 %HÛÜšÚ[™È˜[YH›ÜˆHÝ™\˜[›Ú™XÝ›Û\ˆ
˜\Ø
Kˆ›Ý\ÙY[œÚYHH\XØ][ÛˆÛÙKˆŸ
ŠœY[�XË\Ù][™ÜÊŠˆ]ÛˆXœ˜\žH]™XYÈ[�š\›Û›Y[�˜\šXX›\È[™™[�˜š[\È[�ÈHY[�XÈ[Ù[ˆ\ÙYžH˜XÚÙ[™ØÛÛ™šYËœXˆŸ
Š˜Z[ÜÜ[]JŠˆ]ÛˆXœ˜\žH›ÝšY[™È\Þ[˜ÈXØÙ\ÜÈÈÔS]Kˆ™\]Z\™YžHÔS[Ú[^IÜÈ\Þ[˜È[™Ú[™H›ÜˆÔS]H]X˜\Ù\ËˆŸ
Š˜\Þ[˜Ú[ÊŠˆ]Û‰ÜÈ�Z[Z[ˆ\Þ[˜ÈKÓÈœ˜[Y]ÛÜšËˆ[˜XÚÙÜ›Ý[™›ØœË]X˜\ÙH]Y\šY\Ë[™ÛÛÝXœ›ØÙ\ÜÈØ[È�[ˆ\È\Þ[˜ÈÛÜ›Ý][™\ËˆŸ
Š•ÚÙ[ˆ�XÚÙ]
Šˆ˜]H[Z][™È[ÛÜš]H\ÙYžHØØ[”˜]S[Z]\˜ˆÚÙ[œÈ\™HYY]Hš^Y˜]NÈXXÚ™\]Y\ÝÛÛœÝ[Y\ÈÛ™HÚÙ[‹ˆ™\]Y\ÝÈ›ØÚÈÚ[ˆÚÙ[œÈ\™H^]\ÝYˆŸ
Š”ÛY[™ÈÚ[™ÝÊŠˆ˜]H[Z][™È[ÛÜš]H\ÙYžH˜]S[Z]ZY]Ø\™Xˆ˜XÚÜÈ™\]Y\Ý[Y\Ý[\È[ˆH\]YNÈ]šXÝÈ[Y\Ý[\ÈÛ\ˆ[ˆHÚ[™ÝËˆŸ
Š’”ÓÓ“
Šˆ”ÓÓˆ[™\È›Ü›X]ˆÛ™H”ÓÓˆØš™XÝ\ˆ[™Kˆ\ÙYžHÝX™š[™\‹[™Ø][˜H›ÜˆZ\ˆÝ]]ˆ�[š]š]H\œÙ\È\ÙH[™KXžK[[™H[ˆY\\ˆ\œÙWÛÝ]]

XY]ÙËˆŸ
Š›][P�Z[
Šˆ™\Ü�X‰ÜÈÛË\\ÜÈˆ�Z[Y]Ùˆ™\]Z\™YÈÙ[™\˜]HHX›HÙˆÛÛ�[�ÈÚ]ÛÜœ™XÝYÙH�[X™\œÈ
Hš\œÝ\ÜÈÛÛXÝÈ[�šY\ÎÈHÙXÛÛ™™[™\œÈ[JKˆŸ
Š”ÔÔ‘ŠŠˆÙ\�™\‹TÚYH™\]Y\Ý›Ü™Ù\žKˆ[ˆ]XÚÈÚ\™H[ˆY™\œØ\žHØ]\Ù\ÈHÙ\�™\ˆÈXZÙH™\]Y\ÝÈÈ[š[�[™Y\™Ù]Ëˆ�[š]š]IÜÈØÛÜSX[˜YÙ\˜[™\™Ù]˜[Y]Ü˜›ÝšYHÔÔ‘ˆ›ÝXÝ[Û‹ˆŸ
Š�ÛÝYY]Y]H[™Ú[�
ŠˆHÜXÚX[TY™\ÜÈ
MŽKŒ�MŒMŽKŒ�M
H]ÛÝY“\È\ÙHÈ™]šY]™H[œÝ[˜ÙHY]Y]Kˆ�[š]š]IÜÈ\™Ù]˜[Y]Ü˜^XÚ]H›ØÚÜÈ™\]Y\ÝÈÈ\ÈY™\ÜËˆŸ
ŠœÚ[Q˜[ÙJŠˆ[ˆ]Û‰ÜÈÝXœ›ØÙ\ÜØÈ\Þ[˜Ú[Ë˜Ü™X]WÜÝXœ›ØÙ\Ü×Ù^XØ\Ú[™È[ˆ\™Ý[Y[�\Ý[œÝXYÙˆHÚ[Ýš[™Ëˆ™]™[�ÈÚ[[š™XÝ[Û‹ˆ[ÛÛY\\œÈ\ÙH\Ëˆ