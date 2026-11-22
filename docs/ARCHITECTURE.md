# Vulnivity Architecture

## Overview

Vulnivity is a locally hosted security assessment platform built with a layered architecture
separating the UI, API, business logic, scanner integrations, and database.

```
Frontend (React + TypeScript)
        |
        | HTTP/JSON (proxied via Vite in dev)
        |
Backend API (FastAPI)
        |
        +-- API Routes (assessments, findings, scans, settings, tools, health)
        |
        +-- Core Services
        |     +-- ScopeManager    (validates targets before every scan)
        |     +-- ToolManager     (checks tool availability, safe subprocess)
        |     +-- EventManager    (structured activity logs)
        |     +-- JobManager      (background scan coordination) [Phase 2]
        |     +-- Orchestrator    (coordinates assessment phases)  [Phase 2]
        |
        +-- Assessment Modules  [Phases 3-5]
        |     +-- Reconnaissance (Subfinder, httpx, Nmap)
        |     +-- Mapping        (Katana, endpoint discovery)
        |     +-- VulnAssessment (ZAP, Nuclei, custom checks)
        |     +-- CVEIntelligence (NVD, CISA KEV)
        |     +-- ManualTesting
        |
        +-- Integrations (scanner adapters)   [Phases 3-4]
        |     +-- ZapAdapter
        |     +-- NucleiAdapter
        |     +-- NmapAdapter
        |     +-- SubfinderAdapter
        |     +-- HttpxAdapter
        |     +-- KatanaAdapter
        |     +-- TestsslAdapter
        |
        +-- Reporting             [Phase 6]
        |     +-- ReportGenerator
        |     +-- PDFGenerator (ReportLab)
        |
        +-- Database
              +-- SQLAlchemy async (aiosqlite)
              +-- SQLite (local file)
              +-- Repositories (AssessmentRepo, FindingRepo)
```

## Key Design Decisions

### Localhost only
The backend binds to `127.0.0.1` by default. CORS is restricted to localhost origins.
Assessment data never leaves the user's machine.

### Scope validation is mandatory
The `ScopeManager` validates every target before any external tool executes.
Scanner adapters receive scope entries and cannot bypass the check.

### No shell=True
All subprocess calls use argument arrays. User input is never interpolated into shell strings.
Execution timeouts are enforced on every subprocess.

### Separation of concerns
- Route handlers delegate to repositories for database access.
- Business logic lives in core services and assessment modules.
- Scanner adapters parse tool output and normalize findings.
- The orchestrator coordinates phases; individual modules do not call each other.

### No AI
No LLM, no ML, no AI API calls. All detection logic is deterministic.

## Database

SQLite via SQLAlchemy async. Tables:
- `assessments` — primary assessment record
- `scope_entries` — authorized targets for each assessment
- `scan_jobs` — background execution records
- `assets` — discovered hosts and domains
- `endpoints` — discovered URLs and routes
- `technologies` — detected software and versions
- `findings` — normalized vulnerability records
- `evidence` — file and text evidence linked to findings
- `remediations` — remediation tracking per finding
- `coverage_entries` — OWASP and other standard coverage tracking
- `reports` — generated report metadata and versioning
- `activity_logs` — structured assessment activity timeline
- `app_settings` — key/value application configuration

## Finding Lifecycle

```
Scanner/Check Output
        |
        v
Result Normalizer (parse + normalize to common finding format)
        |
        v
Duplicate Detector (deduplicate by type + asset + endpoint + parameter)
        |
        v
Finding (validation_status = "potential")
        |
        v
Reviewer (validate / investigate / mark false positive)
        |
        v
Finding (validation_status = "confirmed" / "false_positive" / etc.)
        |
        v
Remediation tracking + retest
        |
        v
PDF Report
```
