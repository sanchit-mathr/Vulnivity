# How Vulnivity stores and presents an assessment (AS-IS Architecture)

> **Scope:** This document describes the **current AS-IS runtime architecture**. For the long-term target design, see [TO-BE architecture](TO_BE_ARCHITECTURE.md) and [Transition architecture](TRANSITION_ARCHITECTURE.md).

The browser reads several views of the same assessment. The job table describes execution, the activity log records events, and each PDF captures a particular version. They can legitimately show different information.

## Startup and request handling

1. `start.ps1` locates the project interpreter and forwards the launcher switches to `scripts/start_local.py`. The launcher checks addresses and dependencies, starts the API, verifies database health, starts Vite and checks the proxied API and frontend module.
2. `backend/main.py` configures the application, initializes storage and attempts stale-job recovery. Normal startup can change persisted state. The launcher’s isolated check redirects storage to temporary paths.
3. React pages use `frontend/src/services/api.ts` for API calls. Vite forwards development traffic to FastAPI. The API mounts routers under `/api/v1`. Health and sign-in are public. Protected HTTP routes use the authentication dependency. The progress stream authenticates its first message separately.
4. Request diagnostics associate a request ID with the HTTP exchange. A background job can outlive that request. Use assessment and job IDs to follow later activity.

## Which record answers which question?

| Record | Relationship | What it establishes |
| --- | --- | --- |
| Assessment | Parent of scope entries, jobs, findings and reports | Intended boundary, profile and overall state |
| Scan job | Belongs to an assessment | Timing, status, error and recorded configuration snapshot |
| Activity log | Belongs to an assessment, sometimes linked to a job or finding | What was recorded at a particular moment |
| Finding | Belongs to an assessment | Review decisions and affected item |
| Evidence | References a finding | Supporting note or file, with associated metadata |
| Report | References an assessment | Report type, version, status and artifact metadata |

See `backend/database/models.py` for storage fields. The default SQLite database stores records. File-backed evidence and generated PDFs also depend on the configured directories.

## Why progress and history differ

`backend/api/routes/progress.py` assembles the assessment, job details, recent activity and live job-manager state. The recent event window is only a subset. Query activity for older entries. A restart can clear live execution while persisted events remain.

`backend/core/orchestrator.py` records phase outcomes. A handled skip can leave earlier work intact and produce a failed parent. `backend/core/event_manager.py` keeps unknown counts distinct from measured zeroes and exposes selected operation fields. A returned list without a recorded process exit leaves process completion unverified.

## From review to export

Finding and evidence routes record review changes. The reporting layer in `backend/reporting/report_data.py` assembles the report inputs. `pdf_generator.py` renders the document. The reports route separately checks readiness, path and any recorded digest on download.

If a PDF and the UI disagree, first compare the assessment ID and generation time. Then inspect the saved job snapshot, the summary presented by progress and the data passed to the renderer. A report generated before a review edit can accurately describe an older state.

See [API contracts](API.md) and [developer verification](DEVELOPER_GUIDE.md).

## Runtime components

```mermaid
flowchart TD
    Browser["React pages"] --> Vite["Vite API and WebSocket proxy"]
    Vite --> API["FastAPI routes"]
    API --> Jobs["Job manager and orchestrator"]
    API --> Records["SQLAlchemy and SQLite"]
    Jobs --> Records
    API --> Files["Evidence and PDF storage"]
    Jobs --> Events["Job progress and activity records"]
    Events --> API
```

[App.tsx](../frontend/src/App.tsx) declares the browser routes and owns sign-in
state. [api.ts](../frontend/src/services/api.ts) attaches the current bearer token
to HTTP requests and handles unauthorized responses.
[progressService.ts](../frontend/src/services/progressService.ts) handles the
assessment stream. The [FastAPI entry point](../backend/main.py) mounts the
versioned routers, sets CORS and rate limiting, initializes storage, and recovers
stale jobs during startup.

## Sign-in and review

```mermaid
sequenceDiagram
    participant UI as Browser
    participant API as FastAPI
    participant DB as SQLite
    UI->>API: Submit sign-in form
    API->>DB: Read administrator credential setting
    API-->>UI: Return signed bearer token on success
    UI->>API: Request assessment with bearer token
    API->>DB: Read assessment
    API-->>UI: Return saved record
```

The browser stores the token locally and passes it in the first progress-stream
frame. Persisted activity and the in-memory job manager answer different review
questions. After reconnecting, load both before interpreting an interrupted run.

## Lifecycle and recovery

The assessment route persists the user record and scope. Starting a job passes
through the scan route and the [job manager](../backend/core/job_manager.py).
The [orchestrator](../backend/core/orchestrator.py) records operation outcomes,
which the review pages surface alongside findings and coverage. External tool
readiness is documented in [Scanner integrations](SCANNER_INTEGRATIONS.md).

Evidence uploads and notes are linked to findings. PDF generation reads saved
assessment data and creates a separate versioned artifact. The database stores
metadata and references to the underlying files. See [Database](DATABASE.md)
and [Reports](REPORTS.md) for retention and verification.

Startup applies database initialization before
[stale-job recovery](../backend/core/recovery.py). On orderly shutdown the
application cancels running jobs and disposes the database engine. Request and
validation failures can carry a request ID, while process-level startup
failures appear in the launcher output and application log.

## Sequential orchestration & current AS-IS boundaries

```mermaid
flowchart LR
    P1["1. Scope Validation"] --> P2["2. Reconnaissance"]
    P2 --> P3["3. Tech Detection"]
    P3 --> P4["4. Endpoint Mapping"]
    P4 --> P5["5. Config Checks"]
    P5 --> P6["6. Vulnerability Assessment"]
    P6 --> P7["7. Normalization"]
    P7 --> P8["8. Validation & Coverage"]
```

**Known AS-IS architectural limitations (addressed across Transition Phases `T2`–`T6`):**
- **Single-target orchestration:** Phases 3–6 currently target the primary `assessment.target_url` rather than iterating prioritized in-scope discovered assets.
- **Unlinked entity foreign keys:** `Endpoint.asset_id`, `Technology.asset_id`, and `Finding.affected_asset` are not yet populated across orchestrator phases, and raw signals are not separated from consolidated findings (`Observation` model planned for Phase `T4`).
- **Unused enum states:** `AssessmentStatus.PAUSED` and `AssessmentStatus.ARCHIVED` exist in [models.py](../backend/database/models.py) without orchestrator/API transitions.
- **Manual workspace & auth profiles:** Request/response replay, Burp Suite interoperability, and per-engagement authenticated session profiles are planned for Phases `T5`–`T6`.
- **Live external scanner coverage:** External binaries (`subfinder`, `httpx`, `katana`, `nmap`, `nuclei`, `zap`, `testssl.sh`) are integrated behind adapters; live execution against external targets requires explicit authorization and verification outside unit/mocked runs.
