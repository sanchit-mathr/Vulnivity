# How Vulnivity stores and presents an assessment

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
