# Maintaining the review workflow

## Locate the first disagreement

| Symptom | Start here | Compare with |
| --- | --- | --- |
| Browser fails while direct health succeeds | `frontend/vite.config.ts` | `scripts/start_local.py` and the printed addresses |
| Job seems stuck after restart | `backend/core/recovery.py` | Progress response, last activity and persisted state |
| Endpoint counts differ | `backend/core/event_manager.py` | `backend/api/routes/progress.py` and `backend/reporting/report_data.py` |
| Finding history is empty | `frontend/src/pages/FindingDetail.tsx` | Activity filters and events from the findings and evidence routes |
| PDF exists but download fails | `frontend/src/pages/Reports.tsx` | `backend/api/routes/reports.py` and the artifact metadata |

Use a disposable database with separate evidence, report, temporary and log directories. Confirm paths before running tests. The launcher’s `-Check` isolation ends when that process exits.

## Focused regression checks

From the root after [setup](INSTALLATION.md), run the suites relevant to the change. Review fixtures for local dependencies before running them.

```powershell
.\.venv\Scripts\python.exe -m pytest -q backend/tests/integration/test_recovery_accounting.py
.\.venv\Scripts\python.exe -m pytest -q backend/tests/integration/test_phase5_api.py
.\.venv\Scripts\python.exe -m pytest -q backend/tests/unit/test_pdf_generator.py
Push-Location frontend
try {
    npm test
    npm run build
} finally {
    Pop-Location
}
```

Check the exit status after each command. The frontend test script runs the API and assessment Node tests. The build runs TypeScript and Vite. Neither proves that a browser downloaded a usable PDF.

## Regression cases worth keeping

| Fixture | Expected behavior |
| --- | --- |
| Historical snapshot lacks counts | Keep counts unknown. Never fill missing fields with zero. |
| Explicit zero returned and saved | Display both zeroes without inferring source coverage. |
| Skipped phase after a successful phase | Retain both records and disclose incomplete coverage. |
| Activity cursor from another assessment | Reject the request. Keep the assessment predicate when filtering by finding. |
| Report row without a file | Show the download error and preserve history. |
| A review changes after export | Preserve the earlier version and verify the new PDF independently. |

For a documentation change, check relative links, sample paths, route names, UI labels and the clean diff. For a release, record the exact revision, commands, failures, skips and untested workflows. Historical totals in the [implementation plan](IMPLEMENTATION_PLAN.md) are tied to earlier milestones.

## Where changes belong

| Change | Start here |
| --- | --- |
| Browser routes and authorization state | [App.tsx](../frontend/src/App.tsx) and [API client](../frontend/src/services/api.ts) |
| HTTP contract | [Route modules](../backend/api/routes/) and [schemas](../backend/api/schemas/) |
| Data shape | [Models](../backend/database/models.py) and [Alembic revisions](../backend/database/migrations/versions/) |
| Job lifecycle and accounting | [Job manager](../backend/core/job_manager.py), [orchestrator](../backend/core/orchestrator.py) and [recovery](../backend/core/recovery.py) |
| Evidence, report output and integrity | [Evidence manager](../backend/core/evidence_manager.py) and [reporting](../backend/reporting/) |
| Runtime diagnostics | [FastAPI entry point](../backend/main.py) and [logging configuration](../backend/core/logging_config.py) |

Use [installation](INSTALLATION.md) for the development environment. Test
schema migrations with a disposable database and confirm that a fresh
checkout and an upgrade path both work. Update clients and the [API
reference](API.md) when route schemas change. For integration maintenance,
use fixtures for parsing and explicit handling of missing tools or malformed
output. Review the resulting job records before claiming increased coverage.
