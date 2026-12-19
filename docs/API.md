# Local API reference

The default direct base is `http://[::1]:8000/api/v1`. The browser uses `http://127.0.0.1:5173/api/v1` through Vite. Substitute the addresses printed at startup. The running backend exposes [interactive schemas](http://[::1]:8000/api/docs) and [OpenAPI JSON](http://[::1]:8000/api/openapi.json) outside the versioned prefix.

## Session and health

`GET /health` checks database access with a simple query. A healthy example is shown below.

```json
{"status":"ok","version":"0.4.0","database":"ok"}
```

Check both status fields. A database failure can return a normal HTTP response carrying `degraded`, `database: error` and `DB-HEALTH`.

`POST /auth/token` accepts form-encoded `username` and `password`. Send the returned access token in the `Authorization` header using the Bearer scheme for protected HTTP routes. Keep credentials and tokens out of URLs, logs and examples. A 401 can mean an expired session.

## Reading one assessment

Use the internal assessment ID in paths. The display code and a report ID identify different things.

1. Retrieve the assessment and scope. Compare profile and authorization with the intended record.
2. Read `progress` for `current_phase`, `job_details`, `last_activity_at`, `recent_logs` and `is_live`. The live flag reflects the job manager’s current view.
3. Request `activity?limit=20` for the same assessment. The response includes `items` and `has_more`. For older entries use the last item ID as `before` with the same filters. A cursor from another assessment or a nonzero `skip` combined with `before` produces 422.
4. Request `/findings?assessment_id={id}` and `/reports?assessment_id={id}` separately. Open evidence by finding ID and download an artifact by its own ID.

Activity supports `severity`, `event_type`, `phase`, `tool`, `finding_id`, `since` and `until`. Use timestamps with timezone offsets. Bounds are inclusive and the start must precede or equal the end. The page size is 1–100.

### Progress stream

Connect to `/api/v1/assessments/{assessment_id}/ws` via WebSocket. Send the raw token as the first text frame within five seconds. The server sends progress snapshots as JSON text frames about every two seconds until a terminal state. A pending assessment also closes the default connection after its first snapshot. Use `watch=1` to keep a pending subscription open. The server revalidates the token on each iteration. Close codes include 4401 for authentication failure or a missed token deadline, 4404 for an unknown assessment and 1011 for an unexpected server error. After a disconnect, reload persisted progress and activity before assuming a job stopped.

### Comparing two records

`GET /assessments/compare?a={older_id}&b={newer_id}` matches findings by trimmed, lowercased title and affected endpoint. A renamed finding may appear as one fixed item and one new item. Check evidence and retest history before reporting a fix.

## Writes and artifacts

- Evidence accepts multipart form fields `evidence_type`, `description` and either `content` or `file`. Sending both returns 422. Empty input can return 400. The deprecated capture route returns 410. Use a note or upload instead.
- Report creation accepts `report_type` of `full_technical` or `executive_summary`. The route accepts `prepared_by` and uses the configured classification when omitted. Creation returns 201. Regeneration creates a new version. See [PDF troubleshooting](REPORTS.md).
- Settings updates take `value` as a query parameter. Unsupported or protected keys return 400. Invalid profile names and nonpositive numeric limits return 422. Restoring defaults affects supported stored keys.

## Failures

Handled API errors can include `detail`, `error_code` and `request_id`. Validation detail can be a list. Capture `X-Request-ID` and `X-Error-Code` when present. A proxy failure may have neither. See [diagnostics](TROUBLESHOOTING.md).

## HTTP route contracts

Paths are relative to `/api/v1`. Health and sign-in are public. All other rows require a bearer token. The common layer can return 401 on protected routes, 422 for invalid input and 429 for rate limiting. Individual handlers may also signal errors through called services. Named schemas link conceptually to the OpenAPI components exposed by the running API, where the full properties, defaults and constraints are available. Untyped JSON indicates that the route declares no specific response schema.

### GET /health

Health Check. [Handler and application validation](../backend/api/routes/health.py).

- Success — 200 HealthResponse.
- Handler error codes — See common errors.

### POST /auth/token

Login. [Handler and application validation](../backend/api/routes/auth.py).

- Request — application/x-www-form-urlencoded `Body_login_api_v1_auth_token_post`.
- Success — 200 TokenResponse.
- Handler error codes — See common errors.

### GET /tools/status

Get Tool Status. [Handler and application validation](../backend/api/routes/tools.py).

- Success — 200 object.
- Handler error codes — See common errors.

### GET /tools/nuclei/templates

Get Nuclei Template Categories. [Handler and application validation](../backend/api/routes/tools.py).

- Success — 200 object.
- Handler error codes — See common errors.

### GET /tools/nuclei/templates/selection

Get Nuclei Selection. [Handler and application validation](../backend/api/routes/tools.py).

- Success — 200 object.
- Handler error codes — See common errors.

### PUT /tools/nuclei/templates/selection

Save Nuclei Selection. [Handler and application validation](../backend/api/routes/tools.py).

- Request — application/json `NucleiTemplatePrefs`.
- Success — 200 object.
- Handler error codes — 422.

### GET /tools/nuclei/last-scan-matches

Get Last Nuclei Matches. [Handler and application validation](../backend/api/routes/tools.py).

- Parameters — query `assessment_id` (string or null, optional).
- Success — 200 object.
- Handler error codes — See common errors.

### GET /assessments

List Assessments. [Handler and application validation](../backend/api/routes/assessments.py).

- Parameters — query `skip` (integer, optional, minimum 0), query `limit` (integer, optional, minimum 1, maximum 200), query `status` (AssessmentStatus or null, optional).
- Success — 200 AssessmentListResponse.
- Handler error codes — See common errors.

### POST /assessments

Create Assessment. [Handler and application validation](../backend/api/routes/assessments.py).

- Request — application/json `AssessmentCreate`.
- Success — 201 AssessmentResponse.
- Handler error codes — 500.

### GET /assessments/stats

Get Assessment Stats. [Handler and application validation](../backend/api/routes/assessments.py).

- Success — 200 AssessmentStats.
- Handler error codes — See common errors.

### GET /assessments/{assessment_id}

Get Assessment. [Handler and application validation](../backend/api/routes/assessments.py).

- Parameters — path `assessment_id` (string, required).
- Success — 200 AssessmentResponse.
- Handler error codes — 404.

### PATCH /assessments/{assessment_id}

Update Assessment. [Handler and application validation](../backend/api/routes/assessments.py).

- Parameters — path `assessment_id` (string, required).
- Request — application/json `AssessmentUpdate`.
- Success — 200 AssessmentResponse.
- Handler error codes — 400, 404.

### POST /assessments/{assessment_id}/reschedule

Reschedule Assessment. [Handler and application validation](../backend/api/routes/assessments.py).

- Parameters — path `assessment_id` (string, required).
- Success — 200 AssessmentResponse.
- Handler error codes — See common errors.

### DELETE /assessments/{assessment_id}

Delete Assessment. [Handler and application validation](../backend/api/routes/assessments.py).

- Parameters — path `assessment_id` (string, required).
- Success — 200 MessageResponse.
- Handler error codes — 404.

### GET /findings

List Findings. [Handler and application validation](../backend/api/routes/findings.py).

- Parameters — query `assessment_id` (string or null, optional), query `severity` (Severity or null, optional), query `validation_status` (ValidationStatus or null, optional), query `search` (string or null, optional), query `category` (string or null, optional), query `source` (string or null, optional), query `asset` (string or null, optional), query `endpoint` (string or null, optional), query `skip` (integer, optional, minimum 0), query `limit` (integer, optional, minimum 1, maximum 500).
- Success — 200 FindingListResponse.
- Handler error codes — See common errors.

### POST /findings

Create Finding. [Handler and application validation](../backend/api/routes/findings.py).

- Request — application/json `FindingCreate`.
- Success — 201 FindingResponse.
- Handler error codes — 404.

### POST /findings/import/zap

Import Zap Report. [Handler and application validation](../backend/api/routes/findings.py).

- Parameters — query `assessment_id` (string, required).
- Success — 200 untyped JSON.
- Handler error codes — See common errors.

### GET /findings/severity-stats

Get Severity Stats. [Handler and application validation](../backend/api/routes/findings.py).

- Parameters — query `assessment_id` (string or null, optional).
- Success — 200 SeverityStats.
- Handler error codes — See common errors.

### GET /findings/{finding_id}

Get Finding. [Handler and application validation](../backend/api/routes/findings.py).

- Parameters — path `finding_id` (string, required).
- Success — 200 FindingResponse.
- Handler error codes — 404.

### PATCH /findings/{finding_id}

Update Finding. [Handler and application validation](../backend/api/routes/findings.py).

- Parameters — path `finding_id` (string, required).
- Request — application/json `FindingUpdate`.
- Success — 200 FindingResponse.
- Handler error codes — 400.

### POST /findings/{finding_id}/validate

Validate Finding. [Handler and application validation](../backend/api/routes/findings.py).

- Parameters — path `finding_id` (string, required), query `validation_status` (ValidationStatus, required), query `notes` (string or null, optional), query `reviewer` (string or null, optional).
- Success — 200 FindingResponse.
- Handler error codes — See common errors.

### DELETE /findings/{finding_id}

Delete Finding. [Handler and application validation](../backend/api/routes/findings.py).

- Parameters — path `finding_id` (string, required).
- Success — 200 MessageResponse.
- Handler error codes — 404.

### POST /findings/{finding_id}/retest

Retest Finding. [Handler and application validation](../backend/api/routes/findings.py).

- Parameters — path `finding_id` (string, required), query `retest_status` (string, required), query `notes` (string or null, optional).
- Success — 200 FindingResponse.
- Handler error codes — 422.

### POST /assessments/{assessment_id}/scans

Start Scan. [Handler and application validation](../backend/api/routes/scans.py).

- Parameters — path `assessment_id` (string, required).
- Success — 202 object.
- Handler error codes — 403, 404, 503.

### GET /assessments/{assessment_id}/scans

List Scan Jobs. [Handler and application validation](../backend/api/routes/scans.py).

- Parameters — path `assessment_id` (string, required).
- Success — 200 object.
- Handler error codes — See common errors.

### GET /scans/{job_id}

Get Scan Job. [Handler and application validation](../backend/api/routes/scans.py).

- Parameters — path `job_id` (string, required).
- Success — 200 object.
- Handler error codes — 404.

### POST /scans/{job_id}/cancel

Cancel Scan. [Handler and application validation](../backend/api/routes/scans.py).

- Parameters — path `job_id` (string, required).
- Success — 200 object.
- Handler error codes — 404, 409.

### GET /scans/{job_id}/logs

Get Scan Logs. [Handler and application validation](../backend/api/routes/scans.py).

- Parameters — path `job_id` (string, required), query `skip` (integer, optional, minimum 0), query `limit` (integer, optional, minimum 1, maximum 200).
- Success — 200 object.
- Handler error codes — 404.

### GET /assessments/{assessment_id}/scope

List Scope. [Handler and application validation](../backend/api/routes/scope.py).

- Parameters — path `assessment_id` (string, required).
- Success — 200 array of backend__api__routes__scope__ScopeEntryResponse.
- Handler error codes — See common errors.

### POST /assessments/{assessment_id}/scope

Add Scope Entry. [Handler and application validation](../backend/api/routes/scope.py).

- Parameters — path `assessment_id` (string, required).
- Request — application/json `ScopeEntryCreate`.
- Success — 201 backend__api__routes__scope__ScopeEntryResponse.
- Handler error codes — See common errors.

### PATCH /assessments/{assessment_id}/scope/{scope_id}

Update Scope Entry. [Handler and application validation](../backend/api/routes/scope.py).

- Parameters — path `assessment_id` (string, required), path `scope_id` (string, required).
- Request — application/json `ScopeEntryCreate`.
- Success — 200 backend__api__routes__scope__ScopeEntryResponse.
- Handler error codes — 404.

### DELETE /assessments/{assessment_id}/scope/{scope_id}

Delete Scope Entry. [Handler and application validation](../backend/api/routes/scope.py).

- Parameters — path `assessment_id` (string, required), path `scope_id` (string, required).
- Success — 204 Successful Response.
- Handler error codes — 404.

### POST /assessments/{assessment_id}/scope/validate

Validate Scope. [Handler and application validation](../backend/api/routes/scope.py).

- Parameters — path `assessment_id` (string, required).
- Request — application/json `ScopeValidationRequest`.
- Success — 200 ScopeValidationResponse.
- Handler error codes — 404.

### GET /settings

Get Settings. [Handler and application validation](../backend/api/routes/settings.py).

- Success — 200 object.
- Handler error codes — See common errors.

### PUT /settings/{key}

Update Setting. [Handler and application validation](../backend/api/routes/settings.py).

- Parameters — path `key` (string, required), query `value` (string, required).
- Success — 200 object.
- Handler error codes — See common errors.

### POST /settings/restore-defaults

Restore Defaults. [Handler and application validation](../backend/api/routes/settings.py).

- Success — 200 object.
- Handler error codes — See common errors.

### GET /assessments/{assessment_id}/progress

Get Progress. [Handler and application validation](../backend/api/routes/progress.py).

- Parameters — path `assessment_id` (string, required).
- Success — 200 object.
- Handler error codes — 404.

### GET /assessments/{assessment_id}/activity

Activity History. [Handler and application validation](../backend/api/routes/progress.py).

- Parameters — path `assessment_id` (string, required), query `severity` (EventSeverity or null, optional), query `event_type` (string or null, optional), query `phase` (string or null, optional), query `tool` (string or null, optional), query `finding_id` (string or null, optional), query `before` (string or null, optional), query `since` (string or null, optional), query `until` (string or null, optional), query `skip` (integer, optional, minimum 0), query `limit` (integer, optional, minimum 1, maximum 100).
- Success — 200 object.
- Handler error codes — See common errors.

### GET /assessments/{assessment_id}/assets

List Assets. [Handler and application validation](../backend/api/routes/reconnaissance.py).

- Parameters — path `assessment_id` (string, required), query `asset_type` (string or null, optional), query `skip` (integer, optional, minimum 0), query `limit` (integer, optional, minimum 1, maximum 1000).
- Success — 200 array of AssetResponse.
- Handler error codes — 404.

### GET /assessments/{assessment_id}/endpoints

List Endpoints. [Handler and application validation](../backend/api/routes/reconnaissance.py).

- Parameters — path `assessment_id` (string, required), query `method` (string or null, optional), query `skip` (integer, optional, minimum 0), query `limit` (integer, optional, minimum 1, maximum 2000).
- Success — 200 array of EndpointResponse.
- Handler error codes — 404.

### GET /assessments/{assessment_id}/technologies

List Technologies. [Handler and application validation](../backend/api/routes/reconnaissance.py).

- Parameters — path `assessment_id` (string, required), query `skip` (integer, optional, minimum 0), query `limit` (integer, optional, minimum 1, maximum 1000).
- Success — 200 array of TechnologyResponse.
- Handler error codes — 404.

### GET /assessments/{assessment_id}/coverage

List Coverage. [Handler and application validation](../backend/api/routes/reconnaissance.py).

- Parameters — path `assessment_id` (string, required).
- Success — 200 array of CoverageEntryResponse.
- Handler error codes — 404.

### GET /assessments/{assessment_id}/recon-summary

Recon Summary. [Handler and application validation](../backend/api/routes/reconnaissance.py).

- Parameters — path `assessment_id` (string, required).
- Success — 200 ReconSummaryResponse.
- Handler error codes — 404.

### GET /findings/{finding_id}/evidence

List Evidence. [Handler and application validation](../backend/api/routes/evidence.py).

- Parameters — path `finding_id` (string, required).
- Success — 200 array of EvidenceResponse.
- Handler error codes — 404.

### POST /findings/{finding_id}/evidence

Add Evidence. [Handler and application validation](../backend/api/routes/evidence.py).

- Parameters — path `finding_id` (string, required).
- Request — multipart/form-data `untyped JSON`.
- Success — 201 EvidenceResponse.
- Handler error codes — 400, 404.

### GET /evidence/{evidence_id}

Get Evidence. [Handler and application validation](../backend/api/routes/evidence.py).

- Parameters — path `evidence_id` (string, required).
- Success — 200 EvidenceResponse.
- Handler error codes — 404.

### GET /evidence/{evidence_id}/download

Download Evidence. [Handler and application validation](../backend/api/routes/evidence.py).

- Parameters — path `evidence_id` (string, required).
- Success — 200 file.
- Handler error codes — 404.

### DELETE /evidence/{evidence_id}

Delete Evidence. [Handler and application validation](../backend/api/routes/evidence.py).

- Parameters — path `evidence_id` (string, required).
- Success — 204 Successful Response.
- Handler error codes — 404.

### POST /findings/{finding_id}/capture-evidence

Capture Evidence. [Handler and application validation](../backend/api/routes/evidence.py).

- Parameters — path `finding_id` (string, required).
- Success — 200 untyped JSON.
- Handler error codes — 410.

### GET /assessments/{assessment_id}/cve-summary

Get Cve Summary. [Handler and application validation](../backend/api/routes/cve.py).

- Parameters — path `assessment_id` (string, required).
- Success — 200 object.
- Handler error codes — 404.

### GET /cve/search

Search Nvd. [Handler and application validation](../backend/api/routes/cve.py).

- Parameters — query `q` (string, required, minLength 2, maxLength 200).
- Success — 200 CVESearchResponse.
- Handler error codes — See common errors.

### POST /cve/update-kev

Trigger Kev Update. [Handler and application validation](../backend/api/routes/cve.py).

- Success — 200 object.
- Handler error codes — See common errors.

### GET /cve/kev-status

Kev Status. [Handler and application validation](../backend/api/routes/cve.py).

- Success — 200 KEVStatusResponse.
- Handler error codes — See common errors.

### GET /cve/{cve_id}/exploited

Check Exploited. [Handler and application validation](../backend/api/routes/cve.py).

- Parameters — path `cve_id` (string, required).
- Success — 200 object.
- Handler error codes — See common errors.

### POST /assessments/{assessment_id}/reports

Create Report. [Handler and application validation](../backend/api/routes/reports.py).

- Parameters — path `assessment_id` (string, required).
- Request — application/json `ReportGenerateRequest`.
- Success — 201 ReportResponse.
- Handler error codes — 404, 422, 500.

### GET /reports

List Reports. [Handler and application validation](../backend/api/routes/reports.py).

- Parameters — query `assessment_id` (string or null, optional).
- Success — 200 ReportListResponse.
- Handler error codes — See common errors.

### GET /reports/{report_id}

Get Report. [Handler and application validation](../backend/api/routes/reports.py).

- Parameters — path `report_id` (string, required).
- Success — 200 ReportResponse.
- Handler error codes — 404.

### GET /reports/{report_id}/download

Download Report. [Handler and application validation](../backend/api/routes/reports.py).

- Parameters — path `report_id` (string, required).
- Success — 200 file.
- Handler error codes — 404, 409.

### POST /reports/{report_id}/regenerate

Regenerate Report. [Handler and application validation](../backend/api/routes/reports.py).

- Parameters — path `report_id` (string, required).
- Success — 200 ReportResponse.
- Handler error codes — 404, 422, 500.

### GET /assessments/compare

Compare Assessments. [Handler and application validation](../backend/api/routes/comparison.py).

- Parameters — query `a` (string, required), query `b` (string, required).
- Success — 200 ComparisonResponse.
- Handler error codes — 404.
