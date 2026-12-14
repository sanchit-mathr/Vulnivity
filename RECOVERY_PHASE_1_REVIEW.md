# Operational foundation review | 13 December 2026

**Open. Operational acceptance withheld.** Investigation baseline dev2 2fe2381ec8be0817c9d8404a5c1644688272781f. The only initial status entries were the four untracked audit documents. No Git reconciliation, migration, deployment, frontend edits, new tools or live assessments.

## Backup and reproducibility

The local backup directory is outside the application repository. It contains sensitive configuration and assessment material in plaintext. Keep private. sha256.json covers 297 files, comprising 240 application files including all 208 tracked paths, 36 historical control files, four review files and 17 review-data files. Excludes Git metadata, environments, installed node_modules and caches. This is a working-file backup, not an independent off-machine backup or a demonstrated clean installation.

All copied files matched their originals at copy time. All eight copied SQLite files passed integrity_check. Reopening the main backup read-only gave nine assessments, 70 jobs, 61 findings, 22 evidence rows and 17 reports. The original evidence directory held no separate files. All 17 application PDFs were copied. The final comparison showed unchanged database, configuration and report hashes. The live log gained two startup lines (157 bytes), source undetermined. No log rollback.

## Phase 1 comparison and proposed reconciliation

Read alongside REPOSITORY_RECONCILIATION_PLAN.md and the historical Phases controls. December 9 approval remains specific to a different tree. The earlier branch name and parent gitlink do not identify a proven approved source archive.

Area | Disposition for review
---|---
Authorization, progress authentication, evidence persistence and privacy, review lifecycle, report integrity | Retain current dev2 work. Preserve its tests and later fixes.
Status, cancellation, job provenance and report attribution | Corrected locally within this request. Review the working diff before accepting it.
Independent operation outcomes, effective settings and profile guarantees | Restore only independently verified missing requirements after comparing the original reviewed source. Do not transplant the whole checkout. External execution independence, runtime policy parity and per-tool exit evidence remain unresolved.
Historical controls and conflicting tracker revision | Preserve both copies. Approve a separate tracker correction only after identifying the approved archive and verifying restoration. Never merge databases.

**Approval requested for future reconciliation only.** Locate and compare the approved archive, reconcile the tracker and review individual missing changes before applying any. No branch replacement, worktree cleanup, commit or publication proposed here.

## Local changes and limits

* The API commits the claim before submitting to a separate worker session. Rejected submissions leave a failed job with a reason and a retryable pending assessment. Accepted runs with failed or skipped phases end failed because the schema has no partial state. Cancellation and unexpected interruption finalize active records.
* Existing ScanJob rows and JSON snapshots carry timing, parent linkage, phase source, available exit codes and operation outcomes. Adapter errors retain exception type without copying raw diagnostics. A returned list is recorded separately from successful execution. Without terminal evidence this phase fails closed even when it returns data. No adapter invocation changes or historical backfill.
* Reports retain repeated attempts, show recorded phase and tool states, and leave missing participation unknown. Unmatched categories default to not assessed. Legacy automated tested labels lacking independent substantiation display as unverified in newly assembled reports. Existing PDFs and database rows are untouched.
* No process-level evidence is available for every helper. Cancellation confirms application task status only. It does not attest termination of separate processes or threads. Six tools have readable local files. Follow-up inspection confirmed ZAP 2.17.1 at both supplied launcher paths. Only testssl.sh remains unresolved in the file inventory. See TOOL_INTEGRATION_MATRIX.md. No live tool acceptance, isolated lab authorization, full browser lifecycle, verified December 9 tree or end-to-end restore demonstration.

## Verification

PowerShell from D:\vulnivity\vulnivity, Python 3.12.2. Exact final test invocation with output filtering omitted.

~~~powershell
$root=Join-Path (Split-Path $PWD) 'recovery-tests'; $env:DATA_DIR=$root; $env:LOGS_DIR="$root/logs"; $env:REPORTS_DIR="$root/reports"; $env:EVIDENCE_DIR="$root/evidence"; $env:TEMP_DIR="$root/temp"; $env:DATABASE_URL="sqlite+aiosqlite:///$root/test.db"; $env:PYTHONDONTWRITEBYTECODE='1'; .\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q --tb=line backend/tests/integration/test_assessment_workflow.py backend/tests/unit/test_phase1_remediation.py backend/tests/integration/test_phase3_api.py backend/tests/integration/test_progress_auth.py backend/tests/unit/test_job_manager.py backend/tests/integration/test_recovery_accounting.py backend/tests/unit/test_pdf_generator.py backend/tests/unit/test_evidence_manager.py backend/tests/unit/test_finding_normalizer.py backend/tests/integration/test_phase2_api.py backend/tests/integration/test_assessments_api.py
~~~

**122 passed in 7.98s, exit 0.** Selected regression suite only. The initial new-case run exposed a partially executed phase labeled skipped. It now fails with an incomplete coverage reason. The final run includes 12 new cases covering successful application phases, exceptions, nonzero exits, timeouts, skips, unavailable dependencies, cancellation, empty returns, rejection, cross-session visibility and repeated attempts. File-backed tests dispose and reopen SQLite engines and inspect report data and rendered paragraph text. PDF tests verify generation, not visual approval. Controlled substitutes exercise application accounting only. No external execution or real findings are claimed. git diff --check returned 0.

## Dependency and offline import review | 13 December 2026

**Partial.** The existing adapter, manager and status API now distinguish installation from execution. Tools and Dashboard display the installation label without a green availability claim. The installed files were read without launching ZAP. No assessment, startup, live connectivity or API version probe was performed. The previous recovery acceptance decision stands.

POST /api/v1/findings/import/zap?assessment_id=<id> accepts a traditional JSON report body for a pending assessment. The import applies scope checks, strips URL query strings and fragments, limits body size to 2 MiB and rejects invalid input before persistence. It groups observations by title and sanitized endpoint, retaining per-instance evidence in sanitized metadata. Existing duplicates are skipped without changing reviewed decisions. Source is zap, evidence source is manual_import and new validation status is potential. The input digest is stored without retaining the raw file. No job or coverage is created. Use sanitized exports only. Application logging and evidence redaction now mask API credentials.

### Exact checks

PowerShell from the application root. Both launchers returned installed, True, 2.17.1, not_checked (exit 0).

~~~powershell
@'
from pathlib import Path
from backend.integrations.zap_adapter import ZapAdapter
root = Path(r"C:\Program Files\ZAP\Zed Attack Proxy")
for name in ["zap.bat", "ZAP.exe"]:
    row = ZapAdapter(str(root / name)).installation_status()
    print(name, row["installation"], row["readable"], row["version"], row["connectivity"])
    assert row["version"] == "2.17.1" and row["readable"]
'@ | .\.venv\Scripts\python.exe -B -
~~~
~~~powershell
$root=Join-Path (Split-Path $PWD) 'recovery-tests'; $env:DATA_DIR=$root; $env:LOGS_DIR="$root/logs"; $env:REPORTS_DIR="$root/reports"; $env:EVIDENCE_DIR="$root/evidence"; $env:TEMP_DIR="$root/temp"; $env:DATABASE_URL="sqlite+aiosqlite:///$root/test.db"; $env:PYTHONDONTWRITEBYTECODE='1'; .\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q --tb=line backend/tests/integration/test_assessment_workflow.py backend/tests/unit/test_phase1_remediation.py backend/tests/integration/test_phase3_api.py backend/tests/integration/test_progress_auth.py backend/tests/unit/test_job_manager.py backend/tests/integration/test_recovery_accounting.py backend/tests/unit/test_pdf_generator.py backend/tests/unit/test_evidence_manager.py backend/tests/unit/test_finding_normalizer.py backend/tests/integration/test_phase2_api.py backend/tests/integration/test_assessments_api.py backend/tests/integration/test_zap_inventory.py
git -c core.fsmonitor=false diff --check
Set-Location frontend
.\node_modules\.bin\tsc.cmd -b --pretty false
npm.cmd test
~~~

Backend 129 passed in 7.45s. TypeScript, Git whitespace checks and five frontend tests passed. All exited 0. Empty report, malformed input, oversized body, installation metadata, redaction and generic evidence persistence were exercised. No invented ZAP alert was imported. Positive report parsing, instance attribution and end-to-end persistence from a real export remain unverified. No operational connectivity result is claimed.

The baseline backup manifest still verifies. Live database, configuration and report hashes match. The application log gained another two startup entries (314 bytes total since the baseline). Historical findings remain unchanged.

### Port ownership and credential protection

Three Windows listener checks found no active listener on TCP 8080, including a recheck after tests. The earlier observation recorded python without a PID. The configured application and ZAP ports are both 8080. scripts/run_local.py uses app_port by default, with a command-line override. This supports possible Vulnivity ownership but does not identify the previous process.

The adapter now blocks requests and launch on matching configured ports, before consulting cached availability. Inventory retains installed version 2.17.1 with endpoint configuration_invalid. No live API health or runtime version was observed. The same targeted backend command above now passes 130 tests in 8.88s, including the no-request credential guard. git diff --check exited 0. No processes were stopped or settings changed.

### Port migration follow-up

Supersedes the previous port conflict. Vulnivity now uses http://[::1]:8000 on IPv6 loopback. Splunk owns IPv4 0.0.0.0:8000. Do not use 127.0.0.1:8000 for Vulnivity on this machine. The Vite /api proxy targets the IPv6 endpoint for HTTP and WebSockets. Only APP_HOST and APP_PORT changed in the private environment file. ZAP remains configured for 8080.

Temporary instances using scripts/run_local.py and Vite with a disposable database returned HTTP 200 on GET /api/v1/health both directly and via 127.0.0.1:5173. Both reported Vulnivity 0.4.0 and database ok. Temporary instances exited after verification. No existing service was stopped. Backend 130 passed in 8.36s. Frontend 5 passed and TypeScript build exited 0.

Windows reported no listener on 8080 before or after verification. A bounded local TCP connection did not establish. Live ZAP health and running version remain blocked. No scans or credential transmission.

### Assessment diagnostics follow-up | Case 4

The saved vulnerability job was skipped and the parent failed. Its sole recorded dependency reason was “Availability check failed”. The activity table recorded a warning and parent error. A read-only check of the current environment returned ZAP-DISCOVERY-002. Installation inventory and assessment lookup disagree. No endpoint conflict was found. This reproduces the present discrepancy without proving the historical runtime environment. No launch behavior or scanner control changes. The historical API presentation uses JOB-UNCLASSIFIED and no backfill.

Embedded Alembic startup replaced application log handlers and disabled the event logger. A disposable startup probe reproduced a disabled logger and missing disk marker before the change. Afterward both file and stream handlers persisted, the logger remained enabled and the marker reached disk. Standalone Alembic keeps its own logging behavior. Event lines include assessment and job identifiers, module, event, status, code, duration, exit and count. Missing values represent unknowns. Detailed messages stay in the sanitized activity records. Use the job ID in the phase row to correlate events in data/logs/Vulnivity.log.

Code | Interpretation
---|---
ZAP-DISCOVERY-001 | No readable launcher identified in checked locations
ZAP-DISCOVERY-002 | Installation inventory and assessment lookup disagree
ZAP-CONFIG-001 | Invalid or conflicting local endpoint configuration
ZAP-CONFIG-002 | Invalid or unreadable configured file
ZAP-UNAVAILABLE | Availability check provided no classified cause
JOB-UNCLASSIFIED | No specific code was persisted
JOB-INCOMPLETE | Consult failed and skipped child rows
JOB-CANCELED / JOB-INTERRUPTED | Cancellation or interrupted application session
JOB-SUBMIT / JOB-CAPACITY | Submission failed or capacity refused
PHASE-TIMEOUT / SCOPE-INVALID | Deadline or scope validation failed
PHASE-SKIPPED / PHASE-FAILED / PHASE-UNEXPECTED | See the recorded reason or exception class

Same targeted backend suite as above, 132 passed in 11.95s. TypeScript build passed and five frontend tests passed. No new assessment, scanner startup, runtime API check or historical edit. The existing non-reloading backend needs a restart to use the changes.

### Application-wide reporting | 14 December 2026

Shared request logging, error responses, per-operation outcome display, dependency inventory isolation, browser notices and WebSocket status messages now cover the application beyond the original ZAP incident. See docs/API.md for the diagnostic reference.

Verification commands from the application root in PowerShell

~~~powershell
$root=Join-Path (Split-Path $PWD) 'recovery-tests'; $env:DATA_DIR=$root; $env:LOGS_DIR="$root/logs"; $env:REPORTS_DIR="$root/reports"; $env:EVIDENCE_DIR="$root/evidence"; $env:TEMP_DIR="$root/temp"; $env:DATABASE_URL="sqlite+aiosqlite:///$root/test.db"; $env:PYTHONDONTWRITEBYTECODE='1'; .\.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q --tb=line backend/tests/integration/test_assessment_workflow.py backend/tests/unit/test_phase1_remediation.py backend/tests/integration/test_phase3_api.py backend/tests/integration/test_progress_auth.py backend/tests/unit/test_job_manager.py backend/tests/integration/test_recovery_accounting.py backend/tests/unit/test_pdf_generator.py backend/tests/unit/test_evidence_manager.py backend/tests/unit/test_finding_normalizer.py backend/tests/integration/test_phase2_api.py backend/tests/integration/test_assessments_api.py backend/tests/integration/test_zap_inventory.py backend/tests/integration/test_diagnostics.py
Set-Location frontend; .\node_modules\.bin\tsc.cmd -b --pretty false; $LASTEXITCODE; npm.cmd test | Select-Object -Last 11; $LASTEXITCODE; .\node_modules\.bin\eslint.cmd src/main.tsx src/App.tsx src/services/api.ts src/services/progressService.ts src/pages/Tools.tsx src/pages/Login.tsx src/pages/Dashboard.tsx src/pages/AssessmentDetails.tsx | Select-Object -First 14; $LASTEXITCODE
~~~

142 backend tests passed in 11.20s. Nine frontend tests passed. TypeScript, targeted ESLint and Git whitespace checks passed. Tests used isolated data and controlled failures. The separate local HTTP exercise matched 200, 401, 404 and 422 responses to their request IDs on disk. An initial third-party log leaked a test marker from a query string. After redaction changes the repeated check found no marker. This is not an exhaustive privacy audit.

The approved idle backend restart loaded the updated code. Direct health and proxy health returned 200. A harmless missing route returned API-404 with a matching request ID in the running application's log. The database SHA-256 was unchanged across restart. No assessment was initiated. Runtime failures that never reach the application, exceptions swallowed internally by a dependency and browser-only errors without a server response cannot be fully reconstructed from HTTP logs.
