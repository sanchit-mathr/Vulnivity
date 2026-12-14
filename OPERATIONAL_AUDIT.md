# Operational audit | 13 December 2026

**Decision — withhold operational acceptance.** The application retains assessment, configuration finding, evidence and report data. The completion flag cannot establish coverage. No live assessment, application startup, migrations, configuration edits or scanner runs were performed. Historical records do not identify the exact running revision or establish authorization to revisit any target.

## Incident reconstruction

Read-only SQLite queries found three matches in data/database/vulnivity.db. Each parent says COMPLETED. Each has eight security_header_check and three cookie_check findings. Dates below are as stored.

Assessment | Start | Vulnerability job | Assets | Endpoints | Evidence rows | Report rows
---|---|---|---:|---:|---:|---:
Case 1 | Dec 13 15:54 | SKIPPED | 1 | 0 | 11 | 0
Case 2 | Dec 13 11:59 | SKIPPED | 1 | 0 | 11 | 1
Case 3 | Dec 7 18:13 | COMPLETED | 28 | 0 | 0 | 5

The two December 13 jobs recorded executable lookup failure. The activity history corroborates the skip. This establishes what the application reported at the time. Machine-wide absence is unproven. Either December 13 assessment fits the description.

The December 7 activity records a 60-second readiness timeout, followed by a completion message with zero alerts and a separate TLS tool availability warning. The timeout explains the lack of trustworthy results. The underlying startup cause is undetermined. A zero count after failure provides no negative assurance. No evidence ties all three events to one cause.

## Execution and evidence boundaries at 2fe2381

1. frontend/src/pages/NewAssessment.tsx:100 calls assessmentService.create. services/assessmentService.ts:24 posts to /assessments. backend/api/routes/assessments.py:56 handles creation. Starting is a separate user action in AssessmentDetails.tsx:117.
2. The service posts to /assessments/{id}/scans. backend/api/routes/scans.py:31–107 creates the parent ScanJob, submits AssessmentOrchestrator.run to the background manager and records running state. HTTP 202 acknowledges submission.
3. Stored child jobs cover scope validation, reconnaissance, technology detection, endpoint mapping and configuration assessment before vulnerability assessment. All three show completed mapping with zero saved endpoints. This cannot distinguish empty input from missing collection or persistence. Configuration checks can account for every finding independently.
4. backend/core/orchestrator.py:697 records an unavailable prerequisite through PhaseSkipped. Lines 227–234 log a warning and continue. Lines 256–271 allow the parent to complete. Lines 703–738 contain both exception logging and a subsequent alert-count message consistent with the older incident. These are status-accounting defects. The historical executable environment remains unknown.
5. Result normalization and validation review show COMPLETED in all three. backend/core/finding_normalizer.py includes Evidence creation at lines 230–280. Counts alone do not prove linkage or file integrity. All 61 findings across the database remain POTENTIAL. Review phase completion conveys no human confirmation.
6. Reports.tsx:108 separately requests a report through api/routes/reports.py and reporting/report_generator.py. reporting/report_data.py:43–71 derives tool attribution from scanner_records in job snapshots. None of 70 jobs contains that key or a populated tool_name. The current helper therefore lacks per-tool attribution for this dataset. The unit test at tests/unit/test_phase1_remediation.py:467 supplies its own records. Historical PDF contents were not independently checked.

## Local verification log

PowerShell from D:\vulnivity\vulnivity. The following are command excerpts and SQL from the checks. Python was invoked with a PowerShell here-string piped to .\.venv\Scripts\python.exe -B - using sqlite3.connect('file:'+f+'?mode=ro',uri=True). Python 3.12.2, exit 0 for each of three query batches. No writes requested. Aggregate output excludes targets, raw evidence and secrets.

~~~sql
PRAGMA quick_check;
SELECT assessment_id,count(*) FROM findings GROUP BY 1;
SELECT validation_status,count(*) FROM findings GROUP BY 1;
SELECT module_name,status,count(*) FROM scan_jobs WHERE module_name='vulnerability_assessment' GROUP BY 1,2;
SELECT count(*),count(tool_name),sum(case when configuration_snapshot like '%scanner_records%' then 1 else 0 end) FROM scan_jobs;
SELECT count(*) FROM reports;
~~~

* quick_check returned ok for Hacktivity.db, localvapt.db, vulnivity.db and ../vulnivity-dev2-check-7139/review.db. Finding totals were 5, 0, 61 and 1 respectively. Kept separate. No active database selection inferred.
* For each eleven-finding assessment the second batch grouped findings by discovered_by, selected module_name, tool_name, status, exit_code and truncated errors from scan_jobs, matched ZAP/skip messages in activity_logs and counted assets, endpoints, evidence and reports by assessment_id. Job exit codes were NULL. These are existing persisted rows, with no new parse or write trial.
* Third batch returned 2 canceled, 2 completed and 4 skipped vulnerability jobs, four readiness-timeout messages across the database, job attribution counts 70/0/0 and 17 reports. Get-ChildItem data/reports -Filter *.pdf -Recurse | Measure-Object returned 17 files. Equal totals do not prove correspondence.
* git -c core.fsmonitor=false status --porcelain returned empty, exit 0 before audit files. Initial default Git status emitted an fsmonitor IPC warning.

**BLOCKED** — no explicitly authorized isolated target identified. No external process versions, scanner exits, new parsed results or fresh end-to-end persistence are attested. Offensive execution and troubleshooting are outside this review. No mocked responses were used as verification. See TOOL_INTEGRATION_MATRIX.md for evidence limits.
