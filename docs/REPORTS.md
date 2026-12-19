# From saved findings to a PDF

Open **View Reports** from the assessment you reviewed. Confirm its identity before generating anything. Generation and regeneration write records. Use a disposable assessment for rehearsals.

| Output | Reader | Review before release |
| --- | --- | --- |
| **Full Technical Report** | Engineers and reviewers | Check affected items, evidence references, limitations and remediation details against the records. |
| **Executive Summary** | Owners deciding priorities | Check that severity totals and wording accurately describe the reviewed scope and remaining uncertainty. |

## Verify a version

1. Note the assessment ID, existing report code, type and version. Check organization and classification in Settings.
2. Choose the appropriate **Generate** button. Refresh the list and identify the new record by type and version.
3. Use **PDF** on that record. Open the file in a PDF reader. Check the cover, final page, long text, tables and coverage section for missing or clipped content.
4. Compare totals with the saved findings. Check one confirmed item and one unresolved item when available. Verify that skipped work is disclosed.
5. If the source records change, regenerate and compare the new version with its predecessor. Record which version was approved. Keep separate download names because the frontend uses the type and record ID.

## A report exists but the browser shows an error

Inspect the browser Network panel for the method, route, status and request ID. Separate the generation request, list refresh and download. A failure in the second or third step can follow a successful first step.

| Observation | Next check |
| --- | --- |
| Creation returned 201 | Locate the returned report ID in the list before retrying. A retry can create additional history. |
| Creation returned 422 or 500 | Check the validation detail or correlate the request ID with the backend log. |
| Download returned 404 | Confirm the record and recorded path. The server requires an existing file inside the configured reports directory. |
| Download returned 409 | Read the detail. The status must be completed. If a hash was recorded, the current bytes must also match it. |
| Download succeeded but the wrong file opened | Match the record ID and type to the downloaded filename. Check version history and the browser download directory. |

Preserve the original on an integrity failure. Investigate the storage or restore history before generating a replacement. A new PDF cannot establish what the previous file contained.

Review the entire document for confidential content before sharing. A classification label does not redact a PDF. See [diagnostics](TROUBLESHOOTING.md) for a safe incident summary.

## Where the file comes from

The [report generator](../backend/reporting/report_generator.py) reads saved
assessment records, assigns the next version within the report type, renders
a PDF and records the path and SHA-256 digest in SQLite. [Report
routes](../backend/api/routes/reports.py) expose generation, metadata, download
and regeneration separately. The PDF and its database row are separate backup
items. Verify attachments through the finding record as well when preparing
the complete assessment handoff.
