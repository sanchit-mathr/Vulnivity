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
2. Read `progress` for `current_phase`, `job_details`, `last_activity_at`, `recent_logs` and `is_live`. The live flag reflects the job managerâ€™s current view.
3. Request `activity?limit=20` for the same assessment. The response includes `items` and `has_more`. For older entries use the last item ID as `before` with the same filters. A cursor from another assessment or a nonzero `skip` combined with `before` produces 422.
4. Request `/findings?assessment_id={id}` and `/reports?assessment_id={id}` separately. Open evidence by finding ID and download an artifact by its own ID.

Activity supports `severity`, `event_type`, `phase`, `tool`, `finding_id`, `since` and `until`. Use timestamps with timezone offsets. Bounds are inclusive and the start must precede or equal the end. The page size is 1â€“100.

### Progress stream

The WebSocket uses the same versioned prefix. Send the raw token as the first text frame within five seconds. The default connection returns a snapshot. Use `watch=1` for continued updates. Close codes include 4401 for authentication failure and 4404 for an unknown assessment. After a disconnect, reload persisted progress and activity before assuming a job stopped.

### Comparing two records

`GET /assessments/compare?a={older_id}&b={newer_id}` matches findings by trimmed, lowercased title and affected endpoint. A renamed finding may appear as one fixed item and one new item. Check evidence and retest history before reporting a fix.

## Writes and artifacts

- Evidence accepts multipart form fields `evidence_type`, `description` and either `content` or `file`. Sending both returns 422. Empty input can return 400. The deprecated capture route returns 410. Use a note or upload instead.
- Report creation accepts `report_type` of `full_technical` or `executive_summary`. The route accepts `prepared_by` and uses the configured classification when omitted. Creation returns 201. Regeneration creates a new version. See [PDF troubleshooting](REPORTS.md).
- Settings updates take `value` as a query parameter. Unsupported or protected keys return 400. Invalid profile names and nonpositive numeric limits return 422. Restoring defaults affects supported stored keys.

## Failures

Handled API errors can include `detail`, `error_code` and `request_id`. Validation detail can be a list. Capture `X-Request-ID` and `X-Error-Code` when present. A proxy failure may have neither. See [diagnostics](TROUBLESHOOTING.md).

## Route index

Paths below are relative to `/api/v1`. Each group corresponds to a module in `backend/api/routes`. Consult the running schema for body types and required fields.

### assessments.py

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/assessments` | `list_assessments` |
| POST | `/assessments` | `create_assessment` |
| GET | `/assessments/stats` | `get_assessment_stats` |
| GET | `/assessments/{assessment_id}` | `get_assessment` |
| PATCH | `/assessments/{assessment_id}` | `update_assessment` |
| POST | `/assessments/{assessment_id}/reschedule` | `reschedule_assessment` |
| DELETE | `/assessments/{assessment_id}` | `delete_assessment` |

### auth.py

| Method | Path | Handler |
| --- | --- | --- |
| POST | `/auth/token` | `login` |

### comparison.py

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/assessments/compare` | `compare_assessments` |

### cve.py

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/assessments/{assessment_id}/cve-summary` | `get_cve_summary` |
| GET | `/cve/search` | `search_nvd` |
| POST | `/cve/update-kev` | `trigger_kev_update` |
| GET | `/cve/kev-status` | `kev_status` |
| GET | `/cve/{cve_id}/exploited` | `check_exploited` |

### evidence.py

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/findings/{finding_id}/evidence` | `list_evidence` |
| POST | `/findings/{finding_id}/evidence` | `add_evidence` |
| GET | `/evidence/{evidence_id}` | `get_evidence` |
| GET | `/evidence/{evidence_id}/download` | `download_evidence` |
| DELETE | `/evidence/{evidence_id}` | `delete_evidence` |
| POST | `/findings/{finding_id}/capture-evidence` | `capture_evidence` |

### findings.py

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/findings` | `list_findings` |
| POST | `/findings` | `create_finding` |
| POST | `/findings/import/zap` | `import_zap_report` |
| GET | `/findings/severity-stats` | `get_severity_stats` |
| GET | `/findings/{finding_id}` | `get_finding` |
| PATCH | `/findings/{finding_id}` | `update_finding` |
| POST | `/findings/{finding_id}/validate` | `validate_finding` |
| DELETE | `/findings/{finding_id}` | `delete_finding` |
| POST | `/findings/{finding_id}/retest` | `retest_finding` |

### health.py

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/health` | `health_check` |

### progress.py

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/assessments/{assessment_id}/progress` | `get_progress` |
| WEBSOCKET | `/assessments/{assessment_id}/ws` | `progress_websocket` |
| GET | `/assessments/{assessment_id}/activity` | `activity_history` |

### reconnaissance.py

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/assessments/{assessment_id}/assets` | `list_assets` |
| GET | `/assessments/{assessment_id}/endpoints` | `list_endpoints` |
| GET | `/assessments/{assessment_id}/technologies` | `list_technologies` |
| GET | `/assessments/{assessment_id}/coverage` | `list_coverage` |
| GET | `/assessments/{assessment_id}/recon-summary` | `recon_summary` |

### reports.py

| Method | Path | Handler |
| --- | --- | --- |
| POST | `/assessments/{assessment_id}/reports` | `create_report` |
| GET | `/reports` | `list_reports` |
| GET | `/reports/{report_id}` | `get_report` |
| GET | `/reports/{report_id}/download` | `download_report` |
| POST | `/reports/{report_id}/regenerate` | `regenerate_report` |

### scans.py

| Method | Path | Handler |
| --- | --- | --- |
| POST | `/assessments/{assessment_id}/scans` | `start_scan` |
| GET | `/assessments/{assessment_id}/scans` | `list_scan_jobs` |
| GET | `/scans/{job_id}` | `get_scan_job` |
| POST | `/scans/{job_id}/cancel` | `cancel_scan` |
| GET | `/scans/{job_id}/logs` | `get_scan_logs` |

### scope.py

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/assessments/{assessment_id}/scope` | `list_scope` |
| POST | `/assessments/{assessment_id}/scope` | `add_scope_entry` |
| PATCH | `/assessments/{assessment_id}/scope/{scope_id}` | `update_scope_entry` |
| DELETE | `/assessments/{assessment_id}/scope/{scope_id}` | `delete_scope_entry` |
| POST | `/assessments/{assessment_id}/scope/validate` | `validate_scope` |

### settings.py

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/settings` | `get_settings` |
| PUT | `/settings/{key}` | `update_setting` |
| POST | `/settings/restore-defaults` | `restore_defaults` |

### tools.py

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/tools/status` | `get_tool_status` |
| GET | `/tools/nuclei/templates` | `get_nuclei_template_categories` |
| GET | `/tools/nuclei/templates/selection` | `get_nuclei_selection` |
| PUT | `/tools/nuclei/templates/selection` | `save_nuclei_selection` |
| GET | `/tools/nuclei/last-scan-matches` | `get_last_nuclei_matches` |
