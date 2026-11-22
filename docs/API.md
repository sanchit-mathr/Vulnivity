# Vulnivity API Reference

Base URL: `http://127.0.0.1:8080/api/v1`

Interactive docs: `http://127.0.0.1:8080/api/docs`

> **Note:** Port 8080 is used by default on this installation (port 8000 is occupied). Set `APP_PORT=8080` in `.env`.

---

## Health

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Application health status |
| GET | `/tools/status` | External tool availability |

---

## Assessments

| Method | Path | Description |
|--------|------|-------------|
| GET | `/assessments` | List assessments |
| POST | `/assessments` | Create assessment |
| GET | `/assessments/stats` | Assessment statistics |
| GET | `/assessments/{id}` | Get assessment |
| PATCH | `/assessments/{id}` | Update assessment |
| DELETE | `/assessments/{id}` | Delete assessment |

### Create Assessment — Request Body

```json
{
  "name": "Q4 Web App Assessment",
  "organization": "Acme Corp",
  "target_url": "https://example.com",
  "environment": "staging",
  "description": "Quarterly security assessment",
  "scan_profile": "passive",
  "authorization_confirmed": true,
  "owasp_standards": ["OWASP Top 10:2025"],
  "scope_entries": [
    {
      "scope_type": "domain",
      "scope_value": "example.com",
      "is_allowed": true,
      "description": "Primary target domain"
    }
  ]
}
```

Scan profiles: `passive` | `standard` | `comprehensive`

Environments: `development` | `staging` | `production` | `other`

**Scanning is blocked until `authorization_confirmed` is `true`.**

---

## Scans

| Method | Path | Description |
|--------|------|-------------|
| POST | `/assessments/{id}/scans` | Start a scan |
| GET | `/assessments/{id}/scans` | List scan jobs |
| GET | `/scans/{job_id}` | Get scan job status |
| POST | `/scans/{job_id}/cancel` | Cancel scan job |
| GET | `/scans/{job_id}/logs` | Get scan logs |

---

## Scope

| Method | Path | Description |
|--------|------|-------------|
| GET | `/assessments/{id}/scope` | List scope entries |
| POST | `/assessments/{id}/scope` | Add scope entry |
| PATCH | `/assessments/{id}/scope/{scope_id}` | Update scope entry |
| DELETE | `/assessments/{id}/scope/{scope_id}` | Remove scope entry |
| POST | `/assessments/{id}/scope/validate` | Validate URL against scope |

### Scope Validation — Request

```json
{ "url": "https://example.com/api/v1/users" }
```

### Scope Validation — Response

```json
{
  "url": "https://example.com/api/v1/users",
  "valid": true,
  "in_scope": true,
  "hostname": "example.com",
  "resolved_ip": "93.184.216.34",
  "is_private": false,
  "errors": [],
  "warnings": []
}
```

Scope types: `domain` | `hostname` | `ip_address` | `cidr` | `url_path` | `exclusion`

---

## Progress

| Method | Path | Description |
|--------|------|-------------|
| GET | `/assessments/{id}/progress` | Poll progress snapshot |
| WS | `/assessments/{id}/ws` | WebSocket stream (2 s push while running) |

### Progress Response Fields

| Field | Description |
|-------|-------------|
| `status` | Assessment status |
| `current_phase` | Phase currently executing |
| `elapsed_seconds` | Seconds since scan started |
| `jobs.completed` | Phase jobs completed |
| `jobs.skipped` | Phase jobs skipped (module not yet implemented) |
| `jobs.failed` | Phase jobs that errored |
| `job_details` | Per-phase id, status, duration, error |
| `recent_logs` | Last 20 activity log entries |
| `is_live` | True if asyncio task is actively running |

---

## Findings

| Method | Path | Description |
|--------|------|-------------|
| GET | `/findings` | List findings (filterable) |
| POST | `/findings` | Create manual finding |
| GET | `/findings/severity-stats` | Severity counts |
| GET | `/findings/{id}` | Get finding |
| PATCH | `/findings/{id}` | Update finding |
| DELETE | `/findings/{id}` | Delete finding |
| POST | `/findings/{id}/validate` | Update validation status |

### Finding Filters

```
GET /findings?assessment_id=...&severity=high&validation_status=confirmed
```

Severity values: `critical` | `high` | `medium` | `low` | `informational`

Validation status values: `potential` | `under_investigation` | `confirmed` | `false_positive` | `not_reproducible` | `accepted_risk`

---

## Settings

| Method | Path | Description |
|--------|------|-------------|
| GET | `/settings` | Get all settings |
| PUT | `/settings/{key}` | Update a setting |
| POST | `/settings/restore-defaults` | Reset all settings |

---

## Reports

| Method | Path | Description |
|--------|------|-------------|
| POST | `/assessments/{id}/reports` | Generate a new report for an assessment |
| GET | `/reports` | List all reports (optional `?assessment_id=` filter) |
| GET | `/reports/{id}` | Get a single report |
| GET | `/reports/{id}/download` | Download the PDF file |
| POST | `/reports/{id}/regenerate` | Regenerate a report with the same parameters |

### Generate Report — Request Body

```json
{
  "report_type": "full_technical",
  "prepared_by": "Security Analyst",
  "classification": "CONFIDENTIAL"
}
```

Report types: `executive_summary` | `full_technical`

### Report Response

```json
{
  "id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "assessment_id": "...",
  "report_code": "RPT-VAPT-001-FULL",
  "report_type": "full_technical",
  "report_version": 1,
  "status": "completed",
  "generated_by": "Security Analyst",
  "generated_at": "2025-01-15T10:00:00Z",
  "file_path": "/path/to/report.pdf",
  "file_hash": "sha256-hex-string",
  "created_at": "2025-01-15T10:00:00Z"
}
```

Status values: `generating` | `completed` | `failed`

The `GET /reports/{id}/download` endpoint streams the PDF with `Content-Type: application/pdf`.
The report must have `status: completed` before download is available (returns 409 otherwise).

---

## Response Formats

All endpoints return JSON.

Error responses:
```json
{ "detail": "Human-readable error message" }
```

Successful list responses:
```json
{
  "items": [...],
  "total": 42,
  "skip": 0,
  "limit": 50
}
```
