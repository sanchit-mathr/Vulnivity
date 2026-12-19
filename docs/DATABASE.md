# SQLite schema and retention

The backend uses SQLAlchemy async sessions with aiosqlite. The [database
dependency](../backend/database/database.py) commits after a successful
request and rolls back on exceptions. The normal startup path upgrades the
configured database to Alembic head. See [installation](INSTALLATION.md) for
the example path and [security model](SECURITY_MODEL.md) for backups.

## Tables

Every table below uses a UUID string primary key named `id` except
`app_settings`, which uses `key`. Foreign keys and JSON columns come from
the [SQLAlchemy models](../backend/database/models.py).

| Table | Role | Foreign keys | JSON columns |
| --- | --- | --- | --- |
| `assessments` | Assessment record, with unique assessment code | None | `scope_snapshot`, `configuration_snapshot`, `owasp_standards` |
| `scope_entries` | Saved inclusion or exclusion | Assessment | None |
| `scan_jobs` | Operation state and results accounting | Assessment | `configuration_snapshot` |
| `assets` | Discovered asset inventory | Assessment, optional parent asset | None |
| `endpoints` | Discovered endpoints | Assessment, optional asset | `parameters` |
| `technologies` | Technology observations | Assessment, optional asset | None |
| `findings` | Finding, severity and review states | Assessment | `owasp_mappings`, `cwe_ids`, `cve_ids`, `references`, `scanner_raw` |
| `evidence` | Finding attachment, origin and digest | Assessment, finding | None |
| `remediations` | Remediation details | Finding, unique | None |
| `coverage_entries` | Recorded coverage by standard and category | Assessment | None |
| `reports` | Report type, version, file reference and digest | Assessment | `metadata` |
| `activity_logs` | Persisted event history | Optional assessment and job | `details` |
| `app_settings` | Local key-value settings | None | None |

Assessment-owned foreign keys declare cascade delete. Activity's optional job
reference declares `SET NULL`. The diagram focuses on the review and delivery
records. The table above lists the remaining relationships.

```mermaid
erDiagram
    ASSESSMENTS ||--o{ SCOPE_ENTRIES : bounds
    ASSESSMENTS ||--o{ SCAN_JOBS : executes
    ASSESSMENTS ||--o{ ASSETS : discovers
    ASSESSMENTS ||--o{ ENDPOINTS : maps
    ASSESSMENTS ||--o{ TECHNOLOGIES : detects
    ASSESSMENTS ||--o{ FINDINGS : groups
    ASSESSMENTS ||--o{ EVIDENCE : owns
    ASSESSMENTS ||--o{ COVERAGE_ENTRIES : tracks
    ASSESSMENTS ||--o{ REPORTS : versions
    ASSESSMENTS ||--o{ ACTIVITY_LOGS : logs
    SCAN_JOBS ||--o{ ACTIVITY_LOGS : emits
    FINDINGS ||--o{ EVIDENCE : supports
    FINDINGS ||--o| REMEDIATIONS : tracks
```

## Migration and backup

The [migration directory](../backend/database/migrations/versions/) records
the base schema, activity history, evidence origin and severity rationale.
Use a copy of older data when exercising a migration. Back up and restore
the database and configured artifact directories together during a maintenance
window. Validate a restored PDF and attachment before making the copy the
working database.

## Enum values exposed by the models

| Type | Values |
| --- | --- |
| `AssessmentStatus` | `pending`, `running`, `paused`, `completed`, `failed`, `canceled`, `archived` |
| `ScanProfile` | `passive`, `standard`, `comprehensive` |
| `Environment` | `development`, `staging`, `production`, `other` |
| `ScopeType` | `domain`, `hostname`, `ip_address`, `cidr`, `port`, `url_path`, `exclusion` |
| `JobStatus` | `pending`, `running`, `completed`, `failed`, `canceled`, `skipped` |
| `Severity` | `critical`, `high`, `medium`, `low`, `informational` |
| `ValidationStatus` | `potential`, `under_investigation`, `confirmed`, `false_positive`, `not_reproducible`, `accepted_risk` |
| `RemediationStatus` | `open`, `in_progress`, `fixed`, `partially_fixed`, `wont_fix`, `deferred` |
| `RetestStatus` | `not_retested`, `fixed`, `still_vulnerable`, `partially_fixed`, `not_reproducible` |
| `EvidenceType` | `screenshot`, `http_request`, `http_response`, `scanner_output`, `manual_note`, `response_excerpt` |
| `CoverageStatus` | `tested`, `finding_detected`, `manual_review_required`, `not_assessed`, `not_applicable`, `test_failed` |
| `ReportType` | `executive_summary`, `full_technical` |
| `ReportStatus` | `pending`, `generating`, `completed`, `failed` |
| `EventSeverity` | `debug`, `info`, `warning`, `error`, `critical` |
