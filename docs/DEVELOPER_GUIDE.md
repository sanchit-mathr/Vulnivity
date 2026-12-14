# Maintaining review history

Follow [installation](INSTALLATION.md) and use an isolated database, evidence directory and report directory for tests. Keep application services off the production data during verification.

Review changes in backend/api/routes/findings.py and evidence.py emit activity via the event manager. Keep the assessment predicate when filtering by finding ID. Store only structured state transitions in event details. Preserve unknown historical values.

The progress route and report_data.py share the endpoint summary. Keep both consumers aligned when adding fields. Test an empty snapshot, zero results, mismatched assessment IDs and a skipped phase. Run the Phase 5 API and PDF generator tests, then the frontend tests and TypeScript build. Compare regenerated PDFs with the saved jobs before accepting report changes.
