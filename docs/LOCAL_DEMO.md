# Local assessment review demonstration

Use an isolated database and a separate evidence and report directory. Start the backend and frontend using the installation guide. This walkthrough does not contact a target.

1. Sign in and create a draft with the reserved URL `https://review.invalid/`. Exclude `/private`. Leave authorization unchecked. Check the profile and review panel before saving.
2. Confirm that Start Scan is disabled. Try to exclude `/` and check that the app rejects a boundary that excludes its primary target.
3. Edit the description, reload, and reopen the assessment from the dashboard. Check that its name, profile, authorization and exclusions agree.
4. Use View Findings to record an informational observation from the review. Add a text note using only nonsensitive information. Check the note and its download.
5. Open View Reports from the assessment. Generate both PDF types, download the technical report and regenerate it. Expand the history to compare version numbers.
6. Return to Activity history. Select the evidence event to filter by type. Switch to warning, then info, and clear the filter.
7. Sign out, restart the application with the same isolated storage, and verify persisted records after signing in again.

This demonstrates assessment record management and manual review. It does not verify live scanning, external tool coverage or release readiness.

## Activity monitoring

Open the same draft in two tabs. Edit the description in one and verify the
other receives one activity row and the changed overview. Filter by event
type or severity. With several pages of history, stay on Older while another
edit is saved. Return to latest when ready.

For an isolated restart check, use the same private SECRET_KEY before and
after restart. Blank and example signing keys are replaced at process startup.
Confirm that the console retains the last page during an outage and reconnects
when service resumes. Review the new note source and SHA-256 under evidence,
then expand PDF metadata in View Reports. Never use real credentials as test data.
