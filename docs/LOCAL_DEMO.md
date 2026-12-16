# Create a disposable review example

This exercise writes local records and generates files. It requires no scan or external target. For an existing record, use the [read-only walkthrough](DEMO_WALKTHROUGH.md).

## Prepare

Use a fresh, disposable checkout with its own root `.env` and empty data directories. Verify that no shell overrides point to a real database or artifact directory. Complete [installation](INSTALLATION.md) and use normal startup. The temporary launcher check exits too early for this exercise.

## Exercise and expected results

1. Open **New Assessment**. Name it “Review rehearsal” and use `https://review.invalid/`. Add a path exclusion for `/private`. Check the review panel and leave authorization unchecked. Save the draft. Verify that starting work is blocked.
2. Reopen the record from **Assessments**. Check that the target, profile and exclusion survived a refresh. If they differ, stop and record the discrepancy.
3. Open **View Findings**. Create a manual informational observation called “Documentation rehearsal”. Describe it as synthetic data. Add a note saying “Reviewed the draft scope only.” Download the note and compare its contents.
4. Leave the observation under investigation and the retest pending. Check review history. Clear filters and look at the wider activity list if a linked event is missing.
5. Open **View Reports**. Generate the full technical report and executive summary. Open the downloaded technical PDF. It should not imply that any external checks ran. Regenerate the technical version and compare history.
6. Stop the launcher, restart with the same disposable storage and sign in. Reopen the note and PDF. If the rows survive but files fail, check the configured directories.

Record pass, fail or unverified for each step. This exercise demonstrates local persistence and review only. Keep synthetic findings out of actual assessment reports.
