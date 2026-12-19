# Reviewing an assessment

Start with the question the report must answer. If someone asks whether a fix was verified, the retest record matters more than the number of findings on the dashboard.

## 1. Establish the boundary

Open **Assessments** and select the record by name and date. Verify the target, profile, inclusions, exclusions and authorization against the written agreement. Record any discrepancy before relying on results.

For a new draft, **New Assessment** has four sections. Enter the target information, add each scope entry, select the profile and inspect **Review before saving**. A value still in the scope input has not joined the list. Add it or clear it. Changing the profile or editing scope can clear the authorization checkbox. Leave it unchecked for a draft.

The profile names are `passive`, `standard` and `comprehensive`. They describe requested work. Use the saved jobs to establish what happened. For an example with no target interaction, follow the [local demo](LOCAL_DEMO.md).

## 2. Reconstruct the outcome

Read the assessment status, then the jobs, then the activity timeline. Check that the events belong to the same job. A historical “running” event can remain visible long after the job ended.

| Saved state | How to interpret it |
| --- | --- |
| Pending or running | Work has no final outcome yet. Check the last activity time and current progress. |
| Completed | The job reached its completion path. Inspect individual operation results for gaps. |
| Skipped | The phase recorded a reason for missing work. Preserve the reason in the report. |
| Failed | Open the error and inspect earlier jobs. Their saved observations may still be useful. |
| Canceled | Treat results as partial and identify the last finished work. |

A skipped phase sets the orchestrator’s success flag to false. A failed assessment with several completed jobs is therefore possible. If the assessment and its last event disagree, refresh progress and check the saved job ID before drawing a conclusion.

### Worked example

Suppose the endpoint summary shows **12 returned, 8 saved**, one phase is skipped and the findings list is empty. Eight endpoints were persisted. The counts alone cannot explain the other four. Without per-source records, the contribution of each source is unknown.

A defensible report sentence is “The application saved eight of twelve returned endpoints. One phase was skipped. No findings were recorded in the available results.” Include the skipped phase and its reason when known.

## 3. Review a finding

Open **View Findings**, select the record and read its technical details, evidence, validation notes and review history. Match the affected item and observation time. If a file fails an integrity check, stop using it as supporting evidence.

| Decision | Example | Evidence needed |
| --- | --- | --- |
| Validation | `under_investigation` to `confirmed` | A reviewable observation supporting the claim |
| Remediation | `open` to `fixed` | A documented change, owner and date |
| Retest | `not_retested` to `fixed` | An independent check of the corrected behavior |

These decisions can differ. If the owner reports a fix today, record the change and leave retest at `not_retested` until verification. Explain why a result was marked `false_positive` or `not_reproducible`. A lack of reproducible evidence does not establish that the original claim was wrong.

Filter Activity by time and event type. Clear the finding filter when investigating older records that may lack a finding ID. Redact secrets before attaching a note or file.

## 4. Compare and deliver

Compare the older record with the newer one only after checking scope, profile and coverage. If a finding disappears alongside a skipped phase, record the gap and keep the retest unresolved. Finish with the [PDF review checklist](REPORTS.md).

## Sign in and navigate

Sign in after [local startup](INSTALLATION.md). The Dashboard summarizes saved
records. Use Assessments for an individual record, Findings for observation
review, Reports for exports, Tools for inventory and Settings for supported
local defaults. Check the assessment detail page for the saved authorization
state and current job controls. If you are reviewing an existing record,
progress and activity are available without starting new work.
