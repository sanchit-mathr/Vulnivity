# Repository reconciliation proposal

Review only. No branch, index, checkout, worktree or history changes proposed for automatic execution.

## Evidence and competing histories

The workspace root D:\vulnivity contains a separate README. The application Git root is its vulnivity child. The sibling vulnivity-dev2-check-7139 contains review data and is not a checkout. Local refs only, no fetch.

* git branch -avv and git worktree list show one application checkout, dev2 2fe2381 aligned with cached vulnivity/dev2. dev, phase1-fixes and origin/dev point to ea4cf98. main and origin/main point to 55ebd39. Cached vulnivity/main is 510aedb. git rev-list --left-right --count vulnivity/main...HEAD returned 0 and 13.
* git log shows b84d824 (earlier Phase 1 subject), later phase work through ea4cf98, 55ebd39, 7812d3c, 925eea3 and 2fe2381. git diff --shortstat phase1-fixes HEAD returned 66 files, +4213/-1031 and no deleted paths. From b84d824 the delta is 101 files, +6627/-1193. Neither label proves identity with the December 9 approval.
* The control tree under ../.worktrees/lvapt-fixes/OneDrive/Desktop/lvapt belongs to a separate parent repository. Its worktree list registers main 7a0cedd and lvapt-fixes 67fc8e3 at user-profile paths different from this workspace. HEAD records vulnivity as a gitlink to ea4cf98. Status shows missing PROJECT_ASSESSMENT.md, explanation.md, lvapt.md and gitlink, modified Phases/PROGRESS.md and untracked control and review material. Treat these as observed path differences, not proven intentional deletions. Do not prune or restore.
* Control sources sampled include Phases/DECISIONS.md, MASTER_PLAN.md, PROJECT_CONTEXT.md, phase-00-audit.md, phase1–9 instructions, PROGRESS.md, tasks/vulnivity-transformation/reviews including context validation, Phase 01–05 and DEV2_FOLLOW_UP, and workspace .agents Phase 1 review. The tracker describes 925eea3 plus edits. Current HEAD adds 25 files changed, +814/-169 since then. A clean application tree does not prove all earlier edits survived.

## December 9 acceptance compared with current source

Historical review item | Current evidence | Assessment
---|---|---
Independent failure accounting | orchestrator.py:697 and December 13 skips | Historical guarantee absent
Profile enforcement | config/scan_profiles.yaml exists, orchestrator records scan_profile, no backend filename reference found | Enforcement unproven
Runtime settings | settings_service imported by assessment and report routes | Partial, execution parity unproven
Automatic evidence | finding_normalizer creates rows, December 13 has 11 per match | Present in part, older case has none
Authenticated progress | DEV2_FOLLOW_UP documents first-frame authentication and fallback | Historical checks only
Report attribution | Consumer exists, all 70 snapshots lack expected records | Data contract incomplete
Review lifecycle | Latest commit includes finding review changes, all stored findings POTENTIAL | No completed validation demonstrated

The December 9 review cannot establish dev2 acceptance. The precise loss commit and approved source tree remain unidentified. Multiple product-named databases, README copies and review artifacts require provenance checks. No duplicate executable implementation was proven. Do not consolidate or delete them based on naming.

## Safest sequence after review

1. Obtain explicit approval before reconciliation. Preserve hashes and independent backups of both trees, ignored configuration, databases with companion files, evidence, reports and untracked reviews. Verify restoration on a disposable copy.
2. Locate the reviewed December 9 tree or signed archive and match test evidence to its exact revision. If unavailable, retain an explicit unknown for each unresolved item.
3. Compare each requirement and its tests against 2fe2381, including later privacy, paging and report changes. Record keep, superseded or missing with file-level evidence. Reconcile the tracker separately from application history.
4. Present the proposed changes and rollback inventory for approval. Require isolated regression and end-to-end evidence before accepting any changes. No wholesale replacement, merge or publication is authorized.
