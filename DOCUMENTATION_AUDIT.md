# Documentation audit

Source baseline is `dev2` at
[`bb9ab46`](https://github.com/sanchit-mathr/Vulnivity/commit/bb9ab46baa0101187fe24d73d0a93af00f52b657).
This change updates Markdown only. The [documentation index](docs/INDEX.md)
is the final guide map.

## Inventory and changes

| Documents | Audit decision |
| --- | --- |
| [README](README.md) | Retained the Windows quick start and review checklist. Clarified the security practitioner audience, technology stack and runtime boundaries. |
| [Workspace README](WORKSPACE_README.md) | Retained the editor and checkout troubleshooting guide. |
| [Installation](docs/INSTALLATION.md), [Troubleshooting](docs/TROUBLESHOOTING.md) | Updated dependency and environment instructions. Added database, session, progress, ZAP and file diagnostics tied to source. |
| [Architecture](docs/ARCHITECTURE.md), [Developer guide](docs/DEVELOPER_GUIDE.md) | Added component, authentication and lifecycle reference while retaining the review guidance and regression checks. |
| [API](docs/API.md) | Replaced the bare route index with method, path, typed inputs, successful responses and explicit handler errors from source and generated OpenAPI. Corrected encoding artifacts. |
| [Security model](docs/SECURITY_MODEL.md) | Added source-backed control descriptions. Retained local deployment limits and backup guidance. |
| [Database](docs/DATABASE.md), [Scanner integrations](docs/SCANNER_INTEGRATIONS.md) | Added references for storage relationships and integration availability. |
| [User guide](docs/USER_GUIDE.md), [Reports](docs/REPORTS.md) | Added UI navigation, report inputs and artifact lifecycle. Kept review and verification procedures. |
| [Implementation plan](docs/IMPLEMENTATION_PLAN.md), [Technical walkthrough](docs/archive/explanation.md) | Marked earlier walkthrough details and milestone evidence as historical (later archived to `docs/archive/explanation.md`). |
| [Frontend README](frontend/README.md) | Replaced generic Vite template material with current workspace commands, configuration and links. |
| [Demo walkthrough](docs/DEMO_WALKTHROUGH.md), [Local demo](docs/LOCAL_DEMO.md), [Technical demo](docs/TECHNICAL_DEMO_SCRIPT.md) | Preserved their distinct saved-record, disposable-data and presentation workflows. |
| [Index](docs/INDEX.md), this audit | Added navigation and verification records. |

No documentation files were removed. This audit found no project screenshots
in the checkout. The tracked image files are template SVGs.

## Source verification

- Reviewed application lifespan and middleware, runtime settings, setup and
  launch scripts, routing, browser token handling, job state, recovery, evidence
  storage and PDF generation.
- Compared 60 HTTP operations with generated OpenAPI. Verified the progress
  WebSocket separately against its route and frontend service. OpenAPI remains
  the detailed reference for nested schema properties. It omits some response
  bodies and service-level errors.
- Inventoried 13 ORM tables and reviewed the four Alembic revisions. Compared
  the SQLite schema model with evidence and report retention requirements.
- Reviewed external adapters as source-level integrations. Inventory and
  readiness do not establish that an assessment operation ran successfully.

## Findings and verification

| Check | Result |
| --- | --- |
| `pip install -r requirements.txt` in a disposable virtual environment | Installation succeeded. Starting the backend and collecting tests initially failed because the ZAP adapter imports the undeclared `requests` package. The documented workaround was verified by installing it into the disposable environment. |
| Parse the unmodified `.env.example` with the pinned settings library | Reproduced a settings parsing error for the comma-separated CORS list. The installation guide shows the JSON form and built-in fallback. |
| `python scripts/start_local.py --check` | Passed after installing the missing dependency, and passed again with the corrected example configuration. Applied all migrations to temporary SQLite storage and verified direct health, proxied health, and the frontend entry point. |
| `python -m pytest backend/tests -q` on Linux | 322 passed and 2 failed. Both failures concern Windows-style backslash inputs in the evidence path traversal tests on Linux. The observed assertion failures do not establish an out-of-directory write. |
| `npm ci` in `frontend` | Succeeded on Node 24.24.0 and npm 11.21.3. |
| `npm test` in `frontend` | 11 passed and 1 failed. Vite's SSR test loader could not import `useNavigate` from React Router DOM in the assessment-form test. |
| `npm run build` in `frontend` | Passed independently of the frontend test run. |
| Relative Markdown references and Mermaid syntax | Checked 235 relative links across 20 Markdown files with zero unresolved references. Parsed all nine Mermaid blocks. |
| `git diff --check` | Passed. |

## Remaining verification

Windows PowerShell setup, interactive browser workflows and live integration
execution were outside the checks performed here. The dependency declaration,
configuration example and test failures require separate engineering changes.
No external assessment scans were started for this audit.
