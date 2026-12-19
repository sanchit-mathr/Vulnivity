# Vulnivity

Vulnivity is a local-first web application security assessment workspace for penetration testers and security reviewers. It keeps scope, job history, findings, evidence and PDF reports together so a reviewer can trace a conclusion back to the work that supports it.

**Development status** — External tool coverage remains unverified. An assessment can retain findings from earlier work even when later operations are skipped or fail. A healthy dashboard only establishes that the application is available.

## Start on Windows

Use a checkout containing `start.ps1`. For a new installation, follow [setup and first sign-in](docs/INSTALLATION.md) first. From the project root, run these commands one at a time.

```powershell
.\start.ps1 -Check
.\start.ps1
```

The first command uses a temporary database and exits. The second opens the configured application, normally at [127.0.0.1:5173](http://127.0.0.1:5173/). Keep PowerShell open. Press Ctrl+C there to stop the services.

For a first look, try the [local demonstration](docs/LOCAL_DEMO.md) using disposable data. It covers a draft, a manual observation and two report versions without starting a scan.

## What can I rely on?

| Question | Evidence to inspect |
| --- | --- |
| Did the application start? | Both health responses report an accessible database and the launcher reaches `STARTUP-READY`. |
| What work finished? | Read the final job states, individual operation records and coverage together. |
| Is a finding credible? | Review the attached evidence, validation notes and history. |
| Was the fix checked? | Read the retest result separately from the remediation status. |
| Can I deliver the report? | Open the downloaded PDF, verify its version and reconcile its coverage with the saved assessment. |

## Documentation

| Goal | Guide |
| --- | --- |
| Find the right directory | [Workspace layout](WORKSPACE_README.md) |
| Set up the application or diagnose startup | [Installation](docs/INSTALLATION.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) |
| Review a record and prepare a report | [User guide](docs/USER_GUIDE.md) · [Report checks](docs/REPORTS.md) |
| Present existing work | [Read-only walkthrough](docs/DEMO_WALKTHROUGH.md) · [Technical demo](docs/TECHNICAL_DEMO_SCRIPT.md) |
| Understand local data and access | [Security model](docs/SECURITY_MODEL.md) |
| Follow a request through the code | [AS-IS architecture](docs/ARCHITECTURE.md) · [TO-BE architecture](docs/TO_BE_ARCHITECTURE.md) · [API reference](docs/API.md) |
| Product direction & evolution | [Product vision](docs/VULNIVITY_VISION.md) · [Transition roadmap](docs/TRANSITION_ARCHITECTURE.md) |
| Make and verify changes | [Developer guide](docs/DEVELOPER_GUIDE.md) · [Implementation plan](docs/IMPLEMENTATION_PLAN.md) |

Use only systems explicitly authorized for assessment. Keep the application on loopback and keep evidence, logs, credentials and reports out of source control. See [LICENSE](LICENSE) for distribution terms.

## How the application fits together

The React and TypeScript interface uses Vite to forward API and progress-stream
traffic to FastAPI. The backend stores assessment records in SQLite through
SQLAlchemy and Alembic, writes evidence files separately, and renders PDF
reports with ReportLab. Local assessment jobs and optional external integrations
have separate availability and outcome records.

For the full guide map, see the [documentation index](docs/INDEX.md).
For verification by feature, see [implementation status](docs/IMPLEMENTATION_PLAN.md).
