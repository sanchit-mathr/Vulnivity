# Installation and first sign-in

## Prepare a clean Windows checkout

Use Python 3.12, Node.js with npm and PowerShell. The project setup guide targets Node 18 or newer and npm 9 or newer. Confirm that the current terminal resolves the expected interpreters.

```powershell
python --version
node --version
npm --version
Test-Path .\start.ps1
Test-Path .\scripts\setup_windows.ps1
```

Both path checks should return `True`. If either fails, check the [workspace layout](../WORKSPACE_README.md) and revision. If the checkout already contains assessment data, stop the app and back up the configured database and artifact directories together before setup or normal startup.

```powershell
.\scripts\setup_windows.ps1
```

The script creates or reuses `.venv`, installs Python requirements and frontend packages, initializes the database and seeds missing defaults. It copies `.env.example` if `.env` is absent. Initialization runs **before** that copy. For a custom database, prepare the root `.env` before setup and check the initialization path. Keep that output private.

## Check the configuration

| Root setting | Usual value | Why it matters |
| --- | --- | --- |
| `APP_HOST` | `::1` | API loopback. The launcher also accepts `127.0.0.1`. |
| `APP_PORT` | `8000` | Direct API and Vite proxy destination |
| `FRONTEND_PORT` | `5173` | Browser address on IPv4 loopback |
| `ZAP_PORT` | `8080` | Must differ from both application ports |
| `DATABASE_URL` | `sqlite+aiosqlite:///./data/database/vulnivity.db` | Persistent database in the example configuration |
| `EVIDENCE_DIR`, `REPORTS_DIR`, `LOGS_DIR` | `data/evidence`, `data/reports`, `data/logs` | Separate files that a database backup alone omits |

Check the shell environment for overrides if the printed addresses differ. Keep `CORS_ORIGINS` consistent with the browser origin when changing ports. Use a private signing secret. Placeholder secrets can be replaced at runtime, which can invalidate sessions on restart.

## Verify in two steps

1. Run `.\start.ps1 -Check`. Expect direct API and database health, proxied health, a frontend entry check and `STARTUP-READY`. The process then exits. It uses temporary storage and leaves no running UI to sign into.
2. Run `.\start.ps1` or `.\start.ps1 -NoBrowser`. Normal startup applies migrations and handles stale jobs against configured storage. Wait for the printed URL. Open it manually if needed.

On a fresh database the development sign-in is `admin` with password `vulnivity`. A stored `admin_password` takes precedence. This shared fallback is a reason to use isolated, nonsensitive data. Read the [access limits](SECURITY_MODEL.md) before importing records.

Open Assessments, refresh and confirm the page still loads. Stop both services with Ctrl+C in the launcher terminal. See [startup diagnostics](TROUBLESHOOTING.md) if a step fails.

## Separate development terminals

For backend reload, stop the combined launcher first. Run `.\.venv\Scripts\python.exe scripts\run_local.py --reload` from the root and `npm run dev` from `frontend` in a second terminal. Stop each separately.

On Linux, review and run `bash scripts/setup_linux.sh` from the root, then use `.venv/bin/python scripts/run_local.py --reload` and the same frontend command in separate terminals. The Windows launcher checks described above apply to the combined PowerShell workflow.
