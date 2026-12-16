# Installation and first sign-in

## Prepare a clean Windows checkout

Use Python 3.12, Node.js with npm and PowerShell. Use Node 22 or newer for the current dependency set. Confirm that the current terminal resolves the expected interpreters.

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

### Missing dependency on a fresh checkout

The current backend imports `requests` through the ZAP adapter, but the pinned requirements omit it. If the launcher reports `STARTUP-DEPENDENCY` with `requests`, install that dependency into the project virtual environment. Use `.\.venv\Scripts\python.exe -m pip install requests` on Windows or `.venv/bin/python -m pip install requests` on Linux. Then repeat the isolated startup check.

## Check the configuration

| Root setting | Usual value | Why it matters |
| --- | --- | --- |
| `APP_HOST` | `::1` | API loopback. The launcher also accepts `127.0.0.1`. |
| `APP_PORT` | `8000` | Direct API and Vite proxy destination |
| `FRONTEND_PORT` | `5173` | Browser address on IPv4 loopback |
| `ZAP_PORT` | `8080` | Must differ from both application ports |
| `DATABASE_URL` | `sqlite+aiosqlite:///./data/database/vulnivity.db` | Persistent database in the example configuration |
| `EVIDENCE_DIR`, `REPORTS_DIR`, `LOGS_DIR` | `data/evidence`, `data/reports`, `data/logs` | Separate files that a database backup alone omits |

The setup scripts can copy a comma-separated `CORS_ORIGINS` entry from
`.env.example`. With the pinned settings library this entry produces a
`SettingsError` on startup. Remove that line to use the built-in defaults or
replace it in the root `.env` with a JSON array before running the launcher.

```dotenv
CORS_ORIGINS=["http://localhost:5173","http://127.0.0.1:5173"]
```

Check the shell environment for overrides if the printed addresses differ. Keep `CORS_ORIGINS` consistent with the browser origin when changing ports. Use a private signing secret. Placeholder secrets can be replaced at runtime, which can invalidate sessions on restart.

## Verify in two steps

1. Run `.\start.ps1 -Check`. Expect direct API and database health, proxied health, a frontend entry check and `STARTUP-READY`. The process then exits. It uses temporary storage and leaves no running UI to sign into.
2. Run `.\start.ps1` or `.\start.ps1 -NoBrowser`. Normal startup applies migrations and handles stale jobs against configured storage. Wait for the printed URL. Open it manually if needed.

On a fresh database the development sign-in is `admin` with password `vulnivity`. A stored `admin_password` takes precedence. This shared fallback is a reason to use isolated, nonsensitive data. Read the [access limits](SECURITY_MODEL.md) before importing records.

Open Assessments, refresh and confirm the page still loads. Stop both services with Ctrl+C in the launcher terminal. See [startup diagnostics](TROUBLESHOOTING.md) if a step fails.

## Separate development terminals

For backend reload, stop the combined launcher first. Run `.\.venv\Scripts\python.exe scripts\run_local.py --reload` from the root and `npm run dev` from `frontend` in a second terminal. Stop each separately.

On Linux, review and run `bash scripts/setup_linux.sh` from the root, then use `.venv/bin/python scripts/run_local.py --reload` and the same frontend command in separate terminals. The Windows launcher checks described above apply to the combined PowerShell workflow.

## Configuration source and tool inventory

The current React Router dependency requires Node 20 or newer. Use Node 22 or newer for this guide. Inspect the [tool inventory](SCANNER_INTEGRATIONS.md) after installing the application dependencies.

The backend reads the root `.env` through [Settings](../backend/config.py).
Environment variables can override file values. Use `FRONTEND_PORT` to change
the browser port. The current [Vite configuration](../frontend/vite.config.ts)
reads `APP_HOST`, `APP_PORT` and `FRONTEND_PORT`. For a custom CORS list, use
a JSON array of origins in `.env`. Keep the default loopback binding.

In a disposable Linux checkout with dependencies installed, run an isolated
startup check from the repository root with
`.venv/bin/python scripts/start_local.py --check`. The launcher checks direct
and proxied HTTP responses using temporary SQLite and artifact directories.
