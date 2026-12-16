# Diagnosing a local failure

Start with the first failed step. Record its timestamp and code before restarting. Restarting can change stale job states.

## The application never opens

| Code | What to check first |
| --- | --- |
| `STARTUP-PYTHON` or `STARTUP-DEPENDENCY` | Confirm the project virtual environment and its installed requirements. |
| `STARTUP-NODE` or `STARTUP-VITE` | Check `node --version`, frontend dependencies and the first Vite error. |
| `STARTUP-CONFIG` | Check literal loopback host and port range 1–65535. |
| `STARTUP-CONFLICT` | Two configured ports match. Compare the three port settings. |
| `STARTUP-PORT` | The launcher could not bind the named address. Identify the listener before changing anything. |
| `STARTUP-API`, `STARTUP-DB` or `STARTUP-RECOVERY` | Read the first backend exception. Check the configured database and directory permissions. Back up data before repairs. |
| `STARTUP-HEALTH` or `STARTUP-TIMEOUT` | Note the last URL printed. Check the direct and proxied responses separately. |
| `STARTUP-UI` | Check frontend compilation output. A healthy API can coexist with a broken UI. |
| `STARTUP-BROWSER` | Open the printed URL manually while the services are still running. |

For the default ports, inspect listeners in a second PowerShell window.

```powershell
Get-NetTCPConnection -State Listen -LocalPort 8000,5173,8080 -ErrorAction SilentlyContinue |
  Select-Object LocalAddress,LocalPort,OwningProcess
```

## The page opens but data is missing

With normal startup running, use the actual addresses printed by the launcher. The defaults are shown below.

```powershell
Invoke-RestMethod 'http://[::1]:8000/api/v1/health'
Invoke-RestMethod 'http://127.0.0.1:5173/api/v1/health'
```

Both should show `status` and `database` as `ok`. A response with `degraded` and `DB-HEALTH` means the database probe failed even if the HTTP request succeeded. If only the second request fails, inspect the Vite proxy and configured API address. For `CLIENT-PROXY`, check whether a structured API response arrived. If both pass, inspect the failing request itself. A 401 may require signing in again.

## The assessment has incomplete results

Read the job code in progress, then filter Activity around the same time. `PHASE-TIMEOUT` records a deadline, `SCOPE-INVALID` records a boundary failure, and `PHASE-SKIPPED` identifies missing work. For `ZAP-DISCOVERY-002`, the inventory detected an installation while the assessment check could not identify its launcher. This diagnostic cannot establish that the external process ran. Keep that coverage unverified.

## What to include in a bug report

Collect the revision, local time with timezone, screen, expected outcome, observed outcome, HTTP status, error code and request ID. Look for the matching request in `data/logs/vulnivity.log` or the configured log directory. For background work, correlate the job and activity timestamps separately.

Share only a sanitized excerpt. Remove tokens, cookies, target names, personal paths and raw evidence. For PDF-specific errors use the [download decision table](REPORTS.md).

## Logs, sessions and integrations

| Symptom | Check | Next step |
| --- | --- | --- |
| Database health is degraded | Inspect both fields in `GET /api/v1/health` and `LOGS_DIR/vulnivity.log` | Verify the configured database path, permissions and launcher output before retrying. |
| Requests return 401 | In the browser Network panel, check whether sign-in succeeded and whether the next protected request returns 401 | Sign in again. Check signing-key consistency after restart. Keep credentials and tokens out of captured logs. |
| Progress freezes | Check the WebSocket close code and the persisted Progress and Activity views | Compare the job ID and timestamps before deciding whether work stopped. See [API](API.md). |
| ZAP appears installed without readiness | Compare inventory and assessment diagnostic codes in Tools | Identify the relevant configuration or discovery code using [Scanner integrations](SCANNER_INTEGRATIONS.md). |
| Evidence metadata exists but download fails | Check the evidence ID, HTTP status and configured evidence directory | Preserve the files and metadata. Compare the restored paths against the [storage guide](SECURITY_MODEL.md). |
| PDF appears in the list but does not open | Inspect the download response and report ID | Follow the [PDF diagnostics](REPORTS.md) before regenerating. |
