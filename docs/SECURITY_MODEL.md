# Vulnivity Security Model

## Principles

1. **Authorization before scanning.** No scanner executes until the user confirms explicit
   authorization for the target.

2. **Scope validation is mandatory.** Every target is checked against the assessment's
   authorized scope before any tool runs. Discovered subdomains do not automatically
   become authorized targets.

3. **No shell injection.** All subprocess calls use argument arrays (`shell=False`).
   User-supplied values are never interpolated into shell strings.

4. **Localhost only.** The application binds to `127.0.0.1` by default.
   Assessment data does not leave the user's machine.

5. **Safe defaults.** The default scan profile is Passive. Active scanning requires
   explicit profile selection. Destructive tests, DoS, and brute force are permanently
   disabled.

## SSRF Protection

The `ScopeManager` defends against the application being abused to access arbitrary
internal or external resources:

- Validates URL scheme (http/https only)
- Validates hostname and rejects empty hostnames
- Checks resolved IP against scope allowlists
- Checks for explicitly excluded hosts
- Path exclusion rules
- Redirect validation (Phase 2)
- DNS change re-validation (Phase 2)

Private network ranges (RFC 1918) are not automatically blocked. They may be valid
targets for authorized internal assessments, but must be explicitly included in scope.

## Command Execution Safety

The `ToolManager` enforces:

- Argument array construction (no shell=True)
- Execution timeouts (10 seconds for version checks, configurable for scans)
- Fixed executable allowlist (configured tools only)
- No arbitrary executable paths accepted from the API
- Stdout/stderr captured to bounded buffers
- Child processes killed on job cancellation

## Credential Handling

- Passwords are never stored in plaintext
- Credentials do not appear in log files
- Test credentials are not included in generated reports
- API keys live in `.env` (excluded from git)

## Scan Safety Controls

| Control | Default |
|---------|---------|
| Passive scanning | ✅ Enabled |
| Active scanning | Requires Standard/Comprehensive profile |
| Destructive tests | ❌ Permanently disabled |
| DoS tests | ❌ Permanently disabled |
| Brute force | ❌ Permanently disabled |
| Automatic CVE exploitation | ❌ Permanently disabled |
| Auto-scan discovered subdomains | ❌ Requires explicit scope entry |
| Rate limit | 10 req/s (configurable) |
| Max concurrent jobs | 2 (configurable) |
| Max scan duration | 3600 seconds (configurable) |

## What This Platform Is Not

Vulnivity is not:

- An exploitation framework
- A certified compliance tool
- A tool that guarantees an application is secure because no findings were returned
- A tool that can test all OWASP Top 10 categories automatically without manual review
