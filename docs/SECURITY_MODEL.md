# Security boundaries and data handling

Use Vulnivity as a single-user development application on a trusted machine. The bundled sign-in, local storage and development servers are unsuitable for a shared or public deployment.

## Access and authorization

- The combined launcher accepts literal loopback addresses. The browser normally connects to IPv4 loopback and the API to IPv6 loopback. Do not expose either service through a public tunnel or shared reverse proxy.
- The API uses a single administrator identity and bearer tokens. A fresh database has a known fallback password. Anyone with local access and those credentials may be able to read sensitive records.
- `backend/core/auth.py` compares a stored password value directly. The settings update route does not include `admin_password` among its supported defaults. Do not rely on a Settings screen password rotation workflow or reuse a personal password.
- An authorization checkbox records an assertion. Retain the written scope, permitted dates and exclusions separately. A discovered item does not expand permission.

## What can leave the machine?

Loopback controls inbound connections to the UI and API. Assessment traffic and external intelligence updates may make outbound requests. Exported PDFs, browser downloads, synced directories and shared logs can also move information outside the application.

## Protect the complete record

| Location | Exposure | Handling |
| --- | --- | --- |
| Root `.env` | Signing material, integration secrets and local paths | Exclude from commits, screenshots and support bundles. |
| SQLite database | Scope, findings, settings, activity and inline notes | Restrict filesystem access and encrypt backups. |
| Evidence directory | Uploaded files and longer notes | Redact before upload. Treat original files as sensitive even if their descriptions look harmless. |
| Reports and downloads | Multiple versions of the same assessment | Verify recipients and remove private details from the copy intended for sharing. |
| Application logs | Diagnostic context and identifiers | Share only the minimum redacted excerpt. |

## Backup and restore check

Stop the application, then capture the configured database directory, evidence and reports from the same point in time. Retain configuration privately. Restore into a separate environment with matching paths. Verify one inline note, one file attachment and an existing PDF. A working list view alone cannot establish that the associated files survived.

A stored SHA-256 digest can reveal changed bytes. It cannot prove who created the file or protect against replacement of both the file and its database record. Preserve originals when investigating a mismatch.

## Control boundaries

| Control | Source and scope |
| --- | --- |
| Session | [Authentication](../backend/core/auth.py) issues an HS256 token with an eight-hour expiration and checks for the administrator subject. [App.tsx](../frontend/src/App.tsx) stores it in browser local storage. Sign-out clears local state. |
| Authorization | [Router registration](../backend/main.py) applies bearer authentication to protected HTTP routers. [Progress](../backend/api/routes/progress.py) validates the first WebSocket frame separately. |
| Scope and request validation | [Scope policy](../backend/core/scope_manager.py) and [target checks](../backend/core/target_validator.py) implement application-side checks. Treat these as specific software controls and keep the host environment isolated. |
| Tool process handling | [Adapter base class](../backend/integrations/base_adapter.py) provides shared process execution and timeouts. Individual adapters have their own behavior. |
| File handling | [Evidence routes](../backend/api/routes/evidence.py) check input and use the [evidence manager](../backend/core/evidence_manager.py) for storage. [Report downloads](../backend/api/routes/reports.py) check path containment and stored hashes when present. |
| Network exposure | [FastAPI configuration](../backend/main.py) uses configured CORS origins and adds an in-process 300-request-per-60-second per-IP API limiter. The launcher and Vite enforce local addresses independently. |

Treat credentials and browser session storage as sensitive. Use this release
with a single local operator. The implementation exposes no separate user
roles or documented shared-deployment security model.
