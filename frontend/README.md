# Vulnivity frontend

Follow [installation](../docs/INSTALLATION.md) before starting the browser
application. From this directory on Windows, run `..\start.ps1` to start the
API and UI together. The default UI address is
[127.0.0.1:5173](http://127.0.0.1:5173/). Press Ctrl+C in the launcher
terminal to stop both services.

For frontend-only work, use `npm run dev` with the API running in a separate
terminal. [Vite](vite.config.ts) reads `APP_HOST`, `APP_PORT` and
`FRONTEND_PORT` from the project configuration and proxies API and WebSocket
requests. Changes to port settings need to agree across both services.

| Task | Command from this directory |
| --- | --- |
| Install pinned dependencies | `npm ci` |
| Run frontend tests | `npm test` |
| Type-check and build | `npm run build` |
| Run lint | `npm run lint` |

See [architecture](../docs/ARCHITECTURE.md) for routing, sign-in and progress,
and the [developer guide](../docs/DEVELOPER_GUIDE.md) for backend workflows.
