# Vulnivity Installation Guide

## Requirements

| Component | Minimum Version |
|-----------|----------------|
| Python    | 3.12            |
| Node.js   | 18              |
| npm       | 9               |
| Git       | 2.x             |

## Windows Installation

### 1. Clone or place the project

```powershell
git clone <repository-url>
cd Vulnivity
```

### 2. Run the setup script

```powershell
.\scripts\setup_windows.ps1
```

The script will:
- Create a Python virtual environment (`.venv`)
- Install all Python dependencies
- Install all Node.js dependencies
- Initialize the SQLite database
- Copy `.env.example` to `.env`

### 3. Start the application

From the application directory containing `start.ps1`, run:

```powershell
.\start.ps1
```

Leave this terminal open. Ctrl+C shuts down the API and the frontend it started. Use `-NoBrowser` for manual navigation. Normal startup runs migrations and stale-job recovery against the configured database.

Run `.\start.ps1 -Check` for isolated verification. This creates a temporary SQLite database, runs migrations, checks direct and proxied health including database status, loads the HTML and frontend entry module, and shuts down without opening a browser. It does not authenticate, submit jobs or verify external tools.

The launcher reads `APP_HOST` (default `::1`), `APP_PORT` (8000) and `FRONTEND_PORT` (5173) from the root .env and environment. Use literal loopback addresses. Keep `ZAP_PORT` (8080) separate. The launcher leaves existing services alone. If you see STARTUP-PORT, check the named port for another listener. STARTUP-CONFLICT means two configured ports match. STARTUP-VITE means the frontend dependencies are missing or Vite exited. CLIENT-PROXY means a frontend request failed before receiving a structured API response. Check the terminal and data/logs/vulnivity.log.

For manual development with backend auto-reload, open two terminal windows.

**Terminal 1 — Backend (port 8000 on IPv6 loopback):**
```powershell
.\.venv\Scripts\python.exe scripts\run_local.py --reload
```

**Terminal 2 — Frontend:**
```powershell
cd frontend
npm run dev
```

### 4. Open the application

Navigate to `http://127.0.0.1:5173` in your browser.

---

## Linux Installation

```bash
bash scripts/setup_linux.sh
```

Then start the application:

```bash
# Terminal 1 — Backend
.venv/bin/python scripts/run_local.py --reload

# Terminal 2 — Frontend
cd frontend && npm run dev
```

---

## Environment Configuration

Copy `.env.example` to `.env` and edit as needed.

Key settings:

```bash
# Secret key — change this in production
SECRET_KEY=change-this-to-a-long-random-secret-key

# Default scan rate limit
REQUEST_RATE_LIMIT=10

# Maximum concurrent scan jobs
MAX_CONCURRENT_JOBS=2
```

---

## Installing External Security Tools

Vulnivity will work without any external tools installed — missing tools are reported as
"Not installed" and the related assessment modules are marked "Not Assessed" rather than
silently failing.

### Windows

| Tool       | Installation                                                  |
|------------|---------------------------------------------------------------|
| Nmap       | https://nmap.org/download.html — Windows installer           |
| Nuclei     | https://github.com/projectdiscovery/nuclei/releases          |
| Subfinder  | https://github.com/projectdiscovery/subfinder/releases       |
| httpx      | https://github.com/projectdiscovery/httpx/releases           |
| Katana     | https://github.com/projectdiscovery/katana/releases          |
| OWASP ZAP  | https://www.zaproxy.org/download/ — requires Java            |
| testssl.sh | Requires WSL2 (see WSL2 section below)                       |

### WSL2 for testssl.sh

```bash
# In WSL2 Ubuntu terminal
sudo apt-get install testssl.sh
```

Then set `TESTSSL_EXECUTABLE=/usr/bin/testssl.sh` in your `.env` file.

---

## Running Tests

```powershell
# Backend tests
.\.venv\Scripts\python.exe -m pytest backend/tests/ -v

# Frontend type-check
cd frontend && npx tsc --noEmit

# Frontend build test
cd frontend && npm run build
```
