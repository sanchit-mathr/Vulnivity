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

Open two terminal windows.

**Terminal 1 — Backend (port 8080 — port 8000 may be used by other services):**
```powershell
.\.venv\Scripts\python.exe scripts\run_local.py --port 8080 --reload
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
