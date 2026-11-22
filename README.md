# Vulnivity

### Local-First Web Application Vulnerability Assessment and Penetration Testing Platform

**Project type:** Local web-based security assessment platform  
**Primary language:** Python  
**Backend:** FastAPI  
**Frontend:** React + TypeScript + Vite  
**Database:** SQLite  
**PDF generation:** ReportLab (Phase 6)  
**Execution model:** Local background assessment jobs  
**Deployment target:** Localhost  
**AI dependency:** None  

---

## What is Vulnivity?

Vulnivity is a locally hosted VAPT platform for security testers and QA engineers performing structured, repeatable security assessments of authorized web applications.

It provides a centralized interface for:

- Creating and managing security assessments
- Defining authorized targets and testing scope
- Performing reconnaissance and technology detection
- Running automated security checks
- Reviewing and validating findings
- Recording manual testing observations
- Collecting and managing evidence
- Assessing vulnerability severity and business impact
- Generating professional VAPT reports as PDF files

**No AI, no cloud, no LLM.** All detection logic is deterministic. Reports are generated from actual assessment data.

---

## Quick Start (Windows)

```powershell
# 1. Run the setup script from the project root
.\scripts\setup_windows.ps1

# 2. Start the backend
.\.venv\Scripts\python.exe scripts\run_local.py --reload

# 3. Start the frontend (new terminal)
cd frontend
npm run dev

# 4. Open http://127.0.0.1:5173
```

## Quick Start (Linux)

```bash
bash scripts/setup_linux.sh
.venv/bin/python scripts/run_local.py --reload &
cd frontend && npm run dev
```

---

## Project Status

| Phase | Description | Status |
|-------|-------------|--------|
| 1 | Foundation: API, database, frontend shell | ✅ Complete |
| 2 | Scope management, background jobs, orchestrator | ✅ Complete |
| 3 | Reconnaissance and endpoint mapping | ✅ Complete |
| 4 | Configuration and vulnerability assessment | ✅ Complete |
| 5 | CVE intelligence and finding validation | ✅ Complete |
| 6 | PDF report generation | ✅ Complete |
| 7 | Testing, hardening, and documentation | ✅ Complete |

---

## Technology Stack

| Component | Technology |
|-----------|-----------|
| Frontend | React + TypeScript + Vite |
| Styling | Tailwind CSS |
| Icons | Lucide |
| Backend | Python 3.12 + FastAPI |
| Validation | Pydantic v2 |
| ORM | SQLAlchemy async |
| Database | SQLite (aiosqlite) |
| PDF | ReportLab |
| Testing | Pytest + pytest-asyncio |

---

## External Security Tools

Vulnivity integrates with these tools when installed. Missing tools are reported clearly — they do not silently fail.

| Tool | Purpose | Platform |
|------|---------|----------|
| OWASP ZAP | Web application security scanning | Windows/Linux (requires Java) |
| Nuclei | Template-based vulnerability detection | Windows/Linux/macOS |
| Nmap | Network and service discovery | Windows/Linux/macOS |
| Subfinder | Subdomain discovery | Windows/Linux/macOS |
| httpx | HTTP probing and technology detection | Windows/Linux/macOS |
| Katana | Web crawling and endpoint discovery | Windows/Linux/macOS |
| testssl.sh | TLS configuration assessment | Linux/WSL2 |

Check tool availability:
```powershell
.\.venv\Scripts\python.exe scripts\check_tools.py
```

---

## Safety Model

- Binds to `127.0.0.1` by default
- Authorization must be confirmed before any scan starts
- Every target is validated against assessment scope before tool execution
- All subprocess calls use argument arrays — no `shell=True`
- Destructive testing, DoS, and brute force are permanently disabled
- Default profile is Passive (read-only HTTP observation)

See [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) for full details.

---

## Running Tests

```powershell
# All backend tests
.\.venv\Scripts\python.exe -m pytest backend/tests/ -v

# Frontend type-check
cd frontend && npx tsc --noEmit

# Frontend production build
cd frontend && npm run build
```

---

## Documentation

| Document | Description |
|----------|-------------|
| [docs/INSTALLATION.md](docs/INSTALLATION.md) | Full installation guide |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System architecture |
| [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) | Security controls and safety model |
| [docs/API.md](docs/API.md) | REST API reference |
| [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) | Phase-by-phase build plan |

---

## Important Limitations

- Vulnivity cannot guarantee that an application is secure because a scan found no issues.
- OWASP Top 10 categories require manual review for business-logic, authorization, and
  multi-account vulnerabilities — automated scanners cannot cover all categories.
- CVE version matches are leads for investigation, not confirmed vulnerabilities.
- The application is not certified or compliant with any security standard.

---

*Use only on systems you are explicitly authorized to test.*
