# Vulnivity

## Quick start on Windows

After [first-time setup](docs/INSTALLATION.md), open PowerShell in the folder containing `start.ps1` and run

```powershell
.\start.ps1
```

Wait for `STARTUP-READY`. The browser opens [Vulnivity](http://127.0.0.1:5173/). Keep PowerShell open and press Ctrl+C there to stop both services.

If you are one folder above the checkout, use `.\vulnivity\start.ps1`. See the [workspace guide](WORKSPACE_README.md#running-vulnivity) for that layout.

**Recovery in progress.** External tool coverage remains unverified. See the [review guide](docs/USER_GUIDE.md), [developer notes](docs/DEVELOPER_GUIDE.md), [read-only demo](docs/DEMO_WALKTHROUGH.md) and [technical script](docs/TECHNICAL_DEMO_SCRIPT.md).

### Local-First Web Application Vulnerability Assessment and Penetration Testing Platform

Vulnivity is a locally hosted platform for organizing and performing
structured security assessments of web applications you are authorized
to test. It brings target scoping, reconnaissance, security checks,
finding review, evidence management, and reporting into one assessment
workflow.

The project is being developed as a practical security-engineering tool,
with an emphasis on transparent execution, scope control, and keeping
assessment data local.

<p align="center"><strong>Local-first · Scope-aware · No AI/LLM dependency</strong></p>

------------------------------------------------------------------------

## Table of Contents

-   [Overview](#overview)
-   [Assessment Workflow](#assessment-workflow)
-   [Features](#features)
-   [Scan Profiles](#scan-profiles)
-   [Technology Stack](#technology-stack)
-   [External Tools](#external-tools)
-   [Architecture](#architecture)
-   [Installation](#installation)
-   [Running Vulnivity](#running-vulnivity)
-   [Running Checks](#running-checks)
-   [Project Structure](#project-structure)
-   [Security and Responsible Use](#security-and-responsible-use)
-   [Current Status](#current-status)
-   [Limitations](#limitations)
-   [Documentation](#documentation)

------------------------------------------------------------------------

## Overview

Vulnivity aims to reduce the friction of running repeatable web
application assessments. Instead of managing disconnected tools,
terminal output, notes, and report templates separately, an assessment
can be organized and reviewed through a single local interface.

The platform is designed to help a tester:

-   Create and manage assessment records.
-   Define authorized targets and testing boundaries.
-   Collect reconnaissance and attack-surface information.
-   Run supported security checks and track tool availability.
-   Review detections and record manual validation.
-   Associate evidence and analyst observations with findings.
-   Track finding severity and remediation status.
-   Produce assessment reports from stored assessment data.

**Vulnivity does not use an AI model or require a hosted LLM.**
Detection and assessment workflows are based on application logic and
supported security tools. A scanner result should be treated as an item
for review, not automatic proof that a vulnerability is exploitable.

------------------------------------------------------------------------

## Assessment Workflow

The intended assessment lifecycle is:

1.  **Create an assessment**\
    Record the engagement and its target.

2.  **Define scope**\
    Specify authorized domains, URL patterns, and exclusions. Scope
    controls are intended to prevent testing outside the declared
    assessment boundary.

3.  **Choose a scan profile**\
    Select the level of activity appropriate for the authorized target.

4.  **Review the configuration**\
    Check the target, scope, and selected profile before execution.

5.  **Run the assessment**\
    The backend manages assessment execution as a background job.

6.  **Monitor execution**\
    Review assessment progress and execution events through the
    application.

7.  **Review reconnaissance output**\
    Examine discovered hosts, services, technologies, URLs, endpoints,
    parameters, and other collected surface information where supported
    by the configured modules.

8.  **Review findings**\
    Inspect detections, severity, confidence, and validation state.
    These are separate concepts and should not be treated as
    interchangeable.

9.  **Document and validate**\
    Add analyst notes, attach evidence, record reproduction details, and
    update remediation status.

10. **Generate a report**\
    Prepare an executive or technical view of the assessment, including
    findings and testing limitations.

------------------------------------------------------------------------

## Features

The following describes the intended feature set. Availability of
individual checks depends on the current implementation, configuration,
and installed external tools.

### Assessment Management

-   Create and manage assessment records.
-   Configure targets and assessment settings.
-   Track assessment execution states.
-   Review assessment details and associated results.
-   Preserve assessment configuration for later review.

### Scope Management

-   Define authorized target domains and URL patterns.
-   Configure excluded paths.
-   Keep discovered but out-of-scope resources separate from resources
    eligible for testing.
-   Apply scope checks as part of the assessment workflow.

### Reconnaissance and Attack-Surface Mapping

The reconnaissance workflow is designed to collect and organize
information such as:

-   Target normalization and DNS records.
-   Subdomain and host discovery from configured sources.
-   HTTP/HTTPS availability and redirect information.
-   TLS certificate metadata.
-   Technology indicators from HTTP responses and page content.
-   URLs and endpoints discovered from links, forms, `robots.txt`,
    `sitemap.xml`, JavaScript references, and supported API
    specifications.
-   Query parameters and form input metadata.

The depth of discovery depends on the selected profile and the modules
available in the local environment.

### Vulnerability Assessment

-   Run supported security checks through individual integrations.
-   Keep scanner execution and availability information visible.
-   Normalize supported results into a common finding format.
-   Allow findings to be reviewed and validated by an analyst.
-   Keep scanner output distinct from manual observations.

Automated checks cannot reliably identify every business-logic,
authorization, or application-specific security issue. Manual testing
remains necessary.

### Finding Management

Finding records are intended to distinguish:

-   **Severity:** the assessed impact level.
-   **Confidence:** how strongly the available evidence supports the
    detection.
-   **Validation status:** whether the analyst has confirmed or rejected
    the issue.
-   **Remediation status:** the current state of the fix.

Possible validation states include Potential, Confirmed, False Positive,
and Not Reproducible. Remediation workflows may include Open, In
Progress, Fixed, Verified, Reopened, and Accepted Risk, depending on the
current application implementation.

### Evidence and Analyst Notes

-   Associate evidence with relevant assessment findings.
-   Preserve scanner output and analyst observations as distinct
    sources.
-   Record reproduction context and remediation notes.
-   Apply sensitive-data redaction where implemented.

Do not store real credentials, session tokens, or unnecessary personal
data in assessment evidence.

### Reporting

Vulnivity includes a PDF reporting workflow intended to support:

-   Executive-level assessment summaries.
-   Technical findings and supporting context.
-   Scope and assessment information.
-   Severity and remediation information.
-   Evidence and testing limitations.

**Report export should be verified end to end on the current checkout.**
A report record being created does not, by itself, prove that the
generated PDF can be downloaded and opened successfully.

------------------------------------------------------------------------

## Scan Profiles

Vulnivity uses profiles to represent different levels of assessment
activity.

  -----------------------------------------------------------------------
  Profile                             Intended use
  ----------------------------------- -----------------------------------
  **Passive**                         Lower-impact information gathering
                                      and observation.

  **Standard**                        Controlled reconnaissance and
                                      selected safe security checks.

  **Comprehensive**                   Broader authorized discovery and
                                      additional checks, subject to
                                      configured limits.
  -----------------------------------------------------------------------

The actual checks performed depend on the modules enabled in the current
build and the external tools available on the machine. A selected
profile should not be interpreted as proof that every possible check
ran. Review the assessment output and tool status.

------------------------------------------------------------------------

## Technology Stack

  Layer            Technology
  ---------------- -------------------------
  Backend          Python 3.12, FastAPI
  API validation   Pydantic
  ORM              SQLAlchemy
  Database         SQLite
  Frontend         React, TypeScript, Vite
  Styling          Tailwind CSS
  Icons            Lucide
  PDF reporting    ReportLab
  Testing          Pytest, pytest-asyncio

Vulnivity is designed to run locally. Assessment execution is handled by
the backend, while the frontend provides the interface for configuring
and reviewing assessments.

------------------------------------------------------------------------

## External Tools

Vulnivity's setup and documentation identify the following tools as
optional integrations or supporting utilities. They must be installed
and configured separately where required.

  ------------------------------------------------------------------------------------------------------------
  Tool                                                         Intended purpose        Notes
  ------------------------------------------------------------ ----------------------- -----------------------
  [OWASP ZAP](https://www.zaproxy.org/)                        Web application         Requires a compatible
                                                               security testing        Java runtime.

  [Nuclei](https://github.com/projectdiscovery/nuclei)         Template-based security Install the binary and
                                                               checks                  maintain templates
                                                                                       responsibly.

  [Nmap](https://nmap.org/)                                    Network and service     Use only within the
                                                               discovery               authorized scope.

  [Subfinder](https://github.com/projectdiscovery/subfinder)   Passive subdomain       Results require scope
                                                               discovery               review.

  [httpx](https://github.com/projectdiscovery/httpx)           HTTP probing            Use only against
                                                                                       authorized targets.

  [Katana](https://github.com/projectdiscovery/katana)         Web crawling and        Crawling must remain
                                                               endpoint discovery      within the approved
                                                                                       scope.

  [testssl.sh](https://testssl.sh/)                            TLS configuration       The documented setup
                                                               assessment              uses WSL2 on Windows.
  ------------------------------------------------------------------------------------------------------------

The presence of an integration in this list does not mean the
corresponding binary is installed on your machine or that every
integration is operational in every environment. Check tool availability
and the assessment execution record before interpreting results.

------------------------------------------------------------------------

## Architecture

At a high level, the application is organized into the following parts:

-   **Frontend:** React and TypeScript application served through Vite.
-   **Backend:** FastAPI application responsible for API operations and
    assessment execution.
-   **Persistence:** SQLite database accessed through SQLAlchemy.
-   **Assessment execution:** local backend jobs coordinate configured
    assessment stages.
-   **Tool integrations:** external security utilities are invoked
    through the backend where the relevant integration is available.
-   **Reporting:** assessment data is used to build PDF reports.

Conceptually, the assessment data is organized around:

``` text
Assessment
 ├── Scope
 ├── Assets
 │    ├── Services
 │    └── Endpoints
 │         └── Parameters
 ├── Findings
 │    └── Evidence
 └── Execution Events
```

The intended execution flow is:

``` text
Assessment Configuration
        |
        v
Scope Validation
        |
        v
Background Job
        |
        v
Reconnaissance
        |
        v
Configured Security Checks
        |
        v
Finding Review and Normalization
        |
        v
Evidence and Analyst Notes
        |
        v
Report Generation
```

------------------------------------------------------------------------

## Installation

### Prerequisites

-   Git 2.x
-   Python 3.12 or later
-   Node.js 18 or later
-   npm 9 or later

### 1. Clone the repository

``` bash
git clone https://github.com/sanchit-mathr/Vulnivity.git
cd Vulnivity
```

### 2. Run the setup script

**Windows PowerShell:**

``` powershell
.\scripts\setup_windows.ps1
```

**Linux:**

``` bash
bash scripts/setup_linux.sh
```

The setup scripts create the Python virtual environment, install backend
and frontend dependencies, initialize the local database, and create a
`.env` file from `.env.example` if one does not already exist.

### 3. Configure the environment

Review `.env` and adjust settings for your environment. Do not commit
secrets or real target credentials.

The repository's `.env.example` is the source of truth for the available
configuration keys.

------------------------------------------------------------------------

## Running Vulnivity

### Windows PowerShell

After setup, open PowerShell in the application directory containing `start.ps1` and run

```powershell
.\start.ps1
```

Wait for `STARTUP-READY`. The launcher starts FastAPI and Vite, checks the database and frontend proxy, then opens [Vulnivity](http://127.0.0.1:5173/). Keep the terminal open. Press Ctrl+C there to stop both services.

| Command | Purpose |
| --- | --- |
| `.\start.ps1 -NoBrowser` | Start both services and open the URL yourself, including in an in-app browser. |
| `.\start.ps1 -Check` | Test startup with a temporary database and shut down automatically. Stop any running instance first. |

A healthy login page shows **API connected · Database healthy**. If your session expired, sign in again. You can also check the [proxied health response](http://127.0.0.1:5173/api/v1/health) and [API documentation](http://[::1]:8000/api/docs).

The default API address is `[::1]:8000`. Vite listens on `127.0.0.1:5173`. Port 8080 is reserved for ZAP. To change ports, edit `APP_PORT` and `FRONTEND_PORT` in the application root `.env` and restart both services. If you see `STARTUP-PORT`, check for an existing instance before starting another.

### Manual development with backend reload

Use two terminals in the application directory with the launcher stopped. In the first, run `.\.venv\Scripts\python.exe scripts\run_local.py --reload` on Windows or `.venv/bin/python scripts/run_local.py --reload` on Linux. In the second, run

```sh
cd frontend
npm run dev
```

Open [the frontend](http://127.0.0.1:5173/).

------------------------------------------------------------------------

## Running Checks

Run these commands from the project root unless noted otherwise.

### Backend tests

``` powershell
.\.venv\Scripts\python.exe -m pytest backend/tests/ -v
```

On Linux:

``` bash
.venv/bin/python -m pytest backend/tests/ -v
```

### Frontend type-check

``` bash
cd frontend
npx tsc --noEmit
```

### Frontend production build

``` bash
cd frontend
npm run build
```

These commands describe how to run the checks; they are not a claim that
all tests currently pass. Record the actual pass, fail, and skipped
results when reporting project health.

------------------------------------------------------------------------

## Project Structure

The repository is organized approximately as follows:

``` text
Vulnivity/
├── backend/             # FastAPI backend and assessment logic
├── config/              # Application configuration
├── docs/                # Installation, architecture, API and security docs
├── frontend/            # React + TypeScript + Vite frontend
├── scripts/             # Setup, startup and utility scripts
├── .env.example         # Example environment configuration
├── alembic.ini          # Database migration configuration
├── pyproject.toml       # Python project and tooling configuration
├── requirements.txt     # Python dependencies
└── README.md
```

------------------------------------------------------------------------

## Security and Responsible Use

**Only use Vulnivity against systems for which you have explicit
authorization.**

Before starting an assessment:

1.  Obtain permission from the system owner.
2.  Confirm the exact domains, hosts, paths, and test accounts that are
    in scope.
3.  Configure exclusions and respect the agreed testing window.
4.  Review the selected scan profile and the behavior of the tools it
    enables.
5.  Stop testing if the activity causes unexpected impact or reaches an
    out-of-scope system.

Vulnivity is intended for authorized penetration testing, applications
you own, and controlled training environments such as OWASP Juice Shop
or DVWA.

Scope controls are a technical safeguard. They are not a substitute for
written authorization or for reviewing the behavior of each integrated
tool.

------------------------------------------------------------------------

## Current Status

Vulnivity is an actively developed project. The repository contains the
core application, local setup scripts, assessment workflow components,
external-tool integration points, and PDF reporting functionality.

The project should not be described as production-ready or as having
complete, verified coverage of web application vulnerabilities.
Individual features and integrations need to be tested in the target
environment.

Before describing a feature as complete, verify all of the following:

-   The relevant backend operation executes successfully.
-   The frontend displays the real result and its execution state.
-   Missing tools and failed checks are reported accurately.
-   Evidence and findings persist after restarting the application.
-   Report generation and file download work end to end.
-   Automated tests cover the behavior and pass on a clean setup.

A feature that exists in code but has not passed end-to-end verification
should be treated as implemented but not yet verified.

------------------------------------------------------------------------

## Limitations

-   Automated scanning cannot prove that an application is secure.
-   Business-logic flaws and many authorization issues require manual
    testing.
-   A detected technology or version match is not, by itself, proof of
    an exploitable vulnerability.
-   Scanner output can contain false positives and requires analyst
    review.
-   Results depend on target accessibility, configuration, installed
    tools, and scan limits.
-   Authentication-dependent checks require authorized test accounts and
    appropriate configuration.
-   The tool is not a replacement for a qualified penetration tester or
    a comprehensive security program.
-   Vulnivity is not currently presented as a certified or
    compliance-assurance product.

------------------------------------------------------------------------

## Documentation

Additional project documentation is available in the repository:

  --------------------------------------------------------------------------
  Document                               Description
  -------------------------------------- -----------------------------------
  [Installation                          Setup and local execution
  Guide](docs/INSTALLATION.md)          instructions

  [Architecture](docs/ARCHITECTURE.md)  Application architecture

  [Security                             Security controls and safety
  Model](docs/SECURITY_MODEL.md)        considerations

  [API Reference](docs/API.md)          Backend API documentation

  [Implementation                       Development plan and implementation
  Plan](docs/IMPLEMENTATION_PLAN.md)    phases
  --------------------------------------------------------------------------

------------------------------------------------------------------------

## License

This project is distributed under the license included in the
[`LICENSE`](LICENSE) file.

------------------------------------------------------------------------

**Vulnivity is intended for authorized security testing, learning, and
security-engineering development.**
