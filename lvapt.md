I'm going to structure this as a **complete project specification that Kiro can use as its implementation blueprint**, rather than a short README that leaves half the architecture open to interpretation.

The project will be a local-first, deterministic Python-based VAPT platform. No Claude, no Ollama, no LLM, no AI-generated vulnerability analysis, and no dependency on cloud services for scanning or report generation.

There is one important engineering decision: Kiro should build this in phases, but it must understand the entire architecture before writing code. Asking it to generate every scanner, dashboard, database, and PDF generator in one enormous pass is a good way to get a large collection of files that don't actually work together.

The specification below defines the product, architecture, modules, data models, safety controls, PDF report format, development phases, and acceptance tests. It also tells Kiro what it must not invent or silently assume.

A few choices are deliberately fixed in this specification:

- **Project name:** LocalVAPT (working name; keep it configurable).
- **Backend:** Python + FastAPI.
- **Frontend:** React + TypeScript + Vite.
- **Database:** SQLite for the local deployment.
- **PDF engine:** ReportLab.
- **Scanner integrations:** OWASP ZAP, Nuclei, Nmap, Subfinder, httpx, Katana and testssl.sh, subject to installation and platform support.
- **Execution model:** Local background jobs with controlled subprocess execution, structured logs and persistent assessment state.
- **Deployment:** Localhost only by default. No public hosting requirement.
- **Security testing:** Explicitly authorized targets only, with scope enforcement before every scan operation.

The architecture separates the application's own assessment logic from third-party scanner tools. This matters because a scanner can be replaced, upgraded, unavailable or produce false positives without forcing us to rewrite the entire application.

# **Complete project specification and README.md**

Copy the following entire document into `README.md` in the project root, then give Kiro the implementation instructions immediately after it.

# LocalVAPT

### Local-First Web Application Vulnerability Assessment and Penetration Testing Platform

**Project type:** Local web-based security assessment platform\
**Primary language:** Python\
**Backend:** FastAPI\
**Frontend:** React + TypeScript + Vite\
**Database:** SQLite\
**PDF generation:** ReportLab\
**Execution model:** Local background assessment jobs\
**Deployment target:** Localhost\
**AI dependency:** None

---

# 1. Project Overview

## 1.1 What is LocalVAPT?

LocalVAPT is a locally hosted Web Application Vulnerability Assessment and Penetration Testing (VAPT) platform designed to help security testers and QA engineers perform structured, repeatable security assessments of authorized web applications.

The application will provide a centralized interface for:

1. Creating security assessments.
2. Defining authorized targets and testing scope.
3. Performing reconnaissance.
4. Discovering application endpoints and technologies.
5. Running automated security checks.
6. Identifying potential vulnerabilities.
7. Reviewing and validating findings.
8. Recording manual testing observations.
9. Collecting evidence.
10. Assessing vulnerability severity and business impact.
11. Generating professional VAPT reports.
12. Exporting completed reports as PDF files.

The system will combine deterministic Python modules with established security tools.

It will not depend on artificial intelligence to perform vulnerability detection, analyze findings, generate remediation recommendations, or write reports.

All security checks must be implemented using deterministic logic, documented rules, known vulnerability signatures, scanner integrations, protocol behavior, and manually supplied assessment information.

## 1.2 Primary objective

The primary objective is to create a functional security assessment platform that can take an authorized web application as its input and produce a structured assessment containing:

- Target information.
- Discovered attack surface.
- Identified technologies.
- Tested security categories.
- Potential vulnerabilities.
- Validated vulnerabilities.
- Technical evidence.
- Severity ratings.
- Business impacts.
- Remediation recommendations.
- A professional PDF VAPT report.

The application must make it possible to understand exactly what was tested, how it was tested, what evidence was collected, and what still requires manual investigation.

## 1.3 What this project is NOT

The following requirements are explicit.

LocalVAPT must NOT:

- Use Claude, ChatGPT, Gemini, Ollama, or any other LLM.
- Use AI agents.
- Depend on AI APIs.
- Require an internet connection for ordinary local scanning or PDF generation.
- Pretend that every OWASP category can be detected automatically.
- Automatically label every scanner alert as a confirmed vulnerability.
- Automatically exploit every discovered CVE.
- Perform destructive testing.
- Perform denial-of-service testing.
- Run unrestricted brute-force attacks.
- Execute arbitrary shell commands supplied through the frontend.
- Scan targets that have not passed scope validation.
- Claim that an application is completely secure because a scan found no issues.
- Claim that the application is certified or compliant with an entire security standard simply because selected checks passed.

The system must be a security testing platform, not an AI chatbot with a few scanner commands attached to it.

## 1.4 Intended users

The initial version is designed for:

- QA engineers learning application security testing.
- Junior penetration testers.
- Application security testers.
- Security analysts.
- Developers conducting preliminary security assessments.
- Small teams performing authorized internal web application assessments.

The first deployment will be a single-user local application. Multi-user accounts and centralized deployment can be considered later.

---

# 2. Core Architecture

## 2.1 Architecture overview

LocalVAPT will use a modular, layered architecture.

The frontend will communicate with a Python REST API. The API will manage assessments, validate scope, schedule background jobs, retrieve findings, manage evidence, and generate reports.

The orchestration layer will coordinate the individual testing modules.

Each external security tool will have its own adapter. The adapter will execute the tool using predefined arguments, collect its output, parse the results, and convert them into LocalVAPT's normalized finding format.

The database will persist assessment details, scan history, findings, evidence metadata, and reports.

### High-level architecture

```
flowchart TB
    U[User]
    UI[React + TypeScript Frontend]
    API[FastAPI Backend]

    subgraph CORE[Core Application]
        AUTH[Local Access Control]
        SCOPE[Scope Manager]
        ORCH[Assessment Orchestrator]
        JOB[Background Job Manager]
        PARSER[Result Normalizer]
        VALID[Finding Validation]
        REPORT[Report Generator]
    end

    subgraph MODULES[Assessment Modules]
        RECON[Reconnaissance]
        MAP[Endpoint Mapping]
        CONFIG[Configuration Checks]
        TLS[TLS Assessment]
        VULN[Vulnerability Assessment]
        CVE[CVE Intelligence]
        MANUAL[Manual Testing]
    end

    subgraph TOOLS[External Security Tools]
        ZAP[OWASP ZAP]
        NUC[Nuclei]
        NMAP[Nmap]
        SUB[Subfinder]
        HTTPX[httpx]
        KAT[Katana]
        TESTSSL[testssl.sh]
    end

    DB[(SQLite Database)]
    FILES[Local Evidence Storage]
    PDF[PDF Export]

    U --> UI
    UI <--> API
    API --> AUTH
    API --> SCOPE
    API --> ORCH

    ORCH --> JOB
    ORCH --> RECON
    ORCH --> MAP
    ORCH --> CONFIG
    ORCH --> TLS
    ORCH --> VULN
    ORCH --> CVE
    ORCH --> MANUAL

    RECON --> SUB
    RECON --> HTTPX
    RECON --> NMAP
    MAP --> KAT
    VULN --> ZAP
    VULN --> NUC
    TLS --> TESTSSL

    JOB --> PARSER
    PARSER --> VALID
    VALID --> DB
    ORCH --> DB
    API --> DB
    VALID --> FILES
    REPORT --> DB
    REPORT --> FILES
    REPORT --> PDF
    PDF --> API
```

## 2.2 Technology stack

Use the following technologies unless a genuine technical incompatibility is identified.

| Component            | Technology     | Responsibility                  |
| -------------------- | -------------- | ------------------------------- |
| Frontend             | React          | User interface                  |
| Frontend language    | TypeScript     | Type-safe frontend              |
| Build system         | Vite           | Frontend development and build  |
| Styling              | Tailwind CSS   | UI styling                      |
| Icons                | Lucide         | Interface icons                 |
| Backend              | Python         | Core application logic          |
| API framework        | FastAPI        | REST API                        |
| Data validation      | Pydantic       | Request and response validation |
| ORM                  | SQLAlchemy     | Database access                 |
| Database             | SQLite         | Local persistent storage        |
| Database migrations  | Alembic        | Schema versioning               |
| Background execution | Python asyncio | Long-running assessment jobs    |
| PDF generation       | ReportLab      | Professional PDF reports        |
| Password hashing     | Argon2id       | Local authentication if enabled |
| Testing              | Pytest         | Backend tests                   |
| Frontend testing     | Vitest         | Frontend tests                  |
| Browser testing      | Playwright     | End-to-end testing              |

Do not introduce unnecessary services such as Redis, Kubernetes, Elasticsearch, or cloud databases into the initial deployment.

The application must be straightforward to install and run on a personal computer.

## 2.3 Local execution

The application must:

- Run on the user's computer.
- Bind to `127.0.0.1` by default.
- Keep its database locally.
- Keep assessment evidence locally.
- Generate PDFs locally.
- Avoid sending assessment data to third-party services.
- Avoid requiring cloud accounts.

The initial deployment should support Windows and Linux.

For Windows users, provide a documented WSL2 Ubuntu installation path for tools that require a Unix-like environment, particularly `testssl.sh`.

Do not assume that every external scanner is installed or available on every operating system.

Implement operating-system and tool availability detection.

If a tool is unavailable, show a clear message in the UI and mark the related checks as unavailable or not assessed. Do not silently pretend the scan succeeded.

---

# 3. Project Directory Structure

Create the following project structure.

```
LocalVAPT/
│
├── README.md
├── LICENSE
├── .gitignore
├── .env.example
├── requirements.txt
├── pyproject.toml
├── package.json
│
├── frontend/
│   ├── package.json
│   ├── vite.config.ts
│   ├── tsconfig.json
│   ├── index.html
│   │
│   ├── src/
│   │   ├── main.tsx
│   │   ├── App.tsx
│   │   │
│   │   ├── components/
│   │   │   ├── layout/
│   │   │   ├── navigation/
│   │   │   ├── dashboard/
│   │   │   ├── assessments/
│   │   │   ├── findings/
│   │   │   ├── reports/
│   │   │   ├── common/
│   │   │   └── charts/
│   │   │
│   │   ├── pages/
│   │   │   ├── Dashboard.tsx
│   │   │   ├── Assessments.tsx
│   │   │   ├── NewAssessment.tsx
│   │   │   ├── AssessmentDetails.tsx
│   │   │   ├── Reconnaissance.tsx
│   │   │   ├── Findings.tsx
│   │   │   ├── FindingDetails.tsx
│   │   │   ├── Reports.tsx
│   │   │   └── Settings.tsx
│   │   │
│   │   ├── services/
│   │   │   ├── api.ts
│   │   │   ├── assessmentService.ts
│   │   │   ├── findingService.ts
│   │   │   └── reportService.ts
│   │   │
│   │   ├── hooks/
│   │   ├── types/
│   │   ├── utils/
│   │   └── styles/
│   │
│   └── tests/
│
├── backend/
│   ├── main.py
│   ├── config.py
│   ├── dependencies.py
│   │
│   ├── api/
│   │   ├── routes/
│   │   │   ├── health.py
│   │   │   ├── assessments.py
│   │   │   ├── scope.py
│   │   │   ├── scans.py
│   │   │   ├── findings.py
│   │   │   ├── evidence.py
│   │   │   ├── reports.py
│   │   │   ├── tools.py
│   │   │   └── settings.py
│   │   │
│   │   └── schemas/
│   │
│   ├── core/
│   │   ├── orchestrator.py
│   │   ├── job_manager.py
│   │   ├── scope_manager.py
│   │   ├── target_validator.py
│   │   ├── tool_manager.py
│   │   ├── result_normalizer.py
│   │   ├── finding_validator.py
│   │   ├── severity_engine.py
│   │   ├── evidence_manager.py
│   │   ├── event_manager.py
│   │   └── logging_config.py
│   │
│   ├── modules/
│   │   │
│   │   ├── reconnaissance/
│   │   │   ├── subdomain_discovery.py
│   │   │   ├── live_host_detection.py
│   │   │   ├── technology_detection.py
│   │   │   └── network_discovery.py
│   │   │
│   │   ├── mapping/
│   │   │   ├── crawler.py
│   │   │   ├── endpoint_mapper.py
│   │   │   ├── api_discovery.py
│   │   │   ├── parameter_mapper.py
│   │   │   └── robots_sitemap.py
│   │   │
│   │   ├── vulnerability_assessment/
│   │   │   ├── security_headers.py
│   │   │   ├── tls_assessment.py
│   │   │   ├── cors_assessment.py
│   │   │   ├── cookie_assessment.py
│   │   │   ├── redirect_assessment.py
│   │   │   ├── directory_exposure.py
│   │   │   ├── information_disclosure.py
│   │   │   ├── zap_scanner.py
│   │   │   ├── nuclei_scanner.py
│   │   │   └── custom_checks.py
│   │   │
│   │   ├── cve_intelligence/
│   │   │   ├── nvd_client.py
│   │   │   ├── cisa_kev_client.py
│   │   │   ├── version_matcher.py
│   │   │   └── cve_assessment.py
│   │   │
│   │   ├── validation/
│   │   │   ├── reproduction.py
│   │   │   ├── confidence.py
│   │   │   └── false_positive.py
│   │   │
│   │   └── manual_testing/
│   │       ├── manual_finding.py
│   │       └── test_case_manager.py
│   │
│   ├── reporting/
│   │   ├── report_generator.py
│   │   ├── pdf_generator.py
│   │   ├── executive_summary.py
│   │   ├── finding_formatter.py
│   │   ├── report_validator.py
│   │   ├── report_data.py
│   │   │
│   │   └── templates/
│   │       ├── cover_page.py
│   │       ├── table_of_contents.py
│   │       ├── executive_summary.py
│   │       ├── scope_methodology.py
│   │       ├── risk_summary.py
│   │       ├── detailed_findings.py
│   │       ├── remediation.py
│   │       └── appendices.py
│   │
│   ├── database/
│   │   ├── database.py
│   │   ├── models.py
│   │   ├── repositories/
│   │   └── migrations/
│   │
│   ├── integrations/
│   │   ├── base_adapter.py
│   │   ├── zap_adapter.py
│   │   ├── nuclei_adapter.py
│   │   ├── nmap_adapter.py
│   │   ├── subfinder_adapter.py
│   │   ├── httpx_adapter.py
│   │   ├── katana_adapter.py
│   │   └── testssl_adapter.py
│   │
│   ├── resources/
│   │   ├── vulnerability_rules/
│   │   ├── owasp_mappings/
│   │   ├── remediation_catalog/
│   │   └── schemas/
│   │
│   └── tests/
│       ├── unit/
│       ├── integration/
│       ├── security/
│       └── fixtures/
│
├── config/
│   ├── settings.yaml
│   ├── scan_profiles.yaml
│   ├── severity.yaml
│   ├── tool_config.yaml
│   └── report_config.yaml
│
├── data/
│   ├── database/
│   ├── evidence/
│   ├── reports/
│   ├── logs/
│   └── temporary/
│
├── scripts/
│   ├── setup_windows.ps1
│   ├── setup_linux.sh
│   ├── setup_wsl.sh
│   ├── check_tools.py
│   ├── initialize_database.py
│   └── run_local.py
│
└── docs/
    ├── ARCHITECTURE.md
    ├── INSTALLATION.md
    ├── SECURITY_MODEL.md
    ├── SCANNER_INTEGRATION.md
    ├── VULNERABILITY_COVERAGE.md
    ├── REPORT_FORMAT.md
    ├── API.md
    └── DEVELOPMENT_ROADMAP.md
```

This is the intended logical structure. If a framework or library requires a different physical arrangement, preserve the responsibilities and boundaries rather than creating unnecessary empty files.

Do not create dozens of empty Python files just to match the tree. Implement working modules and their tests.

---

# 4. Application Interface

## 4.1 UI design objective

The UI should be minimal, professional, and functional.

This is a security assessment tool, not a marketing website.

Avoid:

- Excessive gradients.
- Unnecessary animations.
- Large decorative illustrations.
- Overloaded dashboards.
- Fake statistics.
- Placeholder vulnerability counts presented as real results.
- Buttons that do nothing.
- Decorative charts without actual database data.

Use a dark professional interface by default, with a light theme as an optional setting.

Use consistent spacing, readable typography, clear severity indicators, and simple navigation.

## 4.2 Main navigation

The sidebar should contain:

1. Dashboard
2. Assessments
3. Findings
4. Reports
5. Tools
6. Settings

The sidebar should remain consistent across the application.

## 4.3 Dashboard

The dashboard should display information derived from actual database records.

Required components:

### Assessment statistics

- Total assessments.
- Running assessments.
- Completed assessments.
- Failed assessments.

### Vulnerability statistics

- Critical findings.
- High findings.
- Medium findings.
- Low findings.
- Informational findings.

### Recent assessments

Show:

- Assessment name.
- Target.
- Date created.
- Assessment status.
- Number of findings.

### Recent findings

Show:

- Vulnerability title.
- Severity.
- Affected endpoint.
- Validation status.

### Tool availability

Display whether configured security tools are:

- Installed.
- Missing.
- Available but not configured.
- Unavailable due to platform limitations.
- Failing their health check.

Never display fabricated tool availability.

If there are no assessments, show a useful empty state with a Create Assessment action.

## 4.4 Assessment creation

The New Assessment screen is one of the most important screens.

The user should be able to configure the assessment before running it.

Required fields:

| Field           | Description                                       |
| --------------- | ------------------------------------------------- |
| Assessment name | Human-readable assessment name                    |
| Organization    | Client or internal organization                   |
| Target URL      | Primary authorized application URL                |
| Environment     | Development, staging, production, or other        |
| Description     | Purpose of the assessment                         |
| Start date      | Assessment date                                   |
| Scope           | Authorized domains, hosts, paths and IP addresses |
| Exclusions      | Explicitly excluded targets or paths              |
| Authentication  | Optional authorized test account configuration    |
| Scan profile    | Passive, Standard, or Comprehensive               |
| Standards       | OWASP and other selected mappings                 |
| Authorization   | Explicit confirmation that testing is authorized  |

Do not store passwords in plaintext.

Prefer credentials entered into a protected local secret store or supplied only when needed. Never put credentials in logs, command-line arguments, screenshots, or reports.

The application must provide an opportunity to review scope before scanning.

## 4.5 Scan profiles

Implement three initial profiles.

### Passive Assessment

Purpose: Low-impact discovery and observation.

Allowed operations:

- Basic HTTP requests.
- HTTP response inspection.
- Security header analysis.
- Cookie configuration analysis.
- TLS configuration checks.
- Technology identification.
- Limited crawling.
- Passive ZAP analysis.
- Non-intrusive template-based checks.

Active vulnerability testing must be disabled.

### Standard Assessment

Purpose: Controlled automated security assessment.

Allowed operations:

- Passive assessment checks.
- Controlled crawling.
- Selected ZAP active scan rules.
- Approved Nuclei templates.
- Configuration checks.
- Known-vulnerability checks where evidence is available.
- Controlled endpoint and parameter analysis.

The application must display that this profile sends active test requests.

### Comprehensive Assessment

Purpose: Expanded assessment under explicitly approved conditions.

Allowed operations:

- Standard assessment checks.
- Authenticated assessment where configured.
- Expanded approved scanning rules.
- API testing where an API specification is supplied.
- Additional manual testing workflows.
- Expanded CVE intelligence correlation.
- Additional authorized network discovery if explicitly enabled.

This profile must not automatically enable destructive testing, denial-of-service checks, brute force, or unrestricted exploitation.

All profiles must use explicit timeouts, rate limits, and request limits.

## 4.6 Assessment progress screen

While an assessment is running, display:

- Assessment name.
- Target.
- Current phase.
- Current module.
- Job status.
- Start time.
- Elapsed time.
- Completed tasks.
- Pending tasks.
- Failed tasks.
- Findings discovered so far.

Example phases:

```
[1] Scope Validation
[2] Reconnaissance
[3] Technology Detection
[4] Endpoint Mapping
[5] Configuration Assessment
[6] Vulnerability Assessment
[7] Result Normalization
[8] Validation Review
[9] Assessment Completion
```

Provide:

- Pause, where supported.
- Resume, where supported.
- Cancel.
- View logs.
- View discovered assets.
- View findings.

A canceled assessment must not be marked completed.

A failed module must not cause the entire assessment to be falsely marked successful.

## 4.7 Assessment details

Each assessment should have tabs:

- Overview.
- Scope.
- Reconnaissance.
- Endpoints.
- Technologies.
- Findings.
- Coverage.
- Activity Logs.
- Reports.

Each tab must retrieve real information from the backend.

## 4.8 Findings interface

The findings page must support:

- Search.
- Severity filters.
- Validation-status filters.
- OWASP category filters.
- Assessment filters.
- Sorting.
- Finding details.
- Manual finding creation.
- Updating findings.
- Assigning remediation status.
- Adding notes.
- Adding evidence.
- Retesting.

Finding statuses:

- Potential.
- Under Investigation.
- Confirmed.
- False Positive.
- Not Reproducible.
- Accepted Risk.
- Fixed.
- Partially Fixed.

Keep validation status separate from remediation status in the database.

For example, a confirmed vulnerability can have a remediation status of Open.

---

# 5. Assessment Workflow

The assessment orchestrator must execute the assessment in a predictable sequence.

## Phase 1: Scope Validation

Before any external security tool is executed:

1. Validate the supplied URL.
2. Parse and normalize the hostname.
3. Validate the scheme.
4. Validate the allowed ports.
5. Resolve the hostname.
6. Check whether the hostname and resolved addresses are within the approved scope.
7. Apply excluded host and path rules.
8. Validate redirects before following them.
9. Create an immutable snapshot of the approved scope for that assessment.
10. Record the scope validation result.

Do not execute any scanner if scope validation fails.

Discovered subdomains must not automatically become approved targets.

Every discovered host must be checked against the assessment scope.

Private and internal IP addresses are not automatically forbidden. They may be valid targets for an authorized internal assessment, but they must be explicitly included in the approved scope.

Implement DNS rebinding and redirect protections. Revalidate resolved destinations before network requests and prevent a URL from redirecting the scanner to an unauthorized host.

## Phase 2: Reconnaissance

Collect information about the authorized application.

Possible information:

- Primary domain.
- Approved subdomains.
- Resolved IP addresses.
- HTTP and HTTPS availability.
- Server response headers.
- Technology indicators.
- Application title.
- Web server information where exposed.
- Available robots.txt.
- Available sitemap.xml.
- TLS certificate metadata.

Integrate:

- Subfinder.
- httpx.
- Nmap, when explicitly enabled and in scope.

Tool responsibilities:

### Subfinder

Purpose: Discover potential subdomains.

Important: Subfinder output is candidate asset information, not automatic authorization to scan.

### httpx

Purpose: Probe approved hosts for HTTP services and collect response metadata.

### Nmap

Purpose: Identify authorized network services and ports.

Do not run unrestricted port scans.

Default to a conservative, configurable port list and require explicit authorization for network discovery.

## Phase 3: Technology Detection

Identify technologies based on observable evidence.

Possible detections:

- Web server.
- Application framework.
- JavaScript framework.
- CMS.
- API technology.
- Programming language indicators.
- Known software version indicators.

Store:

- Technology name.
- Version, if reliably identified.
- Detection source.
- Evidence.
- Confidence.
- Timestamp.

Do not claim a specific software version unless evidence supports it.

## Phase 4: Endpoint and Attack Surface Mapping

Use crawling and application discovery to identify:

- Pages.
- Routes.
- Forms.
- Query parameters.
- API endpoints.
- HTTP methods.
- Authentication-protected pages.
- Redirects.
- JavaScript-referenced endpoints.
- robots.txt entries.
- Sitemap entries.
- OpenAPI or Swagger specifications when supplied or explicitly discovered.

Integrate Katana where supported.

Use OWASP ZAP spidering or other supported crawling capabilities where appropriate.

Store endpoint information in the database.

Avoid uncontrolled crawling loops, infinite calendars, logout links, destructive endpoints, and unbounded query combinations.

Implement:

- Maximum crawl depth.
- Maximum discovered URLs.
- Request timeout.
- Per-host request rate.
- Maximum crawl duration.
- URL normalization.
- Duplicate detection.
- Exclusion patterns.

## Phase 5: Configuration Assessment

Run deterministic checks for common configuration problems.

Initial checks:

- Missing or weak security headers.
- Insecure cookie attributes.
- Missing HttpOnly where appropriate.
- Missing Secure on HTTPS session cookies.
- SameSite configuration concerns.
- Insecure CORS policies.
- Clickjacking protection.
- Directory listing exposure.
- Publicly accessible sensitive files.
- Information disclosure in response headers.
- Verbose error messages.
- Unnecessary HTTP methods.
- HTTP to HTTPS redirect configuration.
- TLS protocol configuration.
- Weak TLS cipher configuration where supported.
- Certificate validity and expiry.
- Mixed-content indicators where observable.
- Open redirect indicators.

Each rule must have:

- Rule ID.
- Name.
- Description.
- Test method.
- Required evidence.
- Severity guidance.
- Confidence guidance.
- Remediation guidance.
- Relevant standards mapping.

Do not automatically label a missing header as a high-severity vulnerability. Severity depends on context and impact.

## Phase 6: Vulnerability Assessment

Integrate OWASP ZAP and Nuclei.

### OWASP ZAP

Use the ZAP Automation Framework as the primary integration approach.

The integration should:

- Start or connect to a local ZAP instance.
- Configure the authorized target context.
- Apply the selected scan policy.
- Run approved spidering jobs.
- Run passive analysis.
- Run active scanning only when enabled by the assessment profile and authorization.
- Retrieve alerts.
- Retrieve evidence and affected URLs.
- Parse the results.
- Map alerts into LocalVAPT findings.
- Record tool version and execution details.

ZAP alerts must be treated as scanner observations until reviewed.

ZAP does not reliably detect all business logic, access control, or authorization problems. Manual testing remains necessary.

### Nuclei

Use Nuclei for template-based detection of known vulnerabilities and configuration issues.

Requirements:

- Support JSONL output.
- Store template ID.
- Store template name.
- Store severity.
- Store matched URL.
- Store extracted evidence.
- Store template source and version.
- Store execution timestamp.

Only use approved templates and tags.

Exclude destructive, denial-of-service, brute-force, fuzzing-heavy, and otherwise intrusive templates by default.

Allow template updates through a controlled user-initiated process.

Record the template version or hash used for each assessment.

Do not automatically execute arbitrary templates downloaded from unknown sources.

### Custom Python checks

Implement additional deterministic modules for:

- Security headers.
- Cookie attributes.
- CORS behavior.
- TLS configuration.
- Redirect handling.
- Information disclosure.
- Directory exposure.
- Common configuration weaknesses.

These checks must use explicit request limits and safe test inputs.

## Phase 7: CVE and Historical Vulnerability Intelligence

The application should support identifying potentially vulnerable technologies and components.

Integrate:

- NVD CVE information.
- CISA Known Exploited Vulnerabilities catalog.
- Local version-matching rules.
- Approved Nuclei vulnerability templates.

Requirements:

1. Identify a component and version where evidence exists.
2. Search relevant vulnerability records.
3. Compare detected version against affected version ranges.
4. Record CVE identifiers.
5. Record CVE descriptions.
6. Record published and modified dates where available.
7. Record source and date checked.
8. Record known exploitation status where supported by CISA KEV.
9. Record matching confidence.
10. Present the result for validation.

Important:

A version match is not proof that a vulnerability is exploitable.

Vendors may backport security fixes without changing the visible version number. Components may also be present but not exposed or reachable.

Therefore, component version matching must normally create a potential finding requiring validation.

Do not automatically exploit a CVE.

The application must work with cached vulnerability intelligence when offline. Online synchronization is optional and must be user initiated or configurable.

## Phase 8: Validation

This phase is mandatory.

Scanner output must be normalized and reviewed before it becomes a confirmed vulnerability.

Implement a validation workflow that distinguishes:

- Potential.
- Under Investigation.
- Confirmed.
- False Positive.
- Not Reproducible.

The system must not automatically convert every potential finding into a confirmed finding.

For each finding, retain:

- Original scanner output.
- Normalized finding.
- Evidence.
- Validation notes.
- Validation status.
- Confidence.
- Reviewer.
- Validation timestamp.

Where safe and technically possible, implement non-destructive reproduction checks.

For complex vulnerabilities such as IDOR, business logic flaws, and privilege escalation, provide a manual validation workflow.

Do not automatically perform invasive exploitation just to increase confidence.

## Phase 9: Assessment Completion

When the assessment finishes:

- Store completion time.
- Store final status.
- Store module execution results.
- Store tool versions.
- Store discovered assets.
- Store endpoint inventory.
- Store findings.
- Store coverage results.
- Store assessment logs.
- Make report generation available.

An assessment may complete with warnings or partial failures. Display these clearly.

Do not claim that all checks succeeded if some modules failed or were skipped.

---

# 6. Vulnerability Coverage

## 6.1 OWASP Top 10:2025

Use OWASP Top 10:2025 as the primary awareness-category mapping.

The ten categories are:

| ID       | Category                               |
| -------- | -------------------------------------- |
| A01:2025 | Broken Access Control                  |
| A02:2025 | Security Misconfiguration              |
| A03:2025 | Software Supply Chain Failures         |
| A04:2025 | Cryptographic Failures                 |
| A05:2025 | Injection                              |
| A06:2025 | Insecure Design                        |
| A07:2025 | Authentication Failures                |
| A08:2025 | Software or Data Integrity Failures    |
| A09:2025 | Security Logging and Alerting Failures |
| A10:2025 | Mishandling of Exceptional Conditions  |

The category mapping must be stored as versioned application data.

Do not hardcode a finding into exactly one OWASP category if it legitimately maps to multiple categories.

Allow multiple relevant mappings where justified.

OWASP Top 10 is an awareness and risk classification document. It is not a list of ten automated scanner checks.

## 6.2 Historical OWASP coverage

Support mapping to historical versions:

- OWASP Top 10:2021.
- OWASP Top 10:2017.
- OWASP Top 10:2025.

The user must be able to select which version is displayed in an assessment report.

Historical categories must not be silently renamed or overwritten.

Maintain version-specific mappings and document category changes.

## 6.3 Vulnerability catalogue

Build a structured catalogue for common web application security weaknesses.

Initial coverage should include:

### Injection

- SQL Injection indicators.
- Reflected XSS.
- Stored XSS indicators where safely testable.
- DOM-based XSS indicators.
- Command injection indicators.
- LDAP injection indicators.
- XML injection indicators.
- Server-Side Template Injection indicators.
- NoSQL injection indicators.
- Header injection indicators.

### Access Control

- IDOR indicators.
- Broken access control.
- Missing authorization checks.
- Privilege escalation indicators.
- Insecure direct object reference.
- Unauthorized access to restricted endpoints.

Many of these require at least two authorized test accounts or manually supplied test cases.

Do not claim that a single unauthenticated scan can establish that access control is correct.

### Authentication and Session Management

- Weak session cookie configuration.
- Session fixation indicators.
- Insecure session handling.
- Missing logout invalidation indicators.
- Authentication configuration weaknesses.
- JWT configuration issues.
- Insecure password reset indicators.
- Default credential exposure only through explicitly authorized test procedures.

### Server-Side and File Handling

- Local File Inclusion indicators.
- Path traversal.
- Server-Side Request Forgery indicators.
- XML External Entity indicators.
- Insecure file upload behavior.
- Unsafe file download behavior.
- Remote File Inclusion indicators where applicable.

### Configuration and Information Disclosure

- Security header weaknesses.
- Directory listing.
- Exposed administrative interfaces.
- Publicly accessible sensitive files.
- Debug information exposure.
- Stack trace disclosure.
- Source map exposure.
- Backup file exposure.
- Environment/configuration file exposure.
- Verbose error messages.

### Browser and Cross-Origin Security

- CORS misconfiguration.
- Clickjacking.
- Open redirects.
- Mixed content.
- Insecure cookie configuration.
- Weak Content Security Policy.

### API Security

- Broken object-level authorization indicators.
- Broken function-level authorization indicators.
- Excessive data exposure.
- Mass assignment indicators.
- Improper input validation.
- API authentication weaknesses.
- Unrestricted resource consumption indicators.

Do not run resource-exhaustion tests automatically.

### Software and Dependency Security

- Outdated software indicators.
- Known vulnerable component versions.
- Known exploited vulnerabilities.
- Insecure dependency indicators.
- Exposed software version information.

### Logging and Error Handling

- Sensitive data in error messages.
- Excessive error disclosure.
- Missing observable security event indicators.
- Inconsistent error handling.

Logging and alerting weaknesses generally require manual review, source-level access, configuration evidence, or dedicated test cases. Do not declare them absent merely because an external HTTP scan did not detect them.

## 6.4 Coverage status

Every relevant vulnerability category must have one of these statuses:

- Tested.
- Finding Detected.
- Manual Review Required.
- Not Assessed.
- Not Applicable.
- Test Failed.

The report must display the difference between a category that was tested with no finding and a category that was never tested.

This distinction is mandatory.

---

# 7. Scope and Safety Architecture

This is one of the most important parts of the project.

LocalVAPT must never become an unrestricted command execution interface.

## 7.1 Authorization confirmation

Before creating an assessment, require explicit confirmation that:

- The user is authorized to test the target.
- The target belongs to the approved assessment scope.
- The selected testing techniques are permitted.
- The testing window and environment are appropriate.

Display a warning that this confirmation does not replace written authorization from the asset owner.

## 7.2 Scope manager

The scope manager must be a central service.

Every scanner adapter must use it.

It must support:

- Exact host allowlists.
- Approved domain suffixes.
- Approved IP addresses and CIDR ranges.
- Approved ports.
- Approved paths.
- Excluded hosts.
- Excluded paths.
- Excluded URL patterns.
- Redirect validation.
- DNS resolution checks.
- Scope snapshot versioning.

A scanner must not independently decide whether a target is authorized.

## 7.3 SSRF protection

Implement defenses against the assessment engine being abused to access arbitrary internal or external resources.

Requirements:

- Validate URL schemes.
- Reject unsupported protocols.
- Reject malformed hostnames.
- Resolve and validate destination addresses.
- Revalidate redirects.
- Prevent redirects outside scope.
- Handle IPv4 and IPv6.
- Handle DNS changes.
- Apply network destination restrictions.
- Do not trust user-controlled Host headers.
- Prevent access to local metadata services unless explicitly authorized and specifically required by a controlled test.

Private network ranges may be valid in internal assessments, so they must be governed by explicit scope rules rather than blanket rejection.

## 7.4 Command execution safety

All external tools must be executed through a central tool manager.

Rules:

- Use subprocess argument arrays.
- Never build shell commands by concatenating user input.
- Do not use `shell=True`.
- Apply execution timeouts.
- Apply process limits.
- Capture standard output and standard error.
- Terminate child processes when jobs are canceled.
- Sanitize tool arguments.
- Validate every target before execution.
- Use a fixed executable allowlist.
- Do not accept arbitrary executable paths through the API.
- Keep tool output size bounded.
- Store logs safely.
- Avoid leaking credentials.

## 7.5 Rate limiting and resource limits

Support configurable:

- Maximum requests per second.
- Maximum concurrent tasks.
- Maximum scan duration.
- Maximum crawl depth.
- Maximum discovered endpoints.
- Maximum response size.
- Maximum subprocess execution time.
- Maximum evidence file size.

The initial defaults should be conservative.

## 7.6 Safe defaults

- Passive scanning is the default profile.
- Active scanning requires explicit selection.
- Destructive checks are disabled.
- Denial-of-service checks are disabled.
- Brute-force checks are disabled.
- Unrestricted exploitation is disabled.
- Network scanning requires explicit scope configuration.
- No scanner runs before scope validation.

---

# 8. Database Design

Use SQLAlchemy with SQLite.

Use Alembic migrations.

Use foreign keys and appropriate indexes.

Store timestamps in UTC internally and convert them for display.

## 8.1 Assessment table

Suggested fields:

```
id
assessment_code
name
organization
description
target_url
environment
status
scan_profile
created_at
started_at
completed_at
updated_at
authorization_confirmed
scope_snapshot
configuration_snapshot
```

## 8.2 Scope table

```
id
assessment_id
scope_type
scope_value
is_allowed
description
created_at
```

Scope types may include:

- Domain.
- Hostname.
- IP address.
- CIDR range.
- Port.
- URL path.
- Exclusion.

## 8.3 Scan job table

```
id
assessment_id
module_name
tool_name
status
started_at
completed_at
duration
exit_code
error_message
output_reference
configuration_snapshot
```

## 8.4 Asset table

```
id
assessment_id
asset_type
asset_value
parent_asset_id
discovery_source
confidence
evidence
discovered_at
```

## 8.5 Endpoint table

```
id
assessment_id
asset_id
url
path
http_method
parameters
content_type
authentication_required
discovery_source
status_code
discovered_at
```

## 8.6 Technology table

```
id
assessment_id
asset_id
technology_name
version
detection_source
confidence
evidence
detected_at
```

## 8.7 Finding table

```
id
assessment_id
finding_code
title
description
vulnerability_type
severity
cvss_version
cvss_score
cvss_vector
likelihood
confidence
validation_status
remediation_status
business_impact
technical_impact
root_cause
affected_asset
affected_endpoint
affected_parameter
discovered_by
created_at
updated_at
validated_at
```

## 8.8 Evidence table

```
id
finding_id
assessment_id
evidence_type
file_path
file_hash
description
sanitized
created_at
```

## 8.9 Remediation table

```
id
finding_id
recommendation
priority
responsible_team
target_date
status
notes
created_at
updated_at
```

## 8.10 Coverage table

```
id
assessment_id
standard
standard_version
category_id
category_name
coverage_status
testing_method
notes
updated_at
```

## 8.11 Report table

```
id
assessment_id
report_code
report_type
report_version
file_path
file_hash
generated_at
generated_by
status
```

## 8.12 Activity log table

```
id
assessment_id
job_id
event_type
message
severity
timestamp
```

Use database relationships rather than duplicating the same information in unrelated records.

The final schema may include additional fields, but all essential relationships and data must be preserved.

---

# 9. Finding Normalization and Severity

Different scanners produce different result formats.

LocalVAPT must convert them into a common internal finding model.

## 9.1 Normalized finding structure

Every finding should contain:

```
{
  "finding_code": "VAPT-001",
  "title": "Example vulnerability",
  "description": "Technical description",
  "category": "Broken Access Control",
  "affected_asset": "example.test",
  "affected_endpoint": "/api/example",
  "affected_parameter": "id",
  "severity": "High",
  "confidence": "High",
  "validation_status": "Potential",
  "cvss_version": "4.0",
  "cvss_score": null,
  "cvss_vector": null,
  "business_impact": "Impact must be established from evidence.",
  "technical_impact": "Technical impact must be established from evidence.",
  "remediation": [],
  "evidence": [],
  "references": [],
  "discovered_by": "scanner-name"
}
```

This is an illustrative schema, not a real vulnerability.

Fields may be nullable where evidence is unavailable.

Do not populate missing fields with fabricated values.

## 9.2 Duplicate findings

Implement duplicate detection.

For example, if ZAP and Nuclei identify the same weakness at the same endpoint, the application should be able to associate them with one finding while preserving both scanner observations.

Do not merge findings solely because their titles are similar.

Use:

- Vulnerability type.
- Affected asset.
- Endpoint.
- Parameter.
- Evidence.
- Rule identifiers.

Allow a reviewer to merge or separate findings manually.

## 9.3 Severity model

Support:

- Critical.
- High.
- Medium.
- Low.
- Informational.

Support CVSS v4.0 scoring and vector storage.

Use the published CVSS v4.0 severity bands:

| Severity | CVSS v4.0 score |
| -------- | --------------- |
| Critical | 9.0–10.0        |
| High     | 7.0–8.9         |
| Medium   | 4.0–6.9         |
| Low      | 0.1–3.9         |
| None     | 0.0             |

Do not invent CVSS vectors.

A score must be based on documented metric selections. If the necessary evidence is missing, leave the score unassigned and allow a reviewer to complete it.

Store the CVSS version alongside the score and vector.

Keep severity and confidence separate.

For example:

- High severity, low confidence.
- Medium severity, high confidence.
- High severity, confirmed.

These are different properties and must not be collapsed into one label.

The system may provide a deterministic severity suggestion based on configured rules, but a human reviewer must be able to override it with an explanation.

---

# 10. Evidence Management

Evidence is essential to a professional VAPT report.

The application must support:

- Screenshots.
- HTTP request and response captures.
- Sanitized response excerpts.
- Scanner output references.
- Text notes.
- Manual reproduction steps.
- File hashes.
- Evidence timestamps.

Evidence should be stored in local directories organized by assessment.

Example:

```
data/evidence/
└── VAPT-2026-001/
    ├── screenshots/
    ├── requests/
    ├── responses/
    ├── scanner-output/
    └── manual-notes/
```

Requirements:

1. Every evidence item must link to an assessment.
2. Finding evidence must link to its finding.
3. Evidence must include a description.
4. Evidence must have a recorded timestamp.
5. File hashes should be calculated.
6. Sensitive information must be masked before report export.
7. Original sensitive evidence must not be exposed in frontend logs.
8. The application must not assume that an image is safe to include in a report.

Provide a preview before including manually uploaded evidence in an exported report.

---

# 11. Professional VAPT PDF Reporting

## 11.1 Core requirement

PDF report generation is a mandatory core feature.

The application must generate a professional, structured, downloadable PDF report from the assessment database.

It must not simply print scanner logs into a PDF.

Use ReportLab for document generation.

The report must be designed for actual security assessment delivery to an organization.

The report should be understandable to:

- Management.
- Security teams.
- Developers.
- QA engineers.
- Application owners.
- Auditors.

There is no single universally mandatory VAPT report template. Implement a professional report structure aligned with OWASP testing guidance, CVSS scoring, and established security assessment reporting practices.

Do not claim that the generated document is an official government-certified or OWASP-certified report.

## 11.2 Report types

Support two report types.

### Executive Summary Report

Designed for management.

Include:

- Assessment overview.
- Scope.
- Overall security posture.
- Severity breakdown.
- Most important vulnerabilities.
- Business risks.
- High-priority recommendations.
- Assessment limitations.
- Conclusion.

Keep the language understandable without requiring deep technical knowledge.

### Full Technical VAPT Report

Designed for technical teams and security reviewers.

Include every section below.

## 11.3 Required PDF structure

### Section 1: Cover Page

Include:

- Title: Web Application Vulnerability Assessment and Penetration Testing Report.
- Organization name.
- Application name.
- Target URL.
- Environment.
- Assessment date.
- Report issue date.
- Report version.
- Prepared by.
- Reviewed by, if supplied.
- Confidentiality classification.
- Assessment reference number.

Allow a configurable organization logo.

Never invent the company name, author, reviewer, or authorization details.

### Section 2: Document Control

Include:

- Document title.
- Report ID.
- Version.
- Creation date.
- Author.
- Reviewer.
- Revision history.
- Confidentiality notice.

### Section 3: Table of Contents

Generate a table of contents.

Page references must be correct.

### Section 4: Executive Summary

Include:

- Why the assessment was performed.
- What was assessed.
- Assessment period.
- High-level methodology.
- Summary of findings.
- Most important security risks.
- Overall conclusion.
- Key remediation priorities.

The executive summary must be generated from actual assessment records.

Do not invent an overall security score.

If an overall rating is shown, explain the deterministic method used to calculate it.

### Section 5: Assessment Scope

Include:

- In-scope domains.
- In-scope URLs.
- In-scope APIs.
- In-scope IP addresses, if applicable.
- Out-of-scope assets.
- Excluded paths.
- Testing environment.
- Authentication roles used.
- Testing window.
- Assessment limitations.

Use the stored scope snapshot rather than the current scope configuration.

This ensures that the report describes what was actually authorized at the time of assessment.

### Section 6: Methodology

Explain:

- Reconnaissance.
- Technology identification.
- Endpoint discovery.
- Configuration assessment.
- Vulnerability assessment.
- Manual validation.
- Evidence collection.
- Severity calculation.
- Reporting.

List the actual tools and versions used.

Do not list a tool as used if it was not executed.

### Section 7: Tools Used

Include:

- Tool name.
- Version.
- Purpose.
- Execution status.
- Relevant modules.

Example:

| Tool       | Purpose                                  |
| ---------- | ---------------------------------------- |
| OWASP ZAP  | Web application security assessment      |
| Nuclei     | Template-based vulnerability detection   |
| Nmap       | Authorized network and service discovery |
| Subfinder  | Subdomain discovery                      |
| Katana     | Endpoint discovery                       |
| testssl.sh | TLS configuration assessment             |

Only include tools that actually participated in the assessment.

### Section 8: Overall Risk Summary

Include a severity summary.

Example layout:

| Severity      | Count        |
| ------------- | ------------ |
| Critical      | Actual count |
| High          | Actual count |
| Medium        | Actual count |
| Low           | Actual count |
| Informational | Actual count |

Include:

- Total confirmed findings.
- Total potential findings.
- Findings requiring manual review.
- False positives.
- Fixed findings.
- Open findings.

Counts must come from the database and must follow clearly defined status rules.

Do not count the same merged finding multiple times.

### Section 9: OWASP Coverage

Display the selected OWASP version.

For OWASP Top 10:2025, include all ten categories.

For each category show:

- Category ID.
- Category name.
- Testing status.
- Associated findings.
- Notes.

Possible statuses:

- Tested.
- Finding Detected.
- Manual Review Required.
- Not Assessed.
- Not Applicable.
- Test Failed.

Do not mark a category as secure merely because a scanner did not identify an issue.

### Section 10: Detailed Vulnerability Findings

This is the most important section of the report.

Each finding must receive a dedicated detailed entry.

Use the following template.

---

#### Finding ID: VAPT-001

**Vulnerability Title:** Broken Access Control

**Severity:** High

**Validation Status:** Confirmed

**Confidence:** High

**Affected Asset:** Actual affected host.

**Affected Endpoint:** Actual affected endpoint.

**Affected Parameter:** Actual affected parameter, if applicable.

**OWASP Mapping:** Relevant OWASP category and version.

**CVE Reference:** Applicable CVE, if relevant.

**CVSS Version:** CVSS v4.0, if scored.

**CVSS Score:** Actual calculated score, if assigned.

**CVSS Vector:** Actual vector string, if assigned.

##### 1. Description

Explain:

- What the vulnerability is.
- Where it occurs.
- What security control is failing.
- How the behavior was identified.

The description must be based on the evidence collected.

##### 2. Technical Details

Describe the technical behavior and the relevant application component.

##### 3. Evidence

Include relevant evidence:

- Screenshots.
- Sanitized HTTP requests.
- Sanitized HTTP responses.
- Relevant response codes.
- Scanner evidence.
- Manual observations.

Evidence must be traceable to the assessment.

##### 4. Steps to Reproduce

Provide numbered reproduction steps.

Only include steps supported by actual testing.

For sensitive or destructive operations, describe the safe test procedure without publishing dangerous payloads or credentials.

##### 5. Impact

Explain the technical consequences.

Examples may include:

- Unauthorized data access.
- Exposure of sensitive information.
- Unauthorized modification.
- Privilege escalation.
- Account compromise.
- Service disruption, where actually demonstrated.

##### 6. Business Impact

Explain the practical organizational consequences.

Examples:

- Customer data exposure.
- Regulatory or contractual exposure.
- Financial loss.
- Reputation damage.
- Operational disruption.
- Unauthorized access to business functions.

Do not claim a specific legal or regulatory violation without sufficient evidence.

##### 7. Likelihood and Risk

Explain the conditions required for exploitation.

Include the selected severity and its justification.

##### 8. Root Cause

Describe the likely underlying cause when it can be established.

If the root cause cannot be established from external testing, state that further code or configuration review is required.

##### 9. Remediation

Provide actionable remediation instructions.

Remediation must be relevant to the actual vulnerability.

Prefer specific engineering guidance over generic statements such as "improve security."

For example, for broken access control:

- Enforce server-side authorization for every protected object.
- Verify that the authenticated user owns or is authorized to access the requested resource.
- Apply deny-by-default authorization.
- Avoid relying on client-side access controls.
- Add automated cross-user authorization tests.
- Review other endpoints using the same authorization logic.

##### 10. References

Include applicable official references, such as:

- OWASP guidance.
- CWE identifiers.
- CVE records.
- Vendor advisories.
- Relevant security documentation.

##### 11. Retest Status

Include:

- Not Retested.
- Fixed.
- Still Vulnerable.
- Partially Fixed.
- Not Reproducible.

Include retest date and evidence if available.

---

Repeat this structure for every reportable finding.

Do not generate fictional example findings in real assessment reports.

### Section 11: Remediation Roadmap

Group remediation recommendations by priority.

Example:

**Immediate Priority**

- Address confirmed critical and high-risk vulnerabilities.

**Short-Term Priority**

- Resolve medium-risk weaknesses.
- Improve application configuration.
- Correct authentication and authorization weaknesses.

**Long-Term Improvements**

- Improve secure development practices.
- Introduce automated security testing.
- Improve logging and monitoring.
- Strengthen dependency management.

The roadmap must be based on actual findings and their risk.

Do not invent remediation deadlines. Allow the reviewer to configure target dates.

### Section 12: Conclusion

Include:

- Assessment completion status.
- Overall findings summary.
- Major unresolved risks.
- Testing limitations.
- Recommendations for retesting.

Use careful language.

A clean scan does not prove that the application is secure.

### Section 13: Appendices

Include:

- Tool inventory.
- Tool versions.
- Testing dates.
- OWASP category mapping.
- CVE references.
- CWE references.
- Evidence index.
- Glossary.
- Assessment limitations.
- Relevant technical observations.

## 11.4 PDF design requirements

The exported PDF must look like a professional security consulting deliverable.

Design requirements:

- A4 page size.
- Professional cover page.
- Consistent fonts.
- Consistent margins.
- Proper headings.
- Readable tables.
- Clear severity indicators.
- Page numbers.
- Header and footer.
- Document classification in footer.
- Table of contents.
- Evidence screenshots.
- Proper image scaling.
- Consistent spacing.
- No clipped text.
- No overlapping content.
- No broken tables.
- No empty sections unless clearly marked not applicable.
- No placeholder values in final reports.

Use page breaks appropriately.

Long findings must continue correctly across pages.

The PDF must remain readable when printed.

Use a restrained professional color palette. Severity colors should be consistent throughout the report.

## 11.5 PDF export interface

The Reports page must support:

- Generate Full Technical Report.
- Generate Executive Summary.
- Preview Report.
- Export PDF.
- Download PDF.
- View Previous Report Versions.
- Regenerate Report.

The user must be able to select which assessment and report type to export.

Allow report metadata configuration before generation.

A report should record:

- Assessment ID.
- Report ID.
- Version.
- Generated timestamp.
- File hash.
- Report type.

Do not overwrite historical reports without preserving version history.

## 11.6 PDF validation

Before allowing download, validate:

- The PDF file exists.
- The PDF is readable.
- Required sections are present.
- The report references the correct assessment.
- Finding counts are consistent.
- Evidence files are available.
- No unresolved placeholders remain.
- Sensitive data is masked.
- Page numbering is correct.

If generation fails, return an understandable error and preserve the assessment data.

---

# 12. API Design

Use versioned REST endpoints under `/api/v1`.

Suggested endpoints:

## Health

```
GET /api/v1/health
GET /api/v1/tools/status
```

## Assessments

```
GET    /api/v1/assessments
POST   /api/v1/assessments
GET    /api/v1/assessments/{id}
PATCH  /api/v1/assessments/{id}
DELETE /api/v1/assessments/{id}
```

Deletion should be guarded. Do not delete assessment data while jobs are running.

Prefer archival or soft deletion where appropriate.

## Scope

```
GET    /api/v1/assessments/{id}/scope
POST   /api/v1/assessments/{id}/scope
PATCH  /api/v1/assessments/{id}/scope/{scope_id}
DELETE /api/v1/assessments/{id}/scope/{scope_id}
POST   /api/v1/assessments/{id}/scope/validate
```

## Scans

```
POST /api/v1/assessments/{id}/scans
GET  /api/v1/assessments/{id}/scans
GET  /api/v1/scans/{job_id}
POST /api/v1/scans/{job_id}/cancel
GET  /api/v1/scans/{job_id}/logs
```

## Findings

```
GET    /api/v1/findings
POST   /api/v1/findings
GET    /api/v1/findings/{id}
PATCH  /api/v1/findings/{id}
DELETE /api/v1/findings/{id}
POST   /api/v1/findings/{id}/validate
POST   /api/v1/findings/{id}/retest
```

## Evidence

```
GET  /api/v1/findings/{id}/evidence
POST /api/v1/findings/{id}/evidence
GET  /api/v1/evidence/{id}
```

## Reports

```
GET  /api/v1/reports
POST /api/v1/assessments/{id}/reports
GET  /api/v1/reports/{id}
GET  /api/v1/reports/{id}/download
POST /api/v1/reports/{id}/regenerate
```

## Coverage

```
GET /api/v1/assessments/{id}/coverage
GET /api/v1/standards
```

Use Pydantic schemas for every request and response.

Validate IDs, inputs, enums, lengths, file types, file sizes, and URLs.

Do not expose unrestricted filesystem paths through API responses.

---

# 13. Background Job Management

Scanning may take several minutes or longer.

Do not execute long-running scans directly inside normal API request handlers.

Implement a background job manager.

For the initial local single-user deployment, use a controlled Python asyncio-based execution model.

Requirements:

- Persist job status.
- Track execution time.
- Track module progress.
- Track tool output.
- Capture failures.
- Support cancellation.
- Apply timeouts.
- Limit concurrent jobs.
- Recover stale jobs after application restart.
- Avoid duplicate execution.
- Preserve assessment state.

Use a job abstraction so a separate worker process can be introduced later without redesigning the application.

For live progress, use WebSockets or polling.

The frontend must not rely on a page refresh to discover whether a scan has completed.

---

# 14. External Tool Integration

All external scanners must be integrated through adapters.

Every adapter must follow a consistent interface.

Example:

```
class BaseScannerAdapter:

    def check_availability(self):
        raise NotImplementedError

    def get_version(self):
        raise NotImplementedError

    def validate_configuration(self, config):
        raise NotImplementedError

    async def execute(self, target, config):
        raise NotImplementedError

    def parse_output(self, output):
        raise NotImplementedError

    def normalize_findings(self, parsed_output):
        raise NotImplementedError
```

The actual implementation may use abstract base classes, protocols, or equivalent Python structures.

Each adapter must:

1. Verify tool availability.
2. Retrieve the installed version.
3. Validate its configuration.
4. Validate target scope.
5. Construct safe arguments.
6. Execute the tool.
7. Capture output.
8. Handle errors.
9. Parse output.
10. Normalize results.
11. Record execution metadata.

Never assume an external tool is installed.

Never fabricate successful execution results.

The application must remain usable for custom Python checks even when some optional external tools are missing.

---

# 15. Settings

Create a Settings page.

Allow configuration of:

- Application theme.
- Data storage directory.
- Default scan profile.
- Request rate limits.
- Timeout settings.
- Maximum concurrent jobs.
- Tool executable locations.
- Tool availability.
- Report organization metadata.
- Report logo.
- Default report classification.
- CVE intelligence update preferences.
- Log retention.
- Evidence retention.

Sensitive settings must not be exposed in frontend responses.

Provide a Restore Defaults function with confirmation.

---

# 16. Logging and Error Handling

Use Python's logging module.

Create structured logs for:

- Application startup.
- Database operations.
- Assessment creation.
- Scope validation.
- Job execution.
- Scanner execution.
- Result parsing.
- Finding validation.
- Evidence storage.
- Report generation.
- Errors and exceptions.

Logs must not contain:

- Passwords.
- API keys.
- Authentication cookies.
- Session tokens.
- Sensitive personal data.
- Full authorization headers.

Use appropriate log levels:

- DEBUG.
- INFO.
- WARNING.
- ERROR.
- CRITICAL.

Show understandable error messages in the frontend.

Keep technical tracebacks in protected local logs.

---

# 17. Testing Strategy

Do not consider the application complete merely because it starts.

Implement automated tests.

## 17.1 Unit tests

Test:

- URL parsing.
- Scope validation.
- CIDR validation.
- Redirect validation.
- Finding normalization.
- Duplicate detection.
- Severity calculation.
- Evidence sanitization.
- CVE version matching.
- Report data generation.
- PDF validation.

## 17.2 Integration tests

Test:

- FastAPI routes.
- Database operations.
- Assessment creation.
- Job scheduling.
- Tool adapter parsing.
- Finding persistence.
- Evidence persistence.
- Report generation.
- Report download.

Use mocked tool execution for most integration tests.

Do not require external scanners to be installed just to run the standard test suite.

## 17.3 Security tests

Test:

- Arbitrary command execution prevention.
- Shell injection prevention.
- Out-of-scope target rejection.
- Redirect escape prevention.
- SSRF protection.
- Path traversal protection.
- Unauthorized evidence access.
- File upload validation.
- Sensitive data masking.
- Malformed input handling.
- Concurrent job limits.

## 17.4 End-to-end tests

Verify the following complete workflow:

1. Launch the application.
2. Create an assessment.
3. Add an authorized target.
4. Define scope.
5. Validate scope.
6. Select a passive scan profile.
7. Start the assessment.
8. View progress.
9. Complete a test scan.
10. View findings.
11. Create a manual finding.
12. Add evidence.
13. Validate the finding.
14. Generate an executive summary.
15. Generate a technical PDF.
16. Download the PDF.
17. Reopen the PDF.
18. Verify its sections and contents.

## 17.5 Safe test targets

Use local intentionally vulnerable applications during development.

Recommended:

- OWASP Juice Shop.
- DVWA.

Run them in a local, isolated environment.

Do not use public websites as development targets.

All integration testing against real systems requires explicit authorization.

---

# 18. Development Roadmap

Build the project in phases.

The complete architecture must be understood before implementation begins.

Do not try to implement every scanner simultaneously.

## Phase 1: Foundation

Build:

- Project structure.
- FastAPI backend.
- React frontend.
- SQLite database.
- SQLAlchemy models.
- Alembic migrations.
- Local application startup.
- Dashboard shell.
- Assessment creation.
- Assessment listing.
- Basic settings.
- API health checks.

**Completion criteria:**

A user can launch the application, create an assessment, save it, and view it again after restarting the application.

No scanner integration is required yet.

## Phase 2: Scope and Assessment Management

Build:

- Scope manager.
- URL validator.
- Domain and IP allowlists.
- Exclusion rules.
- Redirect validation.
- Authorization confirmation.
- Assessment configuration snapshots.
- Background job manager.
- Progress tracking.
- Cancellation.
- Activity logs.

**Completion criteria:**

An assessment can be created, validated, started, monitored, and canceled safely.

No scanner may run outside the approved scope.

## Phase 3: Reconnaissance and Mapping

Build:

- Subfinder adapter.
- httpx adapter.
- Technology detection.
- Katana adapter.
- Endpoint mapper.
- Sitemap and robots.txt discovery.
- Asset database.
- Endpoint database.
- Reconnaissance UI.

**Completion criteria:**

The application can perform authorized discovery and display its actual results.

Missing tools must be reported accurately.

## Phase 4: Configuration and Vulnerability Assessment

Build:

- Security header checks.
- Cookie checks.
- CORS checks.
- TLS assessment.
- Redirect checks.
- Directory exposure checks.
- Information disclosure checks.
- OWASP ZAP integration.
- Nuclei integration.
- Scan profiles.
- Normalized findings.

**Completion criteria:**

The platform can execute controlled security checks and store normalized potential findings.

Active scanning must be explicitly controlled.

## Phase 5: CVE Intelligence and Manual Validation

Build:

- NVD integration.
- CISA KEV integration.
- Version matching.
- Historical vulnerability catalogue.
- Finding validation workflow.
- False-positive management.
- Manual findings.
- Manual reproduction notes.
- Evidence management.
- Retest tracking.

**Completion criteria:**

A user can investigate, validate, reject, and retest findings while retaining the original scanner evidence.

## Phase 6: Reporting

Build:

- Executive summary generator.
- Full technical report generator.
- PDF cover page.
- Document control.
- Table of contents.
- Assessment scope.
- Methodology.
- Risk summary.
- OWASP coverage.
- Detailed vulnerability findings.
- Impact and remediation sections.
- Appendices.
- Evidence embedding.
- Report versioning.
- PDF validation.
- Download functionality.

**Completion criteria:**

A completed assessment can produce a professional PDF containing actual findings, evidence, impacts, severity, remediation, testing scope, and limitations.

The report must be readable and printable.

## Phase 7: Testing and Hardening

Build:

- Full automated test suite.
- End-to-end workflow tests.
- Security tests.
- Error handling improvements.
- Resource limits.
- Application recovery.
- Installation scripts.
- Documentation.
- Final UI improvements.

**Completion criteria:**

The entire application can be installed and used locally, with reliable assessment management, safe execution, persistent results, and working PDF exports.

---

# 19. Important Engineering Rules

These rules apply throughout development.

### Rule 1: No AI

Do not introduce any AI or LLM dependency.

### Rule 2: No fake functionality

Do not create buttons that do nothing.

Do not use fake scanner output.

Do not use hardcoded vulnerability counts.

Do not generate fabricated evidence.

### Rule 3: No premature scanner implementation

Build the assessment lifecycle first.

A working assessment system with two reliable checks is better than fifteen disconnected scanner modules.

### Rule 4: Safety before scanning

Scope validation must happen before every scanner execution.

### Rule 5: Deterministic results

Every vulnerability rule must have documented detection logic.

The same input and configuration should produce reproducible results, subject to changes in the target and external intelligence.

### Rule 6: Findings require evidence

A finding must have traceable supporting evidence.

A scanner alert is not automatically a confirmed vulnerability.

### Rule 7: Coverage transparency

The system must distinguish between tested, not tested, manually reviewed, failed, and not applicable categories.

### Rule 8: Report accuracy

The PDF must use stored assessment data.

It must never invent results to make the report look complete.

### Rule 9: Modular code

Keep scanner integrations separate from orchestration, parsing, database access, and reporting.

### Rule 10: Maintainability

Use:

- Type hints.
- Pydantic models.
- Clear interfaces.
- Small functions.
- Structured logging.
- Automated tests.
- Database migrations.
- Documentation.

Avoid giant files containing unrelated application logic.

### Rule 11: No unnecessary complexity

Do not add microservices, Kubernetes, Redis, cloud dependencies, or enterprise authentication to the first version unless a demonstrated requirement makes them necessary.

### Rule 12: Work in verified increments

After every phase:

- Run tests.
- Fix failures.
- Update documentation.
- Verify the feature manually.
- Do not proceed with a broken foundation.

---

# 20. Definition of Done

The project is considered ready for its first usable release only when all of the following work.

## Application

- Local application starts successfully.
- Frontend communicates with backend.
- Database persists data.
- Application can restart without losing assessments.
- Dashboard displays actual data.
- Assessment creation works.
- Assessment details work.

## Scope and safety

- Target validation works.
- Scope allowlists work.
- Exclusions work.
- Redirect validation works.
- Out-of-scope targets are rejected.
- Tool execution uses safe arguments.
- Timeouts and cancellation work.
- Logs do not expose credentials.

## Scanning

- Tool availability detection works.
- Passive checks work.
- Reconnaissance works.
- Endpoint discovery works.
- At least one scanner integration works.
- Scanner output is parsed.
- Findings are normalized.
- Failed modules are clearly identified.

## Findings

- Findings can be viewed.
- Findings can be filtered.
- Manual findings can be created.
- Validation statuses work.
- Evidence can be attached.
- Remediation can be recorded.
- Retest status can be recorded.

## Reporting

- Executive summary PDF works.
- Full technical VAPT PDF works.
- Cover page works.
- Table of contents works.
- Scope and methodology are included.
- Severity summary is accurate.
- OWASP coverage is included.
- Detailed findings are included.
- Impacts are included.
- Remediations are included.
- Evidence is embedded.
- Sensitive data is masked.
- Page numbers work.
- No clipped tables or text.
- Report versioning works.
- PDF downloads successfully.

## Documentation

- README is accurate.
- Installation guide exists.
- Architecture documentation exists.
- Security model is documented.
- Tool integration is documented.
- Report format is documented.
- Development instructions are documented.

---

# 21. Official Technical References

Use official documentation as the source of truth for implementation.

Do not invent scanner flags, tool behavior, API methods, or vulnerability definitions.

### OWASP

- OWASP Top 10:2025: [https://top10.owasp.org/2025/](https://top10.owasp.org/2025/)
- OWASP Web Security Testing Guide: [https://owasp.org/www-project-web-security-testing-guide/](https://owasp.org/www-project-web-security-testing-guide/)
- OWASP WSTG latest documentation: [https://wstg.owasp.org/latest/](https://wstg.owasp.org/latest/)
- OWASP Juice Shop: [https://owasp.org/www-project-juice-shop/](https://owasp.org/www-project-juice-shop/)
- DVWA: [https://github.com/digininja/DVWA](https://github.com/digininja/DVWA)

### Security tools

- OWASP ZAP: [https://www.zaproxy.org/docs/](https://www.zaproxy.org/docs/)
- ZAP Automation Framework: [https://www.zaproxy.org/docs/automate/automation-framework/](https://www.zaproxy.org/docs/automate/automation-framework/)
- Nuclei: [https://docs.projectdiscovery.io/tools/nuclei/overview](https://docs.projectdiscovery.io/tools/nuclei/overview)
- Nmap: [https://nmap.org/book/man.html](https://nmap.org/book/man.html)
- Subfinder: [https://docs.projectdiscovery.io/tools/subfinder/overview](https://docs.projectdiscovery.io/tools/subfinder/overview)
- httpx: [https://docs.projectdiscovery.io/tools/httpx/overview](https://docs.projectdiscovery.io/tools/httpx/overview)
- Katana: [https://docs.projectdiscovery.io/tools/katana/overview](https://docs.projectdiscovery.io/tools/katana/overview)
- testssl.sh: [https://testssl.sh/](https://testssl.sh/)

### Vulnerability intelligence

- NVD: [https://nvd.nist.gov/](https://nvd.nist.gov/)
- CISA Known Exploited Vulnerabilities: [https://www.cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

### Severity and assessment methodology

- FIRST CVSS v4.0: [https://www.first.org/cvss/v4.0/](https://www.first.org/cvss/v4.0/)
- NIST SP 800-115: [https://csrc.nist.gov/pubs/sp/800/115/final](https://csrc.nist.gov/pubs/sp/800/115/final)

---

# 22. Final Project Instruction

LocalVAPT must be developed as a complete, modular, locally hosted security assessment application.

The main priority is not the number of scanners integrated. The priority is building a reliable end-to-end workflow.

A successful first release must allow a user to:

1. Launch the application locally.
2. Create an authorized assessment.
3. Define and validate the target scope.
4. Select an assessment profile.
5. Run reconnaissance and security checks.
6. Monitor assessment progress.
7. Review discovered findings.
8. Validate findings.
9. Attach evidence.
10. Record technical and business impact.
11. Add remediation recommendations.
12. Generate a professional VAPT report.
13. Export that report as a PDF.
14. Reopen the assessment and its historical report later.

The application must be honest about what it has tested and what it has not tested.

It must prioritize safety, reproducibility, evidence, maintainability, and accurate reporting over superficial feature count.

**Build a working security assessment platform, not a collection of disconnected scanner wrappers.**

# **Instructions to give Kiro**

Give Kiro the README above and then give it this separate implementation instruction. The README defines *what to build*. This instruction defines *how Kiro should work*.

# Kiro Implementation Instructions: LocalVAPT

You are responsible for implementing the LocalVAPT project described in the root README.md.

Treat README.md as the primary product and architecture specification.

Your job is to build the actual working application, not just generate a project structure or documentation.

## 1. Before writing code

First inspect the repository.

Determine:

- Whether the repository is empty or contains existing code.
- Which operating system is being used.
- Which Python version is available.
- Which Node.js version is available.
- Whether Git is initialized.
- Whether required development dependencies are installed.

Read the complete README.md.

Create a development plan in:

`docs/IMPLEMENTATION_PLAN.md`

The plan must map the README requirements to implementation tasks.

Identify dependencies, platform-specific limitations, and integration risks.

Do not silently remove requirements.

If a requirement cannot be implemented as specified, document the reason and propose the smallest compatible alternative.

## 2. Work in phases

Implement the roadmap in README.md in the specified order.

Do not attempt to write the entire application in one generation pass.

For each phase:

1. Inspect the existing code.
2. Identify the files that need to be created or modified.
3. Implement the feature.
4. Add automated tests.
5. Run the tests.
6. Fix errors.
7. Update documentation.
8. Verify the feature works.
9. Update `docs/IMPLEMENTATION_PLAN.md`.
10. Summarize what was completed and what remains.

Do not start the next phase while the current phase has critical failing tests.

## 3. Avoid fabricated implementation

Never:

- Create fake scan results.
- Hardcode dashboard statistics.
- Generate sample findings as real assessment results.
- Pretend an unavailable tool executed successfully.
- Return a successful API response when the underlying operation failed.
- Implement buttons without real functionality.
- Create empty placeholder modules and claim they are implemented.
- Claim a test passed without executing it.

If a feature is not implemented, mark it as not implemented.

Use clearly labeled test fixtures only inside automated tests.

## 4. Architecture enforcement

Keep these responsibilities separate:

- Frontend presentation.
- API routes.
- Business logic.
- Assessment orchestration.
- Scope validation.
- Scanner adapters.
- Finding normalization.
- Database access.
- Evidence storage.
- PDF reporting.

Do not put all logic inside FastAPI route handlers.

Do not let scanner modules write arbitrary database queries directly.

Use service classes and repository abstractions where they materially improve separation.

Keep the application understandable and maintainable.

## 5. Scanner integration rules

Before implementing an external tool adapter:

1. Check the tool's official documentation.
2. Verify the installed version.
3. Confirm the correct command syntax.
4. Confirm the output format.
5. Implement a safe argument builder.
6. Add a parser using real representative output fixtures.
7. Add error handling.
8. Add unit tests.
9. Add scope validation before execution.

Do not invent command-line flags or API methods.

Do not assume that all external tools are available on Windows.

Create a tool availability check and provide installation guidance.

If an integration cannot be completed because the executable is missing, finish the adapter and its tests using representative fixtures, but report the integration as unavailable at runtime.

Never claim a real scan was completed when only mocked tests ran.

## 6. Safety requirements

These requirements are mandatory:

- Bind to 127.0.0.1 by default.
- Require authorization confirmation.
- Validate target scope before every scan.
- Prevent out-of-scope redirects.
- Prevent arbitrary command execution.
- Use subprocess argument arrays.
- Never use shell=True.
- Apply execution timeouts.
- Limit concurrency.
- Limit requests.
- Support cancellation.
- Sanitize credentials and sensitive evidence.
- Disable destructive and denial-of-service testing.
- Disable brute-force testing.
- Do not automatically exploit CVEs.
- Do not automatically scan discovered subdomains unless explicitly authorized.

If a safety check fails, stop execution and explain why.

Do not bypass safety restrictions to make a scan appear successful.

## 7. Database requirements

Implement real database models and migrations.

Use SQLAlchemy and Alembic.

Persist assessments, scope, scan jobs, findings, evidence, coverage, reports, and activity logs.

Do not use frontend local storage as the primary database.

Do not store passwords in plaintext.

Use database transactions where appropriate.

Add tests for database persistence and application restart behavior.

## 8. Frontend requirements

Build the actual React application.

Every button and form must perform a real action.

Use the API as the source of truth.

Do not hardcode dashboard values.

Add:

- Loading states.
- Empty states.
- Error states.
- Confirmation dialogs for destructive actions.
- Form validation.
- Clear scan progress.
- Clear tool availability status.
- Clear finding validation status.

Keep the design minimal and professional.

## 9. Reporting requirements

PDF reporting is a required deliverable.

Use ReportLab.

Build reusable report components rather than generating the entire PDF in one giant function.

The report must be populated from database records.

Implement both:

- Executive Summary PDF.
- Full Technical VAPT PDF.

Validate the final PDF.

Test long findings, long tables, missing evidence, page breaks, image scaling, and multiple findings.

Do not insert placeholder findings into real reports.

If a finding lacks impact or remediation information, show that the information requires reviewer input rather than inventing it.

## 10. Testing requirements

Run:

- Python unit tests.
- Python integration tests.
- Frontend tests.
- API tests.
- Security tests.
- PDF generation tests.

Use mocks for external tools where appropriate.

Use OWASP Juice Shop or DVWA in a local isolated test environment for controlled integration testing.

Do not test against arbitrary public websites.

## 11. Documentation requirements

Keep the following files updated:

- README.md
- docs/IMPLEMENTATION_PLAN.md
- docs/ARCHITECTURE.md
- docs/INSTALLATION.md
- docs/SECURITY_MODEL.md
- docs/SCANNER_INTEGRATION.md
- docs/VULNERABILITY_COVERAGE.md
- docs/REPORT_FORMAT.md
- docs/API.md

Document actual behavior, not intended behavior.

## 12. Git requirements

Use meaningful commits when Git is available.

Do not overwrite existing user work.

Do not commit:

- `.env` files.
- Credentials.
- Session cookies.
- Private keys.
- Assessment evidence containing sensitive information.
- Local databases.
- Generated reports.
- Temporary scanner output.

Ensure `.gitignore` protects these files.

Do not push to a remote repository unless explicitly instructed.

## 13. Completion reporting

At the end of each phase, provide:

- What was implemented.
- Files created.
- Files modified.
- Tests executed.
- Test results.
- Known limitations.
- Missing external dependencies.
- Next implementation phase.

Never mark a feature complete unless it has been implemented and verified.

## Final instruction

Start by reading README.md and inspecting the repository.

Create the implementation plan.

Then implement Phase 1.

Do not skip ahead to scanner integrations before the assessment foundation, database, API, and frontend are working.

The final objective is a functional, safe, locally hosted VAPT application with evidence-backed findings and professional PDF report generation.

Do not substitute a mockup, prototype, or collection of placeholder files for the actual application.

## **A few decisions I want you to understand before handing this over**

There are three places where Kiro will be particularly tempted to take shortcuts.

**1. OWASP coverage is not the same as scanner coverage.**

The OWASP Top 10:2025 has ten risk categories, but some require business-logic testing, multiple accounts, source-code access, or manual investigation. The application must show coverage honestly instead of claiming that it tested all ten because ZAP completed a scan.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://top10.owasp.org\&sz=32)

OWASP Top 10:2025+2



**2. CVE matching is not vulnerability confirmation.**

A detected software version matching a CVE's affected range is a lead, not proof. The platform needs evidence and validation before upgrading that result to a confirmed vulnerability.

**3. The PDF is a product feature, not a print button.**

The report generator needs its own data model, formatting logic, validation and tests. CVSS v4.0 should preserve the score and vector, and the methodology should be documented.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://www.first.org\&sz=32)

first.org+2



### **My recommended build order**

1. **First: Get the foundation running.**

   Dashboard, assessment creation, SQLite persistence, scope management and job tracking.
2. **Second: Make one complete assessment work.**

   Start with passive HTTP checks, security headers, cookies and TLS.
3. **Third: Add the major scanner integrations.**

   ZAP first, then Nuclei, followed by reconnaissance tools.
4. **Fourth: Build the findings and validation workflow.**

   This is where raw scanner output becomes useful assessment data.
5. **Fifth: Build the professional PDF reporting engine.**

   Generate both executive and technical reports from actual stored findings.
6. **Finally: Harden and test the complete workflow.**

   Use Juice Shop and DVWA locally before using any company application.

**One final warning:** Do not let Kiro report that it has completed the entire project after generating the directory structure and a dashboard. The real milestone is this: create an assessment, scan an authorized test application, produce evidence-backed findings, validate them, and export a technically accurate PDF. Until that complete workflow works, the application is not finished.