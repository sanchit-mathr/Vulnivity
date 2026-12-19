# Vulnivity — Product Vision, Architecture and Future Direction

> A local-first, integrated web application penetration testing workspace for security professionals.

**Document purpose:** Define what Vulnivity is intended to become, the architectural principles that guide its evolution, and the relationship between its existing foundation and future capabilities. This is a vision document, not a release checklist, defect report or claim of current feature completeness.

**Repository baseline:** [Vulnivity, dev2, bb9ab46](https://github.com/sanchit-mathr/Vulnivity/tree/bb9ab46baa0101187fe24d73d0a93af00f52b657), reviewed 17 December 2026.

## 1. Vision

Vulnivity aims to provide a unified environment in which a penetration tester can conduct an authorized web application security assessment from initial reconnaissance to final reporting. Rather than repeatedly switching between command-line utilities, intercepting proxies, browser sessions, spreadsheets and reporting applications, the tester should be able to manage the engagement and its accumulated security knowledge within one workspace.

The objective is not to reinvent established security tools. It is to integrate them through a consistent architecture, connect their outputs, preserve their evidence and make the results useful for subsequent human investigation.

Over time, Vulnivity should evolve from a sequential assessment orchestrator into an interactive, context-aware penetration testing platform. Automation should reduce repetitive work while leaving the security professional responsible for scope, testing decisions, validation and conclusions. Artificial intelligence may eventually assist that process, but the core platform must remain useful without it.

## 2. Intended users and positioning

The primary users are penetration testers, application security engineers, VAPT consultants, authorized bug bounty researchers and security practitioners working in controlled laboratories.

Vulnivity is not designed primarily as a QA automation product, a compliance checklist, a network monitoring system or an autonomous exploitation framework. It may support security regression testing and standards mapping, but these are secondary benefits of the penetration testing workflow.

Its intended differentiation is continuity across the engagement: a discovered asset becomes part of an attack surface; an endpoint becomes a candidate for investigation; an observation becomes a reviewable finding; validated evidence becomes part of a report. The value is in those relationships, not the number of scanners installed.

## 3. Product workflow

```mermaid
flowchart LR
    A[Engagement and scope] --> B[Reconnaissance]
    B --> C[Attack surface mapping]
    C --> D[Prioritization]
    D --> E[Security testing]
    E --> F[Manual investigation and validation]
    F --> G[Evidence and findings]
    G --> H[Reporting and retesting]
    F --> C
    H --> D
```

### 3.1 Engagement and scope

Create an assessment, record authorization and rules of engagement, define permitted hosts and paths, exclusions, testing windows, permitted techniques and traffic limits. Scope must remain an enforceable boundary throughout the assessment, not merely a checkbox in the UI.

### 3.2 Reconnaissance

Collect information about authorized assets, reachable web services, technologies and relevant infrastructure. Preserve source, timestamp and confidence for each observation. Discovered assets are candidates, not automatic additions to authorized scope.

### 3.3 Attack surface mapping and prioritization

Build a structured inventory of hosts, services, endpoints, HTTP methods, parameters, forms, APIs, authentication boundaries and technologies. Connect observations from different tools to the same entities. Prioritize investigation using exposure, sensitivity, evidence quality and tester-defined context rather than treating every discovered URL equally.

### 3.4 Security testing

Support built-in configuration checks and approved external security tools through a common execution interface. The tester should be able to choose a complete assessment, an individual module or an approved workflow, and understand which tests were attempted, completed, skipped or unavailable.

### 3.5 Manual investigation and validation

Provide a workspace for reviewing requests, responses, scanner observations and evidence; recording hypotheses and manual test results; and integrating with established manual testing tools. Automated observations must not be promoted to confirmed vulnerabilities without adequate evidence and review.

### 3.6 Reporting and retesting

Generate technical and executive deliverables from reviewed findings and their evidence. Retain report versions and compare assessments to track remediation, recurring findings and coverage changes. A clean scan is not proof of a secure application.

## 4. Existing foundation

The reviewed development branch already provides a meaningful starting point. The following describes source-level capabilities, not a certification of live operation.

| Domain | Existing foundation | Intended evolution |
| --- | --- | --- |
| Application | React/Vite frontend, FastAPI backend, local SQLite storage | Cohesive engagement-centric workspace |
| Assessment management | Assessment records, scope, authorization, profiles, background jobs and progress | Configurable workflows and granular policy enforcement |
| Reconnaissance | Subfinder, HTTPX and Nmap adapter/module code | Unified asset inventory and approved multi-asset workflows |
| Mapping | Katana, robots.txt, sitemap parsing and technology detection | Rich endpoint, parameter, API and authentication context |
| Security checks | Headers, cookies, CORS, redirects and disclosure checks | Explicit test catalog and broader reviewed coverage |
| External scanning | ZAP, Nuclei and testssl.sh integration code; Nuclei category preferences | Independently executable, observable tool integrations |
| Intelligence | NVD and CISA KEV integration code | Evidence-backed affected-version assessment and prioritization |
| Validation | Manual findings, review status, evidence, retest records and ZAP JSON import API | Interactive manual testing workspace and cross-tool correlation |
| Reporting | Technical and executive PDFs, versioning, download and comparison API | Flexible, evidence-driven engagement deliverables |
| AI | Not established as an implemented capability in this review | Optional future analysis and decision-support layer |

The repository documents historical tests and local persistence checks, but explicitly qualifies live scanner execution as unverified. Adapter presence does not establish operational coverage. In particular, the current orchestrator is primarily sequential and several operations focus on the primary target rather than an entire discovered attack surface. These are distinctions between the foundation and the intended architecture, not the focus of this document.

## 5. Target architecture

The following is a proposed logical architecture. It does not describe a fully implemented system or require a rewrite into microservices.

```mermaid
flowchart TD
    UI[Security workspace UI] --> API[Application API]
    API --> ENG[Engagement and scope service]
    API --> ORCH[Workflow orchestrator]
    API --> REVIEW[Investigation and review service]
    ENG --> POLICY[Authorization and execution policy]
    ORCH --> POLICY
    POLICY --> RUN[Controlled execution runtime]
    RUN --> ADAPT[Tool adapter registry]
    ADAPT --> TOOLS[External tools and native checks]
    TOOLS --> INGEST[Parsing and normalization]
    INGEST --> GRAPH[Attack surface and finding model]
    GRAPH --> REVIEW
    REVIEW --> EVID[Evidence and audit storage]
    GRAPH --> REPORT[Reporting and comparison]
    EVID --> REPORT
    GRAPH -. approved context .-> AI[Optional future AI analysis]
    AI -. recommendations .-> REVIEW
```
read image at "C:\Users\sanchit mathur\Downloads\mermaid-diagram.png"
### 5.1 Presentation layer

The UI should organize the tester's work around engagements, not individual tool dashboards. Proposed views include scope and assessment setup, asset inventory, attack surface explorer, workflow execution, tool readiness, manual investigation, findings, evidence, reporting and historical comparisons. A future AI panel should be optional and should not displace the underlying evidence.

### 5.2 Application and domain layer

FastAPI can remain the application boundary. Domain services should own engagement state, scope, assets, endpoints, findings, evidence, reporting and tool configuration. Business rules should live in reusable backend services rather than being duplicated across UI pages or individual adapters.

### 5.3 Workflow and policy layer

Evolve the existing orchestrator toward composable stages with declared inputs, outputs, prerequisites and execution permissions. Independent tasks should be independently observable; failure of an optional tool should not erase unrelated coverage. The policy layer must enforce authorization, target scope, technique permissions, request limits and cancellation before execution. Workflow definitions are proposed future capabilities, not current guarantees.

### 5.4 Tool integration layer

Use a stable adapter contract covering tool identity, version, installation and readiness checks, supported capabilities, required permissions, execution lifecycle, structured results, error states and evidence provenance. Distinguish installed, configured, reachable and operationally verified states. Keep tool-specific implementation details behind adapters so the product can evolve without coupling every feature to a particular executable.

### 5.5 Data and evidence layer

Keep a canonical assessment model linking engagement, scope, asset, service, technology, endpoint, parameter, observation, finding, evidence, job and report. A finding may have several observations from different sources. Preserve original provenance and review decisions even when duplicate observations are consolidated. A relational model is sufficient initially; graph-style navigation does not require a graph database.

SQLite remains appropriate for a local single-user application. Consider a different storage engine only when concurrency, scale or collaboration requirements justify it. Evidence files and reports should remain associated with their records, with controlled access, redaction and integrity metadata.

### 5.6 Execution and observability

Record what was requested, what actually ran, what returned, what failed and what was not tested. Preserve tool versions, relevant configuration, timing, coverage and stable diagnostic codes. Distinguish measured zero results from missing results. Logs should support debugging without exposing credentials or sensitive evidence unnecessarily.

## 6. Tool ecosystem and integration strategy

| Capability | Existing or candidate tools | Direction |
| --- | --- | --- |
| Asset discovery | Subfinder; future Amass evaluation | Structured, scope-aware asset discovery |
| Web service discovery | ProjectDiscovery HTTPX; Nmap | Service and reachability context |
| Crawling and mapping | Katana; future approved content discovery tools such as FFUF or dirsearch | Endpoint inventory and coverage |
| Technology identification | Existing fingerprinting; possible Wappalyzer integration | Technology context with confidence |
| Vulnerability observations | Nuclei, OWASP ZAP | Controlled detection and normalized evidence |
| TLS configuration | testssl.sh | Transport security assessment |
| Manual web testing | Future Burp Suite interoperability | Import/export and tester-controlled investigation |
| Vulnerability intelligence | NVD, CISA KEV | Relevant candidate vulnerabilities, not automatic confirmation |

New integrations should be justified by a distinct workflow need. Evaluate platform compatibility, maintenance, licensing, distribution rights, output stability and security implications. Burp Suite interoperability depends on edition and supported interfaces; do not assume unrestricted automation APIs. Specialized active testing capabilities, if introduced, must remain explicitly authorized and bounded. Destructive testing, credential stuffing and unrestricted autonomous exploitation are outside the product direction.

## 7. Future AI direction

AI is a possible later enhancement, not a present implementation requirement or the foundation of Vulnivity. The application must first produce reliable structured data, trustworthy evidence and enforceable execution boundaries.

Potential future capabilities include:

- Summarizing reconnaissance and explaining relationships between assets, technologies and endpoints.
- Identifying gaps in coverage and suggesting relevant manual investigation areas.
- Correlating observations across tools and proposing duplicate groups for review.
- Assisting with evidence interpretation, severity reasoning and remediation research.
- Drafting finding descriptions and report sections grounded in recorded evidence.
- Providing a conversational interface to the assessment's stored knowledge.
- Suggesting approved workflow steps, subject to explicit human review and deterministic policy enforcement.

The AI layer should consume structured, permission-filtered assessment context through a provider-independent interface. A local model or an explicitly configured external provider may be considered later. External transmission of client data must be opt-in and governed by engagement confidentiality requirements.

AI outputs are suggestions, not evidence. Target responses, scanner output and imported documents are untrusted inputs and may contain prompt injection. The model must not be able to expand scope, approve its own actions, execute arbitrary commands or mark findings confirmed. Any future tool-action capability must pass through the same policy and approval boundaries as ordinary execution.

No AI provider, model, agent framework or vector database is mandated by this vision. Those are future engineering decisions based on demonstrated requirements.

## 8. Security coverage philosophy

Vulnivity should organize coverage around relevant OWASP Top 10, WSTG, ASVS and API Security guidance, with CWE and CVE references where applicable. These standards provide classification and testing context; mapping a finding to a category does not establish complete coverage of that category.

Configuration weaknesses and known vulnerability observations are natural automation targets. Broken access control, business logic, authentication flows and contextual impact often require manual investigation. The platform should make those distinctions visible and support the tester rather than pretend that a scanner can replace professional judgment.

## 9. Installation and distribution vision

The intended experience is a reproducible local installation with clear prerequisites, dependency discovery, supported tool versions, configuration checks and actionable diagnostics. A new user should not need to reverse-engineer the repository to understand how to connect each tool.

Begin with a reliable documented Windows development workflow, then evaluate Linux and containerized execution where appropriate. Separate application dependencies from optional scanner dependencies. Prefer official distribution channels, verified versions and explicit installation consent. Packaging third-party binaries requires licensing and redistribution review. Containers may improve reproducibility but do not automatically solve GUI integration, network scope or host dependency issues.

Local-first operation is the default. Hosted collaboration, multi-user access and remote workers are possible future directions only after authentication, authorization, isolation and data protection requirements are addressed.

## 10. Evolution roadmap

These are capability horizons, not promised release dates or instructions to implement everything immediately.

| Horizon | Product direction | Exit condition |
| --- | --- | --- |
| 1. Reliable foundation | Reproducible installation, dependable adapters, truthful coverage, scope and evidence integrity | A repeatable authorized lab assessment produces traceable results and a usable report |
| 2. Connected attack surface | Canonical asset and endpoint relationships, correlation, prioritization and modular workflows | Discovery results reliably inform subsequent approved testing |
| 3. Tester workspace | Manual investigation, proxy interoperability, richer evidence and authenticated assessment support | A tester can conduct and document a meaningful engagement without fragmented records |
| 4. Extensible platform | Stable adapter contracts, workflow definitions, broader supported environments and test catalog | New integrations can be added without rewriting the core |
| 5. AI-assisted analysis | Optional context-aware analysis, recommendations and evidence-grounded drafting | AI demonstrably reduces review effort without weakening security boundaries or evidence quality |

Progress should be measured by completed, reproducible workflows rather than feature counts. Later horizons may be reordered when real user needs justify it, but reliability and authorization remain prerequisites for expansion.

## 11. Product success criteria

- A security professional can understand the attack surface and the provenance of its observations.
- Assessment results distinguish confirmed findings, unvalidated leads and untested areas.
- The platform reduces manual data transfer and duplicate review without hiding important tool details.
- Findings and reports remain traceable to evidence and assessment context.
- New integrations extend the workflow without compromising scope or existing capabilities.
- The application remains functional without AI or any optional external service.
- Installation, execution and reporting can be reproduced in documented supported environments.

## 12. Architectural principles and non-goals

Prefer integration over unnecessary reimplementation, modularity over premature distributed architecture, structured evidence over opaque summaries, and human-controlled testing over unrestricted automation. Treat security boundaries as core architecture. Avoid building a general-purpose AI agent, a SIEM, a QA suite or a collection of unrelated offensive utilities simply because those capabilities are technically possible.

Vulnivity's long-term identity is an integrated penetration testing workspace: automation gathers and organizes information, the platform connects it, the security professional investigates and validates it, and optional future AI assists with understanding it.

## Appendix — Repository references

The baseline was reviewed through source and repository documentation, not by executing a live assessment. Relevant files at the reviewed commit:

- [Architecture](https://github.com/sanchit-mathr/Vulnivity/blob/bb9ab46baa0101187fe24d73d0a93af00f52b657/docs/ARCHITECTURE.md)
- [Implementation plan](https://github.com/sanchit-mathr/Vulnivity/blob/bb9ab46baa0101187fe24d73d0a93af00f52b657/docs/IMPLEMENTATION_PLAN.md)
- [Orchestrator](https://github.com/sanchit-mathr/Vulnivity/blob/bb9ab46baa0101187fe24d73d0a93af00f52b657/backend/core/orchestrator.py)
- [Tool manager](https://github.com/sanchit-mathr/Vulnivity/blob/bb9ab46baa0101187fe24d73d0a93af00f52b657/backend/core/tool_manager.py)
- [Finding normalization](https://github.com/sanchit-mathr/Vulnivity/blob/bb9ab46baa0101187fe24d73d0a93af00f52b657/backend/core/finding_normalizer.py)
- [Security model](https://github.com/sanchit-mathr/Vulnivity/blob/bb9ab46baa0101187fe24d73d0a93af00f52b657/docs/SECURITY_MODEL.md)

The proposed target architecture, integration candidates and roadmap are design recommendations for maintainer review, not statements that those capabilities have been implemented or that every design choice has already been approved.
