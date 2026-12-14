# Tool integration matrix | dev2 2fe2381

docs/INSTALLATION.md, backend/integrations/*_adapter.py and backend/reporting/report_data.py identify the same seven external tools. The base class is shared infrastructure. httpx here means the ProjectDiscovery executable. A Python HTTP client import cannot establish its presence. The source and historical assessment below is supplemented by local file inventory. Incidental references outside the searched source and documentation may be missing.

**U** means unknown or unverified. **File** means adapter source exists, functionality unproven. **Shared** means the frontend submits an assessment, with no proof that this specific tool ran. **None shown** means no attributable result established in the three matching cases. Access means file lookup and readability in the backend Python environment. Historical warnings do not establish current absence.

Tool | Classification | Installed | Accessible | Adapter | Process | Parsed | Persisted | UI | Downstream use | Scope enforced | Failure evidence
---|---|---|---|---|---|---|---|---|---|---|---
Subfinder | IMPLEMENTED BUT UNVERIFIED | Present | Readable | File | U | U | U | Shared | U | U | U
ProjectDiscovery httpx | IMPLEMENTED BUT UNVERIFIED | Present | Readable | File | U | U | U | Shared | U | U | U
Katana | IMPLEMENTED BUT UNVERIFIED | Present | Readable | File | U | U | U | Shared | U | U | U
Nmap | IMPLEMENTED BUT UNVERIFIED | Present | Readable | File | U | U | U | Shared | U | U | U
OWASP ZAP | BROKEN | Present | Readable | File | U | U | None shown | Shared | None shown | U | Two skipped jobs, one misleading completion
Nuclei | IMPLEMENTED BUT UNVERIFIED | Present | Readable | File | U | U | None shown | Shared | U | U | No independent outcome established
testssl.sh | IMPLEMENTED BUT UNVERIFIED | Unknown | Unresolved | File | U | U | None shown | Shared | U | U | Historical availability warning
Security header check | PARTIALLY WORKING | Built in | N/A | Internal | N/A | Stored fields | 8 per match | Shared | Findings | U | U
Cookie check | PARTIALLY WORKING | Built in | N/A | Internal | N/A | Stored fields | 3 per match | Shared | Findings | U | U

BROKEN applies to observed integration outcome reporting, not a diagnosis of the vendor binary. IMPLEMENTED BUT UNVERIFIED applies to source presence only. No VERIFIED WORKING designation. Local metadata was inspected without launching scanner processes. No parser or invocation-path testing established external functionality. Live checks BLOCKED pending authorized isolated lab evidence. A completed scope job cannot establish per-tool containment. Asset totals cannot establish their producer. The 70 baseline jobs lack scanner_records. New application records do not retroactively establish historical coverage. See OPERATIONAL_AUDIT.md for the queries and incident breakdown.

## Recovery Phase 1 dependency inventory | 13 December 2026

The backend virtual environment loaded backend.config.settings under the current Windows user. For each tool, Python shutil.which, isfile and os.access checked command lookup and configured file readability. Exit 0. This checks the environment used for the audit. A separately launched server may inherit different permissions or PATH. No process launch or successful runtime operation is implied.

Tool | Version evidence | Resolved file under this account | Configuration and runtime evidence
---|---|---|---
Subfinder | v2.17.0 | %USERPROFILE%\go\bin\subfinder.exe | Configured file matches lookup. Native Go build.
ProjectDiscovery httpx | v1.13.0 | %USERPROFILE%\go\bin\httpx.exe | Configured file matches lookup. Go module identity confirmed.
Katana | v1.9.0 | %USERPROFILE%\go\bin\katana.exe | Configured file matches lookup. Native Go build. Optional browser runtime unverified.
Nuclei | v3.11.1 | %USERPROFILE%\go\bin\nuclei.exe | Configured file matches lookup. Native Go build. External data resources unverified.
Nmap | 7.95 | D:\tools\Nmap\nmap.exe | Configured file matches lookup. Npcap 1.79 registered, driver state unverified.
OWASP ZAP | 2.17.1 | C:\Program Files\ZAP\Zed Attack Proxy\ZAP.exe and zap.bat | Both user-supplied files readable from the project Python environment. EXE product version, JAR filename and Windows registration agree. Earlier bare command lookup was unresolved. Runtime and backend integration unverified.
testssl.sh | Unknown | Unresolved | No explicit file setting or bare testssl command. Windows WSL launcher present. Bash not resolved by Windows lookup. Distribution, script and OpenSSL availability unknown.

Version evidence came from go version -m applied to the four files (exit 0 each, Go 1.27.4 build metadata), Windows file properties and installed-program registry entries. The Go build version does not imply a separate Go runtime requirement. No access-denied result or mismatched resolved configuration was observed. Unresolved commands do not establish missing installations. Alternate launchers, private tool directories and subsystem contents were not exhaustively searched.

**Operational gate remains open.** Application tests use controlled substitutes. No tool is VERIFIED WORKING. New adapter records distinguish unavailable, skipped, failed, canceled, timed out and returned data. Returned data has no implied exit code. The original BROKEN classification for the observed ZAP incident remains historical pending independent verification.

## ZAP inventory follow-up | 13 December 2026

Current local status is **installed**, readable, version **2.17.1**, runtime **not_checked**, connectivity **not_checked**, assessment **unverified**. Both supplied launchers passed read-only inventory. Version comes from a unique adjacent versioned JAR filename, corroborated by the earlier EXE and registry metadata. Ambiguous versions remain unknown.

The existing tool manager and GET /api/v1/tools/status return a readiness object for ZAP. An explicit launcher override takes precedence over zap_executable, then ZAP_PATH. With no explicit location the inventory checks the standard Windows installation directory and the existing command lookup. A missing or unreadable explicit file yields configuration_invalid without silently selecting another file. not_installed represents no match in the inspected locations only. The legacy available flag stays false for inventory alone. No global PATH or environment file edits.

The adapter also references ZAP_PORT and ZAP_API_KEY. The inventory does not read a service response, start a daemon or supply credentials. Runtime unavailable, connectivity failed and ready are not inferred from file presence or historical failures. No new runtime state producer was implemented. Historical assessment integration remains unverified.

Manual traditional JSON import is independent of execution. A report is never proof of a Vulnivity job. No genuine export was available to verify a positive import.

The endpoint inventory now flags matching configured Vulnivity and ZAP ports as configuration_invalid. Both currently specify 8080. This is a configuration conflict, not proof of a live listener or an API response. No service credentials were sent.

Port update superseding the shared endpoint warning. Vulnivity now uses [::1]:8000 and ZAP remains configured for 8080. No service listened on 8080 during verification. ZAP API health and runtime version are unavailable. The installed version remains 2.17.1.

Diagnostics follow-up. Current offline inventory returned ZAP-DISCOVERY-002. The backend sees an installed file but the assessment lookup does not identify a launcher. No endpoint conflict is present. The existing historical job does not retain enough information to assign that code retroactively. Runtime and assessment functionality remain unverified.


## Assessment activity evidence | 2026-12-15

Source review of the local dev2 working tree and the previously saved failed run Case 5. Paths below are relative to backend. Tool installation, a call site and an operation outcome answer different questions. No tools were launched for this review.

| Tool | Current call site | When applicable | Evidence and limits |
|---|---|---|---|
| Subfinder | modules/reconnaissance/subdomain_discovery.py, discover_subdomains | Domain present and availability check passes | 43 attributed candidate assets, zero marked in scope. No recorded process exit or per-call counts. |
| ProjectDiscovery httpx | modules/reconnaissance/live_host_detection.py, probe_host | Host checks use the available adapter or a fallback | One attributed asset and two technology records. A fallback may be used, so asset attribution cannot prove executable success. |
| Katana | modules/mapping/endpoint_mapper.py, _run_katana | Endpoint mapping reaches the crawler check and availability passes | Both aggregate endpoint counts were zero. No crawler outcome. Site metadata and crawler totals cannot be separated retrospectively. |
| Nmap | modules/reconnaissance/network_discovery.py, discover_network_services | No assessment caller found in the current source tree | Definition only in the assessment workflow. No attributed run or port data. |
| ZAP | core/orchestrator.py, vulnerability assessment | Availability checked at phase entry | Unavailable, ZAP-DISCOVERY-002. The recorded skip occurs before the subsequent checks. |
| Nuclei | core/orchestrator.py, vulnerability assessment | Only when reached and available | Unreached in this run. Separate modules/vulnerability_assessment/nuclei_scanner.py helper is not evidence of a second run. |
| testssl.sh | core/orchestrator.py, vulnerability assessment | Only when reached, available and applicable to HTTPS | Unreached in this run. No exit status. |

The shared recorder writes tool_outcome events for supplied operations. The ZAP, Nuclei and testssl assessment branches use it when reached. An earlier phase exit leaves later tools without individual records. Subfinder, httpx and Katana still provide aggregate activity rather than complete per-process records. No standalone Nmap execution was added. A dashboard inventory check is outside assessment history.

### Separate read-only ZAP check

ZapAdapter.inventory_diagnostic() identified a readable C:\Program Files\ZAP\Zed Attack Proxy\ZAP.exe. The effective explicit launcher was empty. installation_status() includes standard Windows installation candidates. _resolve_executable() checked the explicit setting and command lookup, returning None. This reproduced ZAP-DISCOVERY-002 before any runtime or connectivity check. No configuration, launcher behavior or credentials changed.

### Offline verification

174 backend cases passed across the targeted suite. The older -k exclusion matched all three test_cve_ cases by name. test_cve_kev_status reads local catalog metadata, test_cve_exploited_check uses local membership, and test_cve_summary_no_technologies returns before enrichment. All three were included and passed. Frontend 10 tests passed, including server-rendered outcome fixtures. The mock provides process return codes and fixture states. No claim of actual launch, timeout enforcement or scanner readiness follows.
