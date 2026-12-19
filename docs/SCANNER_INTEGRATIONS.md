# Integration availability and coverage

Read the Tools screen as an inventory. Filesystem discovery, assessment
readiness, an operation record and a persisted finding answer separate
questions. Use them together when explaining what an assessment covered.

| Integration | Role in the source | Review note |
| --- | --- | --- |
| [Subfinder](../backend/integrations/subfinder_adapter.py) | Subdomain discovery adapter | Discovery output still goes through application scope decisions. |
| [ProjectDiscovery httpx](../backend/integrations/httpx_adapter.py) | HTTP availability and metadata adapter | [Live host detection](../backend/modules/reconnaissance/live_host_detection.py) can use the Python HTTP client when the executable is unavailable or returns no JSONL. |
| [Katana](../backend/integrations/katana_adapter.py) | Endpoint inventory adapter | [Endpoint mapping](../backend/modules/mapping/endpoint_mapper.py) contains both external and built-in discovery paths. |
| [Nmap](../backend/integrations/nmap_adapter.py) | Network service discovery adapter | Check the recorded operation outcome before using asset details as coverage evidence. |
| [Nuclei](../backend/integrations/nuclei_adapter.py) | Template-based assessment adapter | The Tools screen exposes selection inventory. Review operation outcomes and saved results for the specific job. |
| [ZAP](../backend/integrations/zap_adapter.py) | Daemon integration and report parser | Discovery has separate results for installation and assessment readiness. [The findings route](../backend/api/routes/findings.py) also supports importing a saved ZAP report. Import is a distinct path. |
| [testssl](../backend/integrations/testssl_adapter.py) | TLS adapter | Adapter presence establishes a source-level integration point. When unavailable on Windows, [native TLS inspection](../backend/modules/vulnerability_assessment/tls_assessment.py) runs non-intrusive checks for HTTPS targets. |

The backend configuration defines optional executable overrides in
[Settings](../backend/config.py) and authoritative tool defaults in
[tool_config.yaml](../config/tool_config.yaml). See [tool manager](../backend/core/tool_manager.py)
for inventory behavior. A report of `ZAP-DISCOVERY-001` points to installation
inventory. `ZAP-DISCOVERY-002` points to discovery of the launcher used by the
assessment integration. A port conflict and an unavailable executable are
different diagnoses. See [Troubleshooting](TROUBLESHOOTING.md).

External execution and live coverage were outside the documentation
verification. Source review establishes the integration points described here.
