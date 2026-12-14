"""
OWASP ZAP adapter — web application security scanner (passive + optional active).

Uses ZAP's REST API (default port 8080) to control a running ZAP daemon.
The adapter can launch ZAP itself via start_daemon(), or connect to an
already-running instance via connect().

All ZAP findings are tagged observation=True — they are observations, not
confirmed vulnerabilities, and require manual verification.

Requirements:
  - requests library (already in project requirements)
  - ZAP 2.17.1+ installed at the configured ZAP_PATH

No shell=True anywhere.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
import re
import subprocess
import time
from typing import Any

import requests

from backend.integrations.base_adapter import BaseScannerAdapter, ExecutionResult, ToolAvailability

logger = logging.getLogger("Vulnivity.integrations.zap")


def _get_config():
    """Lazy import of settings to avoid circular import at module load time."""
    try:
        from backend.config import settings
        return settings
    except Exception:
        return None


class ZapAdapter(BaseScannerAdapter):
    EXECUTABLE_NAMES = ["zap", "zaproxy"]
    DEFAULT_TIMEOUT = 300
    PLATFORM_NOTES = "Install OWASP ZAP from https://www.zaproxy.org/download/"

    def __init__(self, executable_override: str = "") -> None:
        super().__init__(executable_override)
        self._zap_process: subprocess.Popen | None = None

    # ------------------------------------------------------------------
    # Properties resolved from config
    # ------------------------------------------------------------------

    @property
    def _zap_exe(self) -> str:
        if self._executable_override:
            return self._executable_override
        cfg = _get_config()
        if cfg:
            if getattr(cfg, "zap_executable", ""):
                return cfg.zap_executable
            return getattr(cfg, "ZAP_PATH", "")
        return ""

    @property
    def _api_key(self) -> str:
        cfg = _get_config()
        return getattr(cfg, "ZAP_API_KEY", "") if cfg else ""

    @property
    def _api_port(self) -> int:
        cfg = _get_config()
        return int(getattr(cfg, "ZAP_PORT", 8080)) if cfg else 8080

    def endpoint_conflict(self) -> str | None:
        """Fail closed if the configured destination may be our own API."""
        cfg = _get_config()
        if cfg is None or not 1 <= self._api_port <= 65535:
            return "Invalid local API configuration"
        if self._api_port == cfg.app_port:
            return "Vulnivity and ZAP have the same configured port. API requests blocked."
        return None

    @property
    def _base_url(self) -> str:
        conflict = self.endpoint_conflict()
        if conflict:
            raise RuntimeError(conflict)
        return f"http://127.0.0.1:{self._api_port}"

    @property
    def tool_name(self) -> str:
        return "zap"

    # ------------------------------------------------------------------
    # Executable resolution
    # ------------------------------------------------------------------

    def _resolve_executable(self) -> str | None:
        """Resolve ZAP exe: explicit override → config ZAP_PATH → PATH."""
        exe = self._zap_exe
        if exe and os.path.isfile(exe):
            return exe
        import shutil
        for name in self.EXECUTABLE_NAMES:
            found = shutil.which(name)
            if found:
                return found
        return None

    # ------------------------------------------------------------------
    # Availability check
    # ------------------------------------------------------------------

    @staticmethod
    def parse_manual_report(payload: bytes, scope) -> list:
        """Parse a ZAP traditional JSON export offline. Keep only review fields."""
        import hashlib
        import json
        from urllib.parse import urlsplit
        from backend.core.finding_normalizer import NormalizedFinding, _sanitize_text

        def clean(value, limit=8192):
            if not isinstance(value, str) or len(value) > limit:
                raise ValueError("Invalid text")
            return _sanitize_text(value).replace("<", "‹").replace(">", "›").strip()

        def items(obj, key):
            if not isinstance(obj, dict) or not isinstance(obj.get(key), list):
                raise ValueError("Invalid collection")
            return obj[key]

        report = json.loads(payload.decode("utf-8-sig"))
        digest = hashlib.sha256(payload).hexdigest()
        observations = {}
        instance_count = 0
        risks = {"0": "informational", "1": "low", "2": "medium", "3": "high"}
        levels = {"0": "false_positive", "1": "low", "2": "medium", "3": "high", "4": "confirmed"}
        for site in items(report, "site"):
            for alert in items(site, "alerts"):
                if not isinstance(alert, dict):
                    raise ValueError("Invalid alert")
                title = clean(alert.get("alert") or alert.get("name"), 255)
                plugin = str(alert.get("pluginid", ""))
                risk = risks.get(str(alert.get("riskcode")))
                level = levels.get(str(alert.get("confidence")))
                instances = items(alert, "instances")
                if not title or not re.fullmatch(r"[0-9]{1,12}", plugin) or not risk or not level or not instances:
                    raise ValueError("Incomplete alert")
                instance_count += len(instances)
                if instance_count > 2000:
                    raise ValueError("Too many instances")
                for instance in instances:
                    if not isinstance(instance, dict):
                        raise ValueError("Invalid instance")
                    uri = instance.get("uri")
                    if not isinstance(uri, str) or len(uri) > 2048:
                        raise ValueError("Invalid location")
                    url = urlsplit(uri)
                    if (url.scheme not in {"http", "https"} or not url.hostname
                            or url.username is not None or url.port == 0):
                        raise ValueError("Invalid location")
                    endpoint = url._replace(query="", fragment="").geturl()
                    if not scope.is_in_scope(endpoint):
                        raise ValueError("Outside assessment scope")
                    endpoint = clean(endpoint, 2048)
                    key = (title, endpoint)
                    evidence = clean(instance.get("evidence", ""))
                    param = clean(instance.get("param", ""), 255)
                    if key not in observations:
                        observations[key] = NormalizedFinding(
                            rule_id=f"zap.{plugin}", title=title, severity=risk,
                            confidence=level, affected_url=endpoint, affected_parameter=param or None,
                            description=clean(alert.get("desc", "")), remediation=clean(alert.get("solution", "")),
                            evidence="", discovered_by="zap", evidence_source="manual_import",
                            scanner_raw={"source": "manual_import", "report_sha256": digest,
                                         "instances": []},
                        )
                    record = observations[key]
                    if record.rule_id != f"zap.{plugin}" or record.severity != risk or record.confidence != level:
                        raise ValueError("Ambiguous duplicate")
                    record.scanner_raw["instances"].append({"parameter": param, "evidence": evidence})
                    if evidence:
                        record.evidence += ("\n" if record.evidence else "") + evidence
                    if len(observations) > 500 or len(record.evidence) > 65536:
                        raise ValueError("Import too large")
        return list(observations.values())

    def installation_status(self) -> dict[str, Any]:
        """Read-only inventory. Never populate execution caches or contact a service."""
        configured = self._zap_exe.strip().strip('"').rstrip("\\/")
        conflict = self.endpoint_conflict()
        result = dict(installation="not_installed", readable=False, version=None,
                      endpoint_error=conflict,
                      endpoint="configuration_invalid" if conflict else "not_checked",
                      runtime="not_checked", connectivity="not_checked",
                      assessment="unverified", executable="", error="No local launcher found")
        if self._zap_exe:
            path = Path(configured)
            if (not path.is_absolute() or path.name.lower() not in
                    {"zap.exe", "zap.bat", "zap.sh", "zap", "zaproxy"}
                    or configured.startswith(("\\\\", "//"))):
                return dict(result, installation="configuration_invalid",
                            error="Expected an absolute local ZAP launcher path")
            candidates = [path]
        else:
            candidates = []
            if os.name == "nt":
                root = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "ZAP" / "Zed Attack Proxy"
                candidates.extend([root / "ZAP.exe", root / "zap.bat"])
            resolved = self._resolve_executable()
            if resolved:
                candidates.append(Path(resolved))

        for path in candidates:
            try:
                with path.open("rb") as stream:
                    if not stream.read(1):
                        raise OSError("Empty file")
            except FileNotFoundError:
                continue
            except OSError:
                return dict(result, installation="configuration_invalid",
                            error="Local launcher is unreadable or empty")
            versions = set()
            try:
                for item in path.parent.glob("zap-*.jar"):
                    match = re.fullmatch(r"zap-(\d+\.\d+\.\d+)\.jar", item.name)
                    if match and item.is_file():
                        versions.add(match[1])
            except OSError:
                versions.clear()
            return dict(result, installation="installed", readable=True,
                        executable=str(path), error=None,
                        version=next(iter(versions)) if len(versions) == 1 else None)
        if self._zap_exe:
            return dict(result, installation="configuration_invalid",
                        error="Configured launcher not found")
        return result

    def inventory_diagnostic(self) -> dict[str, Any]:
        """Explain differences between inventory and the job check without a service request."""
        inventory = self.installation_status()
        if inventory["endpoint_error"]:
            code, reason = "ZAP-CONFIG-001", inventory["endpoint_error"]
        elif inventory["installation"] == "configuration_invalid":
            code, reason = "ZAP-CONFIG-002", inventory["error"]
        elif inventory["installation"] != "installed":
            code = "ZAP-DISCOVERY-001"
            reason = "The backend found no readable ZAP launcher in its checked locations."
        elif not self._resolve_executable():
            code = "ZAP-DISCOVERY-002"
            reason = "ZAP is installed, but the assessment check could not identify its launcher."
        else:
            code, reason = None, None
        return dict(inventory, error_code=code, error=reason)

    def check_availability(self) -> ToolAvailability:
        """
        Check ZAP exe exists and optionally query version via REST API.
        available=True if the exe file exists (daemon may not be running).
        """
        conflict = self.endpoint_conflict()
        if conflict:
            return ToolAvailability(available=False, error=conflict, error_code="ZAP-CONFIG-001")
        if self._cached_availability is not None:
            return self._cached_availability

        exe = self._resolve_executable()
        if exe is None:
            inventory = self.inventory_diagnostic()
            result = ToolAvailability(
                available=False, error_code=inventory["error_code"], error=inventory["error"],
                platform_notes=self.PLATFORM_NOTES,
            )
            return result

        # Exe exists — check if daemon is reachable for version info
        version = None
        try:
            resp = requests.get(
                f"{self._base_url}/JSON/core/view/version/",
                params={"apikey": self._api_key},
                timeout=3,
            )
            if resp.status_code == 200:
                version = resp.json().get("version", "unknown")
        except Exception:
            pass  # Daemon not running is acceptable

        result = ToolAvailability(
            available=True,
            executable_path=exe,
            version=version,
            platform_notes=self.PLATFORM_NOTES,
        )
        self._cached_availability = result
        return result

    # ------------------------------------------------------------------
    # Daemon lifecycle
    # ------------------------------------------------------------------

    def connect(self) -> bool:
        """Return True if the ZAP REST API is reachable on the configured port."""
        try:
            resp = requests.get(
                f"{self._base_url}/JSON/core/view/version/",
                params={"apikey": self._api_key},
                timeout=5,
            )
            return resp.status_code == 200
        except Exception:
            return False

    def start_daemon(self, timeout: int = 60) -> None:
        """
        Launch ZAP in daemon mode as a subprocess.
        Waits until the REST API responds on the configured port.
        Raises RuntimeError if ZAP does not start within timeout seconds.
        No shell=True.
        """
        conflict = self.endpoint_conflict()
        if conflict:
            raise RuntimeError(conflict)
        exe = self._resolve_executable()
        if exe is None:
            raise RuntimeError(f"ZAP executable not found: {self._zap_exe}")

        cmd = [
            exe,
            "-daemon",
            "-port", str(self._api_port),
            "-config", f"api.key={self._api_key}",
            "-config", "api.addrs.addr.name=127.0.0.1",
            "-config", "api.addrs.addr.regex=false",
        ]
        logger.info("[zap] Starting ZAP daemon on port %d", self._api_port)
        self._zap_process = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.connect():
                logger.info("[zap] ZAP daemon is ready on port %d", self._api_port)
                return
            time.sleep(2)

        self._zap_process.terminate()
        raise RuntimeError(
            f"ZAP daemon did not become ready within {timeout}s on port {self._api_port}"
        )

    def ensure_running(self) -> None:
        """Connect to running ZAP, or start daemon if not reachable."""
        if not self.connect():
            self.start_daemon()

    # ------------------------------------------------------------------
    # Context management
    # ------------------------------------------------------------------

    def configure_context(self, target_url: str) -> str:
        """
        Create a ZAP context, include target_url in its scope.
        Returns the context_id string.
        """
        # Create context
        resp = requests.get(
            f"{self._base_url}/JSON/context/action/newContext/",
            params={"apikey": self._api_key, "contextName": f"vulnivity_{int(time.time())}"},
            timeout=10,
        )
        resp.raise_for_status()
        context_id = str(resp.json().get("contextId", "1"))

        # Include target in context scope (wildcard pattern)
        from urllib.parse import urlparse
        parsed = urlparse(target_url)
        pattern = f"{parsed.scheme}://{parsed.netloc}.*"
        requests.get(
            f"{self._base_url}/JSON/context/action/includeInContext/",
            params={"apikey": self._api_key, "contextName": f"vulnivity_{int(time.time()) - 1}", "regex": pattern},
            timeout=10,
        )
        return context_id

    # ------------------------------------------------------------------
    # Scanning
    # ------------------------------------------------------------------

    def run_passive_scan(self, target_url: str) -> list[dict[str, Any]]:
        """
        Spider the target (traditional spider), wait for completion,
        wait for passive scan queue to drain, return normalized alert dicts.
        """
        # Start spider
        resp = requests.get(
            f"{self._base_url}/JSON/spider/action/scan/",
            params={"apikey": self._api_key, "url": target_url, "recurse": "true"},
            timeout=30,
        )
        resp.raise_for_status()
        scan_id = str(resp.json().get("scan", "0"))

        # Wait for spider to complete
        self._wait_for_spider(scan_id)

        # Wait for passive scan queue to drain
        self._wait_for_passive_scan()

        return self.get_alerts(target_url)

    def run_active_scan(self, target_url: str, context_id: str) -> list[dict[str, Any]]:
        """
        Run ZAP active scan. Only call this when explicitly requested.
        Returns normalized alert dicts.
        """
        resp = requests.get(
            f"{self._base_url}/JSON/ascan/action/scan/",
            params={
                "apikey": self._api_key,
                "url": target_url,
                "recurse": "true",
                "contextId": context_id,
            },
            timeout=30,
        )
        resp.raise_for_status()
        scan_id = str(resp.json().get("scan", "0"))

        self._wait_for_active_scan(scan_id)
        return self.get_alerts(target_url)

    def get_alerts(self, target_url: str) -> list[dict[str, Any]]:
        """
        Retrieve all ZAP alerts for target_url and return normalized dicts.
        Each alert has observation=True.
        """
        resp = requests.get(
            f"{self._base_url}/JSON/alert/view/alerts/",
            params={"apikey": self._api_key, "baseurl": target_url},
            timeout=30,
        )
        resp.raise_for_status()
        raw_alerts = resp.json().get("alerts", [])
        return [self._normalize_alert(a) for a in raw_alerts]

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _wait_for_spider(self, scan_id: str, timeout: int = 300) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            resp = requests.get(
                f"{self._base_url}/JSON/spider/view/status/",
                params={"apikey": self._api_key, "scanId": scan_id},
                timeout=10,
            )
            if resp.ok:
                status = int(resp.json().get("status", 0))
                if status >= 100:
                    return
            time.sleep(3)
        logger.warning("[zap] Spider scan %s did not complete within %ds", scan_id, timeout)

    def _wait_for_passive_scan(self, timeout: int = 180) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            resp = requests.get(
                f"{self._base_url}/JSON/pscan/view/recordsToScan/",
                params={"apikey": self._api_key},
                timeout=10,
            )
            if resp.ok:
                remaining = int(resp.json().get("recordsToScan", 1))
                if remaining == 0:
                    return
            time.sleep(3)
        logger.warning("[zap] Passive scan queue did not drain within %ds", timeout)

    def _wait_for_active_scan(self, scan_id: str, timeout: int = 600) -> None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            resp = requests.get(
                f"{self._base_url}/JSON/ascan/view/status/",
                params={"apikey": self._api_key, "scanId": scan_id},
                timeout=10,
            )
            if resp.ok:
                status = int(resp.json().get("status", 0))
                if status >= 100:
                    return
            time.sleep(5)
        logger.warning("[zap] Active scan %s did not complete within %ds", scan_id, timeout)

    @staticmethod
    def _normalize_alert(alert: dict[str, Any]) -> dict[str, Any]:
        """Map a raw ZAP alert dict to Vulnivity's normalized format."""
        return {
            "alert_name": alert.get("alert") or alert.get("name", ""),
            "risk": alert.get("risk", "Informational"),
            "confidence": alert.get("confidence", "Low"),
            "url": alert.get("url", ""),
            "description": alert.get("description", ""),
            "evidence": alert.get("evidence", ""),
            "solution": alert.get("solution", ""),
            "cwe_id": alert.get("cweid") or alert.get("cweId") or "",
            "wasc_id": alert.get("wascid") or alert.get("wascId") or "",
            "observation": True,  # ZAP findings are observations, not confirmed vulnerabilities
            "discovery_source": "zap",
        }

    # ------------------------------------------------------------------
    # BaseScannerAdapter abstract method stubs
    # (ZAP uses REST API, not subprocess JSONL — _build_arguments / parse_output
    # are not used in normal operation but must be implemented for the interface)
    # ------------------------------------------------------------------

    def _build_arguments(self, target: str, config: dict[str, Any]) -> list[str]:
        """Not used for ZAP (REST API mode). Returns empty list."""
        return []

    def parse_output(self, raw: ExecutionResult) -> list[dict[str, Any]]:
        """Not used for ZAP (REST API mode). Returns empty list."""
        return []

    def normalize_findings(self, parsed: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Not used for ZAP (REST API mode). Returns empty list."""
        return []
