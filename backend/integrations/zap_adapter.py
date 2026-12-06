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
            return getattr(cfg, "ZAP_PATH", r"C:\Program Files\ZAP\Zed Attack Proxy\ZAP.exe")
        return r"C:\Program Files\ZAP\Zed Attack Proxy\ZAP.exe"

    @property
    def _api_key(self) -> str:
        cfg = _get_config()
        return getattr(cfg, "ZAP_API_KEY", "") if cfg else ""

    @property
    def _api_port(self) -> int:
        cfg = _get_config()
        return int(getattr(cfg, "ZAP_PORT", 8080)) if cfg else 8080

    @property
    def _base_url(self) -> str:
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

    def check_availability(self) -> ToolAvailability:
        """
        Check ZAP exe exists and optionally query version via REST API.
        available=True if the exe file exists (daemon may not be running).
        """
        if self._cached_availability is not None:
            return self._cached_availability

        exe = self._resolve_executable()
        if exe is None:
            result = ToolAvailability(
                available=False,
                error=f"ZAP executable not found at configured path: {self._zap_exe}",
                platform_notes=self.PLATFORM_NOTES,
            )
            self._cached_availability = result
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
