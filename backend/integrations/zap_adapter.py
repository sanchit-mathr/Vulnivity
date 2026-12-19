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
import re
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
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
    DEFAULT_TIMEOUT: int | None = None
    PLATFORM_NOTES = "Install OWASP ZAP from https://www.zaproxy.org/download/"

    def __init__(self, executable_override: str = "") -> None:
        super().__init__(executable_override)
        self._zap_process: subprocess.Popen | None = None
        self._started_by_us: bool = False
        self._cancel_check: Callable[[], bool] | None = None
        self._runtime_deadline: float | None = None
        self.runtime_timed_out: bool = False
        self.timed_out_stage: str | None = None

    def set_runtime_budget(self, seconds: int | None) -> None:
        """Set a shared monotonic runtime budget (seconds) across scan stages."""
        self.runtime_timed_out = False
        self.timed_out_stage = None
        self._runtime_deadline = (
            time.monotonic() + int(seconds)
            if seconds is not None and int(seconds) > 0
            else None
        )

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
        """Resolve ZAP exe: explicit override → config → PATH → standard Windows install dir."""
        exe = self._zap_exe.strip().strip('"')
        if exe and os.path.isfile(exe):
            return exe
        import shutil
        for name in self.EXECUTABLE_NAMES:
            found = shutil.which(name)
            if found:
                return found
        if os.name == "nt":
            pf = os.environ.get("ProgramFiles", r"C:\Program Files")
            for candidate_name in ("zap.bat", "ZAP.exe"):
                candidate = os.path.join(pf, "ZAP", "Zed Attack Proxy", candidate_name)
                if os.path.isfile(candidate):
                    return candidate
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

    def _find_java_executable(self, zap_dir: Path | None = None) -> str | None:
        """Return java executable path from PATH or bundled ZAP JRE directories."""
        import shutil

        which_java = shutil.which("java")
        if which_java:
            return which_java
        if zap_dir is not None:
            java_bin = "java.exe" if os.name == "nt" else "java"
            for rel in (Path(".install4j") / "jre" / "bin" / java_bin, Path("jre") / "bin" / java_bin):
                bundled = zap_dir / rel
                if bundled.is_file():
                    return str(bundled)
        return None

    def _resolve_java(self, zap_dir: Path | None = None) -> tuple[str | None, str | None, int | None, str | None]:
        """Find Java runtime on PATH or ZAP install folder and return (path, version_line, major, error)."""
        java_path = self._find_java_executable(zap_dir)
        if not java_path:
            return None, None, None, "Java runtime (JRE/JDK 17+) not found in PATH or ZAP install directory."
        try:
            proc = subprocess.run(
                [java_path, "-version"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
            )
        except Exception as exc:
            return java_path, None, None, f"Failed to execute Java runtime ({type(exc).__name__})."

        output = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()
        first_line = next((line.strip() for line in output.splitlines() if line.strip()), "")
        if proc.returncode != 0:
            return java_path, first_line or None, None, f"Java exited with status {proc.returncode}."

        major: int | None = None
        m = re.search(r'"(\d+)(?:\.(\d+))?', first_line)
        if m:
            first_num = int(m.group(1))
            second_num = int(m.group(2)) if m.group(2) else 0
            major = second_num if first_num == 1 else first_num
        return java_path, first_line or "Java detected", major, None

    def runtime_and_connectivity_status(self) -> dict[str, Any]:
        """Explicit on-demand check of ZAP Java runtime and local REST API connectivity."""
        from backend.core.finding_normalizer import _sanitize_text

        inventory = self.inventory_diagnostic()
        installation = inventory["installation"]
        exe = inventory["executable"]
        version = inventory["version"]
        endpoint_error = inventory["endpoint_error"]
        error_code = inventory["error_code"]
        error = inventory["error"]

        zap_dir = Path(exe).parent if exe else None
        java_path, java_version, java_major, java_error = (
            self._resolve_java(zap_dir) if installation == "installed" else (None, None, None, None)
        )

        if installation != "installed":
            runtime = installation
            runtime_error = error
        elif java_path is None:
            runtime = "missing_java"
            runtime_error = java_error
            error_code = error_code or "ZAP-RUNTIME-001"
            error = error or java_error
        elif java_error:
            runtime = "runtime_error"
            runtime_error = java_error
            error_code = error_code or "ZAP-RUNTIME-002"
            error = error or java_error
        elif java_major is not None and java_major < 17:
            runtime = "runtime_error"
            runtime_error = f"Java {java_major} detected, but OWASP ZAP requires Java 17 or newer."
            error_code = error_code or "ZAP-RUNTIME-003"
            error = error or runtime_error
        else:
            runtime = "ready"
            runtime_error = None

        endpoint = "configuration_invalid" if endpoint_error else f"http://127.0.0.1:{self._api_port}"
        daemon_running = False
        if endpoint_error:
            connectivity = "blocked"
            error_code = "ZAP-CONFIG-001"
            error = endpoint_error
        else:
            try:
                resp = requests.get(
                    f"{self._base_url}/JSON/core/view/version/",
                    params={"apikey": self._api_key},
                    timeout=3,
                )
                if resp.status_code == 200:
                    try:
                        payload = resp.json()
                    except ValueError:
                        payload = None
                    if isinstance(payload, dict) and payload.get("version"):
                        connectivity = "connected"
                        daemon_running = True
                        version = str(payload["version"])
                    else:
                        connectivity = "unexpected_response"
                        error_code = error_code or "ZAP-CONN-001"
                        error = error or "Port responded, but did not return a valid ZAP version response."
                elif resp.status_code in (401, 403):
                    connectivity = "auth_failed"
                    daemon_running = True
                    error_code = "ZAP-AUTH-001"
                    error = "ZAP daemon is listening, but ZAP_API_KEY was rejected. Check ZAP_API_KEY in .env."
                else:
                    connectivity = "error"
                    daemon_running = True
                    error_code = "ZAP-CONN-002"
                    error = f"ZAP REST API returned HTTP {resp.status_code}."
            except requests.RequestException:
                connectivity = "daemon_not_running"

        safe_error = _sanitize_text(error) if error else None
        safe_runtime_error = _sanitize_text(runtime_error) if runtime_error else None
        managed_daemon = bool(self._started_by_us and self._zap_process and self._zap_process.poll() is None)
        available = runtime == "ready" and connectivity == "connected"
        notes = self.PLATFORM_NOTES
        if runtime == "ready" and connectivity == "daemon_not_running":
            notes = (
                f"Runtime ready ({java_version}). ZAP daemon is not currently running on 127.0.0.1:{self._api_port}; "
                "start it here or let an assessment launch it automatically."
            )
        elif available:
            notes = f"Connected to ZAP on 127.0.0.1:{self._api_port}. Assessment functionality unverified until scanned."

        return {
            "name": "OWASP ZAP",
            "executable": exe or "zaproxy",
            "available": available,
            "version": version,
            "error": safe_error,
            "error_code": error_code,
            "platform_notes": notes,
            "readiness": {
                "installation": installation,
                "readable": inventory["readable"],
                "executable": exe,
                "version": version,
                "endpoint": endpoint,
                "endpoint_error": endpoint_error,
                "runtime": runtime,
                "java_executable": java_path,
                "java_version": java_version,
                "runtime_error": safe_runtime_error,
                "connectivity": connectivity,
                "daemon_running": daemon_running,
                "managed_daemon": managed_daemon,
                "assessment": "unverified",
                "error_code": error_code,
                "error": safe_error,
            },
        }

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
        except Exception as exc:
            logger.debug("[zap] Version probe skipped (daemon may not be running): %s", exc)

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

    def start_daemon(self, timeout: int = 120) -> None:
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

        # On Windows, zap.bat passes %* unquoted to java, breaking paths with spaces.
        # Prefer invoking `java -jar zap-*.jar` directly when present; otherwise use zap.bat.
        launch_path = Path(exe)
        if os.name == "nt" and launch_path.name.lower() == "zap.exe":
            sibling_bat = launch_path.with_name("zap.bat")
            if sibling_bat.is_file():
                launch_path = sibling_bat

        zap_jars = sorted(launch_path.parent.glob("zap-*.jar"))
        java_exe = self._find_java_executable(launch_path.parent)
        if zap_jars and java_exe:
            base_cmd = [java_exe, "-Xmx512m", "-jar", zap_jars[-1].name]
        else:
            base_cmd = [str(launch_path)]

        cmd = base_cmd + [
            "-daemon",
            "-silent",
            "-port", str(self._api_port),
            "-config", "api.addrs.addr.name=127.0.0.1",
            "-config", "api.addrs.addr.regex=false",
        ]
        if self._api_key:
            cmd.extend(["-config", f"api.key={self._api_key}"])
        else:
            cmd.extend(["-config", "api.disablekey=true"])

        cfg = _get_config()
        stdout_target: Any = subprocess.DEVNULL
        log_fh = None
        if cfg and getattr(cfg, "temp_dir", None):
            # Resolve to an absolute path because Popen runs with cwd=ZAP install dir
            zap_dir = Path(cfg.temp_dir).resolve() / "zap_daemon"
            zap_dir.mkdir(parents=True, exist_ok=True)
            cmd.extend(["-dir", str(zap_dir)])
            try:
                log_fh = (zap_dir / "zap_daemon.log").open("w", encoding="utf-8")
                stdout_target = log_fh
            except OSError:
                stdout_target = subprocess.DEVNULL

        logger.info("[zap] Starting ZAP daemon on port %d", self._api_port)
        self._zap_process = subprocess.Popen(
            cmd,
            cwd=str(launch_path.parent),
            stdin=subprocess.DEVNULL,
            stdout=stdout_target,
            stderr=subprocess.STDOUT if log_fh is not None else subprocess.DEVNULL,
        )
        if log_fh is not None:
            log_fh.close()
        self._started_by_us = True

        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.connect():
                logger.info("[zap] ZAP daemon is ready on port %d", self._api_port)
                return
            rc = self._zap_process.poll()
            if rc is not None:
                self._started_by_us = False
                raise RuntimeError(
                    f"ZAP daemon exited prematurely with code {rc} on port {self._api_port}"
                )
            time.sleep(2)

        self.stop_daemon()
        raise RuntimeError(
            f"ZAP daemon did not become ready within {timeout}s on port {self._api_port}"
        )

    def stop_daemon(self) -> None:
        """Stop ZAP daemon if started by this adapter instance."""
        if not self._started_by_us:
            return
        try:
            if not self.endpoint_conflict():
                requests.get(
                    f"{self._base_url}/JSON/core/action/shutdown/",
                    params={"apikey": self._api_key},
                    timeout=5,
                )
        except Exception as exc:
            logger.debug("[zap] Graceful shutdown request skipped: %s", exc)
        proc = self._zap_process
        if proc is not None and proc.poll() is None:
            try:
                if os.name == "nt":
                    subprocess.run(
                        ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        timeout=10,
                    )
                else:
                    proc.terminate()
                    proc.wait(timeout=10)
            except Exception:
                try:
                    proc.kill()
                except Exception as exc:
                    logger.debug("[zap] Process kill skipped: %s", exc)
        self._zap_process = None
        self._started_by_us = False

    def ensure_running(self) -> None:
        """Connect to running ZAP, or start daemon if not reachable."""
        if not self.connect():
            self.start_daemon()

    # ------------------------------------------------------------------
    # Context management
    # ------------------------------------------------------------------

    def configure_context(
        self,
        target_url: str,
        excluded_patterns: list[str] | None = None,
    ) -> str:
        """
        Create a ZAP context, include target_url in its scope, and apply exclusions.
        Returns the context_id string.
        """
        from urllib.parse import urlparse

        context_name = f"vulnivity_{int(time.time() * 1000)}"
        resp = requests.get(
            f"{self._base_url}/JSON/context/action/newContext/",
            params={"apikey": self._api_key, "contextName": context_name},
            timeout=10,
        )
        resp.raise_for_status()
        context_id = str(resp.json().get("contextId", "1"))

        parsed = urlparse(target_url)
        escaped_netloc = re.escape(parsed.netloc)
        pattern = f"{parsed.scheme}://{escaped_netloc}.*"
        inc_resp = requests.get(
            f"{self._base_url}/JSON/context/action/includeInContext/",
            params={"apikey": self._api_key, "contextName": context_name, "regex": pattern},
            timeout=10,
        )
        inc_resp.raise_for_status()

        for excl in excluded_patterns or []:
            requests.get(
                f"{self._base_url}/JSON/context/action/excludeFromContext/",
                params={"apikey": self._api_key, "contextName": context_name, "regex": excl},
                timeout=10,
            )
        return context_id

    # ------------------------------------------------------------------
    # Scanning
    # ------------------------------------------------------------------

    def run_passive_scan(
        self,
        target_url: str,
        *,
        spider_timeout: int | None = None,
        passive_timeout: int | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> list[dict[str, Any]]:
        """
        Spider the target (traditional spider), wait for completion,
        wait for passive scan queue to drain, return normalized alert dicts.
        """
        try:
            from backend.core.tool_config_loader import get_tool_config
            zap_cfg = get_tool_config("zap")
        except Exception:
            zap_cfg = {}
        if spider_timeout is None:
            raw_spider = zap_cfg.get("spider_timeout_seconds")
            spider_timeout = int(raw_spider) if raw_spider and int(raw_spider) > 0 else None
        if passive_timeout is None:
            raw_passive = zap_cfg.get("passive_scan_timeout_seconds")
            passive_timeout = int(raw_passive) if raw_passive and int(raw_passive) > 0 else None
        # Start spider
        resp = requests.get(
            f"{self._base_url}/JSON/spider/action/scan/",
            params={"apikey": self._api_key, "url": target_url, "recurse": "true"},
            timeout=30,
        )
        resp.raise_for_status()
        scan_id = str(resp.json().get("scan", "0"))

        # Wait for spider to complete (stops early as soon as 100%, or on runtime budget expiry)
        effective_cancel = cancel_check or self._cancel_check
        self._wait_for_spider(scan_id, timeout=spider_timeout, cancel_check=effective_cancel)
        if effective_cancel and effective_cancel():
            return []

        # Wait for passive scan queue to drain unless spider already exhausted the runtime budget
        if not self.runtime_timed_out:
            self._wait_for_passive_scan(timeout=passive_timeout, cancel_check=effective_cancel)

        return self.get_alerts(target_url)

    def run_active_scan(
        self,
        target_url: str,
        context_id: str,
        *,
        timeout: int | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> list[dict[str, Any]]:
        """
        Run ZAP active scan. Only call this when explicitly requested.
        Returns normalized alert dicts.
        """
        if self._runtime_deadline is not None and time.monotonic() >= self._runtime_deadline:
            self.runtime_timed_out = True
            self.timed_out_stage = self.timed_out_stage or "Active scan"
            logger.warning("[zap] Skipping active scan — runtime budget already elapsed")
            return self.get_alerts(target_url)

        if timeout is None:
            try:
                from backend.core.tool_config_loader import get_tool_config
                raw_active = get_tool_config("zap").get("active_scan_timeout_seconds")
                timeout = int(raw_active) if raw_active and int(raw_active) > 0 else None
            except Exception:
                timeout = None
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

        effective_cancel = cancel_check or self._cancel_check
        self._wait_for_active_scan(scan_id, timeout=timeout, cancel_check=effective_cancel)
        if effective_cancel and effective_cancel():
            return []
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
        normalized = []
        for raw in raw_alerts:
            item = self._normalize_alert(raw)
            msg_id = raw.get("messageId")
            if msg_id:
                http_ctx = self._fetch_message(str(msg_id))
                if http_ctx:
                    item.update(http_ctx)
            normalized.append(item)
        return normalized

    def _fetch_message(self, message_id: str) -> dict[str, str]:
        """Best-effort retrieval of HTTP request/response for a ZAP alert messageId."""
        try:
            resp = requests.get(
                f"{self._base_url}/JSON/core/view/message/",
                params={"apikey": self._api_key, "id": message_id},
                timeout=10,
            )
            if not resp.ok:
                return {}
            msg = resp.json().get("message") or {}
            req = (msg.get("requestHeader") or "") + (msg.get("requestBody") or "")
            res = (msg.get("responseHeader") or "") + (msg.get("responseBody") or "")
            out: dict[str, str] = {}
            if req.strip():
                out["http_request"] = req[:8192]
            if res.strip():
                out["http_response"] = res[:8192]
            return out
        except Exception:
            return {}

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _poll_until_complete(
        self,
        *,
        label: str,
        endpoint: str,
        params: dict[str, str],
        is_done: Callable[[dict[str, Any]], bool],
        poll_interval: int,
        timeout: int | None = None,
        cancel_check: Callable[[], bool] | None = None,
        stop_endpoint: str | None = None,
    ) -> None:
        """Poll a ZAP status endpoint until complete, cancelled, or runtime budget elapsed."""
        effective_cancel = cancel_check or self._cancel_check
        arg_deadline = time.monotonic() + timeout if (timeout is not None and timeout > 0) else None
        deadlines = [d for d in (arg_deadline, self._runtime_deadline) if d is not None]
        deadline = min(deadlines) if deadlines else None

        def _stop_remote(reason: str) -> None:
            if stop_endpoint:
                try:
                    requests.get(
                        f"{self._base_url}{stop_endpoint}",
                        params=params,
                        timeout=5,
                    )
                except Exception as exc:
                    logger.debug("[zap] %s stop endpoint failed: %s", reason, exc)

        while deadline is None or time.monotonic() < deadline:
            if effective_cancel and effective_cancel():
                _stop_remote("Cancel")
                logger.info("[zap] %s cancelled", label)
                return
            resp = requests.get(
                f"{self._base_url}{endpoint}",
                params=params,
                timeout=10,
            )
            if resp.ok and is_done(resp.json()):
                return
            time.sleep(poll_interval)

        _stop_remote("Timeout")
        self.runtime_timed_out = True
        self.timed_out_stage = label
        logger.warning("[zap] %s reached runtime budget; stopping scan and preserving discovered alerts", label)

    def _wait_for_spider(
        self,
        scan_id: str,
        timeout: int | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> None:
        self._poll_until_complete(
            label=f"Spider scan {scan_id}",
            endpoint="/JSON/spider/view/status/",
            params={"apikey": self._api_key, "scanId": scan_id},
            is_done=lambda data: int(data.get("status", 0)) >= 100,
            poll_interval=3,
            timeout=timeout,
            cancel_check=cancel_check,
            stop_endpoint="/JSON/spider/action/stop/",
        )

    def _wait_for_passive_scan(
        self,
        timeout: int | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> None:
        self._poll_until_complete(
            label="Passive scan queue",
            endpoint="/JSON/pscan/view/recordsToScan/",
            params={"apikey": self._api_key},
            is_done=lambda data: int(data.get("recordsToScan", 1)) == 0,
            poll_interval=3,
            timeout=timeout,
            cancel_check=cancel_check,
        )

    def _wait_for_active_scan(
        self,
        scan_id: str,
        timeout: int | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> None:
        self._poll_until_complete(
            label=f"Active scan {scan_id}",
            endpoint="/JSON/ascan/view/status/",
            params={"apikey": self._api_key, "scanId": scan_id},
            is_done=lambda data: int(data.get("status", 0)) >= 100,
            poll_interval=5,
            timeout=timeout,
            cancel_check=cancel_check,
            stop_endpoint="/JSON/ascan/action/stop/",
        )

    @staticmethod
    def _normalize_alert(alert: dict[str, Any]) -> dict[str, Any]:
        """Map a raw ZAP alert dict to Vulnivity's normalized format."""
        raw_ref = alert.get("reference") or ""
        refs = [r.strip() for r in str(raw_ref).splitlines() if r.strip().startswith("http")]
        return {
            "alert_name": alert.get("alert") or alert.get("name", ""),
            "risk": alert.get("risk", "Informational"),
            "confidence": alert.get("confidence", "Low"),
            "url": alert.get("url", ""),
            "param": alert.get("param", ""),
            "attack": alert.get("attack", ""),
            "method": alert.get("method", ""),
            "description": alert.get("description", ""),
            "evidence": alert.get("evidence", ""),
            "solution": alert.get("solution", ""),
            "cwe_id": alert.get("cweid") or alert.get("cweId") or "",
            "wasc_id": alert.get("wascid") or alert.get("wascId") or "",
            "references": refs,
            "message_id": alert.get("messageId"),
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
