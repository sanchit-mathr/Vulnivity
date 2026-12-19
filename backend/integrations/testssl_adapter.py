"""
testssl.sh adapter — TLS/SSL configuration assessment.

Checks availability via WSL2 or Git Bash on Windows, runs testssl.sh,
and parses JSON output to the standard finding schema.

testssl.sh output format: JSON (--jsonfile or --json flag).
Each finding is a JSON object with:
  id, ip, fqdn, port, severity, finding, cve, cwe
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tempfile
from typing import Any

from backend.integrations.base_adapter import BaseScannerAdapter, ExecutionResult, ToolAvailability

logger = logging.getLogger("Vulnivity.integrations.testssl")

_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "informational",
    "OK": "informational",
    "WARN": "low",
    "NOT ok": "medium",
}


def _find_wsl_testssl() -> str | None:
    """Find testssl.sh inside WSL2 (Windows only)."""
    wsl = shutil.which("wsl")
    if wsl is None:
        return None
    try:
        result = subprocess.run(
            ["wsl", "which", "testssl.sh"],
            capture_output=True, text=True, timeout=5,
        )
        path = result.stdout.strip()
        if path:
            return "wsl testssl.sh"  # will be split later
    except Exception as exc:
        logger.debug("WSL testssl lookup failed: %s", exc)
    # Check common WSL paths
    for candidate in ["/usr/bin/testssl.sh", "/usr/local/bin/testssl.sh", "~/testssl.sh/testssl.sh"]:
        try:
            probe_res = subprocess.run(
                ["wsl", "test", "-f", candidate],
                capture_output=True, timeout=5,
            )
            if probe_res.returncode == 0:
                return f"wsl:{candidate}"
        except Exception as exc:
            logger.debug("WSL path probe failed for %s: %s", candidate, exc)
    return None


def _find_gitbash_testssl() -> str | None:
    """Find testssl.sh in Git Bash on Windows."""
    for candidate in [
        r"C:\Program Files\Git\usr\bin\testssl.sh",
        r"C:\Program Files (x86)\Git\usr\bin\testssl.sh",
    ]:
        if os.path.isfile(candidate):
            return candidate
    return None


class TestSSLAdapter(BaseScannerAdapter):
    EXECUTABLE_NAMES = ["testssl.sh", "testssl"]
    DEFAULT_TIMEOUT: int | None = None
    PLATFORM_NOTES = (
        "Install testssl.sh from https://testssl.sh/ or via WSL2 on Windows. "
        "Set TESTSSL_PATH in .env for a custom path."
    )

    @property
    def tool_name(self) -> str:
        return "testssl"

    # ------------------------------------------------------------------
    # Executable resolution
    # ------------------------------------------------------------------

    def _resolve_executable(self) -> str | None:
        # 1. Explicit override
        if self._executable_override:
            return self._executable_override

        # 2. Config setting
        try:
            from backend.config import settings
            path = settings.testssl_executable or ""
        except Exception:
            path = ""
        if path and (os.path.isfile(path) or path.startswith("wsl")):
            return path

        # 3. PATH
        for name in self.EXECUTABLE_NAMES:
            found = shutil.which(name)
            if found:
                return found

        # 4. Windows-specific: WSL2 then Git Bash
        wsl = _find_wsl_testssl()
        if wsl:
            return wsl

        gb = _find_gitbash_testssl()
        if gb:
            return gb

        return None

    # ------------------------------------------------------------------
    # Availability check
    # ------------------------------------------------------------------

    def check_availability(self) -> ToolAvailability:
        if self._cached_availability is not None:
            return self._cached_availability

        exe = self._resolve_executable()
        if exe is None:
            result = ToolAvailability(
                available=False,
                error="testssl.sh not found in PATH, WSL2, or Git Bash.",
                platform_notes=self.PLATFORM_NOTES,
            )
            self._cached_availability = result
            return result

        # Build a probe command
        cmd = self._build_probe_command(exe)
        try:
            probe = subprocess.run(
                cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15
            )
            combined = probe.stdout + probe.stderr
            if "testssl" in combined.lower() or probe.returncode in (0, 1, 2):
                version = next(
                    (line.strip() for line in combined.splitlines() if "version" in line.lower() or "testssl" in line.lower()),
                    "unknown",
                )
                result = ToolAvailability(
                    available=True,
                    executable_path=exe,
                    version=version[:100],
                )
            else:
                result = ToolAvailability(
                    available=False,
                    executable_path=exe,
                    error="testssl.sh probe did not produce expected output.",
                    platform_notes=self.PLATFORM_NOTES,
                )
        except FileNotFoundError:
            result = ToolAvailability(
                available=False,
                error=f"testssl.sh not found at: {exe}",
                platform_notes=self.PLATFORM_NOTES,
            )
        except subprocess.TimeoutExpired:
            # A timeout on --version usually means it works but no quick exit
            result = ToolAvailability(
                available=True,
                executable_path=exe,
                version="unknown (probe timed out)",
            )
        except Exception as exc:
            result = ToolAvailability(
                available=False,
                error=f"testssl.sh probe failed: {exc}",
                platform_notes=self.PLATFORM_NOTES,
            )

        self._cached_availability = result
        return result

    def _build_probe_command(self, exe: str) -> list[str]:
        """Build a quick version/help probe command."""
        if exe.startswith("wsl:"):
            path = exe[4:]
            return ["wsl", path, "--version"]
        if exe == "wsl testssl.sh":
            return ["wsl", "testssl.sh", "--version"]
        return [exe, "--version"]

    # ------------------------------------------------------------------
    # Command builder
    # ------------------------------------------------------------------

    def _build_arguments(self, target: str, config: dict[str, Any]) -> list[str]:
        """Build testssl.sh command. Output goes to a temp JSON file."""
        exe = self._resolve_executable() or "testssl.sh"
        json_outfile = config.get("json_outfile", "")

        base: list[str]
        if exe.startswith("wsl:"):
            path = exe[4:]
            base = ["wsl", path]
        elif exe == "wsl testssl.sh":
            base = ["wsl", "testssl.sh"]
        else:
            base = [exe]

        args = base + [
            "--jsonfile", json_outfile,
            "--quiet",
            "--color", "0",
            "--warnings", "off",
        ]

        # Optional: limit checks for speed
        checks = config.get("checks") or []
        for check in checks:
            args.append(check)

        args.append(target)
        return args

    # ------------------------------------------------------------------
    # Output parsing
    # ------------------------------------------------------------------

    def parse_output(self, raw: ExecutionResult) -> list[dict[str, Any]]:
        """Parse JSON output written by testssl.sh --jsonfile."""
        # Raw stdout may contain the JSON directly when --json is used instead
        results: list[dict[str, Any]] = []
        if raw.stdout.strip():
            try:
                data = json.loads(raw.stdout.strip())
                if isinstance(data, list):
                    return data
            except json.JSONDecodeError:
                pass
        return results

    def parse_json_file(self, path: str) -> list[dict[str, Any]]:
        """Read and parse a testssl.sh JSON output file."""
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, list):
                return data
        except Exception as exc:
            logger.warning("[testssl] Could not parse JSON file %s: %s", path, exc)
        return []

    def normalize_findings(self, parsed: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert testssl.sh JSON records to Vulnivity finding dicts."""
        findings = []
        for item in parsed:
            severity_raw = str(item.get("severity", "INFO")).upper()
            severity = _SEVERITY_MAP.get(severity_raw, "informational")

            finding_text = item.get("finding", "")
            # Skip purely informational OK entries unless configured to include them
            if severity_raw in ("OK",) and not finding_text:
                continue

            fqdn = item.get("fqdn", item.get("ip", ""))
            port = item.get("port", "443")
            affected_url = f"https://{fqdn}:{port}" if fqdn else ""

            cve_raw = item.get("cve", "") or ""
            cve_ids = [c.strip() for c in cve_raw.split(",") if c.strip().upper().startswith("CVE-")]

            cwe_raw = item.get("cwe", "") or ""
            cwe_ids = [c.strip() for c in cwe_raw.split(",") if c.strip().upper().startswith("CWE-")]

            finding: dict[str, Any] = {
                "rule_id": f"testssl.{item.get('id', 'unknown')}",
                "title": f"TLS/SSL: {item.get('id', 'unknown')}",
                "description": finding_text,
                "severity": severity,
                "confidence": "high",
                "evidence": finding_text,
                "remediation": "Review TLS configuration and disable weak protocols/ciphers.",
                "affected_url": affected_url,
                "cve_ids": cve_ids,
                "cwe_ids": cwe_ids,
                "owasp_mappings": ["A02:2021", "A02:2025"],
                "discovery_source": "testssl",
                "scanner_raw": item,
            }
            findings.append(finding)
        return findings

    # ------------------------------------------------------------------
    # Convenience scan method
    # ------------------------------------------------------------------

    async def scan_with_result(
        self,
        target: str,
        checks: list[str] | None = None,
        timeout: int | None = None,
        assessment_id: str | None = None,
    ) -> tuple[list[dict[str, Any]], ExecutionResult]:
        """Run testssl.sh against target and return (normalized_findings, ExecutionResult)."""
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            json_outfile = tmp.name

        config: dict[str, Any] = {"json_outfile": json_outfile}
        if checks:
            config["checks"] = checks
        if assessment_id:
            config["assessment_id"] = assessment_id

        try:
            avail = self.check_availability()
            result = await self.execute(target, config=config, timeout=timeout)
            if not result.tool_version and avail.version:
                result.tool_version = avail.version
            parsed = self.parse_json_file(json_outfile)
            if not parsed:
                parsed = self.parse_output(result)
            return self.normalize_findings(parsed), result
        finally:
            try:
                os.unlink(json_outfile)
            except OSError:
                pass

    async def scan(
        self,
        target: str,
        checks: list[str] | None = None,
        timeout: int | None = None,
        assessment_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Run testssl.sh against target and return normalized finding dicts."""
        findings, _ = await self.scan_with_result(
            target,
            checks=checks,
            timeout=timeout,
            assessment_id=assessment_id,
        )
        return findings
