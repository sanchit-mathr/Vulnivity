"""
Nuclei adapter — template-based vulnerability scanner.

Output format: JSONL (-json flag). Each line is a Nuclei finding object.

Default excluded tags: dos, fuzz, brute-force, intrusive — passed as -etags.
Exclusion is the guard: templates run unless they carry an excluded tag.

The Sonic/json warning that Nuclei emits with Go 1.27+ is harmless and
not suppressed here — it appears in stderr and does not affect parsing.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
from typing import Any

from backend.integrations.base_adapter import BaseScannerAdapter, ExecutionResult, ToolAvailability

logger = logging.getLogger("Vulnivity.integrations.nuclei")

_DEFAULT_EXCLUDED_TAGS = ["dos", "fuzz", "brute-force", "intrusive"]


class NucleiAdapter(BaseScannerAdapter):
    EXECUTABLE_NAMES = ["nuclei"]
    DEFAULT_TIMEOUT = 300
    PLATFORM_NOTES = "Install from https://github.com/projectdiscovery/nuclei/releases"

    @property
    def tool_name(self) -> str:
        return "nuclei"

    # ------------------------------------------------------------------
    # Executable resolution with absolute-path fallback
    # ------------------------------------------------------------------

    def _resolve_executable(self) -> str | None:
        """Resolve nuclei: explicit override → PATH → absolute fallback from config."""
        if self._executable_override:
            return self._executable_override
        import shutil
        found = shutil.which("nuclei")
        if found:
            return found
        try:
            from backend.config import settings
            fallback = settings.NUCLEI_PATH
        except Exception:
            fallback = ""
        if fallback and os.path.isfile(fallback):
            return fallback
        return None

    # ------------------------------------------------------------------
    # Availability check
    # ------------------------------------------------------------------

    def check_availability(self) -> ToolAvailability:
        """
        Run `nuclei -version`, confirm the binary is Nuclei, return ToolAvailability.
        """
        if self._cached_availability is not None:
            return self._cached_availability

        exe = self._resolve_executable()
        if exe is None:
            result = ToolAvailability(
                available=False,
                error="Nuclei executable not found in PATH or at configured NUCLEI_PATH.",
                platform_notes=self.PLATFORM_NOTES,
            )
            self._cached_availability = result
            return result

        try:
            probe = subprocess.run(
                [exe, "-version"],
                capture_output=True, text=True, timeout=10,
            )
            combined = (probe.stdout + probe.stderr)
            combined_lower = combined.lower()
            # Nuclei prints "Nuclei Engine Version: vX.Y.Z" or similar
            if "nuclei" in combined_lower:
                # Extract first non-empty line as version string
                version = next(
                    (line.strip() for line in combined.splitlines() if line.strip()),
                    "unknown",
                )
                result = ToolAvailability(
                    available=True,
                    executable_path=exe,
                    version=version,
                )
            else:
                result = ToolAvailability(
                    available=False,
                    executable_path=exe,
                    error="Binary at configured path does not appear to be Nuclei.",
                    platform_notes=self.PLATFORM_NOTES,
                )
        except FileNotFoundError:
            result = ToolAvailability(
                available=False,
                error=f"Nuclei binary not found at: {exe}",
                platform_notes=self.PLATFORM_NOTES,
            )
        except Exception as exc:
            result = ToolAvailability(
                available=False,
                error=f"Nuclei version check failed: {exc}",
                platform_notes=self.PLATFORM_NOTES,
            )

        self._cached_availability = result
        return result

    # ------------------------------------------------------------------
    # Command builder
    # ------------------------------------------------------------------

    def _build_arguments(self, target: str, config: dict[str, Any]) -> list[str]:
        """
        Build the nuclei command list safely.
        No shell=True, no string concatenation with user input.
        """
        exe = self._resolve_executable() or "nuclei"
        args = [
            exe,
            "-u", target,
            "-json",
            "-silent",
        ]

        # Excluded tags — default + any extras from config
        excluded_tags = list(_DEFAULT_EXCLUDED_TAGS)
        extra_excluded = config.get("extra_excluded_tags") or []
        excluded_tags.extend(extra_excluded)
        args += ["-etags", ",".join(excluded_tags)]

        # Optional template paths — each as a separate -t argument
        template_paths = config.get("template_paths") or []
        for tp in template_paths:
            args += ["-t", tp]

        # Extra args (must be a list of strings, not shell-interpolated)
        extra_args = config.get("extra_args") or []
        for arg in extra_args:
            args.append(str(arg))

        return args

    # ------------------------------------------------------------------
    # Output parsing
    # ------------------------------------------------------------------

    def parse_output(self, raw: ExecutionResult) -> list[dict[str, Any]]:
        """Parse JSONL output — one JSON object per line."""
        results = []
        for line in raw.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                results.append(obj)
            except json.JSONDecodeError:
                logger.debug("[nuclei] Skipping non-JSON line: %s", line[:120])
        return results

    def normalize_findings(self, parsed: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert Nuclei JSONL records to Vulnivity finding dicts."""
        findings = []
        for item in parsed:
            info = item.get("info") or {}
            matcher_name = item.get("matcher-name") or ""
            matched_at = item.get("matched-at") or item.get("matched_at") or ""
            curl_cmd = item.get("curl-command") or item.get("curl_command") or ""

            # Version / hash — prefer template version, fall back to template hash
            tmpl_version = (
                info.get("version")
                or item.get("template-version")
                or item.get("template_version")
                or item.get("template-id-hash")
                or item.get("template_id_hash")
            )

            finding: dict[str, Any] = {
                "template_id": item.get("template-id") or item.get("template_id", ""),
                "template_name": info.get("name") or item.get("template-id") or "",
                "severity": (info.get("severity") or "unknown").lower(),
                "matched_url": item.get("host") or item.get("url") or matched_at,
                "evidence": matched_at or curl_cmd or "",
                "template_version": tmpl_version,
                "matcher_name": matcher_name,
                "tags": info.get("tags") or [],
                "classification": info.get("classification") or {},
                "discovery_source": "nuclei",
            }
            findings.append(finding)
        return findings

    # ------------------------------------------------------------------
    # Convenience scan method
    # ------------------------------------------------------------------

    async def scan(
        self,
        target: str,
        template_paths: list[str] | None = None,
        extra_args: list[str] | None = None,
        timeout: int | None = None,
        assessment_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """
        Run Nuclei against target.

        Args:
            target: URL or domain to scan.
            template_paths: Optional list of template file/directory paths.
            extra_args: Optional list of additional CLI arguments (each as separate element).
            timeout: Override default timeout in seconds.
            assessment_id: Assessment identifier for per-scan rate limiting.

        Returns:
            List of normalized finding dicts.
        """
        config: dict[str, Any] = {}
        if template_paths:
            config["template_paths"] = template_paths
        if extra_args:
            config["extra_args"] = extra_args
        if assessment_id:
            config["assessment_id"] = assessment_id

        result = await self.execute(target, config=config, timeout=timeout)
        parsed = self.parse_output(result)
        return self.normalize_findings(parsed)
