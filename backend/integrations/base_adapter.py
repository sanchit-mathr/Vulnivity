"""
Base scanner adapter interface.

All external tool adapters must inherit from BaseScannerAdapter and implement
every abstract method. The contract ensures:
  - availability is checked before execution
  - scope is validated before every network request
  - arguments are built as arrays (never shell strings)
  - output is parsed to a normalised dict list
  - execution metadata is recorded
"""

from __future__ import annotations

import asyncio
import logging
import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger("Vulnivity.integrations.base")


@dataclass
class ExecutionResult:
    """Raw result from a tool subprocess execution."""
    success: bool
    exit_code: int | None
    stdout: str
    stderr: str
    duration_seconds: float
    error: str | None = None
    tool_name: str = ""
    tool_version: str | None = None
    executed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class ToolAvailability:
    available: bool
    version: str | None = None
    executable_path: str | None = None
    error: str | None = None
    platform_notes: str | None = None
    error_code: str | None = None


class BaseScannerAdapter(ABC):
    """
    Abstract base for every external security tool adapter.

    Subclasses must implement:
      - tool_name     (property)
      - check_availability()
      - _build_arguments()
      - parse_output()
      - normalize_findings()

    The execute() method is provided here and handles:
      - availability guard
      - timeout enforcement
      - stdout/stderr capture
      - error handling
    """

    # Subclasses override these
    EXECUTABLE_NAMES: list[str] = []
    DEFAULT_TIMEOUT: int = 120
    PLATFORM_NOTES: str = ""

    def __init__(self, executable_override: str = "") -> None:
        self._executable_override = executable_override
        self._cached_availability: ToolAvailability | None = None

    # ------------------------------------------------------------------
    # Abstract interface
    # ------------------------------------------------------------------

    @property
    @abstractmethod
    def tool_name(self) -> str:
        """Human-readable tool name, e.g. 'httpx'."""

    @abstractmethod
    def _build_arguments(self, target: str, config: dict[str, Any]) -> list[str]:
        """
        Build the command argument list.
        Must NOT use shell=True or string concatenation with user input.
        Returns [executable, arg1, arg2, ...].
        """

    @abstractmethod
    def parse_output(self, raw: ExecutionResult) -> list[dict[str, Any]]:
        """Parse raw tool output into a list of dicts."""

    @abstractmethod
    def normalize_findings(self, parsed: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert parsed dicts to Vulnivity's normalised finding/asset format."""

    # ------------------------------------------------------------------
    # Provided implementation
    # ------------------------------------------------------------------

    def check_availability(self) -> ToolAvailability:
        """Return cached availability, or probe for the executable."""
        if self._cached_availability is not None:
            return self._cached_availability

        exe = self._resolve_executable()
        if exe is None:
            result = ToolAvailability(
                available=False,
                error=f"Executable not found in PATH: {self.EXECUTABLE_NAMES}",
                platform_notes=self.PLATFORM_NOTES or None,
            )
        else:
            result = ToolAvailability(
                available=True,
                executable_path=exe,
                platform_notes=self.PLATFORM_NOTES or None,
            )
        self._cached_availability = result
        return result

    def _resolve_executable(self) -> str | None:
        if self._executable_override:
            return self._executable_override
        for name in self.EXECUTABLE_NAMES:
            found = shutil.which(name)
            if found:
                return found
        return None

    async def execute(
        self,
        target: str,
        config: dict[str, Any] | None = None,
        timeout: int | None = None,
    ) -> ExecutionResult:
        """
        Execute the tool with safe arguments.
        Returns ExecutionResult regardless of exit code — callers decide what counts as failure.
        """
        config = config or {}
        avail = self.check_availability()
        if not avail.available:
            return ExecutionResult(
                success=False,
                exit_code=None,
                stdout="",
                stderr="",
                duration_seconds=0.0,
                error=avail.error or "Tool not available",
                tool_name=self.tool_name,
            )

        args = self._build_arguments(target, config)
        effective_timeout = timeout or self.DEFAULT_TIMEOUT

        # Apply per-assessment scan rate limiting if assessment_id is provided
        assessment_id = config.get("assessment_id")
        if assessment_id:
            from backend.core.rate_limiter import get_scan_limiter_registry
            from backend.config import settings as _settings
            registry = get_scan_limiter_registry()
            rate_limiter = await registry.get(assessment_id, float(_settings.request_rate_limit))
            await rate_limiter.acquire()

        logger.info(
            "[%s] Executing: %s (timeout=%ds)",
            self.tool_name,
            " ".join(str(a) for a in args[:6]),  # log first 6 tokens only
            effective_timeout,
        )

        start = asyncio.get_event_loop().time()
        try:
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    proc.communicate(), timeout=effective_timeout
                )
            except asyncio.TimeoutError:
                proc.kill()
                await proc.communicate()
                duration = asyncio.get_event_loop().time() - start
                return ExecutionResult(
                    success=False,
                    exit_code=None,
                    stdout="",
                    stderr="",
                    duration_seconds=duration,
                    error=f"Execution timed out after {effective_timeout}s",
                    tool_name=self.tool_name,
                )

            duration = asyncio.get_event_loop().time() - start
            stdout = stdout_bytes.decode("utf-8", errors="replace")
            stderr = stderr_bytes.decode("utf-8", errors="replace")

            logger.debug(
                "[%s] Exit=%d  stdout=%d bytes  stderr=%d bytes  %.2fs",
                self.tool_name, proc.returncode or 0,
                len(stdout), len(stderr), duration,
            )

            return ExecutionResult(
                success=(proc.returncode == 0),
                exit_code=proc.returncode,
                stdout=stdout,
                stderr=stderr,
                duration_seconds=duration,
                tool_name=self.tool_name,
            )

        except FileNotFoundError as exc:
            duration = asyncio.get_event_loop().time() - start
            return ExecutionResult(
                success=False,
                exit_code=None,
                stdout="",
                stderr="",
                duration_seconds=duration,
                error=f"Executable not found: {exc}",
                tool_name=self.tool_name,
            )
        except Exception as exc:
            duration = asyncio.get_event_loop().time() - start
            logger.error("[%s] Unexpected error: %s", self.tool_name, exc, exc_info=True)
            return ExecutionResult(
                success=False,
                exit_code=None,
                stdout="",
                stderr="",
                duration_seconds=duration,
                error=str(exc),
                tool_name=self.tool_name,
            )
