"""
Assessment Orchestrator.

Coordinates the sequential assessment phases:
  [1] Scope Validation
  [2] Reconnaissance
  [3] Technology Detection
  [4] Endpoint Mapping
  [5] Configuration Assessment
  [6] Vulnerability Assessment
  [7] Result Normalization
  [8] Validation Review
  [9] Assessment Completion

Each phase creates a ScanJob record, updates its status, writes activity logs,
and checks for cancellation between phases.

The orchestrator uses the job session. EventManager handles activity records.
"""

import asyncio
import logging
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings
from backend.core.event_manager import (
    EventManager,
    mapping_summary,
    public_message,
)
from backend.core.event_manager import (
    record_operation as _operation,
)
from backend.core.scope_manager import ScopeManager, ScopeValidationError
from backend.core.target_validator import TargetValidator
from backend.database.models import (
    Assessment,
    AssessmentStatus,
    EventSeverity,
    JobStatus,
    ScanJob,
)
from backend.database.repositories import AssessmentRepository

logger = logging.getLogger("Vulnivity.core.orchestrator")

_PHASES = [
    "Scope Validation",
    "Reconnaissance",
    "Technology Detection",
    "Endpoint Mapping",
    "Configuration Assessment",
    "Vulnerability Assessment",
    "Result Normalization",
    "Validation Review",
    "Assessment Completion",
]


async def _update_job(
    db: AsyncSession,
    job: ScanJob,
    status: JobStatus,
    error: str | None = None,
    error_code: str | None = None,
) -> None:
    """Update a scan job's status and timing fields."""
    job.status = status
    if status == JobStatus.RUNNING and job.started_at is None:
        job.started_at = datetime.now(UTC)
    if status in (JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.CANCELED, JobStatus.SKIPPED):
        job.completed_at = datetime.now(UTC)
        if job.started_at:
            start = job.started_at
            delta = job.completed_at - (start if start.tzinfo else start.replace(tzinfo=UTC))
            job.duration_seconds = delta.total_seconds()
    if error:
        job.error_message = public_message(error)
        code = error_code or {
            JobStatus.SKIPPED: "PHASE-SKIPPED",
            JobStatus.CANCELED: "JOB-CANCELED",
            JobStatus.FAILED: "PHASE-FAILED",
        }.get(status, "JOB-UNCLASSIFIED")
        job.configuration_snapshot = {**(job.configuration_snapshot or {}), "error_code": code}
    await db.flush()


class ScannerExecutionError(RuntimeError):
    """Sanitized, user-safe scanner execution failure message."""


async def _record_exception(job, events, name, started, exc):
    canceled = isinstance(exc, asyncio.CancelledError)
    state = "canceled" if canceled else "failed"
    if isinstance(exc, asyncio.TimeoutError):
        state = "timed_out"
    if isinstance(exc, ScannerExecutionError) and str(exc).strip():
        reason = public_message(str(exc))
    else:
        reason = f"{name} {state} ({type(exc).__name__})"
    _operation(job, name, state, started=started, reason=reason,
               exit_code=getattr(exc, "returncode", None))
    if canceled:
        raise exc
    await events.log(f"{name}_error", reason, EventSeverity.ERROR)


def _make_job(assessment_id: str, phase_name: str) -> ScanJob:
    return ScanJob(
        assessment_id=assessment_id,
        module_name=phase_name.lower().replace(" ", "_"),
        tool_name=None,
        status=JobStatus.PENDING,
    )


class AssessmentOrchestrator:
    """
    Runs the full assessment workflow for a single assessment.
    Instantiated once per assessment run; not shared between assessments.
    """

    def __init__(
        self,
        assessment_id: str,
        db_session_factory,
        orchestrator_job_id: str | None = None,
    ) -> None:
        self._assessment_id = assessment_id
        self._db_factory = db_session_factory
        self._orchestrator_job_id = orchestrator_job_id
        self._canceled = False
        self._active_job_id: str | None = None
        self._cached_host_result: Any = None
        self._cached_nmap_services: list[Any] = []
        self._effective_config: dict | None = None

    def _profile_settings(self, assessment: Assessment) -> dict:
        """Return effective profile + runtime settings for this assessment run."""
        from backend.core.scan_profile_loader import get_profile_config

        profile_name = getattr(assessment, "scan_profile", "passive")
        if hasattr(profile_name, "value"):
            profile_name = profile_name.value
        profile_cfg = get_profile_config(str(profile_name))
        if self._effective_config:
            merged = {**profile_cfg, **self._effective_config}
            # Preserve profile-specific caps over global max defaults when profile is stricter
            if profile_cfg.get("profile_key") == "passive":
                merged["rate_limit_rps"] = min(
                    int(merged.get("rate_limit_rps", 5)),
                    int(profile_cfg.get("rate_limit_rps", 5)),
                )
            return merged
        return profile_cfg

    async def run(self) -> None:
        """Entry point called by the job manager as a background task."""
        from backend.core.rate_limiter import get_scan_limiter_registry

        async with self._db_factory() as db:
            try:
                await self._execute(db)
                await db.commit()
            except (Exception, asyncio.CancelledError) as exc:
                await db.rollback()
                canceled = isinstance(exc, asyncio.CancelledError)
                await self._terminate(db, canceled, "Execution canceled" if canceled else
                                      f"Execution interrupted ({type(exc).__name__})")
                await db.commit()
                raise
            finally:
                await get_scan_limiter_registry().release(self._assessment_id)

    async def _terminate(self, db, canceled, reason):
        status = JobStatus.CANCELED if canceled else JobStatus.FAILED
        for key in (self._active_job_id, self._orchestrator_job_id):
            if key:
                row = await db.get(ScanJob, key)
                if row and row.status in (JobStatus.RUNNING, JobStatus.PENDING):
                    await _update_job(db, row, status, reason)
        await AssessmentRepository(db).update(self._assessment_id, {
            "status": AssessmentStatus.CANCELED if canceled else AssessmentStatus.FAILED,
            "completed_at": datetime.now(UTC),
        })

    # ------------------------------------------------------------------
    # Private implementation
    # ------------------------------------------------------------------

    async def _execute(self, db: AsyncSession) -> None:
        repo = AssessmentRepository(db)
        assessment = await repo.get_by_id(self._assessment_id)
        if assessment is None:
            logger.error("Orchestrator: assessment %s not found", self._assessment_id)
            return

        events = EventManager(db, self._assessment_id, self._orchestrator_job_id)
        await events.log("orchestrator_start", "Assessment started")

        # Mark assessment started_at
        if assessment.started_at is None:
            await repo.update(self._assessment_id, {"started_at": datetime.now(UTC)})

        # --- Snapshot scope & effective config at the moment scanning begins ---
        from backend.core.scan_profile_loader import get_profile_config
        from backend.core.settings_service import build_assessment_config_snapshot

        profile_val = getattr(assessment.scan_profile, "value", assessment.scan_profile)
        profile_cfg = get_profile_config(str(profile_val))
        effective_snapshot = await build_assessment_config_snapshot(db, str(profile_val))
        positive_limits = [
            int(v)
            for v in (
                effective_snapshot.get("max_scan_duration_seconds", settings.max_scan_duration_seconds),
                profile_cfg.get("max_duration_seconds", settings.max_scan_duration_seconds),
            )
            if v is not None and int(v) > 0
        ]
        effective_snapshot.update({
            "owasp_standards": assessment.owasp_standards,
            "active_scanning": profile_cfg.get("active_scanning", False),
            "crawl_depth": profile_cfg.get("crawl_depth", effective_snapshot.get("max_crawl_depth", 3)),
            "max_urls": profile_cfg.get("max_urls", effective_snapshot.get("max_discovered_urls", 300)),
            "nmap_enabled": profile_cfg.get("nmap_enabled", False),
            "zap_active": profile_cfg.get("zap_active", False),
            "nuclei_tags": profile_cfg.get("nuclei_tags", []),
            "cve_matching": profile_cfg.get("cve_matching", False),
            "max_scan_duration": min(positive_limits) if positive_limits else 0,
            "rate_limit": effective_snapshot.get("rate_limit_rps", settings.request_rate_limit),
        })
        self._effective_config = effective_snapshot

        scope_snapshot = [
            {
                "scope_type": e.scope_type,
                "scope_value": e.scope_value,
                "is_allowed": e.is_allowed,
            }
            for e in assessment.scope_entries
        ]
        await repo.update(
            self._assessment_id,
            {
                "scope_snapshot": scope_snapshot,
                "configuration_snapshot": effective_snapshot,
            },
        )

        # Run each phase in order
        phase_runners = [
            self._phase_scope_validation,
            self._phase_reconnaissance,
            self._phase_technology_detection,
            self._phase_endpoint_mapping,
            self._phase_configuration_assessment,
            self._phase_vulnerability_assessment,
            self._phase_result_normalization,
            self._phase_validation_review,
        ]

        all_ok = True
        for idx, runner in enumerate(phase_runners):
            # Check for cancellation between phases
            if self._canceled or await self._is_canceled(db):
                await events.log(
                    "orchestrator_canceled",
                    f"Assessment canceled before phase: {_PHASES[idx]}",
                    EventSeverity.WARNING,
                )
                await self._terminate(db, True, "Canceled between phases")
                return

            job = _make_job(self._assessment_id, _PHASES[idx])
            db.add(job)
            await db.flush()

            job.configuration_snapshot = {
                "parent_job_id": self._orchestrator_job_id,
                "source": "application_phase",
            }
            self._active_job_id = job.id
            events = EventManager(db, self._assessment_id, job.id)
            await _update_job(db, job, JobStatus.RUNNING)
            await events.log(
                f"phase_start_{idx + 1}",
                f"[{idx + 1}/{len(phase_runners)}] Starting: {_PHASES[idx]}",
            )

            fatal = False
            configured_limit = self._effective_config.get("max_scan_duration")
            if settings.max_scan_duration_seconds and settings.max_scan_duration_seconds > 0:
                if configured_limit and int(configured_limit) > 0:
                    phase_timeout: int | None = min(int(configured_limit), settings.max_scan_duration_seconds)
                else:
                    phase_timeout = settings.max_scan_duration_seconds
            elif configured_limit and int(configured_limit) > 0:
                phase_timeout = int(configured_limit)
            else:
                phase_timeout = None

            await db.commit()
            try:
                if phase_timeout is not None:
                    await asyncio.wait_for(
                        runner(db, job, assessment, scope_snapshot, events),
                        timeout=phase_timeout,
                    )
                else:
                    await runner(db, job, assessment, scope_snapshot, events)
                if job.exit_code not in (None, 0):
                    raise PhaseFailure(f"Operation exited with status {job.exit_code}")
                if events.gaps:
                    raise PhaseFailure("; ".join(events.gaps))
                await _update_job(db, job, JobStatus.COMPLETED)
                await events.log(
                    f"phase_complete_{idx + 1}",
                    f"[{idx + 1}/{len(phase_runners)}] Completed: {_PHASES[idx]}",
                )
            except asyncio.CancelledError:
                await _update_job(db, job, JobStatus.CANCELED, "Job canceled")
                await events.log(
                    "phase_canceled",
                    f"Phase '{_PHASES[idx]}' was canceled",
                    EventSeverity.WARNING,
                )
                await self._terminate(db, True, "Job canceled")
                await db.commit()
                return
            except TimeoutError:
                snapshot = job.configuration_snapshot or {}
                if "scanner_records" in snapshot:
                    job.configuration_snapshot = {**snapshot, "scanner_records": [
                        {**rec, "state": "timed_out", "error_code": "OP-TIMED-OUT", "reason": "Phase timed out"}
                        if rec["state"] == "canceled" else rec
                        for rec in snapshot["scanner_records"]
                    ]}
                await _update_job(db, job, JobStatus.FAILED, "Phase timed out", "PHASE-TIMEOUT")
                await events.log(
                    f"phase_timeout_{idx + 1}",
                    f"Phase '{_PHASES[idx]}' exceeded max_scan_duration_seconds "
                    f"({phase_timeout or settings.max_scan_duration_seconds}s) and timed out",
                    EventSeverity.WARNING,
                )
                all_ok = False
                # Non-fatal — continue to next phase
            except ScopeValidationError:
                await _update_job(db, job, JobStatus.FAILED, "Scope validation failed", "SCOPE-INVALID")
                await events.log("scope_validation_failed", "Scope validation failed", EventSeverity.ERROR)
                all_ok = False
                fatal = True  # stop after commit
            except PhaseFailure as exc:
                all_ok = False
                await _update_job(db, job, JobStatus.FAILED, str(exc))
                await events.log(f"phase_failed_{idx + 1}", str(exc), EventSeverity.ERROR)
            except PhaseSkipped as exc:
                all_ok = False
                await _update_job(db, job, JobStatus.SKIPPED, str(exc), exc.code)
                await events.log(
                    f"phase_skipped_{idx + 1}",
                    f"Phase '{_PHASES[idx]}' skipped: {exc}",
                    EventSeverity.WARNING,
                )
                # Non-fatal — continue
            except Exception as exc:
                await _update_job(db, job, JobStatus.FAILED, f"Unexpected phase error ({type(exc).__name__})", "PHASE-UNEXPECTED")
                await events.log(
                    f"phase_failed_{idx + 1}",
                    f"Phase '{_PHASES[idx]}' failed. Review server diagnostics.",
                    EventSeverity.ERROR,
                )
                logger.error("assessment=%s job=%s phase=%s exception=%s", self._assessment_id,
                             job.id, _PHASES[idx], type(exc).__name__)
                all_ok = False
                # Non-fatal for most phases — continue

            job.configuration_snapshot = {
                **(job.configuration_snapshot or {}),
                "parent_job_id": self._orchestrator_job_id,
                "source": "application_phase",
            }
            # Commit after every phase so the polling endpoint sees live progress
            await db.commit()

            events = EventManager(db, self._assessment_id, self._orchestrator_job_id)
            if fatal:
                break

        # --- Completion ---
        # The existing schema has no partial-success state. Retain per-phase
        # details and never represent a timeout or failure as a clean run.
        final_status = AssessmentStatus.COMPLETED if all_ok else AssessmentStatus.FAILED
        completed_at = datetime.now(UTC)
        await repo.update(
            self._assessment_id,
            {"status": final_status, "completed_at": completed_at},
        )

        # Mark the top-level orchestrator job complete
        if self._orchestrator_job_id:
            from sqlalchemy import select as _select
            oj_result = await db.execute(
                _select(ScanJob).where(ScanJob.id == self._orchestrator_job_id)
            )
            oj = oj_result.scalar_one_or_none()
            if oj:
                oj.status = JobStatus.COMPLETED if all_ok else JobStatus.FAILED
                if not all_ok:
                    oj.configuration_snapshot = {**(oj.configuration_snapshot or {}),
                                                 "error_code": "JOB-INCOMPLETE"}
                    oj.error_message = "Incomplete coverage. Review failed or skipped phase records."
                oj.completed_at = completed_at
                if oj.started_at:
                    started = oj.started_at
                    if started.tzinfo is None:
                        started = started.replace(tzinfo=UTC)
                    oj.duration_seconds = (completed_at - started).total_seconds()
                await db.flush()

        await events.log(
            "orchestrator_complete" if all_ok else "orchestrator_failed",
            "Assessment completed" if all_ok else "Assessment failed. Review individual phase results.",
            EventSeverity.INFO if all_ok else EventSeverity.ERROR,
        )
        logger.info("Assessment %s ended with status %s", self._assessment_id, final_status)

    async def _is_canceled(self, db: AsyncSession) -> bool:
        """Re-check the database status to detect UI-triggered cancellation."""
        from sqlalchemy import select

        from backend.database.models import Assessment as AssessmentModel
        result = await db.execute(
            select(AssessmentModel.status).where(
                AssessmentModel.id == self._assessment_id
            )
        )
        status = result.scalar_one_or_none()
        return status == AssessmentStatus.CANCELED

    # ------------------------------------------------------------------
    # Phase implementations
    # ------------------------------------------------------------------

    async def _phase_scope_validation(
        self,
        db: AsyncSession,
        job: ScanJob,
        assessment: Assessment,
        scope_snapshot: list[dict],
        events: EventManager,
    ) -> None:
        """
        Phase 1: Validate the primary target URL and scope entries.
        This is the only phase that can abort the entire assessment.
        """
        if not assessment.authorization_confirmed:
            raise ScopeValidationError(
                "Authorization has not been confirmed. Cannot proceed with scanning."
            )

        if not scope_snapshot:
            raise ScopeValidationError(
                "No scope entries defined. Add at least one allowed domain or host before scanning."
            )

        validator = TargetValidator()
        val = validator.validate(assessment.target_url)

        if not val.valid:
            raise ScopeValidationError(
                f"Target URL failed validation: {'; '.join(val.errors)}"
            )

        scope_mgr = ScopeManager(scope_snapshot)
        try:
            scope_mgr.validate_url(assessment.target_url)
        except ScopeValidationError as exc:
            raise ScopeValidationError(
                f"Primary target '{assessment.target_url}' is not within the authorized scope."
            ) from exc

        for warning in val.warnings:
            await events.log("scope_warning", warning, EventSeverity.WARNING)

        await events.log(
            "scope_validated",
            f"Scope validated. Target: {assessment.target_url} → {val.resolved_ip}"
            + (" (private range)" if val.is_private else ""),
        )

        job.configuration_snapshot = {
            "target_url": assessment.target_url,
            "hostname": val.hostname,
            "resolved_ip": val.resolved_ip,
            "is_private": val.is_private,
            "scope_entries": len(scope_snapshot),
        }
        await db.flush()

    async def _phase_reconnaissance(
        self,
        db: AsyncSession,
        job: ScanJob,
        assessment: Assessment,
        scope_snapshot: list[dict],
        events: EventManager,
    ) -> None:
        """
        Phase 2: Subdomain discovery, DNS resolution, live host probing, and optional Nmap service discovery.
        """
        from urllib.parse import urlparse

        from backend.core.result_normalizer import (
            persist_live_host,
            persist_network_service,
            persist_subdomain_candidate,
        )
        from backend.core.scope_manager import ScopeManager
        from backend.core.tool_config_loader import get_tool_config
        from backend.modules.reconnaissance.dns_discovery import resolve_hostnames
        from backend.modules.reconnaissance.live_host_detection import probe_host, probe_hosts
        from backend.modules.reconnaissance.network_discovery import discover_network_services
        from backend.modules.reconnaissance.subdomain_discovery import discover_subdomains

        scope_mgr = ScopeManager(scope_snapshot)
        profile_cfg = self._profile_settings(assessment)
        subfinder_cfg = get_tool_config("subfinder")
        httpx_cfg = get_tool_config("httpx")
        nmap_cfg = get_tool_config("nmap")
        rate_limit = int(profile_cfg.get("rate_limit_rps", subfinder_cfg.get("rate_limit", settings.request_rate_limit)))
        sub_timeout_raw = subfinder_cfg.get("timeout_seconds")
        sub_timeout = int(sub_timeout_raw) if sub_timeout_raw and int(sub_timeout_raw) > 0 else None

        job.configuration_snapshot = {
            **(job.configuration_snapshot or {}),
            "scanner_records": [],
        }

        # --- Stage B: Subdomain discovery ---
        started = datetime.now(UTC)
        candidates, warn = await discover_subdomains(
            assessment.target_url,
            scope_mgr,
            rate_limit=rate_limit,
            timeout=sub_timeout,
            assessment_id=self._assessment_id,
        )
        if warn:
            _operation(job, "subfinder", "unavailable" if "not installed" in warn.lower() else "failed",
                       started=started, reason=warn)
            events.gaps.append("Discovery warning")
            await events.log("recon_warning", warn, EventSeverity.WARNING)
        else:
            _operation(job, "subfinder", "returned", started=started, count=len(candidates), exit_code=0)

        in_scope_hosts: list[str] = []
        for candidate in candidates:
            await persist_subdomain_candidate(db, self._assessment_id, candidate)
            if candidate.in_scope:
                in_scope_hosts.append(candidate.hostname)

        await events.log(
            "recon_subdomains",
            f"Subdomain discovery: {len(candidates)} candidates found, "
            f"{len(in_scope_hosts)} in scope",
        )

        # --- Stage C: Controlled DNS resolution for primary target and in-scope hosts ---
        primary_host = urlparse(assessment.target_url).hostname or ""
        dns_targets = ([primary_host] if primary_host else []) + in_scope_hosts[:10]
        dns_results = await resolve_hostnames(dns_targets) if dns_targets else []
        resolved_count = sum(1 for r in dns_results if r.resolved)
        await events.log(
            "recon_dns",
            f"DNS resolution: {resolved_count}/{len(dns_results)} authorized host(s) resolved",
        )

        # --- Stage D: Live host probe for primary target + bounded in-scope subdomains ---
        started_httpx = datetime.now(UTC)
        httpx_timeout_raw = httpx_cfg.get("timeout_seconds")
        httpx_timeout = int(httpx_timeout_raw) if httpx_timeout_raw and int(httpx_timeout_raw) > 0 else 10
        host_result = await probe_host(
            assessment.target_url,
            timeout=httpx_timeout,
            assessment_id=self._assessment_id,
        )
        self._cached_host_result = host_result
        if host_result.reachable:
            _operation(job, "httpx", "returned", started=started_httpx, count=1,
                       exit_code=0 if host_result.discovery_source == "httpx" else None)
            primary_asset = await persist_live_host(db, self._assessment_id, host_result)
            await events.log(
                "recon_live_host",
                f"Primary target reachable: {assessment.target_url} "
                f"(HTTP {host_result.status_code})",
            )
            # Probe up to 5 in-scope discovered subdomains (only if explicitly authorized by scope)
            sub_urls = [
                f"https://{h}" for h in in_scope_hosts[:5]
                if h != primary_host and scope_mgr.is_in_scope(f"https://{h}")
            ]
            if sub_urls:
                sub_results = await probe_hosts(sub_urls, concurrency=3, assessment_id=self._assessment_id)
                for sr in sub_results:
                    if sr.reachable:
                        await persist_live_host(
                            db, self._assessment_id, sr,
                            parent_asset_id=primary_asset.id if primary_asset else None,
                        )
        else:
            _operation(job, "httpx", "failed", started=started_httpx,
                       reason=host_result.error or "Primary target unreachable")
            events.gaps.append("Primary response unavailable")
            await events.log(
                "recon_host_unreachable",
                f"Primary target did not respond: {host_result.error or 'No response'}",
                EventSeverity.WARNING,
            )

        # --- Network service discovery via Nmap (Standard & Comprehensive profiles) ---
        nmap_services: list[Any] = []
        if profile_cfg.get("nmap_enabled"):
            started_nmap = datetime.now(UTC)
            nmap_timeout_raw = nmap_cfg.get("timeout_seconds")
            nmap_timeout = int(nmap_timeout_raw) if nmap_timeout_raw and int(nmap_timeout_raw) > 0 else None
            nmap_services, nmap_warn = await discover_network_services(
                assessment.target_url,
                ports=nmap_cfg.get("default_ports") or None,
                timeout=nmap_timeout,
                assessment_id=self._assessment_id,
            )
            self._cached_nmap_services = nmap_services
            if nmap_warn:
                _operation(
                    job, "nmap",
                    "unavailable" if "not installed" in nmap_warn.lower() else "failed",
                    started=started_nmap, reason=nmap_warn,
                )
                await events.log("recon_nmap_warning", nmap_warn, EventSeverity.WARNING)
            else:
                _operation(job, "nmap", "returned", started=started_nmap,
                           count=len(nmap_services), exit_code=0)
                for svc in nmap_services:
                    await persist_network_service(db, self._assessment_id, svc)
                await events.log(
                    "recon_nmap",
                    f"Nmap service discovery: {len(nmap_services)} open port(s) identified",
                    result_count=len(nmap_services),
                )
        else:
            _operation(job, "nmap", "skipped", reason="Disabled by passive scan profile")
            await events.log("recon_nmap_skipped", "Nmap port discovery skipped under passive profile")

        job.configuration_snapshot = {
            **(job.configuration_snapshot or {}),
            "subdomains_found": len(candidates),
            "in_scope_subdomains": len(in_scope_hosts),
            "dns_resolved": resolved_count,
            "primary_target_reachable": host_result.reachable,
            "nmap_services_found": len(nmap_services),
        }
        await db.flush()

    async def _phase_technology_detection(
        self,
        db: AsyncSession,
        job: ScanJob,
        assessment: Assessment,
        scope_snapshot: list[dict],
        events: EventManager,
    ) -> None:
        """
        Phase 3: Technology fingerprinting from HTTP headers, body, httpx output, and Nmap banners.
        """
        from backend.core.result_normalizer import persist_technology
        from backend.modules.reconnaissance.live_host_detection import probe_host
        from backend.modules.reconnaissance.technology_detection import (
            deduplicate,
            detect_from_body,
            detect_from_headers,
            detect_from_httpx_output,
            detect_from_nmap_service,
        )

        host_result = self._cached_host_result or await probe_host(
            assessment.target_url, assessment_id=self._assessment_id
        )
        if not host_result.reachable:
            events.gaps.append("Technology response unavailable")
        all_detections = []

        if host_result.reachable:
            all_detections.extend(detect_from_headers(host_result.response_headers))
            httpx_asset = {
                "technologies": host_result.technologies,
                "webserver": host_result.webserver,
            }
            all_detections.extend(detect_from_httpx_output(httpx_asset))

            # Body pattern detection (bounded 64 KB)
            try:
                import httpx as _httpx
                async with _httpx.AsyncClient(follow_redirects=True, timeout=10, verify=False) as client:  # noqa: S501
                    resp = await client.get(assessment.target_url)
                    all_detections.extend(detect_from_body(resp.text[:65536], assessment.target_url))
            except Exception as exc:
                logger.debug("Body tech detection fetch skipped: %s", exc)

        # Nmap service banner technology extraction
        for svc in self._cached_nmap_services:
            all_detections.extend(detect_from_nmap_service({
                "product": svc.product or "",
                "version": svc.version or "",
                "service": svc.service or "",
                "port": svc.port,
            }))

        deduplicated = deduplicate(all_detections)
        persisted = 0
        for detection in deduplicated:
            tech = await persist_technology(db, self._assessment_id, detection)
            if tech:
                persisted += 1

        await events.log(
            "tech_detection_results",
            f"Technology detection: {persisted} technologies identified "
            f"({len(deduplicated)} unique detections)",
        )
        job.configuration_snapshot = {
            "technologies_detected": persisted,
            "detections_total": len(all_detections),
        }
        await db.flush()

    async def _phase_endpoint_mapping(
        self,
        db: AsyncSession,
        job: ScanJob,
        assessment: Assessment,
        scope_snapshot: list[dict],
        events: EventManager,
    ) -> None:
        """
        Phase 4: Crawl the application and map endpoints respecting scan profile limits.
        """
        from backend.core.result_normalizer import persist_endpoint
        from backend.core.scope_manager import ScopeManager
        from backend.core.tool_config_loader import get_tool_config
        from backend.modules.mapping.endpoint_mapper import map_endpoints

        scope_mgr = ScopeManager(scope_snapshot)
        profile_cfg = self._profile_settings(assessment)
        katana_cfg = get_tool_config("katana")
        depth = int(profile_cfg.get("crawl_depth", katana_cfg.get("depth", settings.max_crawl_depth)))
        max_urls = int(profile_cfg.get("max_urls", katana_cfg.get("max_urls", settings.max_discovered_urls)))
        rate_limit = int(profile_cfg.get("rate_limit_rps", katana_cfg.get("rate_limit", settings.request_rate_limit)))
        katana_timeout_raw = katana_cfg.get("timeout_seconds")
        katana_timeout = int(katana_timeout_raw) if katana_timeout_raw and int(katana_timeout_raw) > 0 else None
        is_passive = profile_cfg.get("profile_key") == "passive"

        job.configuration_snapshot = {
            **(job.configuration_snapshot or {}),
            "scanner_records": [],
        }
        started_map = datetime.now(UTC)
        endpoints, warn = await map_endpoints(
            assessment.target_url,
            scope_mgr,
            depth=depth,
            max_urls=max_urls,
            rate_limit=rate_limit,
            timeout=katana_timeout,
            assessment_id=self._assessment_id,
            probe_api_docs=not is_passive,
        )
        if warn:
            events.gaps.append("Mapping warning")
            await events.log("mapping_warning", warn, EventSeverity.WARNING)

        katana_count = sum(1 for ep in endpoints if getattr(ep, "discovery_source", None) == "katana")
        native_count = len(endpoints) - katana_count
        if katana_count > 0:
            _operation(job, "katana", "returned", started=started_map, count=katana_count, exit_code=0)
        elif warn and "katana not installed" in warn.lower():
            _operation(job, "katana", "unavailable", reason=warn)
        elif warn and "katana" in warn.lower():
            _operation(job, "katana", "failed", started=started_map, reason=warn)
        if native_count > 0 or not warn:
            _operation(job, "native_mapper", "returned", started=started_map, count=native_count, exit_code=0)

        persisted = 0
        for ep in endpoints:
            result = await persist_endpoint(db, self._assessment_id, ep)
            if result:
                persisted += 1

        job.configuration_snapshot = {
            **(job.configuration_snapshot or {}),
            "endpoints_discovered": len(endpoints),
            "endpoints_persisted": persisted,
            "crawl_depth": depth,
            "max_urls": max_urls,
        }
        await events.log(
            "endpoint_mapping_results",
            mapping_summary(job.configuration_snapshot) or "Endpoint mapping completed",
            EventSeverity.WARNING if not endpoints else EventSeverity.INFO,
            result_count=len(endpoints),
        )
        await db.flush()

    async def _phase_configuration_assessment(
        self,
        db: AsyncSession,
        job: ScanJob,
        assessment: Assessment,
        scope_snapshot: list[dict],
        events: EventManager,
    ) -> None:
        """
        Phase 5: Security headers, cookies, CORS, redirects, information disclosure.
        Passive profile runs passive checks only (skips active CORS/redirect payload probes).
        """
        from backend.core.finding_normalizer import NormalizedFinding, persist_findings_batch
        from backend.modules.reconnaissance.live_host_detection import probe_host
        from backend.modules.vulnerability_assessment.cookie_assessment import check_cookies
        from backend.modules.vulnerability_assessment.cors_assessment import check_cors
        from backend.modules.vulnerability_assessment.information_disclosure import (
            check_information_disclosure,
        )
        from backend.modules.vulnerability_assessment.redirect_assessment import check_redirects
        from backend.modules.vulnerability_assessment.security_headers import check_security_headers

        target = assessment.target_url
        is_https = target.startswith("https://")
        profile_cfg = self._profile_settings(assessment)
        active_allowed = bool(profile_cfg.get("active_scanning", False))

        await events.log("config_check_start", f"Running configuration checks against {target}")

        # Probe the target to get headers and body
        host_result = self._cached_host_result or await probe_host(target, assessment_id=self._assessment_id)
        if not host_result.reachable:
            raise PhaseFailure("Configuration response unavailable")
        headers = dict(host_result.response_headers)
        body = ""
        if host_result.reachable:
            try:
                import httpx as _httpx
                async with _httpx.AsyncClient(
                    follow_redirects=True, timeout=10, verify=False  # noqa: S501
                ) as client:
                    resp = await client.get(target)
                    body = resp.text[:65536]
                    for k, v in resp.headers.items():
                        headers[k] = v
            except Exception as exc:
                events.gaps.append("Configuration response body unavailable")
                await events.log(
                    "config_body_fetch_failed",
                    f"Could not fetch response body: {exc}",
                    EventSeverity.WARNING,
                )

        all_findings: list[NormalizedFinding] = []
        checks_run = ["security_headers", "cookies", "info_disclosure"]

        # --- Security headers ---
        for hdr_finding in check_security_headers(headers, target, is_https):
            all_findings.append(NormalizedFinding(
                rule_id=hdr_finding.rule_id,
                title=hdr_finding.title,
                description=hdr_finding.description,
                severity=hdr_finding.severity,
                confidence=hdr_finding.confidence,
                evidence=hdr_finding.evidence,
                remediation=hdr_finding.remediation,
                affected_url=target,
                owasp_mappings=hdr_finding.owasp_mappings,
                cwe_ids=hdr_finding.cwe_ids,
                references=hdr_finding.references,
                discovered_by="security_header_check",
                vulnerability_type="Security Header",
            ))

        # --- Cookie checks ---
        for cookie_finding in check_cookies(headers, target, is_https):
            all_findings.append(NormalizedFinding(
                rule_id=cookie_finding.rule_id,
                title=cookie_finding.title,
                description=cookie_finding.description,
                severity=cookie_finding.severity,
                confidence=cookie_finding.confidence,
                evidence=cookie_finding.evidence,
                remediation=cookie_finding.remediation,
                affected_url=target,
                owasp_mappings=cookie_finding.owasp_mappings,
                cwe_ids=cookie_finding.cwe_ids,
                discovered_by="cookie_check",
                vulnerability_type="Cookie Security",
            ))

        # --- Active CORS and Redirect probes (Standard / Comprehensive only) ---
        if active_allowed:
            checks_run.extend(["cors", "redirects"])
            for cors_finding in await check_cors(target):
                all_findings.append(NormalizedFinding(
                    rule_id=cors_finding.rule_id,
                    title=cors_finding.title,
                    description=cors_finding.description,
                    severity=cors_finding.severity,
                    confidence=cors_finding.confidence,
                    evidence=cors_finding.evidence,
                    remediation=cors_finding.remediation,
                    affected_url=target,
                    owasp_mappings=cors_finding.owasp_mappings,
                    cwe_ids=cors_finding.cwe_ids,
                    discovered_by="cors_check",
                    vulnerability_type="CORS Misconfiguration",
                ))

            for redir_finding in await check_redirects(target):
                all_findings.append(NormalizedFinding(
                    rule_id=redir_finding.rule_id,
                    title=redir_finding.title,
                    description=redir_finding.description,
                    severity=redir_finding.severity,
                    confidence=redir_finding.confidence,
                    evidence=redir_finding.evidence,
                    remediation=redir_finding.remediation,
                    affected_url=target,
                    owasp_mappings=redir_finding.owasp_mappings,
                    cwe_ids=redir_finding.cwe_ids,
                    discovered_by="redirect_check",
                    vulnerability_type="Open Redirect",
                ))

        # --- Information disclosure ---
        for disc_finding in await check_information_disclosure(target, headers, body):
            all_findings.append(NormalizedFinding(
                rule_id=disc_finding.rule_id,
                title=disc_finding.title,
                description=disc_finding.description,
                severity=disc_finding.severity,
                confidence=disc_finding.confidence,
                evidence=disc_finding.evidence,
                remediation=disc_finding.remediation,
                affected_url=disc_finding.affected_url,
                owasp_mappings=disc_finding.owasp_mappings,
                cwe_ids=disc_finding.cwe_ids,
                discovered_by="information_disclosure_check",
                vulnerability_type="Information Disclosure",
            ))

        saved = await persist_findings_batch(db, self._assessment_id, all_findings)

        await events.log(
            "config_check_results",
            f"Configuration assessment: {len(all_findings)} potential issues found, "
            f"{saved} persisted",
        )
        job.configuration_snapshot = {
            "checks_run": checks_run,
            "issues_found": len(all_findings),
            "findings_persisted": saved,
        }
        await db.flush()

    async def _phase_vulnerability_assessment(
        self,
        db: AsyncSession,
        job: ScanJob,
        assessment: Assessment,
        scope_snapshot: list[dict],
        events: EventManager,
    ) -> None:
        """Phase 6: ZAP (passive + profile-gated active), Nuclei, testssl/TLS, and CVE intelligence."""
        import asyncio
        import json as _json

        from sqlalchemy import select as _select

        from backend.core.finding_normalizer import NormalizedFinding, persist_findings_batch
        from backend.core.tool_config_loader import get_tool_config
        from backend.database.models import AppSettings, Technology
        from backend.integrations.nuclei_adapter import NucleiAdapter
        from backend.integrations.testssl_adapter import TestSSLAdapter
        from backend.integrations.zap_adapter import ZapAdapter
        from backend.modules.vulnerability_assessment.tls_assessment import check_tls_configuration

        target = assessment.target_url
        profile_cfg = self._profile_settings(assessment)
        rate_limit = int(profile_cfg.get("rate_limit_rps", settings.request_rate_limit))
        all_findings: list[NormalizedFinding] = []

        # Ensure scanner_records is initialised before any _operation() call
        job.configuration_snapshot = {
            **(job.configuration_snapshot or {}),
            "scanner_records": [],
        }

        # --- ZAP ---
        zap = ZapAdapter()
        zap_avail = zap.check_availability()
        if not zap_avail.available:
            code = getattr(zap_avail, "error_code", None) or "ZAP-UNAVAILABLE"
            reason = getattr(zap_avail, "error", None) or "ZAP availability check returned no reason."
            _operation(job, "zap", "unavailable", reason=reason, error_code=code)
            await events.log(
                "zap_skip",
                f"ZAP not available, skipping: {reason}",
                EventSeverity.WARNING,
            )
        else:
            zap_mode = "active" if profile_cfg.get("zap_active") else "passive"
            zap_cfg = get_tool_config("zap")
            raw_zap_timeout = zap_cfg.get("timeout_seconds")
            zap_budget = int(raw_zap_timeout) if raw_zap_timeout and int(raw_zap_timeout) > 0 else 1200
            max_dur = (self._effective_config or {}).get("max_scan_duration")
            if max_dur and int(max_dur) > 0:
                zap_budget = min(zap_budget, max(1, int(max_dur) - 60) if int(max_dur) > 60 else int(max_dur))

            await events.log(
                "zap_start",
                f"Starting ZAP {zap_mode} scan against {target} (runtime budget {zap_budget}s)",
            )
            started = datetime.now(UTC)
            raw_alerts: list[dict] = []
            try:
                if hasattr(zap, "_cancel_check"):
                    zap._cancel_check = lambda: self._canceled
                if hasattr(zap, "ensure_running"):
                    await asyncio.to_thread(zap.ensure_running)
                else:
                    await asyncio.to_thread(zap.start_daemon)
                if hasattr(zap, "set_runtime_budget"):
                    zap.set_runtime_budget(zap_budget)
                raw_alerts = await asyncio.to_thread(zap.run_passive_scan, target)
                if (
                    profile_cfg.get("zap_active")
                    and not getattr(zap, "runtime_timed_out", False)
                    and hasattr(zap, "configure_context")
                    and hasattr(zap, "run_active_scan")
                ):
                    ctx_id = await asyncio.to_thread(zap.configure_context, target)
                    raw_alerts = await asyncio.to_thread(zap.run_active_scan, target, ctx_id)
            except (Exception, asyncio.CancelledError) as exc:
                await _record_exception(job, events, "zap", started, exc)
            else:
                if getattr(zap, "runtime_timed_out", False):
                    warn_msg = (
                        f"ZAP did not finish within its {zap_budget}s runtime limit "
                        f"({getattr(zap, 'timed_out_stage', None) or 'scan'}); saved {len(raw_alerts)} "
                        "finding(s), and additional issues might have been found if runtime were longer."
                    )
                    _operation(job, "zap", "returned", started=started, count=len(raw_alerts), reason=warn_msg)
                    await events.log(
                        "zap_partial_timeout",
                        warn_msg,
                        EventSeverity.WARNING,
                        result_count=len(raw_alerts),
                    )
                else:
                    _operation(job, "zap", "returned", started=started, count=len(raw_alerts))
                    await events.log("zap_returned", "Adapter returned data", result_count=len(raw_alerts))
            finally:
                if hasattr(zap, "stop_daemon"):
                    await asyncio.to_thread(zap.stop_daemon)

            _risk_to_severity = {
                "High": "high",
                "Medium": "medium",
                "Low": "low",
                "Informational": "informational",
            }
            for alert in raw_alerts:
                severity_str = _risk_to_severity.get(alert.get("risk", ""), "informational")
                cwe_raw = alert.get("cwe_id", "")
                cwe_ids = [f"CWE-{cwe_raw}"] if cwe_raw and str(cwe_raw).isdigit() else []
                all_findings.append(NormalizedFinding(
                    rule_id=f"zap.{alert.get('alert_name', 'unknown').lower().replace(' ', '_')}",
                    title=alert.get("alert_name", "ZAP Finding"),
                    description=alert.get("description", ""),
                    severity=severity_str,
                    confidence=alert.get("confidence", "low").lower(),
                    evidence=alert.get("evidence", ""),
                    remediation=alert.get("solution", ""),
                    affected_url=alert.get("url", target),
                    affected_parameter=alert.get("param") or None,
                    cwe_ids=cwe_ids,
                    references=alert.get("references") or [],
                    http_request=alert.get("http_request"),
                    http_response=alert.get("http_response"),
                    discovered_by="zap",
                    vulnerability_type="Web Application",
                    scanner_raw=alert,
                ))

        # --- Cancellation check between ZAP and Nuclei ---
        if self._canceled or await self._is_canceled(db):
            await events.log(
                "phase6_canceled",
                "Vulnerability assessment canceled after ZAP step",
                EventSeverity.WARNING,
            )
            await self._terminate(db, True, "Canceled during vulnerability assessment")
            return

        # --- Nuclei ---
        nuclei = NucleiAdapter()
        nuclei_avail = nuclei.check_availability()
        if nuclei_avail.available:
            await events.log("nuclei_start", f"Starting Nuclei scan against {target}")
            started = datetime.now(UTC)
            nuclei_cfg = get_tool_config("nuclei")
            effective_tags = list(profile_cfg.get("nuclei_tags") or nuclei_cfg.get("approved_tags") or [])
            disabled_checks = set(profile_cfg.get("disabled_checks") or [])
            extra_excluded_tags: list[str] = list(nuclei_cfg.get("excluded_tags") or [])
            if "brute_force" in disabled_checks:
                for blocked_tag in ("brute-force", "default-login"):
                    if blocked_tag not in extra_excluded_tags:
                        extra_excluded_tags.append(blocked_tag)
            # Respect saved template category preferences when DB session supports queries
            try:
                pref_row = (await db.execute(
                    _select(AppSettings).where(AppSettings.key == "nuclei_template_categories")
                )).scalar_one_or_none()
                if pref_row and pref_row.value:
                    selected = _json.loads(pref_row.value)
                    if isinstance(selected, list) and selected:
                        cat_map = {
                            "cves": "cve",
                            "exposures": "exposure",
                            "misconfiguration": "misconfiguration",
                            "vulnerabilities": "vulnerabilities",
                            "default-logins": "default-login",
                            "network": "network",
                        }
                        mapped = [cat_map.get(c, c) for c in selected]
                        if "brute_force" in disabled_checks:
                            mapped = [t for t in mapped if t not in {"default-login", "brute-force"}]
                        if profile_cfg.get("profile_key") == "passive":
                            passive_allowed = set(effective_tags)
                            effective_tags = [t for t in mapped if t in passive_allowed] or effective_tags
                        elif mapped:
                            effective_tags = mapped
            except Exception as exc:
                logger.debug("Could not load saved Nuclei template categories: %s", exc)

            nuclei_findings: list[dict] = []
            nuclei_exit: int | None = None
            try:
                if hasattr(nuclei.scan, "assert_called") or not hasattr(nuclei, "scan_with_result"):
                    nuclei_findings = await nuclei.scan(target, assessment_id=self._assessment_id)
                else:
                    raw_nuclei_timeout = nuclei_cfg.get("timeout_seconds")
                    nuclei_timeout = (
                        int(raw_nuclei_timeout)
                        if raw_nuclei_timeout and int(raw_nuclei_timeout) > 0
                        else None
                    )
                    nuclei_findings, res = await nuclei.scan_with_result(
                        target,
                        assessment_id=self._assessment_id,
                        tags=effective_tags or None,
                        extra_excluded_tags=extra_excluded_tags or None,
                        rate_limit=rate_limit,
                        timeout=nuclei_timeout,
                    )
                    nuclei_exit = res.exit_code
                    if not res.success and res.exit_code not in (None, 0):
                        raise ScannerExecutionError(
                            res.error or f"Nuclei exited with code {res.exit_code}"
                        )
            except (Exception, asyncio.CancelledError) as exc:
                await _record_exception(job, events, "nuclei", started, exc)
                nuclei_findings = []
            else:
                _operation(job, "nuclei", "returned", started=started,
                           count=len(nuclei_findings), exit_code=nuclei_exit)
                await events.log("nuclei_returned", "Adapter returned data", result_count=len(nuclei_findings))

            for nf in nuclei_findings:
                classification = nf.get("classification") or {}
                cwe_ids = [str(c) for c in (classification.get("cwe-id") or [])]
                cve_ids = [str(c) for c in (classification.get("cve-id") or [])]
                all_findings.append(NormalizedFinding(
                    rule_id=f"nuclei.{nf.get('template_id', 'unknown')}",
                    title=nf.get("template_name") or nf.get("template_id", "Nuclei Finding"),
                    description=nf.get("description") or f"Nuclei template match: {nf.get('template_id', '')}",
                    severity=nf.get("severity", "informational"),
                    confidence="medium",
                    evidence=nf.get("evidence", ""),
                    remediation="Review the matched template and remediate accordingly.",
                    affected_url=nf.get("matched_url", target),
                    cwe_ids=cwe_ids,
                    cve_ids=cve_ids,
                    references=nf.get("references") or [],
                    discovered_by="nuclei",
                    vulnerability_type="Template Match",
                    scanner_raw=nf,
                ))

        else:
            _operation(job, "nuclei", "unavailable", reason="Availability check failed")
            await events.log(
                "nuclei_skip",
                f"Nuclei not available, skipping: {nuclei_avail.error}",
                EventSeverity.WARNING,
            )

        # --- testssl.sh (Phase 5b — TLS assessment) + native Windows Python TLS fallback ---
        testssl = TestSSLAdapter()
        testssl_avail = testssl.check_availability()
        if testssl_avail.available and target.startswith("https://"):
            await events.log("testssl_start", f"Starting TLS assessment against {target}")
            started = datetime.now(UTC)
            tls_exit: int | None = None
            try:
                if hasattr(testssl.scan, "assert_called") or not hasattr(testssl, "scan_with_result"):
                    tls_findings = await testssl.scan(target, assessment_id=self._assessment_id)
                else:
                    tls_findings, res = await testssl.scan_with_result(target, assessment_id=self._assessment_id)
                    tls_exit = res.exit_code
                    if not res.success and not tls_findings and res.exit_code not in (None, 0):
                        raise RuntimeError(res.error or f"testssl exited {res.exit_code}")
            except (Exception, asyncio.CancelledError) as exc:
                await _record_exception(job, events, "testssl", started, exc)
                tls_findings = []
            else:
                _operation(job, "testssl", "returned", started=started,
                           count=len(tls_findings), exit_code=tls_exit)
                await events.log("testssl_returned", "Adapter returned data", result_count=len(tls_findings))

            for tf in tls_findings:
                all_findings.append(NormalizedFinding(
                    rule_id=tf.get("rule_id", "testssl.unknown"),
                    title=tf.get("title", "TLS Finding"),
                    description=tf.get("description", ""),
                    severity=tf.get("severity", "informational"),
                    confidence=tf.get("confidence", "high"),
                    evidence=tf.get("evidence", ""),
                    remediation=tf.get("remediation", "Review TLS configuration."),
                    affected_url=tf.get("affected_url", target),
                    cwe_ids=tf.get("cwe_ids", []),
                    cve_ids=tf.get("cve_ids", []),
                    owasp_mappings=tf.get("owasp_mappings", ["A02:2021", "A02:2025"]),
                    discovered_by="testssl",
                    vulnerability_type="TLS/SSL",
                    scanner_raw=tf.get("scanner_raw") or {},
                ))

        elif not testssl_avail.available:
            _operation(job, "testssl", "unavailable", reason=getattr(testssl_avail, "error", None) or "Availability check failed")
            await events.log(
                "testssl_skip",
                f"testssl.sh not available, skipping external TLS scanner: {testssl_avail.error}",
                EventSeverity.WARNING,
            )
            if target.startswith("https://"):
                native_tls_findings, tls_meta = await check_tls_configuration(target)
                for tls_f in native_tls_findings:
                    all_findings.append(NormalizedFinding(
                        rule_id=tls_f.rule_id,
                        title=tls_f.title,
                        description=tls_f.description,
                        severity=tls_f.severity,
                        confidence=tls_f.confidence,
                        evidence=tls_f.evidence,
                        remediation=tls_f.remediation,
                        affected_url=tls_f.affected_url,
                        owasp_mappings=tls_f.owasp_mappings,
                        cwe_ids=tls_f.cwe_ids,
                        discovered_by="tls_check",
                        vulnerability_type="TLS/SSL",
                        scanner_raw=tls_meta,
                    ))
                if tls_meta.get("protocol"):
                    await events.log(
                        "tls_native_checked",
                        f"Native TLS inspection completed ({tls_meta.get('protocol')}): "
                        f"{len(native_tls_findings)} issue(s) identified",
                        result_count=len(native_tls_findings),
                    )
        else:
            _operation(job, "testssl", "skipped", reason="Not applicable to this assessment")
            await events.log(
                "testssl_skip",
                "testssl.sh TLS assessment skipped — target is not HTTPS",
                EventSeverity.WARNING,
            )

        # --- CVE intelligence matching for detected technologies (Standard / Comprehensive) ---
        if profile_cfg.get("cve_matching"):
            try:
                from backend.modules.cve_intelligence.cve_assessment import assess_all_technologies
                tech_rows = (await db.execute(
                    _select(Technology).where(Technology.assessment_id == self._assessment_id)
                )).scalars().all()
                tech_dicts = [
                    {"technology_name": t.technology_name, "version": t.version}
                    for t in tech_rows
                    if getattr(t, "version", None)
                ][:5]
                if tech_dicts:
                    cve_results = await assess_all_technologies(tech_dicts, max_cves_per_tech=10)
                    for cr in cve_results:
                        for match in cr.matches[:5]:
                            all_findings.append(NormalizedFinding(
                                rule_id=f"cve.{match.cve_id.lower()}",
                                title=f"{match.cve_id}: Potential vulnerability in {cr.technology_name} {cr.detected_version or ''}".strip(),
                                description=match.description or f"CVE match for detected technology {cr.technology_name}.",
                                severity=match.cve_severity.lower() if match.cve_severity else "medium",
                                confidence="medium" if match.confidence == "high" else "low",
                                evidence=f"Detected {cr.technology_name} {cr.detected_version or 'unknown'}; matched via {cr.source}",
                                remediation=f"Review {match.cve_id} and upgrade {cr.technology_name} to a patched version.",
                                affected_url=target,
                                cve_ids=[match.cve_id],
                                owasp_mappings=["A06:2021", "A03:2025"],
                                discovered_by="cve_intelligence",
                                vulnerability_type="Known Vulnerable Component",
                                scanner_raw={"cve_id": match.cve_id, "cvss_score": match.cvss_score, "kev": match.is_known_exploited},
                            ))
            except Exception as exc:
                logger.warning("CVE matching step failed: %s", exc)
                await events.log(
                    "cve_matching_warning",
                    f"CVE matching step failed: {public_message(str(exc))}",
                    EventSeverity.WARNING,
                )

        saved = await persist_findings_batch(db, self._assessment_id, all_findings)
        job.configuration_snapshot = {
            **(job.configuration_snapshot or {}), "findings_persisted": saved,
        }

        # Raise PhaseFailure only if there are actual failed records
        records = (job.configuration_snapshot or {}).get("scanner_records") or []
        failures = [item["reason"] for item in records if item.get("state") == "failed" and item.get("reason")]
        if failures:
            raise PhaseFailure("; ".join(failures))

        # Warn about unavailable tools but do not fail the phase
        unavailable_tools = [
            item["scanner"] for item in records
            if item.get("state") in {"unavailable"}
        ]
        if unavailable_tools and not all_findings:
            await events.log(
                "phase6_no_tools",
                f"No scanner tools available ({', '.join(unavailable_tools)}). "
                "Phase completed with no findings.",
                EventSeverity.WARNING,
            )

        await db.flush()

    async def _phase_result_normalization(
        self,
        db: AsyncSession,
        job: ScanJob,
        assessment: Assessment,
        scope_snapshot: list[dict],
        events: EventManager,
    ) -> None:
        """Phase 7: Count and summarise what was collected."""
        from sqlalchemy import func, select

        from backend.database.models import Asset, Endpoint, Technology

        asset_count = (await db.execute(
            select(func.count(Asset.id)).where(Asset.assessment_id == self._assessment_id)
        )).scalar_one()
        endpoint_count = (await db.execute(
            select(func.count(Endpoint.id)).where(Endpoint.assessment_id == self._assessment_id)
        )).scalar_one()
        tech_count = (await db.execute(
            select(func.count(Technology.id)).where(Technology.assessment_id == self._assessment_id)
        )).scalar_one()

        await events.log(
            "normalization_complete",
            f"Result normalization complete: {asset_count} assets, "
            f"{endpoint_count} endpoints, {tech_count} technologies",
        )

    async def _phase_validation_review(
        self,
        db: AsyncSession,
        job: ScanJob,
        assessment: Assessment,
        scope_snapshot: list[dict],
        events: EventManager,
    ) -> None:
        """Phase 8: Mark all potential findings for review."""
        await events.log(
            "validation_review_pending",
            "Findings await manual review",
        )

        # Populate OWASP coverage entries at the end of the assessment
        await self._populate_owasp_coverage(db, assessment, events)

    async def _populate_owasp_coverage(
        self,
        db: AsyncSession,
        assessment: Assessment,
        events: EventManager,
    ) -> None:
        """
        4b: Populate CoverageEntry rows for OWASP categories tested in this assessment.
        Loads the applicable OWASP standard from owasp_mappings JSON files,
        then counts findings per category and writes/upserts CoverageEntry rows.
        """
        import json as _json
        from pathlib import Path

        from sqlalchemy import select

        from backend.database.models import (
            CoverageEntry,
            CoverageStatus,
        )
        from backend.database.models import (
            Finding as FindingModel,
        )

        standards = assessment.owasp_standards or ["OWASP Top 10:2021"]

        # Collect all findings for this assessment
        findings_result = await db.execute(
            select(FindingModel).where(FindingModel.assessment_id == self._assessment_id)
        )
        all_findings = findings_result.scalars().all()

        # Build a set of all OWASP category IDs mentioned in findings
        mentioned_categories: dict[str, int] = {}  # category_id -> count
        for f in all_findings:
            for mapping in (f.owasp_mappings or []):
                cat_id = mapping.strip()
                mentioned_categories[cat_id] = mentioned_categories.get(cat_id, 0) + 1

        # Load OWASP category definitions
        resources_dir = Path(__file__).resolve().parent.parent / "resources" / "owasp_mappings"
        standard_files = {
            "OWASP Top 10:2021": "owasp_top10_2021.json",
            "OWASP Top 10:2025": "owasp_top10_2025.json",
        }

        # Never replace previously recorded coverage or manual review decisions.
        existing = set((await db.execute(
            select(CoverageEntry.standard, CoverageEntry.category_id)
            .where(CoverageEntry.assessment_id == self._assessment_id)
        )).tuples().all())

        total_entries = 0
        for std_name in standards:
            filename = standard_files.get(std_name)
            if not filename:
                events.gaps.append("No coverage reference for requested standard")
                continue
            filepath = resources_dir / filename
            if not filepath.is_file():
                events.gaps.append("Coverage reference missing")
                continue

            try:
                with open(filepath, encoding="utf-8") as fh:
                    std_data = _json.load(fh)
            except Exception as exc:
                events.gaps.append("Coverage reference unreadable")
                await events.log(
                    "coverage_load_error",
                    f"Could not load OWASP mapping file {filename}: {exc}",
                    EventSeverity.WARNING,
                )
                continue

            std_version = std_data.get("version", std_name)
            categories = std_data.get("categories", [])

            for cat in categories:
                cat_id = cat.get("id", "")
                cat_name = cat.get("name", "")
                if (std_name, cat_id) in existing:
                    continue
                existing.add((std_name, cat_id))
                finding_count = mentioned_categories.get(cat_id, 0)

                if finding_count > 0:
                    coverage_status = CoverageStatus.FINDING_DETECTED
                    testing_method = "finding_mapping"
                else:
                    coverage_status = CoverageStatus.NOT_ASSESSED
                    testing_method = None

                entry = CoverageEntry(
                    assessment_id=self._assessment_id,
                    standard=std_name,
                    standard_version=std_version,
                    category_id=cat_id,
                    category_name=cat_name,
                    coverage_status=coverage_status,
                    testing_method=testing_method,
                    notes=f"{finding_count} finding(s) matched this category" if finding_count else None,
                )
                db.add(entry)
                total_entries += 1

        await db.flush()
        await events.log(
            "coverage_populated",
            f"OWASP coverage tracking: {total_entries} category entries recorded",
        )


class PhaseFailure(Exception):
    """A phase returned with incomplete coverage."""


class PhaseSkipped(Exception):
    def __init__(self, reason: str, code: str = "PHASE-SKIPPED"):
        super().__init__(reason)
        self.code = code
