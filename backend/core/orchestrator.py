"""
Assessment Orchestrator.

Coordinates the sequential assessment phases:
  [1] Scope Validation
  [2] Reconnaissance     (Phase 3 — stub)
  [3] Technology Detection (Phase 3 — stub)
  [4] Endpoint Mapping   (Phase 3 — stub)
  [5] Configuration Assessment (Phase 4 — stub)
  [6] Vulnerability Assessment (Phase 4 — stub)
  [7] Result Normalization
  [8] Validation Review
  [9] Assessment Completion

Each phase creates a ScanJob record, updates its status, writes activity logs,
and checks for cancellation between phases.

The orchestrator never talks to the database directly — it uses the session
passed in from the job coroutine. All subprocess work goes through ToolManager.
"""

import asyncio
import logging
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings
from backend.core.event_manager import EventManager, audit_operation, known_count, mapping_summary, public_message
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
        job.started_at = datetime.now(timezone.utc)
    if status in (JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.CANCELED, JobStatus.SKIPPED):
        job.completed_at = datetime.now(timezone.utc)
        if job.started_at:
            start = job.started_at
            delta = job.completed_at - (start if start.tzinfo else start.replace(tzinfo=timezone.utc))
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


def _operation(job, name, state, *, started=None, reason=None, count=None,
               exit_code=None, error_code=None, parsed_count=None,
               accepted_count=None, saved_count=None):
    """Record only the adapter boundary. A returned list is not an exit status."""
    now = datetime.now(timezone.utc)
    snapshot = job.configuration_snapshot or {}
    import re
    if not isinstance(error_code, str) or not re.fullmatch(r"[A-Z][A-Z0-9-]{2,49}", error_code):
        error_code = None
    if type(exit_code) is int and exit_code != 0 and state in {"returned", "completed"}:
        state = "failed"
        error_code = error_code or "OP-NONZERO-EXIT"
        reason = reason or "Process returned a nonzero exit code."
    if error_code is None and state in {"unavailable", "failed", "canceled", "skipped", "timed_out", "launch_failed"}:
        error_code = "OP-" + state.upper().replace("_", "-")
    record = {
        "assessment_id": job.assessment_id, "job_id": job.id,
        "parsed_count": known_count(parsed_count), "accepted_count": known_count(accepted_count),
        "saved_count": known_count(saved_count),
        "scanner": name, "state": state, "source": "adapter", "error_code": error_code,
        "started_at": started.isoformat() if started else None,
        "completed_at": now.isoformat(),
        "duration_seconds": (now - started).total_seconds() if started else None,
        "reason": public_message(reason) if reason else None,
        "exit_code": exit_code if type(exit_code) is int else None,
        "result_count": known_count(count),
    }
    audit_operation(job, record, now)
    logger.log(logging.WARNING if error_code else logging.INFO,
               "assessment=%s job=%s operation=%s status=%s code=%s exit=%s count=%s duration_s=%s parsed=%s accepted=%s saved=%s",
               job.assessment_id, job.id, name, state, error_code or "-", record["exit_code"],
               record["result_count"], record["duration_seconds"], record["parsed_count"],
               record["accepted_count"], record["saved_count"])
    job.configuration_snapshot = {
        **snapshot, "scanner_records": [*snapshot.get("scanner_records", []), record],
    }


async def _record_exception(job, events, name, started, exc):
    canceled = isinstance(exc, asyncio.CancelledError)
    state = "canceled" if canceled else "failed"
    if isinstance(exc, asyncio.TimeoutError):
        state = "timed_out"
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
        self._active_job_id = None

    async def run(self) -> None:
        """Entry point called by the job manager as a background task."""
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

    async def _terminate(self, db, canceled, reason):
        status = JobStatus.CANCELED if canceled else JobStatus.FAILED
        for key in (self._active_job_id, self._orchestrator_job_id):
            if key:
                row = await db.get(ScanJob, key)
                if row and row.status in (JobStatus.RUNNING, JobStatus.PENDING):
                    await _update_job(db, row, status, reason)
        await AssessmentRepository(db).update(self._assessment_id, {
            "status": AssessmentStatus.CANCELED if canceled else AssessmentStatus.FAILED,
            "completed_at": datetime.now(timezone.utc),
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
            await repo.update(self._assessment_id, {"started_at": datetime.now(timezone.utc)})

        # --- Snapshot scope at the moment scanning begins (immutable for this run) ---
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
                "configuration_snapshot": {
                    "scan_profile": assessment.scan_profile,
                    "owasp_standards": assessment.owasp_standards,
                    "max_scan_duration": settings.max_scan_duration_seconds,
                    "rate_limit": settings.request_rate_limit,
                },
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
            await db.commit()
            try:
                await asyncio.wait_for(
                    runner(db, job, assessment, scope_snapshot, events),
                    timeout=settings.max_scan_duration_seconds,
                )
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
            except asyncio.TimeoutError:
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
                    f"({settings.max_scan_duration_seconds}s) and timed out",
                    EventSeverity.WARNING,
                )
                all_ok = False
                # Non-fatal — continue to next phase
            except ScopeValidationError as exc:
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
        completed_at = datetime.now(timezone.utc)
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
                        started = started.replace(tzinfo=timezone.utc)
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
        except ScopeValidationError:
            raise ScopeValidationError(
                f"Primary target '{assessment.target_url}' is not within the authorized scope."
            )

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
        Phase 2: Subdomain discovery and live host detection.
        """
        from backend.core.scope_manager import ScopeManager
        from backend.core.result_normalizer import persist_subdomain_candidate, persist_live_host
        from backend.modules.reconnaissance.subdomain_discovery import discover_subdomains
        from backend.modules.reconnaissance.live_host_detection import probe_host

        scope_mgr = ScopeManager(scope_snapshot)

        # --- Subdomain discovery ---
        candidates, warn = await discover_subdomains(
            assessment.target_url,
            scope_mgr,
            rate_limit=settings.request_rate_limit,
            assessment_id=self._assessment_id,
        )
        if warn:
            events.gaps.append("Discovery warning")
            await events.log("recon_warning", warn, EventSeverity.WARNING)

        in_scope_count = 0
        for candidate in candidates:
            await persist_subdomain_candidate(db, self._assessment_id, candidate)
            if candidate.in_scope:
                in_scope_count += 1

        await events.log(
            "recon_subdomains",
            f"Subdomain discovery: {len(candidates)} candidates found, "
            f"{in_scope_count} in scope",
        )

        # --- Live host probe for primary target ---
        host_result = await probe_host(assessment.target_url, assessment_id=self._assessment_id)
        if host_result.reachable:
            await persist_live_host(db, self._assessment_id, host_result)
            await events.log(
                "recon_live_host",
                f"Primary target reachable: {assessment.target_url} "
                f"(HTTP {host_result.status_code})",
            )
        else:
            events.gaps.append("Primary response unavailable")
            await events.log(
                "recon_host_unreachable",
                f"Primary target did not respond: {host_result.error or 'No response'}",
                EventSeverity.WARNING,
            )

        job.configuration_snapshot = {
            "subdomains_found": len(candidates),
            "in_scope_subdomains": in_scope_count,
            "primary_target_reachable": host_result.reachable,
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
        Phase 3: Technology fingerprinting from HTTP response headers and body.
        """
        from backend.core.result_normalizer import persist_technology
        from backend.modules.reconnaissance.live_host_detection import probe_host
        from backend.modules.reconnaissance.technology_detection import (
            detect_from_headers,
            detect_from_body,
            detect_from_httpx_output,
            deduplicate,
        )

        host_result = await probe_host(assessment.target_url, assessment_id=self._assessment_id)
        if not host_result.reachable:
            events.gaps.append("Technology response unavailable")
        all_detections = []

        if host_result.reachable:
            # From response headers
            header_detections = detect_from_headers(host_result.response_headers)
            all_detections.extend(header_detections)

        # From httpx tool output (already-parsed asset)
        if host_result.reachable:
            httpx_asset = {
                "technologies": host_result.technologies,
                "webserver": host_result.webserver,
            }
            tool_detections = detect_from_httpx_output(httpx_asset)
            all_detections.extend(tool_detections)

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
        Phase 4: Crawl the application and map endpoints.
        """
        from backend.core.scope_manager import ScopeManager
        from backend.core.result_normalizer import persist_endpoint
        from backend.modules.mapping.endpoint_mapper import map_endpoints

        scope_mgr = ScopeManager(scope_snapshot)

        endpoints, warn = await map_endpoints(
            assessment.target_url,
            scope_mgr,
            depth=3,
            max_urls=settings.max_discovered_urls,
            rate_limit=settings.request_rate_limit,
            assessment_id=self._assessment_id,
        )
        if warn:
            events.gaps.append("Mapping warning")
            await events.log("mapping_warning", warn, EventSeverity.WARNING)

        persisted = 0
        for ep in endpoints:
            result = await persist_endpoint(db, self._assessment_id, ep)
            if result:
                persisted += 1

        job.configuration_snapshot = {
            "endpoints_discovered": len(endpoints),
            "endpoints_persisted": persisted,
        }
        await events.log(
            "endpoint_mapping_results",
            mapping_summary(job.configuration_snapshot),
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
        """
        from backend.core.finding_normalizer import NormalizedFinding, persist_findings_batch
        from backend.modules.vulnerability_assessment.security_headers import check_security_headers
        from backend.modules.vulnerability_assessment.cookie_assessment import check_cookies
        from backend.modules.vulnerability_assessment.cors_assessment import check_cors
        from backend.modules.vulnerability_assessment.redirect_assessment import check_redirects
        from backend.modules.vulnerability_assessment.information_disclosure import (
            check_information_disclosure,
        )
        from backend.modules.reconnaissance.live_host_detection import probe_host

        target = assessment.target_url
        is_https = target.startswith("https://")

        await events.log("config_check_start", f"Running configuration checks against {target}")

        # Probe the target to get headers and body
        host_result = await probe_host(target, assessment_id=self._assessment_id)
        if not host_result.reachable:
            raise PhaseFailure("Configuration response unavailable")
        headers = host_result.response_headers
        body = ""  # We don't store body in LiveHostResult — fetch separately for body checks
        if host_result.reachable:
            try:
                import httpx as _httpx
                async with _httpx.AsyncClient(
                    follow_redirects=True, timeout=10, verify=False  # noqa: S501
                ) as client:
                    resp = await client.get(target)
                    body = resp.text[:65536]
                    # Merge any additional headers from this probe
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

        # --- Security headers ---
        for f in check_security_headers(headers, target, is_https):
            all_findings.append(NormalizedFinding(
                rule_id=f.rule_id,
                title=f.title,
                description=f.description,
                severity=f.severity,
                confidence=f.confidence,
                evidence=f.evidence,
                remediation=f.remediation,
                affected_url=target,
                owasp_mappings=f.owasp_mappings,
                cwe_ids=f.cwe_ids,
                references=f.references,
                discovered_by="security_header_check",
                vulnerability_type="Security Header",
            ))

        # --- Cookie checks ---
        for f in check_cookies(headers, target, is_https):
            all_findings.append(NormalizedFinding(
                rule_id=f.rule_id,
                title=f.title,
                description=f.description,
                severity=f.severity,
                confidence=f.confidence,
                evidence=f.evidence,
                remediation=f.remediation,
                affected_url=target,
                owasp_mappings=f.owasp_mappings,
                cwe_ids=f.cwe_ids,
                discovered_by="cookie_check",
                vulnerability_type="Cookie Security",
            ))

        # --- CORS ---
        for f in await check_cors(target):
            all_findings.append(NormalizedFinding(
                rule_id=f.rule_id,
                title=f.title,
                description=f.description,
                severity=f.severity,
                confidence=f.confidence,
                evidence=f.evidence,
                remediation=f.remediation,
                affected_url=target,
                owasp_mappings=f.owasp_mappings,
                cwe_ids=f.cwe_ids,
                discovered_by="cors_check",
                vulnerability_type="CORS Misconfiguration",
            ))

        # --- Redirect checks ---
        for f in await check_redirects(target):
            all_findings.append(NormalizedFinding(
                rule_id=f.rule_id,
                title=f.title,
                description=f.description,
                severity=f.severity,
                confidence=f.confidence,
                evidence=f.evidence,
                remediation=f.remediation,
                affected_url=target,
                owasp_mappings=f.owasp_mappings,
                cwe_ids=f.cwe_ids,
                discovered_by="redirect_check",
                vulnerability_type="Open Redirect",
            ))

        # --- Information disclosure ---
        for f in await check_information_disclosure(target, headers, body):
            all_findings.append(NormalizedFinding(
                rule_id=f.rule_id,
                title=f.title,
                description=f.description,
                severity=f.severity,
                confidence=f.confidence,
                evidence=f.evidence,
                remediation=f.remediation,
                affected_url=f.affected_url,
                owasp_mappings=f.owasp_mappings,
                cwe_ids=f.cwe_ids,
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
            "checks_run": ["security_headers", "cookies", "cors", "redirects", "info_disclosure"],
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
        """Phase 6: ZAP passive scan, Nuclei template scan, and testssl.sh TLS assessment."""
        import asyncio

        from backend.integrations.zap_adapter import ZapAdapter
        from backend.integrations.nuclei_adapter import NucleiAdapter
        from backend.integrations.testssl_adapter import TestSSLAdapter
        from backend.core.finding_normalizer import NormalizedFinding, persist_findings_batch

        target = assessment.target_url
        all_findings: list[NormalizedFinding] = []

        # --- ZAP ---
        zap = ZapAdapter()
        zap_avail = zap.check_availability()
        if not zap_avail.available:
            code = getattr(zap_avail, "error_code", None) or "ZAP-UNAVAILABLE"
            reason = getattr(zap_avail, "error", None) or "ZAP availability check returned no reason."
            _operation(job, "zap", "unavailable", reason=reason, error_code=code)
            raise PhaseSkipped(reason, code)

        await events.log("zap_start", f"Starting ZAP passive scan against {target}")
        started = datetime.now(timezone.utc)
        try:
            await asyncio.to_thread(zap.start_daemon)
            raw_alerts = await asyncio.to_thread(zap.run_passive_scan, target)
        except (Exception, asyncio.CancelledError) as exc:
            await _record_exception(job, events, "zap", started, exc)
            raw_alerts = []
        else:
            _operation(job, "zap", "returned", started=started, count=len(raw_alerts))
            await events.log("zap_returned", "Adapter returned data", result_count=len(raw_alerts))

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
                cwe_ids=cwe_ids,
                discovered_by="zap",
                vulnerability_type="Web Application",
                scanner_raw=alert,
            ))

        # --- Nuclei ---
        nuclei = NucleiAdapter()
        nuclei_avail = nuclei.check_availability()
        if nuclei_avail.available:
            await events.log("nuclei_start", f"Starting Nuclei scan against {target}")
            started = datetime.now(timezone.utc)
            try:
                nuclei_findings = await nuclei.scan(target, assessment_id=self._assessment_id)
            except (Exception, asyncio.CancelledError) as exc:
                await _record_exception(job, events, "nuclei", started, exc)
                nuclei_findings = []
            else:
                _operation(job, "nuclei", "returned", started=started, count=len(nuclei_findings))
                await events.log("nuclei_returned", "Adapter returned data", result_count=len(nuclei_findings))

            for nf in nuclei_findings:
                classification = nf.get("classification") or {}
                cwe_ids = [str(c) for c in (classification.get("cwe-id") or [])]
                cve_ids = [str(c) for c in (classification.get("cve-id") or [])]
                all_findings.append(NormalizedFinding(
                    rule_id=f"nuclei.{nf.get('template_id', 'unknown')}",
                    title=nf.get("template_name") or nf.get("template_id", "Nuclei Finding"),
                    description=f"Nuclei template match: {nf.get('template_id', '')}",
                    severity=nf.get("severity", "informational"),
                    confidence="medium",
                    evidence=nf.get("evidence", ""),
                    remediation="Review the matched template and remediate accordingly.",
                    affected_url=nf.get("matched_url", target),
                    cwe_ids=cwe_ids,
                    cve_ids=cve_ids,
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

        # --- testssl.sh (Phase 5b — TLS assessment) ---
        testssl = TestSSLAdapter()
        testssl_avail = testssl.check_availability()
        if testssl_avail.available and target.startswith("https://"):
            await events.log("testssl_start", f"Starting TLS assessment against {target}")
            started = datetime.now(timezone.utc)
            try:
                tls_findings = await testssl.scan(target, assessment_id=self._assessment_id)
            except (Exception, asyncio.CancelledError) as exc:
                await _record_exception(job, events, "testssl", started, exc)
                tls_findings = []
            else:
                _operation(job, "testssl", "returned", started=started, count=len(tls_findings))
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
                    scanner_raw=tf.get("scanner_raw"),
                ))

        elif not testssl_avail.available:
            _operation(job, "testssl", "unavailable", reason="Availability check failed")
            await events.log(
                "testssl_skip",
                f"testssl.sh not available, skipping TLS assessment: {testssl_avail.error}",
                EventSeverity.WARNING,
            )
        else:
            _operation(job, "testssl", "skipped", reason="Not applicable to this assessment")
            await events.log(
                "testssl_skip",
                "testssl.sh TLS assessment skipped — target is not HTTPS",
                EventSeverity.WARNING,
            )

        saved = await persist_findings_batch(db, self._assessment_id, all_findings)
        job.configuration_snapshot = {
            **job.configuration_snapshot, "findings_persisted": saved,
        }
        records = job.configuration_snapshot["scanner_records"]
        failures = [item["reason"] for item in records if item["state"] == "failed"]
        if failures:
            raise PhaseFailure("; ".join(failures))
        gaps = [f"{item['scanner']} {item['state']}" for item in records
                if item["state"] in {"skipped", "unavailable"}]
        if any(item["state"] == "returned" and item["exit_code"] is None for item in records):
            gaps.append("returned data lacks terminal execution evidence")
        if gaps:
            raise PhaseFailure("Incomplete coverage. " + "; ".join(gaps))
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
        from pathlib import Path
        from sqlalchemy import select
        import json as _json

        from backend.database.models import (
            CoverageEntry,
            CoverageStatus,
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
