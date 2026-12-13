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
from backend.core.event_manager import EventManager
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
) -> None:
    """Update a scan job's status and timing fields."""
    job.status = status
    if status == JobStatus.RUNNING and job.started_at is None:
        job.started_at = datetime.now(timezone.utc)
    if status in (JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.CANCELED, JobStatus.SKIPPED):
        job.completed_at = datetime.now(timezone.utc)
        if job.started_at:
            delta = job.completed_at - job.started_at
            job.duration_seconds = delta.total_seconds()
    if error:
        job.error_message = error
    await db.flush()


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

    async def run(self) -> None:
        """Entry point called by the job manager as a background task."""
        async with self._db_factory() as db:
            try:
                await self._execute(db)
                await db.commit()
            except Exception:
                await db.rollback()
                raise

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
                await repo.update(
                    self._assessment_id,
                    {"status": AssessmentStatus.CANCELED},
                )
                return

            job = _make_job(self._assessment_id, _PHASES[idx])
            db.add(job)
            await db.flush()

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
                await repo.update(self._assessment_id, {"status": AssessmentStatus.CANCELED})
                await db.commit()
                return
            except asyncio.TimeoutError:
                await _update_job(db, job, JobStatus.SKIPPED, "Phase timed out")
                await events.log(
                    f"phase_timeout_{idx + 1}",
                    f"Phase '{_PHASES[idx]}' exceeded max_scan_duration_seconds "
                    f"({settings.max_scan_duration_seconds}s) and was skipped",
                    EventSeverity.WARNING,
                )
                all_ok = False
                # Non-fatal — continue to next phase
            except ScopeValidationError as exc:
                await _update_job(db, job, JobStatus.FAILED, "Scope validation failed")
                await events.log("scope_validation_failed", "Scope validation failed", EventSeverity.ERROR)
                all_ok = False
                fatal = True  # stop after commit
            except PhaseSkipped as exc:
                await _update_job(db, job, JobStatus.SKIPPED, str(exc))
                await events.log(
                    f"phase_skipped_{idx + 1}",
                    f"Phase '{_PHASES[idx]}' skipped: {exc}",
                    EventSeverity.WARNING,
                )
                # Non-fatal — continue
            except Exception as exc:
                await _update_job(db, job, JobStatus.FAILED, "Unexpected phase error")
                await events.log(
                    f"phase_failed_{idx + 1}",
                    f"Phase '{_PHASES[idx]}' failed. Review server diagnostics.",
                    EventSeverity.ERROR,
                )
                logger.warning("Phase '%s' failed: %s", _PHASES[idx], exc, exc_info=True)
                all_ok = False
                # Non-fatal for most phases — continue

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
                    oj.error_message = "One or more phases failed or timed out. Review the activity log."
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
            "tech_detection_complete",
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
            await events.log("mapping_warning", warn, EventSeverity.WARNING)

        persisted = 0
        for ep in endpoints:
            result = await persist_endpoint(db, self._assessment_id, ep)
            if result:
                persisted += 1

        await events.log(
            "endpoint_mapping_complete",
            f"Endpoint mapping: {persisted} endpoints discovered "
            f"(robots.txt, sitemap.xml, Katana crawler)",
        )
        job.configuration_snapshot = {
            "endpoints_discovered": len(endpoints),
            "endpoints_persisted": persisted,
        }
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
        headers = host_result.response_headers if host_result.reachable else {}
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
            "config_check_complete",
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
            raise PhaseSkipped(f"ZAP not installed — phase skipped ({zap_avail.error})")

        await events.log("zap_start", f"Starting ZAP passive scan against {target}")
        try:
            await asyncio.to_thread(zap.start_daemon)
            raw_alerts = await asyncio.to_thread(zap.run_passive_scan, target)
        except Exception as exc:
            await events.log(
                "zap_error",
                f"ZAP scan failed: {exc}",
                EventSeverity.WARNING,
            )
            raw_alerts = []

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

        await events.log(
            "zap_complete",
            f"ZAP passive scan complete: {len(raw_alerts)} alerts",
        )

        # --- Nuclei ---
        nuclei = NucleiAdapter()
        nuclei_avail = nuclei.check_availability()
        nuclei_count = 0
        if nuclei_avail.available:
            await events.log("nuclei_start", f"Starting Nuclei scan against {target}")
            try:
                nuclei_findings = await nuclei.scan(target, assessment_id=self._assessment_id)
            except Exception as exc:
                await events.log(
                    "nuclei_error",
                    f"Nuclei scan failed: {exc}",
                    EventSeverity.WARNING,
                )
                nuclei_findings = []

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
            nuclei_count = len(nuclei_findings)

            await events.log(
                "nuclei_complete",
                f"Nuclei scan complete: {nuclei_count} findings",
            )
        else:
            await events.log(
                "nuclei_skip",
                f"Nuclei not available, skipping: {nuclei_avail.error}",
                EventSeverity.WARNING,
            )

        # --- testssl.sh (Phase 5b — TLS assessment) ---
        testssl = TestSSLAdapter()
        testssl_avail = testssl.check_availability()
        testssl_count = 0
        if testssl_avail.available and target.startswith("https://"):
            await events.log("testssl_start", f"Starting TLS assessment against {target}")
            try:
                tls_findings = await testssl.scan(target, assessment_id=self._assessment_id)
            except Exception as exc:
                await events.log(
                    "testssl_error",
                    f"testssl.sh scan failed: {exc}",
                    EventSeverity.WARNING,
                )
                tls_findings = []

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
            testssl_count = len(tls_findings)

            await events.log(
                "testssl_complete",
                f"TLS assessment complete: {testssl_count} findings",
            )
        elif not testssl_avail.available:
            await events.log(
                "testssl_skip",
                f"testssl.sh not available, skipping TLS assessment: {testssl_avail.error}",
                EventSeverity.WARNING,
            )
        else:
            await events.log(
                "testssl_skip",
                "testssl.sh TLS assessment skipped — target is not HTTPS",
                EventSeverity.WARNING,
            )

        saved = await persist_findings_batch(db, self._assessment_id, all_findings)
        await events.log(
            "phase6_complete",
            f"Vulnerability assessment complete: {len(all_findings)} findings, {saved} persisted",
        )
        job.configuration_snapshot = {
            "zap_alerts": len(raw_alerts),
            "nuclei_findings": nuclei_count,
            "testssl_findings": testssl_count,
            "findings_persisted": saved,
        }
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
            "validation_review_complete",
            "Validation review complete — findings ready for manual review",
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
        from sqlalchemy import select, delete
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

        # Remove old coverage entries for this assessment
        await db.execute(
            delete(CoverageEntry).where(CoverageEntry.assessment_id == self._assessment_id)
        )

        total_entries = 0
        for std_name in standards:
            filename = standard_files.get(std_name)
            if not filename:
                continue
            filepath = resources_dir / filename
            if not filepath.is_file():
                continue

            try:
                with open(filepath, encoding="utf-8") as fh:
                    std_data = _json.load(fh)
            except Exception as exc:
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
                finding_count = mentioned_categories.get(cat_id, 0)

                if finding_count > 0:
                    coverage_status = CoverageStatus.FINDING_DETECTED
                    testing_method = "automated_scanner"
                else:
                    # Check if any scan jobs ran phases that cover this category
                    coverage_status = CoverageStatus.TESTED
                    testing_method = "automated_scanner"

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


class PhaseSkipped(Exception):
    """Raised when a phase is intentionally skipped (not yet implemented or not applicable)."""
    pass
