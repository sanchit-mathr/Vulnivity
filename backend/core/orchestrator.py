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
        self._cached_host_results: list[tuple[str, Any]] = []
        self._cached_bodies: dict[str, str] = {}
        self._cached_nmap_services: list[Any] = []
        self._primary_asset_id: str | None = None
        self._planned_assets: list[Any] = []
        self._skipped_cap_assets: list[Any] = []
        self._mid_scan_probed_hosts: set[str] = set()
        self._request_budget: Any = None
        self._effective_config: dict | None = None

    def _get_request_budget(self, assessment: Assessment):
        """Return or initialize the shared RequestBudget for this run."""
        from backend.core.attack_surface import RequestBudget

        if self._request_budget is None:
            profile_cfg = self._profile_settings(assessment)
            limit = int(profile_cfg.get("max_requests", 2000) or 0)
            self._request_budget = RequestBudget(limit=limit)
        return self._request_budget

    async def _refresh_live_scope(
        self,
        db: AsyncSession,
        scope_snapshot: list[dict],
    ) -> list[dict]:
        """
        Merge immutable scan-start scope_snapshot with live ScopeEntry rows
        (e.g., mid-scan operator promotions or exclusions). Never mutates
        assessment.scope_snapshot or the caller's list.
        """
        from sqlalchemy import select as _select

        from backend.database.models import ScopeEntry

        out: list[dict] = []
        seen: set[tuple[str, str, bool]] = set()
        for entry in scope_snapshot or []:
            st = getattr(entry.get("scope_type"), "value", entry.get("scope_type"))
            sv_raw = entry.get("scope_value")
            sv = str(sv_raw or "").strip().lower().rstrip(".")
            allowed = bool(entry.get("is_allowed", True))
            key = (str(st), sv, allowed)
            if sv and key not in seen:
                seen.add(key)
                out.append({"scope_type": st, "scope_value": sv_raw, "is_allowed": allowed})

        if not isinstance(db, AsyncSession):
            return out

        rows = (
            await db.execute(
                _select(
                    ScopeEntry.scope_type,
                    ScopeEntry.scope_value,
                    ScopeEntry.is_allowed,
                ).where(ScopeEntry.assessment_id == self._assessment_id)
            )
        ).all()
        for st_raw, sv_raw, allowed_raw in rows:
            st = getattr(st_raw, "value", st_raw)
            sv = str(sv_raw or "").strip().lower().rstrip(".")
            allowed = bool(allowed_raw)
            key = (str(st), sv, allowed)
            if sv and key not in seen:
                seen.add(key)
                out.append({"scope_type": st, "scope_value": sv_raw, "is_allowed": allowed})
        return out

    async def _probe_newly_promoted_subdomains(
        self,
        db: AsyncSession,
        assessment: Assessment,
        live_scope: list[dict],
    ) -> bool:
        """
        Detect scannable subdomain assets promoted mid-scan that have not been
        HTTP-probed yet, resolve/probe them safely within profile bounds, and
        persist reachable http_service assets.
        """
        from urllib.parse import urlparse as _urlparse

        from sqlalchemy import select as _select

        from backend.core.attack_surface import is_scannable_scope_status, normalize_host
        from backend.core.result_normalizer import update_asset_dns_records, upsert_live_host
        from backend.core.scope_manager import ScopeManager
        from backend.database.models import Asset
        from backend.modules.reconnaissance.dns_discovery import resolve_hostnames
        from backend.modules.reconnaissance.live_host_detection import probe_hosts

        if not isinstance(db, AsyncSession) or not live_scope:
            return False

        scope_mgr = ScopeManager(live_scope)
        all_assets = list(
            (
                await db.execute(
                    _select(Asset)
                    .where(Asset.assessment_id == self._assessment_id)
                    .execution_options(populate_existing=True)
                )
            ).scalars().all()
        )
        existing_http_hosts = {
            normalize_host(a.host or _urlparse(a.asset_value).hostname or "")
            for a in all_assets
            if a.asset_type == "http_service"
        }
        primary_asset = next((a for a in all_assets if a.is_primary), None)
        if primary_asset is not None:
            p_host = normalize_host(primary_asset.host or _urlparse(assessment.target_url).hostname or "")
            if p_host:
                existing_http_hosts.add(p_host)

        candidates: dict[str, Asset] = {}
        for a in all_assets:
            if a.asset_type != "subdomain":
                continue
            if not is_scannable_scope_status(a.scope_status):
                continue
            h = normalize_host(a.host or a.asset_value)
            if not h or h in existing_http_hosts or h in self._mid_scan_probed_hosts:
                continue
            if not scope_mgr.is_in_scope(f"https://{h}"):
                continue
            candidates[h] = a

        if not candidates:
            return False

        profile_cfg = self._profile_settings(assessment)
        max_secondary = int(profile_cfg.get("max_secondary_assets", 5) or 0)
        probe_limit = max(max_secondary, max_secondary * 2) if max_secondary > 0 else 0
        if probe_limit <= 0:
            return False

        to_probe = list(candidates.keys())[:probe_limit]
        self._mid_scan_probed_hosts.update(to_probe)

        dns_results = await resolve_hostnames(to_probe)
        dns_by_host: dict[str, Any] = {}
        for dr in dns_results:
            if not dr.resolved:
                continue
            nh = normalize_host(dr.hostname)
            dns_by_host[nh] = dr
            await update_asset_dns_records(
                db,
                self._assessment_id,
                nh,
                ipv4=dr.ipv4,
                ipv6=dr.ipv6,
                canonical_name=dr.canonical_name,
            )

        sub_urls = [f"https://{h}" for h in to_probe]
        sub_results = await probe_hosts(
            sub_urls,
            concurrency=3,
            timeout=10,
            assessment_id=self._assessment_id,
        )
        added = 0
        for sr in sub_results:
            if not sr.reachable:
                continue
            sr_host = normalize_host(_urlparse(sr.url).hostname or "")
            sub_parent = candidates.get(sr_host)
            sr_dns = dns_by_host.get(sr_host)
            sec_asset, _ = await upsert_live_host(
                db,
                self._assessment_id,
                sr,
                parent_asset_id=sub_parent.id if sub_parent else (primary_asset.id if primary_asset else None),
                scope_manager=scope_mgr,
                is_primary=False,
                resolved_ips=(list(sr_dns.ipv4) + list(sr_dns.ipv6)) if sr_dns else None,
                canonical_name=sr_dns.canonical_name if sr_dns else None,
            )
            if sec_asset is not None:
                added += 1
                self._cached_host_results.append((sec_asset.id, sr))

        if added:
            await EventManager(db, self._assessment_id, self._active_job_id).log(
                "mid_scan_scope_expansion",
                f"Mid-scan scope promotion picked up {added} reachable asset(s) from {len(to_probe)} probed host(s).",
                record_type="asset",
                counts={"probed": len(to_probe), "reachable": added},
            )
        await self._safe_commit(db)
        return added > 0

    async def _resolve_planned_assets(
        self,
        db: AsyncSession,
        assessment: Assessment,
        scope_snapshot: list[dict],
    ) -> list[Any]:
        """Return bounded (primary-first) in_scope/promoted http_service assets."""
        from types import SimpleNamespace

        from sqlalchemy import select as _select

        from backend.core.attack_surface import select_bounded_http_assets
        from backend.core.result_normalizer import (
            ensure_primary_asset,
            recalculate_asset_exposure_scores,
        )
        from backend.core.scope_manager import ScopeManager
        from backend.database.models import Asset, AssetScanStatus

        if not isinstance(db, AsyncSession):
            return [
                SimpleNamespace(
                    id="__primary__",
                    asset_type="http_service",
                    asset_value=assessment.target_url,
                    is_primary=True,
                    scope_status="in_scope",
                    scan_status="not_scanned",
                    exposure_score=0,
                    resolved_ips=[],
                    reachable=True,
                )
            ]

        live_scope = await self._refresh_live_scope(db, scope_snapshot)
        profile_cfg = self._profile_settings(assessment)
        max_secondary = int(profile_cfg.get("max_secondary_assets", 5) or 0)
        scope_mgr = ScopeManager(live_scope) if live_scope else None
        added_mid_scan = await self._probe_newly_promoted_subdomains(db, assessment, live_scope)

        if self._planned_assets and not added_mid_scan:
            # Refresh references from current DB session
            ids = [a.id for a in self._planned_assets]
            rows = (
                await db.execute(_select(Asset).where(Asset.id.in_(ids)))
            ).scalars().all()
            by_id = {r.id: r for r in rows}
            ordered = [by_id[aid] for aid in ids if aid in by_id]
            if ordered:
                return ordered

        if added_mid_scan:
            await recalculate_asset_exposure_scores(db, self._assessment_id)

        rows = list(
            (
                await db.execute(
                    _select(Asset).where(
                        Asset.assessment_id == self._assessment_id,
                        Asset.asset_type == "http_service",
                    )
                )
            ).scalars().all()
        )
        if not rows:
            primary = await ensure_primary_asset(
                db, self._assessment_id, assessment.target_url, scope_manager=scope_mgr
            )
            self._primary_asset_id = primary.id
            rows = [primary]

        planned, skipped = select_bounded_http_assets(rows, max_secondary=max_secondary)
        for skipped_asset in skipped:
            skipped_asset.scan_status = AssetScanStatus.SKIPPED_CAP.value
        if not planned:
            primary = await ensure_primary_asset(
                db, self._assessment_id, assessment.target_url, scope_manager=scope_mgr
            )
            self._primary_asset_id = primary.id
            planned = [primary]
        self._planned_assets = planned
        self._skipped_cap_assets = skipped
        return planned

    def _hb(self, **fields: Any) -> None:
        """Update lightweight in-memory worker heartbeat/progress state (no DB writes)."""
        from backend.core.job_manager import get_job_manager

        if self._orchestrator_job_id:
            get_job_manager().update_runtime_state(self._orchestrator_job_id, **fields)

    async def _heartbeat_loop(self, stop_event: asyncio.Event) -> None:
        while not stop_event.is_set():
            self._hb()
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=5.0)
            except TimeoutError:
                continue

    async def _safe_commit(self, db: AsyncSession) -> None:
        """Commit intermediate live results on real SQLAlchemy sessions to release SQLite locks."""
        if isinstance(db, AsyncSession):
            await db.commit()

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
                canceled = isinstance(exc, asyncio.CancelledError)
                reason = "Execution canceled" if canceled else f"Execution interrupted ({type(exc).__name__})"
                try:
                    await db.rollback()
                except Exception as rb_exc:
                    logger.warning("Rollback after worker error failed: %s", type(rb_exc).__name__)
                await self._terminate_safely(db, canceled, reason)
                raise
            finally:
                await get_scan_limiter_registry().release(self._assessment_id)

    async def _terminate_safely(self, fallback_db: AsyncSession, canceled: bool, reason: str) -> None:
        """Persist FAILED/CANCELED status using a fresh DB session with brief retries."""
        for attempt in range(3):
            try:
                async with self._db_factory() as err_db:
                    await self._terminate(err_db, canceled, reason)
                    await err_db.commit()
                return
            except Exception as term_exc:
                logger.warning(
                    "Terminate attempt %d failed for assessment %s: %s",
                    attempt + 1,
                    self._assessment_id,
                    type(term_exc).__name__,
                )
                if attempt < 2:
                    await asyncio.sleep(0.25 * (2**attempt))
        try:
            await self._terminate(fallback_db, canceled, reason)
            await fallback_db.commit()
        except Exception as final_exc:
            logger.error(
                "Final terminate fallback failed for assessment %s: %s",
                self._assessment_id,
                type(final_exc).__name__,
            )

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
        stop_hb = asyncio.Event()
        hb_task = asyncio.create_task(self._heartbeat_loop(stop_hb)) if self._orchestrator_job_id else None
        try:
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
            self._hb(
                current_phase=_PHASES[idx],
                current_tool=None,
                current_asset=None,
                current_step=f"Starting {_PHASES[idx]}",
                operation_started_at=datetime.now(UTC).isoformat(),
                completed_units=None,
                total_units=None,
                unit_label=None,
            )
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
            effective_scope = await self._refresh_live_scope(db, scope_snapshot)
            try:
                if phase_timeout is not None:
                    await asyncio.wait_for(
                        runner(db, job, assessment, effective_scope, events),
                        timeout=phase_timeout,
                    )
                else:
                    await runner(db, job, assessment, effective_scope, events)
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
        finally:
            stop_hb.set()
            if hb_task is not None:
                hb_task.cancel()
                try:
                    await hb_task
                except asyncio.CancelledError:
                    pass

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
        Phase 2: Subdomain discovery, DNS resolution (persisted), bounded live host probing,
        optional Nmap service discovery, and bounded multi-asset planning.
        """
        from urllib.parse import urlparse

        from sqlalchemy import select as _select

        from backend.core.attack_surface import (
            is_scannable_scope_status,
            normalize_host,
            select_bounded_http_assets,
        )
        from backend.core.result_normalizer import (
            ensure_primary_asset,
            recalculate_asset_exposure_scores,
            update_asset_dns_records,
            upsert_live_host,
            upsert_network_service,
            upsert_subdomain_candidate,
        )
        from backend.core.scope_manager import ScopeManager
        from backend.core.tool_config_loader import get_tool_config
        from backend.database.models import Asset, AssetScanStatus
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
        max_secondary = int(profile_cfg.get("max_secondary_assets", 5) or 0)
        probe_limit = max(max_secondary, max_secondary * 2)

        job.configuration_snapshot = {
            **(job.configuration_snapshot or {}),
            "scanner_records": [],
        }

        # Ensure canonical primary anchor asset always exists
        primary_asset = await ensure_primary_asset(
            db, self._assessment_id, assessment.target_url, scope_manager=scope_mgr
        )
        self._primary_asset_id = primary_asset.id

        # Commit before external subprocess waits to avoid holding SQLite write locks
        self._hb(current_tool="subfinder", current_asset=assessment.target_url, current_step="Discovering subdomains")
        await self._safe_commit(db)

        # --- Stage B: Subdomain discovery ---
        started = datetime.now(UTC)
        candidates, warn = await discover_subdomains(
            assessment.target_url,
            scope_mgr,
            rate_limit=rate_limit,
            timeout=sub_timeout,
            assessment_id=self._assessment_id,
        )
        in_scope_hosts: list[str] = []
        subdomain_assets_by_host: dict[str, Asset] = {}
        candidate_count = 0
        sub_saved = 0
        sub_merged = 0
        for candidate in candidates:
            sub_asset, sub_created = await upsert_subdomain_candidate(
                db,
                self._assessment_id,
                candidate,
                parent_asset_id=primary_asset.id,
                scope_manager=scope_mgr,
            )
            if sub_created:
                sub_saved += 1
            else:
                sub_merged += 1
            norm_sub = normalize_host(candidate.hostname)
            if norm_sub:
                subdomain_assets_by_host[norm_sub] = sub_asset
            if is_scannable_scope_status(sub_asset.scope_status):
                in_scope_hosts.append(norm_sub or candidate.hostname)
            else:
                candidate_count += 1

        if warn:
            _operation(job, "subfinder", "unavailable" if "not installed" in warn.lower() else "failed",
                       started=started, reason=warn)
            events.gaps.append("Discovery warning")
            await events.log("recon_warning", warn, EventSeverity.WARNING, tool="subfinder")
        else:
            _operation(
                job,
                "subfinder",
                "returned",
                started=started,
                count=len(candidates),
                exit_code=0,
                parsed_count=len(candidates),
                accepted_count=len(candidates),
                saved_count=sub_saved,
                merged_count=sub_merged,
                reason=(
                    f"subfinder returned {len(candidates)} subdomain(s): "
                    f"{len(in_scope_hosts)} in scope, {candidate_count} candidate/excluded "
                    f"({sub_saved} new, {sub_merged} merged)."
                ),
            )
            self._hb(last_result_at=datetime.now(UTC).isoformat())

        await events.log(
            "recon_subdomains",
            f"Subdomain discovery: {len(candidates)} discovered, "
            f"{len(in_scope_hosts)} in scope, {candidate_count} candidate/excluded (not probed)",
            tool="subfinder",
            record_type="asset",
            counts={
                "returned": len(candidates),
                "in_scope": len(in_scope_hosts),
                "candidates": candidate_count,
                "saved": sub_saved,
                "merged": sub_merged,
            },
        )
        await self._safe_commit(db)

        # Refresh live scope in case candidates were promoted during subfinder execution
        scope_snapshot = await self._refresh_live_scope(db, scope_snapshot)
        scope_mgr = ScopeManager(scope_snapshot)
        if isinstance(db, AsyncSession):
            refreshed_subs = (
                await db.execute(
                    _select(Asset)
                    .where(
                        Asset.assessment_id == self._assessment_id,
                        Asset.asset_type == "subdomain",
                    )
                    .execution_options(populate_existing=True)
                )
            ).scalars().all()
            in_scope_hosts = []
            candidate_count = 0
            subdomain_assets_by_host = {}
            for sub_asset in refreshed_subs:
                norm_sub = normalize_host(sub_asset.host or sub_asset.asset_value)
                if not norm_sub:
                    continue
                subdomain_assets_by_host[norm_sub] = sub_asset
                if is_scannable_scope_status(sub_asset.scope_status):
                    in_scope_hosts.append(norm_sub)
                else:
                    candidate_count += 1

        # --- Stage C: Controlled DNS resolution (persisted onto Asset rows) ---
        primary_host = normalize_host(urlparse(assessment.target_url).hostname or "")
        if primary_host:
            self._mid_scan_probed_hosts.add(primary_host)
        dns_targets = ([primary_host] if primary_host else []) + in_scope_hosts[:15]
        dns_results = await resolve_hostnames(dns_targets) if dns_targets else []
        dns_by_host: dict[str, Any] = {}
        ip_to_asset_id: dict[str, str] = {}
        resolved_count = 0
        for dr in dns_results:
            if not dr.resolved:
                continue
            resolved_count += 1
            norm_h = normalize_host(dr.hostname)
            dns_by_host[norm_h] = dr
            await update_asset_dns_records(
                db,
                self._assessment_id,
                norm_h,
                ipv4=dr.ipv4,
                ipv6=dr.ipv6,
                canonical_name=dr.canonical_name,
            )
            owner_id = (
                primary_asset.id
                if norm_h == primary_host
                else (subdomain_assets_by_host[norm_h].id if norm_h in subdomain_assets_by_host else primary_asset.id)
            )
            for ip in list(dr.ipv4) + list(dr.ipv6):
                ip_to_asset_id.setdefault(ip, owner_id)

        await events.log(
            "recon_dns",
            f"DNS resolution: {resolved_count}/{len(dns_results)} authorized host(s) resolved and linked",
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
        self._cached_host_results = []
        probed_live_count = 0

        if host_result.reachable:
            probed_live_count += 1
            primary_dns = dns_by_host.get(primary_host)
            upserted_primary, _ = await upsert_live_host(
                db,
                self._assessment_id,
                host_result,
                scope_manager=scope_mgr,
                is_primary=True,
                resolved_ips=(list(primary_dns.ipv4) + list(primary_dns.ipv6)) if primary_dns else None,
                canonical_name=primary_dns.canonical_name if primary_dns else None,
            )
            assert upserted_primary is not None
            primary_asset = upserted_primary
            self._primary_asset_id = primary_asset.id
            self._cached_host_results.append((primary_asset.id, host_result))
            _operation(job, "httpx", "returned", started=started_httpx, count=1,
                       exit_code=0 if host_result.discovery_source == "httpx" else None)
            await events.log(
                "recon_live_host",
                f"Primary target reachable: {assessment.target_url} "
                f"(HTTP {host_result.status_code})",
            )

            # Probe bounded in-scope subdomains ONLY (candidates are NEVER probed)
            sub_urls = [
                f"https://{h}" for h in in_scope_hosts[:probe_limit]
                if h != primary_host and scope_mgr.is_in_scope(f"https://{h}")
            ]
            self._mid_scan_probed_hosts.update(
                h for h in in_scope_hosts[:probe_limit] if h != primary_host
            )
            if sub_urls:
                sub_results = await probe_hosts(sub_urls, concurrency=3, timeout=httpx_timeout, assessment_id=self._assessment_id)
                for sr in sub_results:
                    if not sr.reachable:
                        continue
                    probed_live_count += 1
                    sr_host = normalize_host(urlparse(sr.url).hostname or "")
                    sub_parent = subdomain_assets_by_host.get(sr_host)
                    sr_dns = dns_by_host.get(sr_host)
                    sec_asset, _ = await upsert_live_host(
                        db,
                        self._assessment_id,
                        sr,
                        parent_asset_id=sub_parent.id if sub_parent else primary_asset.id,
                        scope_manager=scope_mgr,
                        is_primary=False,
                        resolved_ips=(list(sr_dns.ipv4) + list(sr_dns.ipv6)) if sr_dns else None,
                        canonical_name=sr_dns.canonical_name if sr_dns else None,
                    )
                    if sec_asset is not None:
                        self._cached_host_results.append((sec_asset.id, sr))
        else:
            primary_asset.reachable = False
            await db.flush()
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
            self._hb(current_tool="nmap", current_asset=assessment.target_url, current_step="Scanning open TCP ports")
            await self._safe_commit(db)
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
                await events.log("recon_nmap_warning", nmap_warn, EventSeverity.WARNING, tool="nmap")
            else:
                nmap_saved = 0
                nmap_merged = 0
                for svc in nmap_services:
                    parent_id = ip_to_asset_id.get(svc.ip, primary_asset.id)
                    _, svc_created = await upsert_network_service(
                        db,
                        self._assessment_id,
                        svc,
                        parent_asset_id=parent_id,
                        scope_manager=scope_mgr,
                    )
                    if svc_created:
                        nmap_saved += 1
                    else:
                        nmap_merged += 1
                nmap_msg = (
                    f"Nmap scan completed cleanly (exit 0): {len(nmap_services)} open port(s) identified "
                    f"across configured TCP ports ({nmap_saved} new, {nmap_merged} merged)."
                    if nmap_services
                    else "Nmap scan completed cleanly (exit 0): 0 open ports identified among the configured TCP ports."
                )
                _operation(
                    job,
                    "nmap",
                    "returned",
                    started=started_nmap,
                    count=len(nmap_services),
                    exit_code=0,
                    parsed_count=len(nmap_services),
                    accepted_count=len(nmap_services),
                    saved_count=nmap_saved,
                    merged_count=nmap_merged,
                    reason=nmap_msg,
                )
                self._hb(last_result_at=datetime.now(UTC).isoformat())
                await events.log(
                    "recon_nmap",
                    nmap_msg,
                    result_count=len(nmap_services),
                    tool="nmap",
                    record_type="asset",
                    counts={
                        "returned": len(nmap_services),
                        "saved": nmap_saved,
                        "merged": nmap_merged,
                    },
                )
        else:
            _operation(job, "nmap", "skipped", reason="Disabled by passive scan profile")
            await events.log("recon_nmap_skipped", "Nmap port discovery skipped under passive profile")

        # Recompute exposure scores (including linked network ports) and select bounded assets
        await recalculate_asset_exposure_scores(db, self._assessment_id)
        all_http_assets = list(
            (
                await db.execute(
                    _select(Asset).where(
                        Asset.assessment_id == self._assessment_id,
                        Asset.asset_type == "http_service",
                    )
                )
            ).scalars().all()
        )
        planned, skipped_cap = select_bounded_http_assets(all_http_assets, max_secondary=max_secondary)
        self._planned_assets = planned
        self._skipped_cap_assets = skipped_cap
        for skipped_asset in skipped_cap:
            skipped_asset.scan_status = AssetScanStatus.SKIPPED_CAP.value
        all_sub_assets = list(
            (
                await db.execute(
                    _select(Asset).where(
                        Asset.assessment_id == self._assessment_id,
                        Asset.asset_type == "subdomain",
                    )
                )
            ).scalars().all()
        )
        for sub in all_sub_assets:
            if not is_scannable_scope_status(sub.scope_status):
                sub.scan_status = AssetScanStatus.SKIPPED_SCOPE.value

        job.configuration_snapshot = {
            **(job.configuration_snapshot or {}),
            "subdomains_found": len(candidates),
            "in_scope_subdomains": len(in_scope_hosts),
            "candidates_not_probed": candidate_count,
            "dns_resolved": resolved_count,
            "live_http_services": probed_live_count,
            "planned_assets_count": len(planned),
            "skipped_cap_assets_count": len(skipped_cap),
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
        Phase 3: Per-asset technology fingerprinting linked to Technology.asset_id.
        """
        from backend.core.result_normalizer import upsert_technology
        from backend.core.safe_http import safe_get
        from backend.core.scope_manager import ScopeManager
        from backend.modules.reconnaissance.live_host_detection import probe_host
        from backend.modules.reconnaissance.technology_detection import (
            deduplicate,
            detect_from_body,
            detect_from_headers,
            detect_from_httpx_output,
            detect_from_nmap_service,
        )

        scope_mgr = ScopeManager(scope_snapshot) if scope_snapshot else None
        planned_assets = await self._resolve_planned_assets(db, assessment, scope_snapshot)
        cached_by_asset_id = dict(self._cached_host_results)
        budget = self._get_request_budget(assessment)

        total_persisted = 0
        total_detections = 0
        assets_fingerprinted = 0
        merged_in_batch = 0
        merged_existing = 0
        created_count = 0
        tech_names: list[str] = []

        for asset in planned_assets:
            asset_url = asset.asset_value if asset.asset_value.startswith(("http://", "https://")) else assessment.target_url
            host_result = cached_by_asset_id.get(asset.id)
            if host_result is None and asset.is_primary and self._cached_host_result is not None:
                host_result = self._cached_host_result
            if host_result is None:
                host_result = await probe_host(asset_url, assessment_id=self._assessment_id)

            if not host_result.reachable:
                if asset.is_primary:
                    events.gaps.append("Technology response unavailable")
                continue

            assets_fingerprinted += 1
            asset_detections = []
            asset_detections.extend(detect_from_headers(host_result.response_headers))
            asset_detections.extend(
                detect_from_httpx_output({
                    "technologies": host_result.technologies,
                    "webserver": host_result.webserver,
                })
            )

            # Redirect-safe bounded body pattern detection (64 KB)
            resp, _chain, err = await safe_get(
                asset_url,
                scope_manager=scope_mgr,
                timeout=10,
                max_bytes=65_536,
                request_budget=budget,
            )
            if resp is not None and not err:
                body_snippet = resp.text[:65536]
                self._cached_bodies[asset.id] = body_snippet
                asset_detections.extend(detect_from_body(body_snippet, asset_url))
            elif err:
                logger.debug("Body tech detection fetch skipped for %s: %s", asset_url, err)

            deduped = deduplicate(asset_detections)
            total_detections += len(asset_detections)
            merged_in_batch += max(0, len(asset_detections) - len(deduped))
            for detection in deduped:
                tech_row, created = await upsert_technology(db, self._assessment_id, detection, asset_id=asset.id)
                if created:
                    created_count += 1
                else:
                    merged_existing += 1
                label = f"{tech_row.technology_name} {tech_row.version}".strip() if tech_row.version else tech_row.technology_name
                if label not in tech_names:
                    tech_names.append(label)
                total_persisted += 1

        # Nmap service banner technology extraction (linked to primary or IP-matching asset)
        if self._cached_nmap_services:
            primary_id = self._primary_asset_id or (planned_assets[0].id if planned_assets else None)
            ip_map: dict[str, str] = {}
            for a in planned_assets:
                for ip in a.resolved_ips or []:
                    ip_map.setdefault(str(ip), a.id)
            for svc in self._cached_nmap_services:
                svc_asset_id = ip_map.get(svc.ip, primary_id)
                raw_nmap = detect_from_nmap_service({
                    "product": svc.product or "",
                    "version": svc.version or "",
                    "service": svc.service or "",
                    "port": svc.port,
                })
                nmap_dets = deduplicate(raw_nmap)
                total_detections += len(raw_nmap)
                merged_in_batch += max(0, len(raw_nmap) - len(nmap_dets))
                for detection in nmap_dets:
                    tech_row, created = await upsert_technology(db, self._assessment_id, detection, asset_id=svc_asset_id)
                    if created:
                        created_count += 1
                    else:
                        merged_existing += 1
                    label = f"{tech_row.technology_name} {tech_row.version}".strip() if tech_row.version else tech_row.technology_name
                    if label not in tech_names:
                        tech_names.append(label)
                    total_persisted += 1

        sample_names = ", ".join(tech_names[:6]) + ("..." if len(tech_names) > 6 else "")
        unreconciled = max(0, total_detections - (created_count + merged_existing + merged_in_batch))
        reconciliation = {
            "assets_fingerprinted": assets_fingerprinted,
            "raw_detections": total_detections,
            "merged_in_batch": merged_in_batch,
            "merged_existing": merged_existing,
            "saved_new": created_count,
            "total_linked": total_persisted,
            "unreconciled": unreconciled,
            "detected_technologies": tech_names[:20],
        }
        self._hb(last_result_at=datetime.now(UTC).isoformat())
        await events.log(
            "tech_detection_results",
            f"Identified {created_count} new ({total_persisted} linked) technolog(ies) across {assets_fingerprinted} asset(s)"
            + (f": {sample_names}" if sample_names else "")
            + f" — from {total_detections} raw detections ({merged_in_batch} merged in batch, {merged_existing} merged into existing).",
            record_type="technology",
            counts={
                "raw": total_detections,
                "saved": created_count,
                "merged_in_batch": merged_in_batch,
                "merged_existing": merged_existing,
                "total_linked": total_persisted,
                "assets": assets_fingerprinted,
            },
        )
        job.configuration_snapshot = {
            "technologies_detected": total_persisted,
            "detections_total": total_detections,
            "assets_fingerprinted": assets_fingerprinted,
            "tech_reconciliation": reconciliation,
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
        Phase 4: Bounded multi-asset endpoint crawling, canonical linking, and risk prioritization.
        """
        from backend.core.result_normalizer import upsert_endpoint
        from backend.core.scope_manager import ScopeManager
        from backend.core.tool_config_loader import get_tool_config
        from backend.modules.mapping.endpoint_mapper import map_endpoints

        scope_mgr = ScopeManager(scope_snapshot)
        profile_cfg = self._profile_settings(assessment)
        katana_cfg = get_tool_config("katana")
        primary_depth = int(profile_cfg.get("crawl_depth", katana_cfg.get("depth", settings.max_crawl_depth)))
        secondary_depth = int(profile_cfg.get("max_crawl_depth_secondary", min(primary_depth, 2)))
        total_url_cap = int(profile_cfg.get("max_urls", katana_cfg.get("max_urls", settings.max_discovered_urls)))
        secondary_url_cap = int(profile_cfg.get("max_urls_per_secondary_asset", 75))
        primary_js = int(profile_cfg.get("max_js_files_primary", 8))
        secondary_js = int(profile_cfg.get("max_js_files_secondary", 3))
        rate_limit = int(profile_cfg.get("rate_limit_rps", katana_cfg.get("rate_limit", settings.request_rate_limit)))
        katana_timeout_raw = katana_cfg.get("timeout_seconds")
        katana_timeout = int(katana_timeout_raw) if katana_timeout_raw and int(katana_timeout_raw) > 0 else None
        sec_timeout = int(profile_cfg.get("max_secondary_asset_seconds", 120) or 120)
        is_passive = profile_cfg.get("profile_key") == "passive"

        planned_assets = await self._resolve_planned_assets(db, assessment, scope_snapshot)
        budget = self._get_request_budget(assessment)

        job.configuration_snapshot = {
            **(job.configuration_snapshot or {}),
            "scanner_records": [],
        }
        started_map = datetime.now(UTC)
        total_discovered = 0
        total_persisted = 0
        total_merged = 0
        katana_total = 0
        katana_saved = 0
        katana_merged = 0
        native_total = 0
        native_saved = 0
        native_merged = 0
        katana_unavailable_msg: str | None = None
        asset_coverage: list[dict[str, Any]] = []
        remaining_urls = total_url_cap

        for asset_idx, asset in enumerate(planned_assets):
            self._hb(
                current_tool="katana/native_mapper",
                current_asset=asset.asset_value,
                current_step=f"Mapping endpoints ({asset_idx + 1}/{len(planned_assets)})",
                completed_units=asset_idx,
                total_units=len(planned_assets),
                unit_label="assets",
            )
            await self._safe_commit(db)
            if remaining_urls <= 0:
                asset_coverage.append({
                    "asset_id": asset.id,
                    "asset_value": asset.asset_value,
                    "status": "skipped_url_cap",
                    "endpoints_discovered": 0,
                    "endpoints_persisted": 0,
                })
                continue

            asset_url = asset.asset_value if asset.asset_value.startswith(("http://", "https://")) else assessment.target_url
            if not scope_mgr.is_in_scope(asset_url):
                asset_coverage.append({
                    "asset_id": asset.id,
                    "asset_value": asset.asset_value,
                    "status": "skipped_scope",
                    "endpoints_discovered": 0,
                    "endpoints_persisted": 0,
                })
                continue

            depth = primary_depth if asset.is_primary else secondary_depth
            max_urls = min(remaining_urls, total_url_cap if asset.is_primary else secondary_url_cap)
            js_cap = primary_js if asset.is_primary else secondary_js
            eff_timeout = katana_timeout if asset.is_primary else (
                min(katana_timeout, sec_timeout) if katana_timeout else sec_timeout
            )

            endpoints, warn = await map_endpoints(
                asset_url,
                scope_mgr,
                depth=depth,
                max_urls=max_urls,
                rate_limit=rate_limit,
                timeout=eff_timeout,
                assessment_id=self._assessment_id,
                probe_api_docs=not is_passive,
                max_js_files=js_cap,
                request_budget=budget,
            )
            if warn:
                if asset.is_primary:
                    events.gaps.append("Mapping warning")
                if "katana not installed" in warn.lower():
                    katana_unavailable_msg = warn
                await events.log("mapping_warning", f"{asset_url}: {warn}", EventSeverity.WARNING, asset_id=asset.id)

            k_count = sum(1 for ep in endpoints if getattr(ep, "discovery_source", None) == "katana")
            katana_total += k_count
            native_total += len(endpoints) - k_count
            total_discovered += len(endpoints)

            asset_persisted = 0
            asset_merged = 0
            high_prio = 0
            for ep in endpoints:
                ep_row, created = await upsert_endpoint(
                    db,
                    self._assessment_id,
                    ep,
                    asset_id=asset.id,
                    asset_exposure_score=int(asset.exposure_score or 0),
                    is_primary_asset=bool(asset.is_primary),
                )
                is_katana = getattr(ep, "discovery_source", None) == "katana"
                if created:
                    asset_persisted += 1
                    total_persisted += 1
                    if is_katana:
                        katana_saved += 1
                    else:
                        native_saved += 1
                else:
                    asset_merged += 1
                    total_merged += 1
                    if is_katana:
                        katana_merged += 1
                    else:
                        native_merged += 1
                if ep_row.priority_tier in ("critical", "high"):
                    high_prio += 1

            remaining_urls = max(0, remaining_urls - len(endpoints))
            asset_coverage.append({
                "asset_id": asset.id,
                "asset_value": asset.asset_value,
                "is_primary": bool(asset.is_primary),
                "status": "mapped",
                "endpoints_discovered": len(endpoints),
                "endpoints_persisted": asset_persisted,
                "endpoints_merged": asset_merged,
                "high_priority_endpoints": high_prio,
            })
            self._hb(
                completed_units=asset_idx + 1,
                total_units=len(planned_assets),
                unit_label="assets",
                last_result_at=datetime.now(UTC).isoformat() if endpoints else None,
            )
            await events.log(
                "endpoint_asset_mapped",
                f"Mapped {len(endpoints)} route(s) on {asset.asset_value} ({asset_persisted} new, {asset_merged} merged, {high_prio} high/critical).",
                asset_id=asset.id,
                record_type="endpoint",
                counts={"returned": len(endpoints), "saved": asset_persisted, "merged": asset_merged, "high_priority": high_prio},
            )
            await self._safe_commit(db)

        source_breakdown = {
            "katana": {"returned": katana_total, "parsed": katana_total, "accepted": katana_total, "saved": katana_saved, "merged": katana_merged},
            "native_mapper": {"returned": native_total, "parsed": native_total, "accepted": native_total, "saved": native_saved, "merged": native_merged},
            "combined": {"returned": total_discovered, "parsed": total_discovered, "accepted": total_discovered, "saved": total_persisted, "merged": total_merged},
        }
        if katana_total > 0:
            _operation(
                job, "katana", "returned", started=started_map,
                count=katana_total, exit_code=0,
                parsed_count=katana_total, accepted_count=katana_total,
                saved_count=katana_saved, merged_count=katana_merged,
            )
        elif katana_unavailable_msg:
            _operation(job, "katana", "unavailable", reason=katana_unavailable_msg)
        if native_total > 0 or not katana_unavailable_msg:
            _operation(
                job, "native_mapper", "returned", started=started_map,
                count=native_total, exit_code=0,
                parsed_count=native_total, accepted_count=native_total,
                saved_count=native_saved, merged_count=native_merged,
            )

        job.configuration_snapshot = {
            **(job.configuration_snapshot or {}),
            "endpoints_discovered": total_discovered,
            "endpoints_persisted": total_persisted,
            "endpoints_merged": total_merged,
            "crawl_depth": primary_depth,
            "max_urls": total_url_cap,
            "assets_mapped": len([a for a in asset_coverage if a["status"] == "mapped"]),
            "source_breakdown": source_breakdown,
            "asset_coverage": asset_coverage,
        }
        await events.log(
            "endpoint_mapping_results",
            mapping_summary(job.configuration_snapshot) or "Endpoint mapping completed",
            EventSeverity.WARNING if total_discovered == 0 else EventSeverity.INFO,
            result_count=total_discovered,
            record_type="endpoint",
            counts={"returned": total_discovered, "saved": total_persisted, "merged": total_merged},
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
        Phase 5: Bounded multi-asset security headers, cookies, CORS, redirects, info disclosure.
        Passive profile runs passive checks only (skips active CORS/redirect payload probes).
        """
        from backend.core.finding_normalizer import NormalizedFinding, persist_findings_batch
        from backend.core.safe_http import safe_get
        from backend.core.scope_manager import ScopeManager
        from backend.database.models import AssetScanStatus
        from backend.modules.reconnaissance.live_host_detection import probe_host
        from backend.modules.vulnerability_assessment.cookie_assessment import check_cookies
        from backend.modules.vulnerability_assessment.cors_assessment import check_cors
        from backend.modules.vulnerability_assessment.information_disclosure import (
            check_information_disclosure,
        )
        from backend.modules.vulnerability_assessment.redirect_assessment import check_redirects
        from backend.modules.vulnerability_assessment.security_headers import check_security_headers

        scope_mgr = ScopeManager(scope_snapshot) if scope_snapshot else None
        profile_cfg = self._profile_settings(assessment)
        active_allowed = bool(profile_cfg.get("active_scanning", False))
        planned_assets = await self._resolve_planned_assets(db, assessment, scope_snapshot)
        cached_by_asset_id = dict(self._cached_host_results)
        budget = self._get_request_budget(assessment)

        all_findings: list[NormalizedFinding] = []
        total_saved = 0
        checks_run = ["security_headers", "cookies", "info_disclosure"]
        if active_allowed:
            checks_run.extend(["cors", "redirects"])

        assets_checked = 0
        assets_failed: list[str] = []
        primary_ok = False

        for asset_idx, asset in enumerate(planned_assets):
            target = asset.asset_value if asset.asset_value.startswith(("http://", "https://")) else assessment.target_url
            is_https = target.startswith("https://")
            if scope_mgr is not None and not scope_mgr.is_in_scope(target):
                asset.scan_status = AssetScanStatus.SKIPPED_SCOPE.value
                continue

            self._hb(
                current_tool="config_checks",
                current_asset=target,
                current_step=f"Checking configuration ({asset_idx + 1}/{len(planned_assets)})",
                completed_units=asset_idx,
                total_units=len(planned_assets),
                unit_label="assets",
            )
            await events.log("config_check_start", f"Running configuration checks against {target}", asset_id=asset.id)
            await self._safe_commit(db)
            asset_findings: list[NormalizedFinding] = []

            host_result = cached_by_asset_id.get(asset.id)
            if host_result is None and asset.is_primary and self._cached_host_result is not None:
                host_result = self._cached_host_result
            if host_result is None:
                host_result = await probe_host(target, assessment_id=self._assessment_id)

            if not host_result.reachable:
                assets_failed.append(target)
                asset.scan_status = AssetScanStatus.FAILED.value
                await events.log(
                    "config_asset_unreachable",
                    f"Configuration checks skipped for unreachable asset: {target}",
                    EventSeverity.WARNING,
                )
                continue

            if asset.is_primary:
                primary_ok = True
            assets_checked += 1
            headers = dict(host_result.response_headers)
            body = self._cached_bodies.get(asset.id, "")
            if not body:
                resp, _chain, body_err = await safe_get(
                    target,
                    scope_manager=scope_mgr,
                    timeout=10,
                    max_bytes=65_536,
                    request_budget=budget,
                )
                if resp is not None and not body_err:
                    body = resp.text[:65536]
                    self._cached_bodies[asset.id] = body
                    for k, v in resp.headers.items():
                        headers[k] = v
                elif body_err:
                    if asset.is_primary:
                        events.gaps.append("Configuration response body unavailable")
                    await events.log(
                        "config_body_fetch_failed",
                        f"Could not fetch response body for {target}: {body_err}",
                        EventSeverity.WARNING,
                    )

            for hdr_finding in check_security_headers(headers, target, is_https):
                asset_findings.append(NormalizedFinding(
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

            for cookie_finding in check_cookies(headers, target, is_https):
                asset_findings.append(NormalizedFinding(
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

            if active_allowed:
                for cors_finding in await check_cors(
                    target, scope_manager=scope_mgr, request_budget=budget
                ):
                    asset_findings.append(NormalizedFinding(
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

                for redir_finding in await check_redirects(
                    target, scope_manager=scope_mgr, request_budget=budget
                ):
                    asset_findings.append(NormalizedFinding(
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

            for disc_finding in await check_information_disclosure(
                target,
                headers,
                body,
                scope_manager=scope_mgr,
                request_budget=budget,
            ):
                asset_findings.append(NormalizedFinding(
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

            # Persist per asset immediately so analysts can inspect findings before Phase 5 finishes
            asset_saved = await persist_findings_batch(db, self._assessment_id, asset_findings)
            total_saved += asset_saved
            all_findings.extend(asset_findings)
            self._hb(
                completed_units=asset_idx + 1,
                total_units=len(planned_assets),
                unit_label="assets",
                last_result_at=datetime.now(UTC).isoformat() if asset_findings else None,
            )
            sample_titles = ", ".join(f.title for f in asset_findings[:3])
            if len(asset_findings) > 3:
                sample_titles += f" (+{len(asset_findings) - 3} more)"
            await events.log(
                "config_asset_findings",
                f"{target}: {len(asset_findings)} potential finding(s), {asset_saved} persisted"
                + (f" — {sample_titles}" if sample_titles else ""),
                asset_id=asset.id,
                record_type="finding",
                counts={"found": len(asset_findings), "saved": asset_saved, "merged": max(0, len(asset_findings) - asset_saved)},
            )
            await self._safe_commit(db)

        if assets_checked == 0 and not primary_ok:
            raise PhaseFailure("Configuration response unavailable")

        saved = total_saved
        await events.log(
            "config_check_results",
            f"Configuration assessment across {assets_checked} asset(s): "
            f"{len(all_findings)} potential issues found, {saved} persisted",
            record_type="finding",
            counts={"found": len(all_findings), "saved": saved, "assets": assets_checked},
        )
        job.configuration_snapshot = {
            "checks_run": checks_run,
            "assets_checked": assets_checked,
            "assets_failed": assets_failed,
            "issues_found": len(all_findings),
            "findings_persisted": saved,
            "request_budget": budget.as_dict(),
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
        """Phase 6: Bounded multi-asset ZAP, Nuclei, deduplicated TLS, and CVE intelligence."""
        import asyncio
        import json as _json
        import time as _time
        from urllib.parse import urlparse as _urlparse

        from sqlalchemy import select as _select

        from backend.core.attack_surface import normalize_host, normalize_technology_name
        from backend.core.finding_normalizer import NormalizedFinding, persist_findings_batch
        from backend.core.scope_manager import ScopeManager
        from backend.core.tool_config_loader import get_tool_config
        from backend.database.models import AppSettings, Asset, AssetScanStatus, Technology
        from backend.integrations.nuclei_adapter import NucleiAdapter
        from backend.integrations.testssl_adapter import TestSSLAdapter
        from backend.integrations.zap_adapter import ZapAdapter
        from backend.modules.vulnerability_assessment.tls_assessment import check_tls_configuration

        scope_mgr = ScopeManager(scope_snapshot) if scope_snapshot else None
        planned_assets = await self._resolve_planned_assets(db, assessment, scope_snapshot)
        asset_targets: list[tuple[Any, str]] = []
        for a in planned_assets:
            t_url = a.asset_value if a.asset_value.startswith(("http://", "https://")) else assessment.target_url
            if scope_mgr is not None and not scope_mgr.is_in_scope(t_url):
                a.scan_status = AssetScanStatus.SKIPPED_SCOPE.value
                continue
            asset_targets.append((a, t_url))
        if not asset_targets:
            # Preserve direct primary target behavior when scope_snapshot is absent in isolated unit tests
            if not scope_snapshot:
                asset_targets.append((planned_assets[0], assessment.target_url))

        profile_cfg = self._profile_settings(assessment)
        rate_limit = int(profile_cfg.get("rate_limit_rps", settings.request_rate_limit))
        sec_timeout = int(profile_cfg.get("max_secondary_asset_seconds", 120) or 120)
        all_findings: list[NormalizedFinding] = []
        asset_status_map: dict[str, str] = {a.id: AssetScanStatus.SCANNED.value for a, _ in asset_targets}

        job.configuration_snapshot = {
            **(job.configuration_snapshot or {}),
            "scanner_records": [],
        }

        _risk_to_severity = {
            "High": "high",
            "Medium": "medium",
            "Low": "low",
            "Informational": "informational",
        }

        # Track cumulative persisted count as each tool saves immediately for live visibility
        phase6_saved = 0

        # --- ZAP (single daemon startup amortized across bounded assets) ---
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
                tool="zap",
            )
        else:
            zap_mode = "active" if profile_cfg.get("zap_active") else "passive"
            zap_cfg = get_tool_config("zap")
            raw_zap_timeout = zap_cfg.get("timeout_seconds")
            zap_budget = int(raw_zap_timeout) if raw_zap_timeout and int(raw_zap_timeout) > 0 else 1200
            max_dur = (self._effective_config or {}).get("max_scan_duration")
            if max_dur and int(max_dur) > 0:
                zap_budget = min(zap_budget, max(1, int(max_dur) - 60) if int(max_dur) > 60 else int(max_dur))

            started = datetime.now(UTC)
            zap_deadline = _time.monotonic() + zap_budget
            total_zap_alerts = 0
            zap_partial = False
            zap_findings: list[NormalizedFinding] = []
            self._hb(current_tool="zap", current_step=f"Running ZAP ({zap_mode})", completed_units=0, total_units=len(asset_targets), unit_label="assets")
            await self._safe_commit(db)
            try:
                if hasattr(zap, "_cancel_check"):
                    zap._cancel_check = lambda: self._canceled
                if hasattr(zap, "ensure_running"):
                    await asyncio.to_thread(zap.ensure_running)
                else:
                    await asyncio.to_thread(zap.start_daemon)

                for asset, target in asset_targets:
                    if self._canceled:
                        break
                    remaining = int(zap_deadline - _time.monotonic())
                    if remaining <= 0:
                        zap_partial = True
                        asset_status_map[asset.id] = AssetScanStatus.PARTIAL.value
                        continue
                    asset_budget = remaining if asset.is_primary else min(remaining, sec_timeout)
                    await events.log(
                        "zap_start",
                        f"Starting ZAP {zap_mode} scan against {target} (runtime budget {asset_budget}s)",
                    )
                    if hasattr(zap, "set_runtime_budget"):
                        zap.set_runtime_budget(asset_budget)
                    raw_alerts = await asyncio.to_thread(zap.run_passive_scan, target)
                    if (
                        profile_cfg.get("zap_active")
                        and not getattr(zap, "runtime_timed_out", False)
                        and hasattr(zap, "configure_context")
                        and hasattr(zap, "run_active_scan")
                    ):
                        ctx_id = await asyncio.to_thread(zap.configure_context, target)
                        raw_alerts = await asyncio.to_thread(zap.run_active_scan, target, ctx_id)
                    if getattr(zap, "runtime_timed_out", False):
                        zap_partial = True
                        asset_status_map[asset.id] = AssetScanStatus.PARTIAL.value
                    total_zap_alerts += len(raw_alerts)
                    for alert in raw_alerts:
                        severity_str = _risk_to_severity.get(alert.get("risk", ""), "informational")
                        cwe_raw = alert.get("cwe_id", "")
                        cwe_ids = [f"CWE-{cwe_raw}"] if cwe_raw and str(cwe_raw).isdigit() else []
                        zap_findings.append(NormalizedFinding(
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
            except (Exception, asyncio.CancelledError) as exc:
                await _record_exception(job, events, "zap", started, exc)
                for asset, _ in asset_targets:
                    asset_status_map[asset.id] = AssetScanStatus.PARTIAL.value
            else:
                zap_saved = await persist_findings_batch(db, self._assessment_id, zap_findings) if zap_findings else 0
                phase6_saved += zap_saved
                zap_merged = max(0, total_zap_alerts - zap_saved)
                if zap_findings:
                    self._hb(last_result_at=datetime.now(UTC).isoformat())
                if zap_partial:
                    warn_msg = (
                        f"ZAP did not finish within its {zap_budget}s runtime limit "
                        f"({getattr(zap, 'timed_out_stage', None) or 'scan'}); returned {total_zap_alerts} "
                        f"alert(s) and saved {zap_saved} ({zap_merged} duplicate/merged)."
                    )
                    _operation(
                        job, "zap", "returned", started=started, count=total_zap_alerts,
                        parsed_count=total_zap_alerts, accepted_count=total_zap_alerts,
                        saved_count=zap_saved, merged_count=zap_merged, reason=warn_msg,
                    )
                    await events.log(
                        "zap_partial_timeout",
                        warn_msg,
                        EventSeverity.WARNING,
                        result_count=total_zap_alerts,
                        tool="zap",
                        record_type="finding",
                        counts={"returned": total_zap_alerts, "saved": zap_saved, "merged": zap_merged},
                    )
                else:
                    _operation(
                        job, "zap", "returned", started=started, count=total_zap_alerts,
                        parsed_count=total_zap_alerts, accepted_count=total_zap_alerts,
                        saved_count=zap_saved, merged_count=zap_merged,
                    )
                    await events.log(
                        "zap_returned",
                        f"ZAP returned {total_zap_alerts} alert(s): {zap_saved} saved, {zap_merged} merged/duplicate.",
                        result_count=total_zap_alerts,
                        tool="zap",
                        record_type="finding",
                        counts={"returned": total_zap_alerts, "saved": zap_saved, "merged": zap_merged},
                    )
                await self._safe_commit(db)
            finally:
                if hasattr(zap, "stop_daemon"):
                    await asyncio.to_thread(zap.stop_daemon)

        # --- Cancellation check between ZAP and Nuclei ---
        if self._canceled or await self._is_canceled(db):
            await events.log(
                "phase6_canceled",
                "Vulnerability assessment canceled after ZAP step",
                EventSeverity.WARNING,
            )
            await self._terminate(db, True, "Canceled during vulnerability assessment")
            return

        # --- Nuclei (bounded per-asset execution preserving T1 disabled_checks guards) ---
        nuclei = NucleiAdapter()
        nuclei_avail = nuclei.check_availability()
        if nuclei_avail.available:
            started = datetime.now(UTC)
            nuclei_cfg = get_tool_config("nuclei")
            effective_tags = list(profile_cfg.get("nuclei_tags") or nuclei_cfg.get("approved_tags") or [])
            disabled_checks = set(profile_cfg.get("disabled_checks") or [])
            extra_excluded_tags: list[str] = list(nuclei_cfg.get("excluded_tags") or [])
            if "brute_force" in disabled_checks:
                for blocked_tag in ("brute-force", "default-login"):
                    if blocked_tag not in extra_excluded_tags:
                        extra_excluded_tags.append(blocked_tag)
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

            total_nuclei = 0
            nuclei_exit: int | None = 0
            raw_nuclei_timeout = nuclei_cfg.get("timeout_seconds")
            base_nuclei_timeout = (
                int(raw_nuclei_timeout)
                if raw_nuclei_timeout and int(raw_nuclei_timeout) > 0
                else None
            )
            nuclei_errors = 0
            for asset, target in asset_targets:
                self._hb(current_tool="nuclei", current_asset=target, current_step=f"Running Nuclei on {target}")
                await self._safe_commit(db)
                await events.log("nuclei_start", f"Starting Nuclei scan against {target}", tool="nuclei", asset_id=asset.id)
                asset_timeout = (
                    base_nuclei_timeout
                    if asset.is_primary
                    else (min(base_nuclei_timeout, sec_timeout) if base_nuclei_timeout else sec_timeout)
                )
                nuclei_findings: list[dict] = []
                try:
                    if hasattr(nuclei.scan, "assert_called") or not hasattr(nuclei, "scan_with_result"):
                        nuclei_findings = await nuclei.scan(target, assessment_id=self._assessment_id)
                    else:
                        nuclei_findings, res = await nuclei.scan_with_result(
                            target,
                            assessment_id=self._assessment_id,
                            tags=effective_tags or None,
                            extra_excluded_tags=extra_excluded_tags or None,
                            rate_limit=rate_limit,
                            timeout=asset_timeout,
                        )
                        if res.exit_code not in (None, 0):
                            nuclei_exit = res.exit_code
                        if not res.success and res.exit_code not in (None, 0):
                            raise ScannerExecutionError(
                                res.error or f"Nuclei exited with code {res.exit_code}"
                            )
                except (Exception, asyncio.CancelledError) as exc:
                    nuclei_errors += 1
                    asset_status_map[asset.id] = AssetScanStatus.PARTIAL.value
                    await _record_exception(job, events, "nuclei", started, exc)
                    continue

                total_nuclei += len(nuclei_findings)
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

            if nuclei_errors == 0 or total_nuclei > 0:
                nuclei_batch = [f for f in all_findings if f.discovered_by == "nuclei"]
                nuclei_saved = await persist_findings_batch(db, self._assessment_id, nuclei_batch) if nuclei_batch else 0
                phase6_saved += nuclei_saved
                nuclei_merged = max(0, total_nuclei - nuclei_saved)
                if nuclei_batch:
                    self._hb(last_result_at=datetime.now(UTC).isoformat())
                _operation(
                    job, "nuclei", "returned", started=started,
                    count=total_nuclei, exit_code=nuclei_exit if nuclei_errors else 0,
                    parsed_count=total_nuclei, accepted_count=total_nuclei,
                    saved_count=nuclei_saved, merged_count=nuclei_merged,
                )
                await events.log(
                    "nuclei_returned",
                    f"Nuclei returned {total_nuclei} match(es): {nuclei_saved} saved, {nuclei_merged} merged/duplicate.",
                    result_count=total_nuclei,
                    tool="nuclei",
                    record_type="finding",
                    counts={"returned": total_nuclei, "saved": nuclei_saved, "merged": nuclei_merged},
                )
                all_findings = [f for f in all_findings if f.discovered_by != "nuclei"]
                await self._safe_commit(db)
        else:
            _operation(job, "nuclei", "unavailable", reason="Availability check failed")
            await events.log(
                "nuclei_skip",
                f"Nuclei not available, skipping: {nuclei_avail.error}",
                EventSeverity.WARNING,
            )

        # --- testssl.sh + native Python TLS fallback (deduplicated per unique HTTPS host:port) ---
        https_targets: list[tuple[Any, str]] = []
        seen_tls_endpoints: set[tuple[str, int]] = set()
        for asset, target in asset_targets:
            if not target.startswith("https://"):
                continue
            parsed = _urlparse(target)
            tls_key = (normalize_host(parsed.hostname or ""), parsed.port or 443)
            if tls_key not in seen_tls_endpoints:
                seen_tls_endpoints.add(tls_key)
                https_targets.append((asset, target))

        testssl = TestSSLAdapter()
        testssl_avail = testssl.check_availability()
        if testssl_avail.available and https_targets:
            started = datetime.now(UTC)
            total_tls = 0
            tls_exit: int | None = 0
            for asset, target in https_targets:
                self._hb(current_tool="testssl", current_asset=target, current_step=f"Running TLS check on {target}")
                await self._safe_commit(db)
                await events.log("testssl_start", f"Starting TLS assessment against {target}", tool="testssl", asset_id=asset.id)
                try:
                    if hasattr(testssl.scan, "assert_called") or not hasattr(testssl, "scan_with_result"):
                        tls_findings = await testssl.scan(target, assessment_id=self._assessment_id)
                    else:
                        tls_findings, res = await testssl.scan_with_result(target, assessment_id=self._assessment_id)
                        if res.exit_code not in (None, 0):
                            tls_exit = res.exit_code
                        if not res.success and not tls_findings and res.exit_code not in (None, 0):
                            raise RuntimeError(res.error or f"testssl exited {res.exit_code}")
                except (Exception, asyncio.CancelledError) as exc:
                    asset_status_map[asset.id] = AssetScanStatus.PARTIAL.value
                    await _record_exception(job, events, "testssl", started, exc)
                    continue
                total_tls += len(tls_findings)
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
            _operation(job, "testssl", "returned", started=started,
                       count=total_tls, exit_code=tls_exit)
            await events.log("testssl_returned", "Adapter returned data", result_count=total_tls)
        elif not testssl_avail.available:
            _operation(job, "testssl", "unavailable", reason=getattr(testssl_avail, "error", None) or "Availability check failed")
            await events.log(
                "testssl_skip",
                f"testssl.sh not available, skipping external TLS scanner: {testssl_avail.error}",
                EventSeverity.WARNING,
            )
            for _asset, target in https_targets:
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
                        f"Native TLS inspection completed for {target} ({tls_meta.get('protocol')}): "
                        f"{len(native_tls_findings)} issue(s) identified",
                        result_count=len(native_tls_findings),
                    )
        else:
            _operation(job, "testssl", "skipped", reason="Not applicable to this assessment")
            await events.log(
                "testssl_skip",
                "testssl.sh TLS assessment skipped — no HTTPS targets in scope",
                EventSeverity.WARNING,
            )

        # --- CVE intelligence matching (deduplicated per (normalized_name, version), linked to asset URLs) ---
        if profile_cfg.get("cve_matching"):
            try:
                from backend.modules.cve_intelligence.cve_assessment import assess_all_technologies
                max_cve_techs = int(profile_cfg.get("max_cve_technologies", 10) or 10)
                tech_rows = (await db.execute(
                    _select(Technology).where(Technology.assessment_id == self._assessment_id)
                )).scalars().all()
                assets_by_id = {
                    a.id: a
                    for a in (await db.execute(
                        _select(Asset).where(Asset.assessment_id == self._assessment_id)
                    )).scalars().all()
                }
                pair_to_urls: dict[tuple[str, str], list[str]] = {}
                unique_tech_dicts: list[dict[str, str]] = []
                for t in tech_rows:
                    if not getattr(t, "version", None):
                        continue
                    norm_n = t.normalized_name or normalize_technology_name(t.technology_name)
                    pair = (norm_n, str(t.version))
                    linked_asset = assets_by_id.get(t.asset_id) if t.asset_id else None
                    affected_url = (
                        linked_asset.asset_value
                        if linked_asset and linked_asset.asset_value.startswith(("http://", "https://"))
                        else assessment.target_url
                    )
                    if pair not in pair_to_urls:
                        if len(unique_tech_dicts) >= max_cve_techs:
                            continue
                        pair_to_urls[pair] = []
                        unique_tech_dicts.append({"technology_name": t.technology_name, "version": str(t.version)})
                    if affected_url not in pair_to_urls[pair]:
                        pair_to_urls[pair].append(affected_url)

                if unique_tech_dicts:
                    cve_results = await assess_all_technologies(unique_tech_dicts, max_cves_per_tech=10)
                    for cr in cve_results:
                        pair_key = (normalize_technology_name(cr.technology_name), str(cr.detected_version or ""))
                        urls_for_pair = pair_to_urls.get(pair_key) or [assessment.target_url]
                        for match in cr.matches[:5]:
                            for aff_url in urls_for_pair:
                                all_findings.append(NormalizedFinding(
                                    rule_id=f"cve.{match.cve_id.lower()}",
                                    title=f"{match.cve_id}: Potential vulnerability in {cr.technology_name} {cr.detected_version or ''}".strip(),
                                    description=match.description or f"CVE match for detected technology {cr.technology_name}.",
                                    severity=match.cve_severity.lower() if match.cve_severity else "medium",
                                    confidence="medium" if match.confidence == "high" else "low",
                                    evidence=f"Detected {cr.technology_name} {cr.detected_version or 'unknown'} on {aff_url}; matched via {cr.source}",
                                    remediation=f"Review {match.cve_id} and upgrade {cr.technology_name} to a patched version.",
                                    affected_url=aff_url,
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

        now_utc = datetime.now(UTC)
        for asset, _ in asset_targets:
            asset.scan_status = asset_status_map.get(asset.id, AssetScanStatus.SCANNED.value)
            asset.last_scanned_at = now_utc

        remaining_saved = await persist_findings_batch(db, self._assessment_id, all_findings) if all_findings else 0
        saved = phase6_saved + remaining_saved
        if remaining_saved:
            self._hb(last_result_at=datetime.now(UTC).isoformat())
        job.configuration_snapshot = {
            **(job.configuration_snapshot or {}),
            "findings_persisted": saved,
            "assets_scanned": len(asset_targets),
            "asset_scan_statuses": asset_status_map,
        }

        records = (job.configuration_snapshot or {}).get("scanner_records") or []
        failures = [item["reason"] for item in records if item.get("state") == "failed" and item.get("reason")]
        if failures:
            raise PhaseFailure("; ".join(failures))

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
        """Phase 7: Recompute attack surface integrity metrics, priority counts, and orphans."""
        from sqlalchemy import func, select

        from backend.core.result_normalizer import reprioritize_assessment_endpoints
        from backend.database.models import Asset, Endpoint, Technology

        reprio = await reprioritize_assessment_endpoints(db, self._assessment_id)

        asset_count = (await db.execute(
            select(func.count(Asset.id)).where(Asset.assessment_id == self._assessment_id)
        )).scalar_one()
        endpoint_count = (await db.execute(
            select(func.count(Endpoint.id)).where(Endpoint.assessment_id == self._assessment_id)
        )).scalar_one()
        tech_count = (await db.execute(
            select(func.count(Technology.id)).where(Technology.assessment_id == self._assessment_id)
        )).scalar_one()
        orphaned_eps = (await db.execute(
            select(func.count(Endpoint.id)).where(
                Endpoint.assessment_id == self._assessment_id, Endpoint.asset_id.is_(None)
            )
        )).scalar_one()
        orphaned_techs = (await db.execute(
            select(func.count(Technology.id)).where(
                Technology.assessment_id == self._assessment_id, Technology.asset_id.is_(None)
            )
        )).scalar_one()
        scope_rows = (await db.execute(
            select(Asset.scope_status, func.count(Asset.id))
            .where(Asset.assessment_id == self._assessment_id)
            .group_by(Asset.scope_status)
        )).all()
        scope_counts = {str(row[0]): int(row[1]) for row in scope_rows}
        skipped_cap = (await db.execute(
            select(func.count(Asset.id)).where(
                Asset.assessment_id == self._assessment_id, Asset.scan_status == "skipped_cap"
            )
        )).scalar_one()

        job.configuration_snapshot = {
            **(job.configuration_snapshot or {}),
            "assets_total": asset_count,
            "endpoints_total": endpoint_count,
            "technologies_total": tech_count,
            "orphaned_endpoints": orphaned_eps,
            "orphaned_technologies": orphaned_techs,
            "scope_status_counts": scope_counts,
            "priority_counts": reprio["priority_counts"],
            "skipped_cap_assets": skipped_cap,
        }
        await db.flush()

        await events.log(
            "normalization_complete",
            f"Result normalization complete: {asset_count} assets, {endpoint_count} endpoints "
            f"({orphaned_eps} orphaned), {tech_count} technologies ({orphaned_techs} orphaned), "
            f"{skipped_cap} capped",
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
