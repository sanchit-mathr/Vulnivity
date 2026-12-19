"""
Background Job Manager.

Manages the lifecycle of assessment scan jobs using Python asyncio.
Responsibilities:
- Enforce max concurrent job limit
- Run orchestrator tasks as background asyncio tasks
- Track running tasks so they can be canceled
- Recover stale (RUNNING) jobs on application startup
- Persist all state changes to the database

Design: single process, no worker queues needed for local deployment.
A job abstraction is used so a separate worker process can be introduced later.
"""

import asyncio
import logging
from collections.abc import Coroutine
from typing import Any

from backend.config import settings

logger = logging.getLogger("Vulnivity.core.job_manager")


class JobManager:
    """
    Singleton-style manager that tracks running asyncio Tasks by job_id.
    The actual work is done by coroutines passed in from the orchestrator.
    """

    def __init__(self, max_concurrent: int | None = None) -> None:
        self._explicit_max_concurrent = max_concurrent is not None
        self._max_concurrent = max_concurrent or settings.max_concurrent_jobs
        # job_id → asyncio.Task
        self._running: dict[str, asyncio.Task] = {}
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @property
    def running_count(self) -> int:
        return len(self._running)

    @property
    def running_job_ids(self) -> list[str]:
        return list(self._running.keys())

    async def submit(
        self,
        job_id: str,
        coro: Coroutine[Any, Any, None],
        max_concurrent: int | None = None,
    ) -> bool:
        """
        Submit a coroutine to run as a background job.
        Returns False if the concurrency limit is already reached.
        """
        limit = max_concurrent if (max_concurrent is not None and max_concurrent > 0) else self._max_concurrent
        async with self._lock:
            if len(self._running) >= limit:
                logger.warning(
                    "Job %s rejected: concurrency limit %d reached",
                    job_id,
                    limit,
                )
                return False

            if job_id in self._running:
                logger.warning("Job %s is already running", job_id)
                return False

            task = asyncio.create_task(
                self._run_with_cleanup(job_id, coro),
                name=f"job-{job_id}",
            )
            self._running[job_id] = task

            # A task canceled before its first tick never enters the worker's finally.
            def release_unstarted(done: asyncio.Task) -> None:
                if self._running.get(job_id) is done:
                    self._running.pop(job_id)
                    coro.close()
                    logger.info("job=%s code=JOB-CANCELED stage=before_start", job_id)

            task.add_done_callback(release_unstarted)
            logger.info("Job %s submitted (%d running)", job_id, len(self._running))
            return True

    async def cancel(self, job_id: str) -> bool:
        """
        Cancel a running job. Returns True if the job was found and canceled.
        """
        async with self._lock:
            task = self._running.get(job_id)
            if task is None:
                logger.warning("Cancel requested for unknown job %s", job_id)
                return False

            if task.done():
                self._running.pop(job_id, None)
                return False

            task.cancel()
            logger.info("Cancellation requested for job %s", job_id)
            return True

    def is_running(self, job_id: str) -> bool:
        task = self._running.get(job_id)
        return task is not None and not task.done()

    async def wait_for(self, job_id: str, timeout: float | None = None) -> None:
        task = self._running.get(job_id)
        if task is not None and not task.done():
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=timeout)
            except (TimeoutError, asyncio.CancelledError):
                pass

    async def cancel_all(self) -> None:
        """Cancel all running jobs. Called during application shutdown."""
        async with self._lock:
            job_ids = list(self._running.keys())

        for job_id in job_ids:
            await self.cancel(job_id)

        # Give tasks a moment to complete their cancellation handlers
        if self._running:
            await asyncio.gather(*list(self._running.values()), return_exceptions=True)
        logger.info("All jobs canceled")

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    async def _run_with_cleanup(
        self,
        job_id: str,
        coro: Coroutine[Any, Any, None],
    ) -> None:
        try:
            await coro
            logger.info("job=%s event=worker_returned", job_id)
        except asyncio.CancelledError:
            logger.info("job=%s code=JOB-CANCELED", job_id)
            raise
        except Exception as exc:
            logger.error("job=%s event=worker_failed code=JOB-WORKER exception=%s", job_id, type(exc).__name__)
        finally:
            async with self._lock:
                self._running.pop(job_id, None)
            logger.info("Job %s cleaned up (%d still running)", job_id, len(self._running))


# Application-wide singleton — created at module import, used in app lifespan
_job_manager: JobManager | None = None


def get_job_manager() -> JobManager:
    global _job_manager
    if _job_manager is None:
        _job_manager = JobManager()
    return _job_manager
