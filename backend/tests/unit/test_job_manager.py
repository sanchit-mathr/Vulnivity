"""Unit tests for the background job manager."""

import asyncio

import pytest

from backend.core.job_manager import JobManager


@pytest.mark.asyncio
async def test_submit_runs_coroutine():
    """Submitted coroutine should run to completion."""
    results = []

    async def work():
        results.append("done")

    jm = JobManager(max_concurrent=2)
    accepted = await jm.submit("job-1", work())
    assert accepted is True

    # Give the event loop a tick to run the task
    await asyncio.sleep(0.05)
    assert results == ["done"]


@pytest.mark.asyncio
async def test_concurrency_limit_enforced():
    """Should reject new jobs when limit is reached."""
    barrier = asyncio.Event()

    async def blocked():
        await barrier.wait()

    jm = JobManager(max_concurrent=1)
    accepted_first = await jm.submit("job-1", blocked())
    assert accepted_first is True
    assert jm.running_count == 1

    # Second submit should be rejected — create but immediately close the coroutine
    async def quick():
        pass

    coro = quick()
    accepted_second = await jm.submit("job-2", coro)
    if not accepted_second:
        coro.close()   # prevent RuntimeWarning for un-awaited coroutine
    assert accepted_second is False

    barrier.set()
    await asyncio.sleep(0.05)
    assert jm.running_count == 0


@pytest.mark.asyncio
async def test_cancel_running_job():
    """Canceling a running job should stop it."""
    barrier = asyncio.Event()
    was_canceled = []

    async def long_running():
        try:
            await barrier.wait()
        except asyncio.CancelledError:
            was_canceled.append(True)
            raise

    jm = JobManager(max_concurrent=2)
    await jm.submit("job-cancel", long_running())
    await asyncio.sleep(0.02)

    assert jm.is_running("job-cancel")
    canceled = await jm.cancel("job-cancel")
    assert canceled is True

    await asyncio.sleep(0.1)
    assert was_canceled == [True]
    assert not jm.is_running("job-cancel")


@pytest.mark.asyncio
async def test_cancel_unknown_job_returns_false():
    jm = JobManager(max_concurrent=2)
    result = await jm.cancel("does-not-exist")
    assert result is False


@pytest.mark.asyncio
async def test_duplicate_job_rejected():
    barrier = asyncio.Event()

    async def blocked():
        await barrier.wait()

    jm = JobManager(max_concurrent=5)
    await jm.submit("dup", blocked())
    await asyncio.sleep(0.01)

    coro = blocked()
    result = await jm.submit("dup", coro)
    if not result:
        coro.close()   # prevent RuntimeWarning
    assert result is False

    barrier.set()
    await asyncio.sleep(0.05)


@pytest.mark.asyncio
async def test_cleanup_after_completion():
    """Job should be removed from running dict after it finishes."""
    done = asyncio.Event()

    async def work():
        done.set()

    jm = JobManager(max_concurrent=2)
    await jm.submit("finish-job", work())
    await asyncio.wait_for(done.wait(), timeout=1)
    await asyncio.sleep(0.05)

    assert not jm.is_running("finish-job")
    assert jm.running_count == 0


@pytest.mark.asyncio
async def test_cancel_before_first_tick_releases_slot():
    import inspect

    manager = JobManager(max_concurrent=1)
    work = asyncio.sleep(10)
    assert await manager.submit("early", work)
    await manager.cancel_all()
    assert manager.running_count == 0
    assert inspect.getcoroutinestate(work) == inspect.CORO_CLOSED
    assert await manager.submit("next", asyncio.sleep(0))
    await manager.wait_for("next")
    assert manager.running_count == 0
