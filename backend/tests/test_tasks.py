"""The Celery worker's tasks, run the way a worker runs them: one after another in one process."""
from __future__ import annotations

import asyncio
import contextlib

from app import tasks


async def _loop() -> asyncio.AbstractEventLoop:
    return asyncio.get_running_loop()


def test_every_task_of_a_worker_runs_on_the_same_open_loop():
    """The database pool keeps connections between tasks, and an asyncpg connection only works on
    the loop it was opened on: with a loop for each task, every second one failed on Postgres."""
    first, second = tasks._run(_loop()), tasks._run(_loop())
    assert first is second
    assert not first.is_closed()


def test_a_task_that_fails_leaves_the_loop_usable():
    async def broken() -> None:
        raise ValueError("a feed was down")

    with contextlib.suppress(ValueError):
        tasks._run(broken())
    assert not tasks._run(_loop()).is_closed()


def test_every_scheduled_task_exists():
    scheduled = {entry["task"] for entry in tasks.celery_app.conf.beat_schedule.values()}
    assert scheduled <= set(tasks.celery_app.tasks)
