"""Celery worker: scheduled feed refreshes, the retention sweep and the heartbeat.

Celery is optional — the API runs standalone and can refresh feeds inline via
`POST /api/intel/feeds/{feed}/refresh`. In compose, the beat schedule keeps the
offline datasets current so the platform keeps working when API quotas run out.
"""
from __future__ import annotations

import asyncio
import logging

from celery import Celery
from celery.schedules import crontab

from .config import settings
from .services import feeds

logger = logging.getLogger(__name__)

BROKER = settings.redis_url or "redis://localhost:6379/0"

celery_app = Celery("intelpulse", broker=BROKER, backend=BROKER)
celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    task_time_limit=900,
    task_soft_time_limit=840,
    worker_max_tasks_per_child=200,
    beat_schedule={
        "feodo-hourly": {"task": "intelpulse.refresh_feodo", "schedule": crontab(minute=7)},
        "threatfox-6h": {
            "task": "intelpulse.refresh_threatfox",
            "schedule": crontab(minute=17, hour="*/6"),
        },
        "firehol-daily": {
            "task": "intelpulse.refresh_firehol",
            "schedule": crontab(minute=25, hour=3),
        },
        "kev-daily": {"task": "intelpulse.refresh_kev", "schedule": crontab(minute=35, hour=4)},
        "nvd-daily": {"task": "intelpulse.refresh_nvd", "schedule": crontab(minute=45, hour=5)},
        # tier 1 past each workspace's retention days goes, hourly (spec 6.5)
        "retention-hourly": {"task": "intelpulse.retention_sweep", "schedule": crontab(minute=51)},
        # a log source that has stopped is an alert of its own: nothing else would notice
        "quiet-sources": {"task": "intelpulse.quiet_sources", "schedule": crontab(minute="*/15")},
        # what the server could not send at once, and what the worker's own alerts have to say
        "notices-minute": {"task": "intelpulse.notices", "schedule": 60.0},
        # GET /healthz reads it: beat scheduled it, a worker ran it, the database took it
        "heartbeat-minute": {"task": "intelpulse.heartbeat", "schedule": 60.0},
    },
)


_runner: asyncio.Runner | None = None


def _run(coro):
    """Run a task's coroutine on this worker process's one event loop.

    One loop for the life of the process, not one a task: the database pool keeps its connections
    between tasks, and an asyncpg connection only works on the loop it was opened on. With a loop
    for each task, every second task on Postgres died with "Event loop is closed", the retention
    sweep among them. Celery's prefork pool imports this module before it forks and runs tasks only
    in the children, so the runner is made on first use and never shared.
    """
    global _runner
    if _runner is None:
        _runner = asyncio.Runner()
    return _runner.run(coro)


async def _sweep() -> int:
    from .db import session_scope
    from .services import retention

    async with session_scope() as session:
        swept = sum((await retention.sweep(session)).values())
    async with session_scope() as session:      # apart, so a long delete cannot undo the first
        return swept + sum((await retention.sweep_events(session)).values())


async def _quiet() -> int:
    from .services import logs

    return await logs.raise_quiet_sources()


async def _notices() -> int:
    from .services import notify

    return await notify.deliver()


async def _heartbeat() -> None:
    from .db import session_scope
    from .routers.healthz import record_heartbeat

    async with session_scope() as session:
        await record_heartbeat(session)


@celery_app.task(name="intelpulse.heartbeat")
def heartbeat_task() -> None:
    _run(_heartbeat())


@celery_app.task(name="intelpulse.retention_sweep")
def retention_sweep_task() -> int:
    return _run(_sweep())


@celery_app.task(name="intelpulse.notices")
def notices_task() -> int:
    return _run(_notices())


@celery_app.task(name="intelpulse.quiet_sources")
def quiet_sources_task() -> int:
    return _run(_quiet())


@celery_app.task(name="intelpulse.refresh_feodo")
def refresh_feodo_task() -> int:
    return _run(feeds.refresh_feodo())


@celery_app.task(name="intelpulse.refresh_threatfox")
def refresh_threatfox_task() -> int:
    return _run(feeds.refresh_threatfox_dump())


@celery_app.task(name="intelpulse.refresh_firehol")
def refresh_firehol_task() -> int:
    return _run(feeds.refresh_firehol())


@celery_app.task(name="intelpulse.refresh_kev")
def refresh_kev_task() -> int:
    return _run(feeds.refresh_kev())


@celery_app.task(name="intelpulse.refresh_nvd")
def refresh_nvd_task(days: int = 30) -> int:
    return _run(feeds.refresh_nvd(days=days))
