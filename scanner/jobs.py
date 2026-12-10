"""In-memory background scan job manager and SSE stream generator."""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

import config
from scanner.events import EVENT_SCAN_ERROR, EVENT_SCAN_FINISHED, TERMINAL_EVENTS, sanitize_log_message

logger = logging.getLogger(__name__)


@dataclass
class ScanJob:
    """Thread-safe container for an asynchronous scan job and its SSE event log."""

    id: str
    target_url: str
    status: str = 'queued'
    events: list[tuple[int, str, dict[str, Any]]] = field(default_factory=list)
    scan_id: int | None = None
    created_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    condition: threading.Condition = field(default_factory=threading.Condition)


class JobManager:
    """Bounded registry of active and recent SSE scan jobs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, ScanJob] = {}

    def create(self, target_url: str) -> ScanJob:
        """Register a new queued ScanJob and purge stale/excess jobs within JOB_MAX_STORED."""
        job = ScanJob(id=uuid.uuid4().hex, target_url=target_url)
        with self._lock:
            self._jobs[job.id] = job
        self.purge()
        return job

    def get(self, job_id: str) -> ScanJob | None:
        """Retrieve a job by ID, or None if missing or purged."""
        with self._lock:
            return self._jobs.get(job_id)

    def active_count(self) -> int:
        """Count jobs that are currently queued or running."""
        with self._lock:
            return sum(1 for job in self._jobs.values() if job.status in {'queued', 'running'})

    def emit(self, job: ScanJob, event: str, data: dict[str, Any]) -> int:
        """Append an event tuple (seq, event, data) to the job and wake waiting SSE streams."""
        with job.condition:
            seq = len(job.events) + 1
            job.events.append((seq, event, dict(data)))
            if event == 'scan_started' and job.status == 'queued':
                job.status = 'running'
            elif event == EVENT_SCAN_FINISHED:
                job.status = 'done'
                job.scan_id = data.get('scan_id')
                job.finished_at = time.time()
            elif event == EVENT_SCAN_ERROR:
                job.status = 'error'
                job.finished_at = time.time()
            job.condition.notify_all()
            return seq

    def purge(self, now: float | None = None) -> int:
        """Drop finished jobs past TTL and trim finished jobs above JOB_MAX_STORED."""
        current = time.time() if now is None else now
        removed = 0
        with self._lock:
            expired_ids = [
                jid
                for jid, job in self._jobs.items()
                if job.status in {'done', 'error'}
                and job.finished_at is not None
                and (current - job.finished_at) >= config.JOB_TTL_SECONDS
            ]
            for jid in expired_ids:
                del self._jobs[jid]
                removed += 1

            if len(self._jobs) > config.JOB_MAX_STORED:
                finished_jobs = sorted(
                    (
                        job
                        for job in self._jobs.values()
                        if job.status in {'done', 'error'}
                    ),
                    key=lambda j: (j.finished_at if j.finished_at is not None else j.created_at, j.created_at),
                )
                excess = len(self._jobs) - config.JOB_MAX_STORED
                for job in finished_jobs[:excess]:
                    self._jobs.pop(job.id, None)
                    removed += 1

        return removed

    def start_background_scan(
        self,
        target_url: str,
        runner: Callable[..., dict[str, Any]],
        *,
        allow_localhost: bool = config.ALLOW_LOCALHOST,
        db_path: str | None = None,
        scan_error_cls: type[Exception] = Exception,
    ) -> ScanJob | None:
        """Atomically enforce concurrent cap, create job, and launch daemon scan thread."""
        self.purge()
        with self._lock:
            active = sum(1 for j in self._jobs.values() if j.status in {'queued', 'running'})
            if active >= config.SCAN_MAX_CONCURRENT_JOBS:
                return None
            job = ScanJob(id=uuid.uuid4().hex, target_url=target_url, status='running')
            self._jobs[job.id] = job
        self.purge()

        def _worker() -> None:
            terminal_emitted = False

            def _progress(event: str, data: dict[str, Any]) -> None:
                nonlocal terminal_emitted
                if event in TERMINAL_EVENTS:
                    if terminal_emitted:
                        return
                    terminal_emitted = True
                self.emit(job, event, data)

            try:
                runner(
                    target_url,
                    allow_localhost=allow_localhost,
                    db_path=db_path,
                    job_id=job.id,
                    progress=_progress,
                )
            except scan_error_cls as exc:
                if not terminal_emitted:
                    terminal_emitted = True
                    self.emit(
                        job,
                        EVENT_SCAN_ERROR,
                        {'message': sanitize_log_message(str(exc), max_chars=240)},
                    )
            except Exception:
                logger.exception('Unexpected worker failure during background scan job %s', job.id)
                if not terminal_emitted:
                    terminal_emitted = True
                    self.emit(
                        job,
                        EVENT_SCAN_ERROR,
                        {'message': 'Audit failed unexpectedly before completing. Please try again.'},
                    )
            finally:
                if not terminal_emitted:
                    self.emit(
                        job,
                        EVENT_SCAN_ERROR,
                        {'message': 'Audit ended without producing a final result.'},
                    )

        thread = threading.Thread(target=_worker, name=f'webshield-job-{job.id[:8]}', daemon=True)
        thread.start()
        return job


def format_sse_event(seq: int, event: str, data: dict[str, Any]) -> str:
    """Format one Server-Sent Event frame with id, event, and one-line JSON data."""
    payload = json.dumps(data, separators=(',', ':'), ensure_ascii=False)
    return f'id: {seq}\nevent: {event}\ndata: {payload}\n\n'


def iter_sse_stream(job: ScanJob, last_event_id: int = 0) -> Iterator[str]:
    """Stream SSE events for a ScanJob with Last-Event-ID replay and periodic heartbeats."""
    cursor = max(0, int(last_event_id))
    yield f'retry: {config.SSE_RETRY_MS}\n\n'

    try:
        while True:
            pending: list[tuple[int, str, dict[str, Any]]] = []
            is_finished = False

            with job.condition:
                pending = [item for item in job.events if item[0] > cursor]
                if not pending:
                    if job.status in {'done', 'error'}:
                        is_finished = True
                    else:
                        notified = job.condition.wait(timeout=config.SSE_HEARTBEAT_SECONDS)
                        pending = [item for item in job.events if item[0] > cursor]
                        if not pending and not notified and job.status not in {'done', 'error'}:
                            pass  # emit keepalive outside lock

            if pending:
                for seq, event_name, data in pending:
                    cursor = seq
                    yield format_sse_event(seq, event_name, data)
                    if event_name in TERMINAL_EVENTS:
                        return
            elif is_finished:
                return
            else:
                yield ': keepalive\n\n'
    except GeneratorExit:
        return


job_manager = JobManager()
