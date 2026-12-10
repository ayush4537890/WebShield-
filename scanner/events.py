"""Progress event catalogue and safe single-line log helpers for SSE streaming."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import config

EVENT_SCAN_STARTED = 'scan_started'
EVENT_MODULE_STARTED = 'module_started'
EVENT_LOG = 'log'
EVENT_MODULE_FINISHED = 'module_finished'
EVENT_SCAN_FINISHED = 'scan_finished'
EVENT_SCAN_ERROR = 'scan_error'

TERMINAL_EVENTS = frozenset({EVENT_SCAN_FINISHED, EVENT_SCAN_ERROR})

ProgressCallback = Callable[[str, dict[str, Any]], None]
LogCallback = Callable[[str, str], None]


def sanitize_log_message(message: str, max_chars: int | None = None) -> str:
    """Collapse newlines/excess whitespace and cap message length for SSE transport."""
    limit = max_chars if max_chars is not None else config.LOG_MESSAGE_MAX_CHARS
    cleaned = ' '.join(str(message).splitlines()).strip()
    if len(cleaned) > limit:
        return cleaned[: max(0, limit - 3)] + '...'
    return cleaned


def emit_progress(
    progress: ProgressCallback | None,
    event: str,
    data: dict[str, Any],
) -> None:
    """Invoke a progress callback if provided."""
    if progress is not None:
        progress(event, data)


def emit_log(log: LogCallback | None, level: str, message: str) -> None:
    """Emit a normalized educational log line when a module logger is attached."""
    if log is None:
        return
    norm_level = level if level in {'info', 'warn', 'error'} else 'info'
    log(norm_level, sanitize_log_message(message))


def make_module_logger(progress: ProgressCallback | None, module_id: str) -> LogCallback | None:
    """Bind module_id to a progress callback for per-module log emission."""
    if progress is None:
        return None

    def _logger(level: str, message: str) -> None:
        norm_level = level if level in {'info', 'warn', 'error'} else 'info'
        progress(
            EVENT_LOG,
            {
                'module_id': module_id,
                'level': norm_level,
                'message': sanitize_log_message(message),
            },
        )

    return _logger
