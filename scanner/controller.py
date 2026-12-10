"""Scan controller orchestrating URL validation, 7 audit modules, SSE progress, scoring, and SQLite."""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any

import config
import db
from scanner import (
    banners_audit,
    build_result,
    cookies_audit,
    cors_methods,
    forms_audit,
    get_module_knowledge,
    headers_audit,
    paths_audit,
    scoring,
    tls_audit,
)
from scanner.events import (
    EVENT_LOG,
    EVENT_MODULE_FINISHED,
    EVENT_MODULE_STARTED,
    EVENT_SCAN_FINISHED,
    EVENT_SCAN_STARTED,
    ProgressCallback,
    emit_progress,
    make_module_logger,
)
from scanner.validator import RequestBudget, SafeRequestError, safe_request, validate_target_url

logger = logging.getLogger(__name__)

AUDIT_PIPELINE = (
    ('01_tls_ssl', tls_audit.run_audit),
    ('02_http_headers', headers_audit.run_audit),
    ('03_cookie_security', cookies_audit.run_audit),
    ('04_cors_methods', cors_methods.run_audit),
    ('05_exposed_paths', paths_audit.run_audit),
    ('06_version_disclosure', banners_audit.run_audit),
    ('07_forms_hygiene', forms_audit.run_audit),
)


class ScanExecutionError(Exception):
    """Raised when target validation or initial connection fails cleanly."""


def run_scan(
    raw_url: str,
    *,
    allow_localhost: bool = config.ALLOW_LOCALHOST,
    db_path: str | None = None,
    job_id: str | None = None,
    progress: ProgressCallback | None = None,
) -> dict[str, Any]:
    """Validate target URL, run all 7 non-intrusive audit modules, score, and persist to SQLite."""
    is_valid, normalized_url, err_msg = validate_target_url(raw_url, allow_localhost=allow_localhost)
    if not is_valid:
        raise ScanExecutionError(err_msg)

    started_perf = time.perf_counter()
    started_at = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    budget = RequestBudget(config.MAX_REQUESTS_PER_SCAN)

    try:
        initial_response = safe_request(
            'GET',
            normalized_url,
            budget,
            allow_localhost=allow_localhost,
        )
    except SafeRequestError as exc:
        raise ScanExecutionError(str(exc)) from exc

    modules_meta = [
        {
            'module_id': mod_id,
            'module_name': get_module_knowledge(mod_id).get('module_name', mod_id),
        }
        for mod_id, _ in AUDIT_PIPELINE
    ]
    emit_progress(
        progress,
        EVENT_SCAN_STARTED,
        {
            'job_id': job_id or '',
            'target_url': normalized_url,
            'started_at': started_at,
            'modules': modules_meta,
        },
    )

    total_modules = len(AUDIT_PIPELINE)
    module_results: list[dict[str, Any]] = []

    for index, (module_id, audit_fn) in enumerate(AUDIT_PIPELINE, start=1):
        knowledge = get_module_knowledge(module_id)
        module_name = knowledge.get('module_name', module_id)
        emit_progress(
            progress,
            EVENT_MODULE_STARTED,
            {
                'index': index,
                'total': total_modules,
                'module_id': module_id,
                'module_name': module_name,
            },
        )

        mod_logger = make_module_logger(progress, module_id)
        try:
            if mod_logger is not None:
                result = audit_fn(normalized_url, initial_response, budget, log=mod_logger)
            else:
                result = audit_fn(normalized_url, initial_response, budget)
        except Exception as exc:  # Defensive isolation per audit module
            logger.exception('Unexpected error in audit module %s', module_id)
            emit_progress(
                progress,
                EVENT_LOG,
                {
                    'module_id': module_id,
                    'level': 'warn',
                    'message': 'This check could not be completed; continuing remaining modules.',
                },
            )
            result = build_result(
                module_id=module_id,
                module_name=module_name,
                status='ERROR',
                severity='Info',
                score_deduction=0,
                owasp_category=knowledge.get('owasp_category', 'A02:2025 - Security Misconfiguration'),
                summary='This check could not be completed.',
                findings=['This check could not be completed due to an unexpected internal condition.'],
                remediation=[],
                heuristic_note=knowledge.get('heuristic_note'),
                evidence={'issue_keys': [], 'error': type(exc).__name__},
            )

        module_results.append(result)
        emit_progress(
            progress,
            EVENT_MODULE_FINISHED,
            {
                'index': index,
                'total': total_modules,
                'module_id': module_id,
                'status': result['status'],
                'severity': result['severity'],
                'score_deduction': result['score_deduction'],
                'summary': result['summary'],
                'requests_used': budget.used,
            },
        )

    duration_ms = max(0, int((time.perf_counter() - started_perf) * 1000))
    score_summary = scoring.score_scan(module_results)
    db.init_db(db_path=db_path)
    scan_id = db.save_scan(
        target_url=normalized_url,
        score=score_summary['score'],
        grade=score_summary['grade'],
        summary_counts=score_summary['summary_counts'],
        module_results=module_results,
        db_path=db_path,
        duration_ms=duration_ms,
        requests_used=budget.used,
        app_version=config.APP_VERSION,
    )

    saved = db.get_scan(scan_id, db_path=db_path)
    assert saved is not None
    saved['requests_used'] = budget.used
    saved['requests_max'] = budget.max_requests

    emit_progress(
        progress,
        EVENT_SCAN_FINISHED,
        {
            'scan_id': scan_id,
            'score': score_summary['score'],
            'grade': score_summary['grade'],
            'counts': score_summary['summary_counts'],
            'duration_ms': duration_ms,
            'requests_used': budget.used,
            'result_url': f'/results/{scan_id}',
        },
    )
    return saved
