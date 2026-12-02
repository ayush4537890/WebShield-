"""Scan controller orchestrating URL validation, 7 audit modules, scoring, and SQLite storage."""

from __future__ import annotations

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
from scanner.validator import RequestBudget, SafeRequestError, safe_request, validate_target_url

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
) -> dict[str, Any]:
    """Validate target URL, run all 7 non-intrusive audit modules, score, and persist to SQLite."""
    is_valid, normalized_url, err_msg = validate_target_url(raw_url, allow_localhost=allow_localhost)
    if not is_valid:
        raise ScanExecutionError(err_msg)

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

    module_results: list[dict[str, Any]] = []
    for module_id, audit_fn in AUDIT_PIPELINE:
        try:
            result = audit_fn(normalized_url, initial_response, budget)
        except Exception as exc:  # Defensive isolation per audit module
            knowledge = get_module_knowledge(module_id)
            result = build_result(
                module_id=module_id,
                module_name=knowledge.get('module_name', module_id),
                status='ERROR',
                severity='Info',
                score_deduction=0,
                owasp_category=knowledge.get('owasp_category', 'A02:2025 - Security Misconfiguration'),
                summary=f'Module encountered an unexpected error: {exc}',
                findings=[f'Audit module {module_id} failed cleanly: {exc}'],
                remediation=[],
                heuristic_note=knowledge.get('heuristic_note'),
                evidence={'error': str(exc)},
            )
        module_results.append(result)

    score_summary = scoring.score_scan(module_results)
    db.init_db(db_path=db_path)
    scan_id = db.save_scan(
        target_url=normalized_url,
        score=score_summary['score'],
        grade=score_summary['grade'],
        summary_counts=score_summary['summary_counts'],
        module_results=module_results,
        db_path=db_path,
    )

    saved = db.get_scan(scan_id, db_path=db_path)
    assert saved is not None
    saved['requests_used'] = budget.used
    saved['requests_max'] = budget.max_requests
    return saved
