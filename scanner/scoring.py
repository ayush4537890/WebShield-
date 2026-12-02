"""Risk scoring engine, strict 0-100 clamping, and A-F grade calculation."""

from __future__ import annotations

from typing import Any

import config


def calculate_score(module_results: list[dict[str, Any]]) -> int:
    """Subtract module deductions from 100 and clamp strictly between 0 and 100."""
    total_deduction = sum(max(0, int(item.get('score_deduction', 0))) for item in module_results)
    raw_score = 100 - total_deduction
    return max(0, min(100, raw_score))


def map_grade(score: int) -> str:
    """Map a 0-100 numeric score to an A-F letter grade."""
    clamped = max(0, min(100, int(score)))
    for threshold, grade in config.GRADE_THRESHOLDS:
        if clamped >= threshold:
            return grade
    return 'F'


def summarize_counts(module_results: list[dict[str, Any]]) -> dict[str, int]:
    """Count PASS/WARN/FAIL/INFO/ERROR statuses and severity totals across modules."""
    counts = {
        'pass': 0,
        'warn': 0,
        'fail': 0,
        'info': 0,
        'error': 0,
        'high': 0,
        'medium': 0,
        'low': 0,
        'total_deduction': 0,
    }
    for item in module_results:
        status_key = str(item.get('status', 'INFO')).lower()
        if status_key in counts:
            counts[status_key] += 1

        sev_key = str(item.get('severity', 'Info')).lower()
        if sev_key in ('high', 'medium', 'low'):
            counts[sev_key] += 1

        counts['total_deduction'] += max(0, int(item.get('score_deduction', 0)))

    return counts


def score_scan(module_results: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute final score, letter grade, and status/severity summary counts."""
    score = calculate_score(module_results)
    grade = map_grade(score)
    summary_counts = summarize_counts(module_results)
    return {
        'score': score,
        'grade': grade,
        'summary_counts': summary_counts,
    }
