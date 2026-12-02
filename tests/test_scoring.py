"""Unit tests for scoring deduction math, 0-100 clamping, and A-F grade boundaries."""

import pytest

from scanner.scoring import calculate_score, map_grade, score_scan


def test_score_clamping_floor_and_ceiling():
    zero_deductions = [{'score_deduction': 0} for _ in range(7)]
    assert calculate_score(zero_deductions) == 100

    excessive_deductions = [{'score_deduction': 20} for _ in range(7)]
    assert calculate_score(excessive_deductions) == 0


@pytest.mark.parametrize(
    ('score', 'expected_grade'),
    [
        (100, 'A'),
        (90, 'A'),
        (89, 'B'),
        (80, 'B'),
        (79, 'C'),
        (70, 'C'),
        (69, 'D'),
        (60, 'D'),
        (59, 'F'),
        (0, 'F'),
    ],
)
def test_grade_boundaries(score, expected_grade):
    assert map_grade(score) == expected_grade


def test_score_scan_summary_counts():
    results = [
        {'status': 'PASS', 'severity': 'Info', 'score_deduction': 0},
        {'status': 'WARN', 'severity': 'Low', 'score_deduction': 5},
        {'status': 'WARN', 'severity': 'Medium', 'score_deduction': 10},
        {'status': 'FAIL', 'severity': 'High', 'score_deduction': 20},
    ]
    summary = score_scan(results)
    assert summary['score'] == 65
    assert summary['grade'] == 'D'
    assert summary['summary_counts']['pass'] == 1
    assert summary['summary_counts']['warn'] == 2
    assert summary['summary_counts']['fail'] == 1
    assert summary['summary_counts']['total_deduction'] == 35
