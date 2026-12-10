"""Tests for /history pagination, LIKE escaping, filtering, stats, delete cascade, and Phase 1 DB migration."""

from __future__ import annotations

import shutil
from pathlib import Path

import config
import db
from app import create_app

PHASE1_DB_FIXTURE = Path(__file__).resolve().parent / 'fixtures' / 'phase1.db'


def _seed_sample_scan(target_url: str, score: int, grade: str, db_path: str) -> int:
    return db.save_scan(
        target_url=target_url,
        score=score,
        grade=grade,
        summary_counts={'pass': 5, 'warn': 1, 'fail': 1, 'info': 0, 'total_deduction': 100 - score},
        module_results=[
            {
                'module_id': '01_tls_ssl',
                'module_name': 'TLS / SSL Audit',
                'status': 'PASS',
                'severity': 'Info',
                'score_deduction': 0,
                'owasp_category': 'A04:2025 - Cryptographic Failures',
                'summary': 'ok',
                'findings': ['ok'],
                'remediation': [],
                'heuristic_note': None,
                'evidence': {'issue_keys': []},
            }
        ],
        db_path=db_path,
    )


def test_history_stats_empty_and_filled_like_escaping_and_cascade(temp_db):
    empty_stats = db.history_stats(db_path=temp_db)
    assert empty_stats['total'] == 0
    assert empty_stats['average_score'] is None

    s1 = _seed_sample_scan('http://127.0.0.1:5000/demo-weak', 0, 'F', temp_db)
    _seed_sample_scan('http://127.0.0.1:5000/demo-secure', 95, 'A', temp_db)
    _seed_sample_scan('https://example.com/100%_literal', 85, 'B', temp_db)

    filled_stats = db.history_stats(db_path=temp_db)
    assert filled_stats['total'] == 3
    assert filled_stats['average_score'] == 60.0
    assert filled_stats['grade_counts']['A'] == 1
    assert filled_stats['grade_counts']['B'] == 1
    assert filled_stats['grade_counts']['F'] == 1

    # Literal '%' and '_' search must NOT match all rows
    pct_rows, pct_total = db.list_scans(q='100%', db_path=temp_db)
    assert pct_total == 1
    assert pct_rows[0]['target_url'] == 'https://example.com/100%_literal'

    none_rows, none_total = db.list_scans(q='%', db_path=temp_db)
    assert none_total == 1  # only the row containing literal '%'

    # Grade filter and pagination bounds
    f_rows, f_total = db.list_scans(page=-5, grade='F', db_path=temp_db)
    assert f_total == 1
    assert f_rows[0]['id'] == s1

    test_app = create_app()
    test_app.config['TESTING'] = True
    client = test_app.test_client()

    # Invalid query params & msg whitelist
    resp_invalid = client.get('/history?page=abc&grade=Z&msg=<script>alert(1)</script>')
    assert resp_invalid.status_code == 200
    assert '<script>alert(1)</script>' not in resp_invalid.get_data(as_text=True)

    # Delete cascades to findings and redirects 303 -> ?msg=deleted
    del_resp = client.post(f'/history/{s1}/delete')
    assert del_resp.status_code == 303
    assert '/history?msg=deleted' in del_resp.headers['Location']
    assert db.get_findings(s1, db_path=temp_db) == []

    after_del = client.get('/history?msg=deleted')
    assert 'permanently deleted' in after_del.get_data(as_text=True)


def test_phase1_database_migration_preserves_rows_and_renders_with_nulls(tmp_path, monkeypatch):
    migrated_db = str(tmp_path / 'migrated_phase1.db')
    shutil.copy2(PHASE1_DB_FIXTURE, migrated_db)
    monkeypatch.setattr(config, 'DATABASE_PATH', migrated_db)

    # Running init_db twice must be idempotent and preserve existing rows
    db.init_db(db_path=migrated_db)
    db.init_db(db_path=migrated_db)

    rows, total = db.list_scans(db_path=migrated_db)
    assert total == 2
    assert rows[0]['duration_ms'] is None
    assert rows[0]['requests_used'] is None

    test_app = create_app()
    test_app.config['TESTING'] = True
    client = test_app.test_client()

    assert client.get('/history').status_code == 200
    first_id = rows[0]['id']
    assert client.get(f'/results/{first_id}').status_code == 200
    assert client.get(f'/scan/{first_id}/report.json').status_code == 200
    assert client.get(f'/scan/{first_id}/report.html').status_code == 200
    assert client.get(f'/scan/{first_id}/report.pdf').status_code == 200
