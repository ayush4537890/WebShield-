"""Unit tests for JobManager, SSE streaming, Last-Event-ID replay, heartbeats, and error handling."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace
from unittest.mock import patch

import config
from app import create_app
from scanner import controller
from scanner.events import EVENT_LOG, EVENT_SCAN_ERROR, EVENT_SCAN_FINISHED, EVENT_SCAN_STARTED
from scanner.jobs import JobManager, iter_sse_stream


def test_job_manager_create_emit_ttl_and_cap(monkeypatch):
    mgr = JobManager()
    monkeypatch.setattr(config, 'JOB_TTL_SECONDS', 10)
    monkeypatch.setattr(config, 'JOB_MAX_STORED', 3)

    j1 = mgr.create('http://127.0.0.1:5000/demo-weak')
    mgr.emit(j1, EVENT_SCAN_STARTED, {'target_url': j1.target_url})
    assert mgr.active_count() == 1
    mgr.emit(j1, EVENT_SCAN_FINISHED, {'scan_id': 1, 'score': 0, 'grade': 'F'})
    assert mgr.active_count() == 0
    j1.finished_at = time.time() - 20

    # Purges expired finished job
    j2 = mgr.create('http://127.0.0.1:5000/demo-secure')
    assert mgr.get(j1.id) is None
    assert mgr.get(j2.id) is not None

    # Cap enforcement drops oldest finished jobs
    mgr.emit(j2, EVENT_SCAN_FINISHED, {'scan_id': 2, 'score': 95, 'grade': 'A'})
    j3 = mgr.create('http://example.com/3')
    mgr.emit(j3, EVENT_SCAN_FINISHED, {'scan_id': 3, 'score': 80, 'grade': 'B'})
    j4 = mgr.create('http://example.com/4')
    mgr.emit(j4, EVENT_SCAN_FINISHED, {'scan_id': 4, 'score': 70, 'grade': 'C'})
    j5 = mgr.create('http://example.com/5')
    assert mgr.get(j5.id) is not None
    assert len(mgr._jobs) <= 3


def test_sse_framing_replay_heartbeat_and_terminal_close(monkeypatch):
    mgr = JobManager()
    job = mgr.create('http://127.0.0.1:5000/demo-weak')
    seq1 = mgr.emit(job, EVENT_SCAN_STARTED, {'target_url': 'http://127.0.0.1:5000/demo-weak'})
    seq2 = mgr.emit(job, EVENT_LOG, {'module_id': '01_tls_ssl', 'level': 'info', 'message': 'step 1'})
    seq3 = mgr.emit(job, EVENT_SCAN_FINISHED, {'scan_id': 9, 'score': 0, 'grade': 'F', 'result_url': '/results/9'})
    assert (seq1, seq2, seq3) == (1, 2, 3)

    # Full replay
    chunks_all = list(iter_sse_stream(job, last_event_id=0))
    assert chunks_all[0].startswith(f'retry: {config.SSE_RETRY_MS}')
    assert 'id: 1\nevent: scan_started\n' in chunks_all[1]
    assert 'id: 3\nevent: scan_finished\n' in chunks_all[-1]

    # Last-Event-ID=1 replays only events 2 and 3
    chunks_later = list(iter_sse_stream(job, last_event_id=1))
    joined_later = ''.join(chunks_later)
    assert 'id: 1\n' not in joined_later
    assert 'id: 2\nevent: log\n' in joined_later
    assert 'id: 3\nevent: scan_finished\n' in joined_later

    # Heartbeat check with short timeout
    monkeypatch.setattr(config, 'SSE_HEARTBEAT_SECONDS', 0.2)
    open_job = mgr.create('http://127.0.0.1:5000/demo-secure')
    stream = iter_sse_stream(open_job, last_event_id=0)
    assert next(stream).startswith('retry:')
    heartbeat = next(stream)
    assert heartbeat == ': keepalive\n\n'
    mgr.emit(open_job, EVENT_SCAN_ERROR, {'message': 'aborted cleanly'})
    tail = list(stream)
    assert any('event: scan_error' in c for c in tail)


def test_concurrent_cap_429_unknown_job_404_and_worker_exception(temp_db, monkeypatch):
    test_app = create_app()
    test_app.config['TESTING'] = True
    client = test_app.test_client()

    # Unknown job stream -> 404
    missing = client.get('/scan/stream/nonexistentjob123')
    assert missing.status_code == 404
    assert missing.get_json()['ok'] is False

    # Worker exception produces scan_error without traceback text
    def exploding_runner(*args, **kwargs):
        raise RuntimeError('internal secret C:\\secret\\path.py')

    mgr = JobManager()
    with patch('app.job_manager', mgr), patch('app.controller.run_scan', side_effect=exploding_runner):
        start_resp = client.post(
            '/scan/start',
            data={'target_url': 'http://127.0.0.1:5000/demo-weak', 'authorized': 'on'},
        )
        assert start_resp.status_code == 200
        job_id = start_resp.get_json()['job_id']
        stream_resp = client.get(f'/scan/stream/{job_id}')
        body = stream_resp.get_data(as_text=True)
        assert 'event: scan_error' in body
        assert 'Traceback' not in body
        assert 'C:\\secret' not in body

    # Concurrent cap -> 429 with Retry-After: 5
    with patch.object(mgr, 'start_background_scan', return_value=None), patch('app.job_manager', mgr):
        capped_resp = client.post(
            '/scan/start',
            data={'target_url': 'http://127.0.0.1:5000/demo-weak', 'authorized': 'on'},
        )
        assert capped_resp.status_code == 429
        assert capped_resp.headers.get('Retry-After') == '5'


def test_controller_converts_module_exception_to_error_and_continues(temp_db):
    mock_initial = SimpleNamespace(
        url='https://example.test/',
        status_code=200,
        headers={'Server': 'Demo'},
        text='<html></html>',
        raw=SimpleNamespace(headers=SimpleNamespace(getlist=lambda _: [])),
    )

    def broken_module(*args, **kwargs):
        raise ValueError('simulated unexpected parser bug')

    events_seen = []

    fake_pipeline = (
        ('01_tls_ssl', lambda u, r, b, **kw: {
            'module_id': '01_tls_ssl', 'module_name': 'TLS / SSL Audit', 'status': 'PASS',
            'severity': 'Info', 'score_deduction': 0, 'owasp_category': 'A04:2025 - Cryptographic Failures',
            'summary': 'ok', 'findings': ['ok'], 'remediation': [], 'heuristic_note': None,
            'evidence': {'issue_keys': []},
        }),
        ('02_http_headers', broken_module),
        ('03_cookie_security', lambda u, r, b, **kw: {
            'module_id': '03_cookie_security', 'module_name': 'Cookie Security Flags', 'status': 'PASS',
            'severity': 'Info', 'score_deduction': 0, 'owasp_category': 'A02:2025 - Security Misconfiguration',
            'summary': 'ok', 'findings': ['ok'], 'remediation': [], 'heuristic_note': None,
            'evidence': {'issue_keys': []},
        }),
    )

    with (
        patch('scanner.controller.validate_target_url', return_value=(True, 'https://example.test/', '')),
        patch('scanner.controller.safe_request', return_value=mock_initial),
        patch('scanner.controller.AUDIT_PIPELINE', fake_pipeline),
    ):
        saved = controller.run_scan(
            'https://example.test/',
            db_path=temp_db,
            progress=lambda ev, data: events_seen.append((ev, data)),
        )

    assert len(saved['results']) == 3
    err_mod = saved['results'][1]
    assert err_mod['status'] == 'ERROR'
    assert err_mod['score_deduction'] == 0
    assert err_mod['summary'] == 'This check could not be completed.'
    assert saved['results'][2]['status'] == 'PASS'
    assert any(ev == 'module_finished' and d['status'] == 'ERROR' for ev, d in events_seen)
    assert events_seen[-1][0] == 'scan_finished'
