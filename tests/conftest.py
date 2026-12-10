"""Shared pytest fixtures for WebShield Phase 2 suites."""

from __future__ import annotations

import threading

import pytest
from werkzeug.serving import make_server

import config
import db
from app import WebShieldRequestHandler, create_app
from scanner.jobs import job_manager


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    """Point config.DATABASE_PATH at an isolated temporary SQLite database."""
    db_file = str(tmp_path / 'test_webshield.db')
    monkeypatch.setattr(config, 'DATABASE_PATH', db_file)
    db.init_db(db_path=db_file)
    return db_file


@pytest.fixture
def fast_probes(monkeypatch):
    """Disable polite sleep delay during fast local test execution."""
    monkeypatch.setattr(config, 'PATH_PROBE_DELAY', 0)


@pytest.fixture
def live_server(temp_db, fast_probes):  # noqa: ARG001
    """Start a threaded Werkzeug live server on an ephemeral port using temp_db."""
    test_app = create_app()
    test_app.config['TESTING'] = True
    server = make_server(
        '127.0.0.1',
        0,
        test_app,
        threaded=True,
        request_handler=WebShieldRequestHandler,
    )
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{port}'
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        with job_manager._lock:
            job_manager._jobs.clear()
