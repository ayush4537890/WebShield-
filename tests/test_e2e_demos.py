"""End-to-end Flask test client and live threaded server verification tests."""

import threading

import pytest
import requests
from werkzeug.serving import make_server

import db
from app import WebShieldRequestHandler, create_app


@pytest.fixture
def isolated_app(tmp_path):
    db_file = str(tmp_path / 'test_webshield.db')
    flask_app = create_app(database_path=db_file)
    flask_app.config['TESTING'] = True
    return flask_app, db_file


def test_homepage_and_security_gates_via_test_client(isolated_app):
    flask_app, _ = isolated_app
    client = flask_app.test_client()

    home_resp = client.get('/')
    assert home_resp.status_code == 200
    assert b'WEBSHIELD' in home_resp.data
    assert b'/demo-weak' in home_resp.data
    assert b'/demo-secure' in home_resp.data

    # Unauthorized scan (checkbox omitted) must be blocked cleanly
    unauth_resp = client.post('/scan', data={'target_url': 'http://127.0.0.1:5000/demo-weak'})
    assert unauth_resp.status_code == 400
    assert b'Authorization Required' in unauth_resp.data

    # SSRF target must be blocked cleanly
    ssrf_resp = client.post(
        '/scan',
        data={'target_url': 'http://169.254.169.254/latest/meta-data/', 'authorized': 'on'},
    )
    assert ssrf_resp.status_code == 400
    assert b'SSRF' in ssrf_resp.data


def test_live_threaded_scans_demo_weak_and_demo_secure(isolated_app):
    flask_app, db_file = isolated_app
    server = make_server(
        '127.0.0.1',
        0,
        flask_app,
        threaded=True,
        request_handler=WebShieldRequestHandler,
    )
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        base_url = f'http://127.0.0.1:{port}'

        # 1. Scan /demo-weak
        weak_post = requests.post(
            f'{base_url}/scan',
            data={'target_url': f'{base_url}/demo-weak', 'authorized': 'on'},
            timeout=20,
        )
        assert weak_post.status_code == 200
        scan_id_weak = int(weak_post.url.rstrip('/').split('/')[-1])
        weak_scan = db.get_scan(scan_id_weak, db_path=db_file)
        assert weak_scan is not None
        assert weak_scan['grade'] == 'F'
        assert weak_scan['score'] < 40
        assert len(weak_scan['results']) == 7

        by_mod_weak = {r['module_id']: r for r in weak_scan['results']}
        assert '/.env' in by_mod_weak['05_exposed_paths']['evidence']['exposed_critical']
        assert by_mod_weak['07_forms_hygiene']['heuristic_note']

        # 2. Scan /demo-secure
        secure_post = requests.post(
            f'{base_url}/scan',
            data={'target_url': f'{base_url}/demo-secure', 'authorized': 'on'},
            timeout=20,
        )
        assert secure_post.status_code == 200
        scan_id_secure = int(secure_post.url.rstrip('/').split('/')[-1])
        secure_scan = db.get_scan(scan_id_secure, db_path=db_file)
        assert secure_scan is not None
        assert secure_scan['grade'] == 'A'
        assert secure_scan['score'] >= 90
        assert len(secure_scan['results']) == 7
        for mod in secure_scan['results']:
            assert mod['severity'] not in {'High', 'Medium'}

        by_mod_secure = {r['module_id']: r for r in secure_scan['results']}
        assert '/.well-known/security.txt' in by_mod_secure['05_exposed_paths']['evidence']['info_paths_found']
        assert any(
            '/.well-known/security.txt' in f and 'Positive' in f
            for f in by_mod_secure['05_exposed_paths']['findings']
        )

        # 3. Unauthorized & SSRF over live HTTP
        unauth_live = requests.post(
            f'{base_url}/scan',
            data={'target_url': f'{base_url}/demo-weak'},
            timeout=10,
        )
        assert unauth_live.status_code == 400
        assert 'Authorization Required' in unauth_live.text
        assert 'Traceback' not in unauth_live.text

        ssrf_live = requests.post(
            f'{base_url}/scan',
            data={'target_url': 'http://169.254.169.254/', 'authorized': 'on'},
            timeout=10,
        )
        assert ssrf_live.status_code == 400
        assert 'SSRF' in ssrf_live.text
        assert 'Traceback' not in ssrf_live.text
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
