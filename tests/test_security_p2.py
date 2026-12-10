"""Security tests for Host allowlist, same-origin POST guard, non-demo headers, no cookies, and debug default."""

from __future__ import annotations

import os
import subprocess
import sys

import config
from app import create_app


def test_host_allowlist_and_demo_exemption(temp_db):
    test_app = create_app()
    test_app.config['TESTING'] = True
    client = test_app.test_client()

    blocked_home = client.get('/', headers={'Host': 'evil.example'})
    assert blocked_home.status_code == 400
    assert 'Host Not Allowed' in blocked_home.get_data(as_text=True)

    blocked_history = client.get('/history', headers={'Host': 'evil.example:5000'})
    assert blocked_history.status_code == 400

    # Demo routes remain exempt
    assert client.get('/demo-weak', headers={'Host': 'evil.example'}).status_code == 200
    assert client.get('/demo-secure', headers={'Host': 'evil.example'}).status_code == 200


def test_same_origin_post_guard(temp_db):
    test_app = create_app()
    test_app.config['TESTING'] = True
    client = test_app.test_client()

    # Cross-origin Origin rejected 403
    r1 = client.post(
        '/scan/start',
        data={'target_url': 'http://127.0.0.1:5000/demo-weak', 'authorized': 'on'},
        headers={'Host': '127.0.0.1:5000', 'Origin': 'https://evil.example'},
    )
    assert r1.status_code == 403

    # Origin: null without Sec-Fetch-Site: same-origin rejected 403
    r2 = client.post(
        '/scan',
        data={'target_url': 'http://127.0.0.1:5000/demo-weak', 'authorized': 'on'},
        headers={'Host': '127.0.0.1:5000', 'Origin': 'null'},
    )
    assert r2.status_code == 403

    # Origin: null with Sec-Fetch-Site: cross-site rejected 403
    r2_cross = client.post(
        '/scan',
        data={'target_url': 'http://127.0.0.1:5000/demo-weak', 'authorized': 'on'},
        headers={'Host': '127.0.0.1:5000', 'Origin': 'null', 'Sec-Fetch-Site': 'cross-site'},
    )
    assert r2_cross.status_code == 403

    # Browser Referrer-Policy: no-referrer same-origin form POST sends Origin: null + Sec-Fetch-Site: same-origin
    r2_same = client.post(
        '/history/9999/delete',
        headers={'Host': '127.0.0.1:5000', 'Origin': 'null', 'Sec-Fetch-Site': 'same-origin'},
    )
    assert r2_same.status_code == 303

    # Sec-Fetch-Site: cross-site rejected 403
    r3 = client.post(
        '/history/1/delete',
        headers={'Host': '127.0.0.1:5000', 'Sec-Fetch-Site': 'cross-site'},
    )
    assert r3.status_code == 403

    # No Origin header passes (test client / curl)
    r4 = client.post('/history/9999/delete', headers={'Host': '127.0.0.1:5000'})
    assert r4.status_code == 303


def test_non_demo_headers_no_set_cookie_and_debug_default(temp_db):
    test_app = create_app()
    test_app.config['TESTING'] = False
    test_app.config['PROPAGATE_EXCEPTIONS'] = False

    @test_app.route('/_boom_test')
    def _boom_test():
        raise RuntimeError('secret internal trace')

    client = test_app.test_client()

    for path in ['/', '/history', '/learn']:
        resp = client.get(path)
        assert resp.status_code == 200
        assert 'Set-Cookie' not in resp.headers
        assert resp.headers.get('X-Content-Type-Options') == 'nosniff'
        assert resp.headers.get('X-Frame-Options') == 'DENY'
        assert resp.headers.get('Referrer-Policy') == 'no-referrer'

    # Styled 500 error handler shows zero traceback/file paths
    boom_resp = client.get('/_boom_test')
    assert boom_resp.status_code == 500
    boom_body = boom_resp.get_data(as_text=True)
    assert 'Traceback' not in boom_body
    assert 'secret internal trace' not in boom_body

    # Debug default is False when WEBSHIELD_DEBUG is unset
    env = dict(os.environ)
    env.pop('WEBSHIELD_DEBUG', None)
    out = subprocess.check_output(
        [sys.executable, '-c', 'import config; print(config.DEBUG)'],
        env=env,
        text=True,
    ).strip()
    assert out == 'False'
