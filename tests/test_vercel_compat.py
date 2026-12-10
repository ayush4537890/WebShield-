"""Tests verifying Vercel zero-config Flask manifest, host guards, ProxyFix, and local isolation."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import app as app_module
import config
from app import create_app


ROOT_DIR = Path(__file__).resolve().parent.parent


def test_vercel_manifest_and_root_entrypoint():
    manifest = json.loads((ROOT_DIR / 'vercel.json').read_text(encoding='utf-8'))
    assert 'rewrites' not in manifest
    assert not (ROOT_DIR / 'api' / 'index.py').exists()
    fn_cfg = manifest['functions']['app.py']
    assert fn_cfg['maxDuration'] <= 60

    # Root app.py exports module-level Flask WSGI app and serves home + static CSS
    assert hasattr(app_module, 'app')
    app_module.app.config['TESTING'] = True
    client = app_module.app.test_client()
    assert client.get('/').status_code == 200
    assert client.get('/demo-weak').status_code == 200
    assert client.get('/static/css/phase2.css').status_code == 200


def test_vercel_env_defaults_via_subprocess():
    env = dict(os.environ)
    env['VERCEL'] = '1'
    env['VERCEL_URL'] = 'webshield-preview-123.vercel.app'
    env['WEBSHIELD_ALLOWED_HOSTS'] = 'security.example.com'
    env.pop('WEBSHIELD_DB_PATH', None)
    env.pop('WEBSHIELD_ALLOW_LOCALHOST', None)

    script = (
        'import json, config; '
        'print(json.dumps({'
        '"is_vercel": config.IS_VERCEL, '
        '"serverless": config.SERVERLESS_MODE, '
        '"allow_localhost": config.ALLOW_LOCALHOST, '
        '"db_path": config.DATABASE_PATH, '
        '"hosts": sorted(config.ALLOWED_HOSTNAMES)'
        '}))'
    )
    out = subprocess.check_output([sys.executable, '-c', script], env=env, text=True)
    data = json.loads(out)
    assert data['is_vercel'] is True
    assert data['serverless'] is True
    assert data['allow_localhost'] is False
    assert data['db_path'] == '/tmp/webshield.db'
    assert 'webshield-preview-123.vercel.app' in data['hosts']
    assert 'security.example.com' in data['hosts']


def test_vercel_mode_host_guard_proxyfix_and_form_flag(temp_db, monkeypatch):
    # Locally, .vercel.app must still be rejected
    local_app = create_app()
    local_app.config['TESTING'] = True
    assert (
        local_app.test_client()
        .get('/', headers={'Host': 'webshield-demo.vercel.app'})
        .status_code
        == 400
    )

    # Under IS_VERCEL + SERVERLESS_MODE, .vercel.app is allowed and ProxyFix matches HTTPS Origin
    monkeypatch.setattr(config, 'IS_VERCEL', True)
    monkeypatch.setattr(config, 'SERVERLESS_MODE', True)
    vercel_app = create_app()
    vercel_app.config['TESTING'] = True
    client = vercel_app.test_client()

    home_resp = client.get('/', headers={'Host': 'webshield-demo.vercel.app'})
    assert home_resp.status_code == 200
    home_html = home_resp.get_data(as_text=True)
    assert 'data-serverless="1"' in home_html

    # Static CSS route also passes host guard on Vercel
    assert (
        client.get('/static/css/phase2.css', headers={'Host': 'webshield-demo.vercel.app'}).status_code
        == 200
    )

    # Evil host still blocked on Vercel mode
    assert client.get('/', headers={'Host': 'evil.example'}).status_code == 400

    # ProxyFix sets scheme=https from X-Forwarded-Proto so same-origin POST works
    bad_post = client.post(
        '/scan',
        data={'target_url': '', 'authorized': 'on'},
        headers={
            'Host': 'webshield-demo.vercel.app',
            'X-Forwarded-Proto': 'https',
            'Origin': 'https://evil.example',
        },
    )
    assert bad_post.status_code == 403

    same_origin_post = client.post(
        '/scan',
        data={'target_url': '', 'authorized': 'on'},
        headers={
            'Host': 'webshield-demo.vercel.app',
            'X-Forwarded-Proto': 'https',
            'Origin': 'https://webshield-demo.vercel.app',
        },
    )
    # Passes origin guard and hits input validation (400 empty target)
    assert same_origin_post.status_code == 400
    assert 'Target Rejected' in same_origin_post.get_data(as_text=True)

    # Even without X-Forwarded-Proto or with :443/alias X-Forwarded-Host, valid HTTPS same-host passes
    no_proto_post = client.post(
        '/scan',
        data={'target_url': '', 'authorized': 'on'},
        headers={
            'Host': 'webshield-demo.vercel.app:443',
            'X-Forwarded-Host': 'webshield-demo-git-main.vercel.app',
            'Origin': 'https://webshield-demo.vercel.app',
        },
    )
    assert no_proto_post.status_code == 400
    assert 'Target Rejected' in no_proto_post.get_data(as_text=True)

    # Internal Fluid Compute Host: 127.0.0.1 still allows verified Vercel origin (env or Sec-Fetch-Site)
    fluid_post = client.post(
        '/scan',
        data={'target_url': '', 'authorized': 'on'},
        headers={
            'Host': '127.0.0.1:8000',
            'Origin': 'https://webshield-sec.vercel.app',
            'Sec-Fetch-Site': 'same-origin',
        },
    )
    assert fluid_post.status_code == 400
    assert 'Target Rejected' in fluid_post.get_data(as_text=True)

    # Cross-site .vercel.app, Sec-Fetch-Site: cross-site, and evil Origin remain rejected 403
    assert (
        client.post(
            '/scan',
            data={'target_url': '', 'authorized': 'on'},
            headers={
                'Host': '127.0.0.1:8000',
                'Origin': 'https://evil.example',
                'Sec-Fetch-Site': 'same-origin',
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            '/scan',
            data={'target_url': '', 'authorized': 'on'},
            headers={
                'Host': 'webshield-demo.vercel.app',
                'Origin': 'https://attacker.vercel.app',
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            '/scan',
            data={'target_url': '', 'authorized': 'on'},
            headers={
                'Host': 'webshield-demo.vercel.app',
                'Origin': 'http://webshield-demo.vercel.app',
            },
        ).status_code
        == 403
    )


def test_single_request_scan_stream_ndjson(live_server):
    import requests as req_lib

    # Cross-origin blocked 403 JSON
    bad_origin = req_lib.post(
        f'{live_server}/scan/stream',
        data={'target_url': f'{live_server}/demo-weak', 'authorized': 'on'},
        headers={'Origin': 'https://evil.example'},
        timeout=10,
    )
    assert bad_origin.status_code == 403

    # Missing authorization blocked 400 JSON
    no_auth = req_lib.post(
        f'{live_server}/scan/stream',
        data={'target_url': f'{live_server}/demo-weak'},
        timeout=10,
    )
    assert no_auth.status_code == 400

    # Valid stream yields scan_started, 7 module_started/finished pairs, and scan_finished
    resp = req_lib.post(
        f'{live_server}/scan/stream',
        data={'target_url': f'{live_server}/demo-weak', 'authorized': 'on'},
        stream=True,
        timeout=20,
    )
    assert resp.status_code == 200
    assert 'application/x-ndjson' in resp.headers.get('Content-Type', '')

    events = []
    for raw_line in resp.iter_lines(decode_unicode=True):
        if raw_line:
            events.append(json.loads(raw_line))

    names = [ev['event'] for ev in events]
    assert 'scan_started' in names
    assert names.count('module_started') == 7
    assert names.count('module_finished') == 7
    assert names[-1] == 'scan_finished'
    final_data = events[-1]['data']
    assert final_data['grade'] == 'F'
    assert final_data['result_url'].startswith('/results/')

