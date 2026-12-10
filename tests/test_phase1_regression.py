"""Phase 1 regression tests locking demo scores, headers, and cookies against baseline_scores.json."""

from __future__ import annotations

import json
from pathlib import Path

import requests

import db

BASELINE_PATH = Path(__file__).resolve().parent / 'fixtures' / 'baseline_scores.json'

SECURITY_HEADERS = (
    'Content-Security-Policy',
    'Strict-Transport-Security',
    'X-Frame-Options',
    'X-Content-Type-Options',
    'Referrer-Policy',
    'Permissions-Policy',
)


def test_demo_targets_match_phase1_baseline_scores(live_server, temp_db):
    baseline = json.loads(BASELINE_PATH.read_text(encoding='utf-8'))

    for key, path in [('demo_weak', '/demo-weak'), ('demo_secure', '/demo-secure')]:
        resp = requests.post(
            f'{live_server}/scan',
            data={'target_url': f'{live_server}{path}', 'authorized': 'on'},
            timeout=20,
        )
        assert resp.status_code == 200
        scan_id = int(resp.url.rstrip('/').split('/')[-1])
        scan = db.get_scan(scan_id, db_path=temp_db)
        assert scan is not None

        expected = baseline[key]
        assert scan['score'] == expected['score']
        assert scan['grade'] == expected['grade']
        assert len(scan['results']) == 7

        actual_mods = {m['module_id']: m for m in scan['results']}
        for mod_id, exp_mod in expected['modules'].items():
            assert actual_mods[mod_id]['status'] == exp_mod['status']
            assert actual_mods[mod_id]['score_deduction'] == exp_mod['score_deduction']


def test_demo_isolation_headers_and_cookies_unchanged(live_server):
    weak_resp = requests.get(f'{live_server}/demo-weak', timeout=5)
    assert weak_resp.status_code == 200
    for hdr in SECURITY_HEADERS:
        assert hdr not in weak_resp.headers
    weak_cookies = weak_resp.raw.headers.getlist('Set-Cookie')
    assert weak_cookies == ['session_id=demo123; Path=/']

    secure_resp = requests.get(f'{live_server}/demo-secure', timeout=5)
    assert secure_resp.status_code == 200
    for hdr in SECURITY_HEADERS:
        assert hdr in secure_resp.headers
    secure_cookies = secure_resp.raw.headers.getlist('Set-Cookie')
    assert secure_cookies == [
        'session_id=hardened999; HttpOnly; Secure; SameSite=Strict; Path=/demo-secure'
    ]
