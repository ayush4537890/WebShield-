"""Batch 2 UX & Security Tests — Bento UI, SVG Gauge, Compare Diff, Learn Filter & Static Safety."""

from __future__ import annotations

import os
import re

import requests
from bs4 import BeautifulSoup

import config
from app import create_app


def _post_scan(base_url: str, target_url: str) -> str:
    """Submit a live_server POST /scan form and return the redirected results URL."""
    resp = requests.post(
        f'{base_url}/scan',
        data={'target_url': target_url, 'authorized': 'yes'},
        headers={'Origin': base_url},
        allow_redirects=False,
        timeout=20,
    )
    assert resp.status_code in (302, 303), f'Unexpected status: {resp.status_code} {resp.text}'
    loc = resp.headers['Location']
    assert '/results/' in loc
    return loc if loc.startswith('http') else f'{base_url}{loc}'


def test_favicon_and_no_cookies_on_core_pages(temp_db, fast_probes):  # noqa: ARG001
    app = create_app(database_path=temp_db)
    app.config['TESTING'] = True
    client = app.test_client()

    fav = client.get('/favicon.ico')
    assert fav.status_code == 200
    assert 'image/svg+xml' in fav.content_type
    assert b'<svg' in fav.data

    for path in ('/', '/learn', '/history'):
        res = client.get(path)
        assert res.status_code == 200
        assert 'Set-Cookie' not in res.headers


def test_home_bento_trust_pills_and_theme_controls(temp_db, fast_probes):  # noqa: ARG001
    app = create_app(database_path=temp_db)
    client = app.test_client()

    html = client.get('/').data.decode('utf-8')
    soup = BeautifulSoup(html, 'html.parser')

    assert 'WEBSHIELD' in html
    assert soup.select_one('#theme-toggle-btn') is not None
    assert soup.select_one('#nav-toggle-btn') is not None
    assert soup.select_one('#scan-form') is not None
    assert soup.select_one('#live-console') is not None
    assert soup.select_one('#demo-actions') is not None
    assert len(soup.select('.trust-pill')) >= 4
    assert len(soup.select('.bento-card')) >= 9
    assert 'favicon.svg' in html


def test_results_svg_gauge_audience_toggle_and_previous_scan_delta(live_server):
    weak_target = f'{live_server}/demo-weak'
    res1_url = _post_scan(live_server, weak_target)
    res2_url = _post_scan(live_server, weak_target)

    scan1_id = int(res1_url.rstrip('/').split('/')[-1])
    page2 = requests.get(res2_url, timeout=10)
    assert page2.status_code == 200
    soup = BeautifulSoup(page2.text, 'html.parser')

    # Phase 2 server-rendered contract must remain intact
    assert len(soup.select('details.concept-panel')) == 7
    assert len(soup.select('[data-fix-pack]')) >= 6

    # Batch 2 SVG gauge, proportion bar, audience toggle, sticky bar, and previous scan link
    assert soup.select_one('.score-gauge-svg') is not None
    assert soup.select_one('.health-bar') is not None
    assert soup.select_one('#audience-simple-btn') is not None
    assert soup.select_one('#audience-tech-btn') is not None
    assert soup.select_one('#results-sticky-bar') is not None
    compare_href = f'/history/compare?a={scan1_id}&b='
    assert soup.find('a', href=lambda h: h and compare_href in h) is not None


def test_history_compare_valid_and_error_cases(live_server):
    weak_url = _post_scan(live_server, f'{live_server}/demo-weak')
    secure_url = _post_scan(live_server, f'{live_server}/demo-secure')

    weak_id = int(weak_url.rstrip('/').split('/')[-1])
    secure_id = int(secure_url.rstrip('/').split('/')[-1])

    hist_resp = requests.get(f'{live_server}/history', timeout=10)
    assert hist_resp.status_code == 200
    hist_soup = BeautifulSoup(hist_resp.text, 'html.parser')
    assert len(hist_soup.select('[data-compare-check]')) >= 2
    assert hist_soup.select_one('#compare-toolbar') is not None
    assert hist_soup.select_one('#delete-confirm-dialog') is not None

    comp_resp = requests.get(
        f'{live_server}/history/compare?a={weak_id}&b={secure_id}',
        timeout=10,
    )
    assert comp_resp.status_code == 200
    assert '[IMPROVED]' in comp_resp.text
    assert 'Different Targets Selected' in comp_resp.text
    assert '+95 pts' in comp_resp.text or '+100 pts' in comp_resp.text

    bad_resp = requests.get(f'{live_server}/history/compare?a=abc&b=2', timeout=10)
    assert bad_resp.status_code == 400
    assert 'COMPARE_INVALID_IDS' in bad_resp.text

    zero_resp = requests.get(f'{live_server}/history/compare?a=0&b=2', timeout=10)
    assert zero_resp.status_code == 400

    missing_resp = requests.get(f'{live_server}/history/compare?a=99998&b=99999', timeout=10)
    assert missing_resp.status_code == 404
    assert 'SCAN_NOT_FOUND' in missing_resp.text


def test_learn_filter_controls_and_inline_svg_diagrams(temp_db, fast_probes):  # noqa: ARG001
    app = create_app(database_path=temp_db)
    client = app.test_client()

    resp = client.get('/learn')
    assert resp.status_code == 200
    soup = BeautifulSoup(resp.data.decode('utf-8'), 'html.parser')

    assert soup.select_one('#learn-search-input') is not None
    assert len(soup.select('.learn-jump-pills a')) == 8
    svgs = soup.select('svg.svg-flow')
    assert len(svgs) == 7
    labels = {s.get('aria-label', '') for s in svgs}
    assert len(labels) == 7


def test_static_security_invariants_across_templates_and_js():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tpl_dir = os.path.join(base_dir, 'templates')
    js_dir = os.path.join(base_dir, 'static', 'js')

    inline_handler_re = re.compile(r'\son[a-z]+\s*=', re.IGNORECASE)
    inline_script_re = re.compile(r'<script(?![^>]*\bsrc=)[^>]*>', re.IGNORECASE)

    for root, _, files in os.walk(tpl_dir):
        for fname in files:
            if not fname.endswith('.html'):
                continue
            path = os.path.join(root, fname)
            with open(path, 'r', encoding='utf-8') as f:
                content = f.read()
            assert '|safe' not in content, f'Found |safe in {path}'
            assert not inline_handler_re.search(content), f'Inline event handler in {path}'
            assert not inline_script_re.search(content), f'Inline <script> in {path}'

    for root, _, files in os.walk(js_dir):
        for fname in files:
            if not fname.endswith('.js'):
                continue
            path = os.path.join(root, fname)
            with open(path, 'r', encoding='utf-8') as f:
                content = f.read()
            assert 'innerHTML' not in content, f'Found innerHTML in {path}'
            assert 'outerHTML' not in content, f'Found outerHTML in {path}'
            assert 'document.write' not in content, f'Found document.write in {path}'
