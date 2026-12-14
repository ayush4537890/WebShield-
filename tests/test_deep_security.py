"""Deep security and edge-case tests covering Batch 1 scanner upgrades and SSRF/escaping bounds."""

from __future__ import annotations

import ssl
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import requests

import db
from app import create_app
from scanner import (
    banners_audit,
    cookies_audit,
    cors_methods,
    forms_audit,
    headers_audit,
    paths_audit,
    tls_audit,
)
from scanner.validator import RequestBudget, SafeRequestError, safe_request, validate_target_url


def _mock_resp(url='https://example.com/', status_code=200, headers=None, text='', cookies=None):
    raw_headers = MagicMock()
    raw_headers.getlist = MagicMock(return_value=list(cookies or []))
    return SimpleNamespace(
        url=url,
        status_code=status_code,
        headers=dict(headers or {}),
        text=text,
        raw=SimpleNamespace(headers=raw_headers),
    )


def test_ssrf_edge_vectors_and_port_bounds():
    # IPv4-mapped IPv6 targeting metadata range must be blocked
    ok_v6, _, err_v6 = validate_target_url('http://[::ffff:169.254.169.254]/latest/meta-data/')
    assert ok_v6 is False
    assert '169.254' in err_v6 or 'blocked' in err_v6.lower()

    # Invalid port syntax / out-of-range port rejected
    for bad_port_url in ('http://example.com:99999/', 'http://example.com:0/', 'http://user@example.com/'):
        ok, _, _ = validate_target_url(bad_port_url)
        assert ok is False

    # Protocol-relative redirect (//169.254.169.254/) caught on hop validation
    redir = MagicMock(status_code=302, headers={'Location': '//169.254.169.254/latest/'})
    budget = RequestBudget(max_requests=5)

    def fake_dns(host, port, type=None):  # noqa: A002
        if host == '169.254.169.254':
            return [(2, 1, 6, '', ('169.254.169.254', 80))]
        return [(2, 1, 6, '', ('93.184.216.34', 80))]

    with (
        patch('scanner.validator.socket.getaddrinfo', side_effect=fake_dns),
        patch('scanner.validator.requests.request', return_value=redir),
    ):
        with pytest.raises(SafeRequestError, match='Blocked redirect'):
            safe_request('GET', 'http://public.example/', budget)


def test_safe_request_transient_retry_idempotent_and_redirect_limit():
    # Idempotent GET retries once on transient Timeout and succeeds
    ok_resp = _mock_resp(status_code=200)
    budget = RequestBudget(max_requests=4)
    with (
        patch('scanner.validator.socket.getaddrinfo', return_value=[(2, 1, 6, '', ('93.184.216.34', 80))]),
        patch('scanner.validator.requests.request', side_effect=[requests.Timeout('slow'), ok_resp]) as req_mock,
    ):
        resp = safe_request('GET', 'https://public.example/', budget)
    assert resp.status_code == 200
    assert req_mock.call_count == 2
    assert budget.used == 2

    # Non-idempotent POST does NOT retry on Timeout
    post_budget = RequestBudget(max_requests=4)
    with (
        patch('scanner.validator.socket.getaddrinfo', return_value=[(2, 1, 6, '', ('93.184.216.34', 80))]),
        patch('scanner.validator.requests.request', side_effect=requests.Timeout('slow')) as post_mock,
    ):
        with pytest.raises(SafeRequestError):
            safe_request('POST', 'https://public.example/', post_budget)
    assert post_mock.call_count == 1

    # > MAX_REDIRECTS (3 hops) aborts cleanly
    hop_resp = MagicMock(status_code=302, headers={'Location': 'https://public.example/next'})
    redir_budget = RequestBudget(max_requests=10)
    with (
        patch('scanner.validator.socket.getaddrinfo', return_value=[(2, 1, 6, '', ('93.184.216.34', 443))]),
        patch('scanner.validator.requests.request', return_value=hop_resp),
    ):
        with pytest.raises(SafeRequestError, match='maximum redirect limit'):
            safe_request('GET', 'https://public.example/', redir_budget)


def test_tls_weak_cipher_san_legacy_protocol_and_trust_errors():
    budget = RequestBudget()
    resp = _mock_resp(url='https://example.com/')

    # 1. Weak cipher (RC4 / <128 bits) even on TLSv1.2 fails High (-20)
    with (
        patch(
            'scanner.tls_audit._inspect_tls_endpoint',
            return_value={
                'protocol_version': 'TLSv1.2',
                'not_after': 'Dec 31 23:59:59 2028 GMT',
                'days_remaining': 400,
                'subject': {'commonName': 'example.com'},
                'issuer': {'organizationName': 'Demo CA'},
                'cipher': {'name': 'RC4-MD5', 'protocol': 'TLSv1.2', 'bits': 128},
                'san_domains': ['example.com', 'www.example.com'],
            },
        ),
        patch(
            'scanner.tls_audit._check_http_to_https_redirect',
            return_value={'checked': True, 'redirects_to_https': True, 'detail': 'Redirects cleanly.'},
        ),
    ):
        weak_cipher = tls_audit.run_audit('https://example.com/', resp, budget)
    assert weak_cipher['status'] == 'FAIL'
    assert weak_cipher['score_deduction'] == 20
    assert 'tls_deprecated_protocol' in weak_cipher['evidence']['issue_keys']
    assert any('RC4-MD5' in f for f in weak_cipher['findings'])
    assert any('www.example.com' in f for f in weak_cipher['findings'])

    # 2. Deprecated TLSv1.1 and expired certificate (< 0 days)
    with (
        patch(
            'scanner.tls_audit._inspect_tls_endpoint',
            return_value={
                'protocol_version': 'TLSv1.1',
                'not_after': 'Jan 01 00:00:00 2020 GMT',
                'days_remaining': -50,
                'subject': {},
                'issuer': {},
                'cipher': {'name': 'AES128-SHA', 'protocol': 'TLSv1.1', 'bits': 128},
                'san_domains': [],
            },
        ),
        patch(
            'scanner.tls_audit._check_http_to_https_redirect',
            return_value={'checked': True, 'redirects_to_https': False, 'detail': 'No redirect.'},
        ),
    ):
        legacy = tls_audit.run_audit('https://example.com/', resp, budget)
    assert legacy['status'] == 'FAIL'
    assert legacy['score_deduction'] == 20

    # 3. Untrusted SSLCertVerificationError caught cleanly
    with patch(
        'scanner.tls_audit._inspect_tls_endpoint',
        side_effect=ssl.SSLCertVerificationError('self signed cert'),
    ):
        untrusted = tls_audit.run_audit('https://selfsigned.example/', resp, budget)
    assert untrusted['status'] == 'FAIL'
    assert 'tls_cert_untrusted' in untrusted['evidence']['issue_keys']


def test_headers_cookies_and_cors_edge_cases():
    budget = RequestBudget()

    # CSP frame-ancestors satisfies clickjacking protection even without X-Frame-Options
    resp_fa = _mock_resp(
        headers={
            'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
            'Strict-Transport-Security': 'max-age=31536000',
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'strict-origin',
            'Permissions-Policy': 'geolocation=()',
        }
    )
    res_fa = headers_audit.run_audit('https://example.com/', resp_fa, budget)
    assert res_fa['status'] == 'PASS'

    # SameSite=None without Secure on HTTPS fails cookie audit
    resp_cookie = _mock_resp(
        cookies=['prefs=1; HttpOnly; SameSite=None'],
    )
    res_cookie = cookies_audit.run_audit('https://example.com/', resp_cookie, budget)
    assert res_cookie['status'] == 'FAIL'
    assert 'cookie_samesite' in res_cookie['evidence']['issue_keys']

    # Uncredentialed reflected origin warns (-10), while wildcard + PUT/DELETE escalates cleanly
    cors_refl = _mock_resp(headers={'Access-Control-Allow-Origin': 'https://untrusted-audit-check.example'})
    opt_safe = _mock_resp(status_code=204, headers={'Allow': 'GET, HEAD, OPTIONS'})
    with patch('scanner.cors_methods.safe_request', side_effect=[cors_refl, opt_safe]):
        res_refl = cors_methods.run_audit('https://example.com/', None, budget)
    assert res_refl['status'] == 'WARN'
    assert res_refl['score_deduction'] == 10

    cors_star = _mock_resp(headers={'Access-Control-Allow-Origin': '*'})
    opt_put = _mock_resp(status_code=204, headers={'Allow': 'GET, POST, PUT, DELETE'})
    with patch('scanner.cors_methods.safe_request', side_effect=[cors_star, opt_put]):
        res_esc = cors_methods.run_audit('https://example.com/', None, budget)
    assert res_esc['status'] == 'FAIL'
    assert res_esc['score_deduction'] == 20


def test_paths_html_catchall_filter_and_stack_trace_leak():
    budget = RequestBudget()

    # HTML login catch-all page on /.env & /.git/config (different length from 404 baseline)
    # must be filtered as false positive rather than triggering FAIL -20
    login_html = '<!doctype html><html><body><h1>Sign In</h1><form><input name="u"></form></body></html>'

    def fake_catchall(method, url, budget, **kwargs):
        budget.consume()
        if '/webshield-nonexistent-' in url:
            return _mock_resp(url=url, status_code=404, headers={'Content-Type': 'text/html'}, text='404')
        if '/.well-known/security.txt' in url:
            return _mock_resp(url=url, status_code=200, headers={'Content-Type': 'text/plain'}, text='Contact: mailto:sec@example.com')
        if '/.env' in url or '/.git/config' in url or '/phpinfo.php' in url or '/server-status' in url:
            return _mock_resp(url=url, status_code=200, headers={'Content-Type': 'text/html'}, text=login_html)
        return _mock_resp(url=url, status_code=404, text='Not Found')

    with (
        patch('scanner.paths_audit.safe_request', side_effect=fake_catchall),
        patch('scanner.paths_audit.config.PATH_PROBE_DELAY', 0),
    ):
        res_clean = paths_audit.run_audit('https://spa.example/', None, budget)
    assert res_clean['status'] == 'PASS'
    assert res_clean['evidence']['exposed_critical'] == []
    assert '/.env' in res_clean['evidence']['soft_404_filtered_paths']

    # Stack trace leak (OWASP A10:2025) on baseline error page triggers FAIL -20 paths_debug_leak
    budget2 = RequestBudget()
    trace_body = 'Traceback (most recent call last):\n  File "/app/main.py", line 42, in view'

    def fake_trace(method, url, budget, **kwargs):
        budget.consume()
        if '/webshield-nonexistent-' in url:
            return _mock_resp(url=url, status_code=500, headers={'Content-Type': 'text/plain'}, text=trace_body)
        return _mock_resp(url=url, status_code=404, text='Not Found')

    with (
        patch('scanner.paths_audit.safe_request', side_effect=fake_trace),
        patch('scanner.paths_audit.config.PATH_PROBE_DELAY', 0),
    ):
        res_trace = paths_audit.run_audit('https://leaky.example/', None, budget2)
    assert res_trace['status'] == 'FAIL'
    assert res_trace['score_deduction'] == 20
    assert 'paths_debug_leak' in res_trace['evidence']['issue_keys']


def test_banners_cve_advisories_and_forms_supply_chain_and_xss_escaping(temp_db):
    budget = RequestBudget()
    resp_cve = _mock_resp(headers={'Server': 'Apache/2.4.49 (Unix)', 'X-Powered-By': 'PHP/7.4.3'})
    res_cve = banners_audit.run_audit('https://example.com/', resp_cve, budget)
    assert res_cve['status'] == 'WARN'
    assert res_cve['score_deduction'] == 10
    advisories = res_cve['evidence']['cve_advisories']
    assert any('CVE-2021-41773' in a['advisory'] for a in advisories)
    assert any('End-of-Life PHP' in a['advisory'] for a in advisories)

    # Module 7: existing GET search input preserves existing query params + catches missing SRI & outdated jQuery
    html_sri = (
        '<form method="GET" action="/search"><input type="search" name="q"></form>'
        '<script src="https://cdn.other.example/jquery-1.12.4.min.js"></script>'
    )
    init_https = _mock_resp(url='https://app.example/items?page=2', text=html_sri)
    canary_safe = _mock_resp(text='<p>ok</p>')
    seen_urls: list[str] = []

    def fake_forms_req(method, url, b, **kwargs):
        seen_urls.append(url)
        return canary_safe

    with patch('scanner.forms_audit.safe_request', side_effect=fake_forms_req):
        res_sri = forms_audit.run_audit('https://app.example/items?page=2', init_https, RequestBudget())
    assert seen_urls and 'page=2' in seen_urls[0] and 'q=' in seen_urls[0]
    assert res_sri['status'] == 'WARN'
    assert res_sri['score_deduction'] == 10
    assert 'forms_supply_chain_sri' in res_sri['evidence']['issue_keys']
    assert res_sri['evidence']['supply_chain']['outdated_js_libs']
    assert res_sri['evidence']['supply_chain']['scripts_missing_sri']

    # Password form over plaintext http:// triggers FAIL -20
    html_pw = '<form method="POST" action="/login"><input type="hidden" name="csrf_token" value="t"><input type="password" name="pw"></form>'
    init_pw = _mock_resp(url='http://login.example/', text=html_pw)
    with patch('scanner.forms_audit.safe_request', return_value=canary_safe):
        res_pw = forms_audit.run_audit('http://login.example/', init_pw, RequestBudget())
    assert res_pw['status'] == 'FAIL'
    assert res_pw['score_deduction'] == 20
    assert 'forms_supply_chain_sri' in res_pw['evidence']['issue_keys']

    # Stored XSS payloads in target URL and findings stay escaped on /results/<id>
    sid = db.save_scan(
        target_url='https://xss.example/?a=<script>alert(9)</script>',
        score=80,
        grade='B',
        summary_counts={'pass': 6, 'warn': 1, 'fail': 0, 'info': 0, 'total_deduction': 10},
        module_results=[res_sri],
        db_path=temp_db,
    )
    app = create_app()
    app.config['TESTING'] = True
    res_page = app.test_client().get(f'/results/{sid}')
    assert res_page.status_code == 200
    assert '<script>alert(9)</script>' not in res_page.get_data(as_text=True)
