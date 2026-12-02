"""Unit tests for all 7 audit modules, schema compliance, Soft-404 filtering, and multi-cookies."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from scanner import (
    banners_audit,
    cookies_audit,
    cors_methods,
    forms_audit,
    headers_audit,
    paths_audit,
    tls_audit,
)
from scanner.validator import RequestBudget

REQUIRED_SCHEMA_KEYS = {
    'module_id',
    'module_name',
    'status',
    'severity',
    'score_deduction',
    'owasp_category',
    'summary',
    'findings',
    'remediation',
    'heuristic_note',
    'evidence',
}


def _assert_valid_schema(result: dict) -> None:
    assert set(result.keys()) == REQUIRED_SCHEMA_KEYS
    assert result['status'] in {'PASS', 'WARN', 'FAIL', 'INFO', 'ERROR'}
    assert result['severity'] in {'High', 'Medium', 'Low', 'Info'}
    assert 0 <= result['score_deduction'] <= 20
    assert isinstance(result['findings'], list)
    assert isinstance(result['remediation'], list)
    assert isinstance(result['evidence'], dict)


def _mock_response(
    url='http://example.com/',
    status_code=200,
    headers=None,
    text='',
    cookie_list=None,
):
    raw_headers = MagicMock()
    raw_headers.getlist = MagicMock(return_value=list(cookie_list or []))
    return SimpleNamespace(
        url=url,
        status_code=status_code,
        headers=dict(headers or {}),
        text=text,
        raw=SimpleNamespace(headers=raw_headers),
    )


def test_module1_tls_localhost_hsts_vs_plain():
    budget = RequestBudget()
    resp_hsts = _mock_response(
        url='http://127.0.0.1:5000/demo-secure',
        headers={'Strict-Transport-Security': 'max-age=31536000; includeSubDomains'},
    )
    res_hsts = tls_audit.run_audit('http://127.0.0.1:5000/demo-secure', resp_hsts, budget)
    _assert_valid_schema(res_hsts)
    assert res_hsts['status'] == 'WARN'
    assert res_hsts['score_deduction'] == 5

    resp_plain = _mock_response(url='http://127.0.0.1:5000/demo-weak', headers={})
    res_plain = tls_audit.run_audit('http://127.0.0.1:5000/demo-weak', resp_plain, budget)
    _assert_valid_schema(res_plain)
    assert res_plain['status'] == 'FAIL'
    assert res_plain['score_deduction'] == 20


def test_module1_tls_https_valid_and_expiring():
    budget = RequestBudget()
    resp = _mock_response(url='https://example.com/')

    with (
        patch(
            'scanner.tls_audit._inspect_tls_endpoint',
            return_value={
                'protocol_version': 'TLSv1.3',
                'not_after': 'Dec 31 23:59:59 2027 GMT',
                'days_remaining': 200,
                'subject': {'commonName': 'example.com'},
                'issuer': {'organizationName': 'Demo CA'},
            },
        ),
        patch(
            'scanner.tls_audit._check_http_to_https_redirect',
            return_value={'checked': True, 'redirects_to_https': True, 'detail': 'HTTP redirects to HTTPS.'},
        ),
    ):
        res_ok = tls_audit.run_audit('https://example.com/', resp, budget)
    _assert_valid_schema(res_ok)
    assert res_ok['status'] == 'PASS'
    assert res_ok['score_deduction'] == 0

    with (
        patch(
            'scanner.tls_audit._inspect_tls_endpoint',
            return_value={
                'protocol_version': 'TLSv1.2',
                'not_after': 'Dec 15 00:00:00 2026 GMT',
                'days_remaining': 10,
                'subject': {'commonName': 'example.com'},
                'issuer': {'organizationName': 'Demo CA'},
            },
        ),
        patch(
            'scanner.tls_audit._check_http_to_https_redirect',
            return_value={'checked': True, 'redirects_to_https': True, 'detail': 'HTTP redirects to HTTPS.'},
        ),
    ):
        res_expiring = tls_audit.run_audit('https://example.com/', resp, budget)
    _assert_valid_schema(res_expiring)
    assert res_expiring['status'] == 'WARN'
    assert res_expiring['score_deduction'] == 10


def test_module2_headers_audit():
    budget = RequestBudget()
    strong = _mock_response(
        url='https://example.com/',
        headers={
            'Content-Security-Policy': "default-src 'self'",
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
            'X-Frame-Options': 'DENY',
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'strict-origin-when-cross-origin',
            'Permissions-Policy': 'geolocation=(), camera=()',
        },
    )
    res_pass = headers_audit.run_audit('https://example.com/', strong, budget)
    _assert_valid_schema(res_pass)
    assert res_pass['status'] == 'PASS'
    assert res_pass['score_deduction'] == 0

    weak_csp = _mock_response(
        url='https://example.com/',
        headers={
            'Content-Security-Policy': "default-src * 'unsafe-inline'",
            'Strict-Transport-Security': 'max-age=31536000',
            'X-Frame-Options': 'SAMEORIGIN',
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer',
            'Permissions-Policy': 'camera=()',
        },
    )
    res_warn = headers_audit.run_audit('https://example.com/', weak_csp, budget)
    _assert_valid_schema(res_warn)
    assert res_warn['status'] == 'WARN'
    assert res_warn['score_deduction'] == 10

    missing_many = _mock_response(url='https://example.com/', headers={})
    res_fail = headers_audit.run_audit('https://example.com/', missing_many, budget)
    _assert_valid_schema(res_fail)
    assert res_fail['status'] == 'FAIL'
    assert res_fail['score_deduction'] == 20


def test_module3_multi_set_cookie_with_expires_commas():
    budget = RequestBudget()
    cookies = [
        'session_id=abc123; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly; Secure; SameSite=Strict',
        'prefs=dark; Expires=Thu, 22 Oct 2026 07:28:00 GMT; Path=/; HttpOnly; Secure; SameSite=Lax',
    ]
    resp = _mock_response(url='https://example.com/', cookie_list=cookies)
    res_ok = cookies_audit.run_audit('https://example.com/', resp, budget)
    _assert_valid_schema(res_ok)
    assert res_ok['status'] == 'PASS'
    assert res_ok['evidence']['cookie_count'] == 2
    assert res_ok['evidence']['cookies'][0]['name'] == 'session_id'
    assert res_ok['evidence']['cookies'][1]['name'] == 'prefs'

    # Fallback header parsing when raw.headers.getlist is unavailable (Expires= has commas)
    fallback_resp = SimpleNamespace(
        url='https://example.com/',
        headers={
            'Set-Cookie': (
                'session=xyz; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, '
                'theme=dark; Expires=Thu, 22 Oct 2026 07:28:00 GMT; HttpOnly; Secure; SameSite=Lax'
            )
        },
        raw=None,
    )
    res_fallback = cookies_audit.run_audit('https://example.com/', fallback_resp, budget)
    _assert_valid_schema(res_fallback)
    assert res_fallback['evidence']['cookie_count'] == 2
    assert res_fallback['status'] == 'FAIL'
    assert res_fallback['severity'] == 'High'
    assert res_fallback['score_deduction'] == 20


def test_module4_cors_and_options_methods():
    budget = RequestBudget()
    cors_resp = _mock_response(
        headers={
            'Access-Control-Allow-Origin': 'https://untrusted-audit-check.example',
            'Access-Control-Allow-Credentials': 'true',
        }
    )
    opt_resp = _mock_response(status_code=200, headers={'Allow': 'GET, POST, PUT, TRACE, OPTIONS'})

    with patch('scanner.cors_methods.safe_request', side_effect=[cors_resp, opt_resp]):
        res_fail = cors_methods.run_audit('https://example.com/', None, budget)
    _assert_valid_schema(res_fail)
    assert res_fail['status'] == 'FAIL'
    assert res_fail['score_deduction'] == 20


def test_module5_soft_404_baseline_eliminates_false_positives():
    budget = RequestBudget()
    soft_404_html = (
        '<html><body><h1>Page Not Found</h1>'
        '<p>Sorry, the requested resource does not exist on this server. '
        'Return to homepage or contact support for help.</p></body></html>'
    )

    def fake_safe_request(method, url, budget, **kwargs):
        budget.consume()
        if '/.well-known/security.txt' in url:
            return _mock_response(url=url, status_code=404, text='Not Found')
        return _mock_response(url=url, status_code=200, text=soft_404_html)

    with (
        patch('scanner.paths_audit.safe_request', side_effect=fake_safe_request),
        patch('scanner.paths_audit.config.PATH_PROBE_DELAY', 0),
    ):
        res = paths_audit.run_audit('https://soft404.example/', None, budget)

    _assert_valid_schema(res)
    assert res['status'] == 'PASS'
    assert res['score_deduction'] == 0
    assert res['evidence']['exposed_critical'] == []
    assert res['evidence']['exposed_medium'] == []
    assert res['evidence']['soft_404_filtered_count'] >= 5


def test_module6_banners_audit():
    budget = RequestBudget()
    resp_clean = _mock_response(headers={'Server': 'WebShield-Hardened'})
    res_clean = banners_audit.run_audit('https://example.com/', resp_clean, budget)
    _assert_valid_schema(res_clean)
    assert res_clean['status'] == 'PASS'
    assert res_clean['score_deduction'] == 0

    resp_leaky = _mock_response(headers={'Server': 'Apache/2.4.49 (Unix)', 'X-Powered-By': 'PHP/7.4.3'})
    res_leaky = banners_audit.run_audit('https://example.com/', resp_leaky, budget)
    _assert_valid_schema(res_leaky)
    assert res_leaky['status'] == 'WARN'
    assert res_leaky['severity'] == 'Medium'
    assert res_leaky['score_deduction'] == 10


def test_module7_forms_hygiene_and_heuristic_note():
    budget = RequestBudget()
    vulnerable_html = '<form method="POST" action="/login"><input name="user"></form>'
    initial_resp = _mock_response(url='http://example.com/', text=vulnerable_html)
    canary_resp = _mock_response(
        url='http://example.com/?ws_check=...',
        text='<div>wsProbe7391"\'<></div>',
    )

    with patch('scanner.forms_audit.safe_request', return_value=canary_resp):
        res_fail = forms_audit.run_audit('http://example.com/', initial_resp, budget)

    _assert_valid_schema(res_fail)
    assert res_fail['status'] == 'FAIL'
    assert res_fail['score_deduction'] == 20
    assert res_fail['heuristic_note'] is not None
    assert 'Heuristic check only' in res_fail['heuristic_note']

    safe_html = '<form method="POST"><input type="hidden" name="csrf_token" value="tok123"></form>'
    safe_initial = _mock_response(url='https://example.com/', text=safe_html)
    safe_canary_resp = _mock_response(text='<div>wsProbe7391&quot;&#x27;&lt;&gt;</div>')

    with patch('scanner.forms_audit.safe_request', return_value=safe_canary_resp):
        res_pass = forms_audit.run_audit('https://example.com/', safe_initial, budget)

    _assert_valid_schema(res_pass)
    assert res_pass['status'] == 'PASS'
    assert res_pass['score_deduction'] == 0
    assert res_pass['heuristic_note'] is not None
