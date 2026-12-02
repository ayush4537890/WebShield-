"""Unit tests for URL validation, SSRF blocking, request budget, and redirect safety."""

from unittest.mock import MagicMock, patch

import pytest

from scanner.validator import RequestBudget, SafeRequestError, safe_request, validate_target_url


def test_rejects_invalid_schemes_and_credentials():
    for bad_url in [
        '',
        '   ',
        'file:///etc/passwd',
        'ftp://example.com/file',
        'javascript:alert(1)',
        'example.com',
        'http://admin:secret@example.com/',
    ]:
        ok, norm, err = validate_target_url(bad_url)
        assert ok is False, f'Expected failure for {bad_url}'
        assert norm == ''
        assert err


@pytest.mark.parametrize(
    'ssrf_url',
    [
        'http://169.254.169.254/latest/meta-data/',
        'http://169.254.0.1/',
        'http://0.0.0.0/',
        'http://224.0.0.1/',
        'http://[fe80::1]/',
    ],
)
def test_blocks_ssrf_reserved_networks(ssrf_url):
    ok, norm, err = validate_target_url(ssrf_url, allow_localhost=True)
    assert ok is False
    assert norm == ''
    assert 'SSRF' in err or 'blocked' in err.lower()


def test_localhost_policy_toggle():
    ok_allowed, norm_allowed, _ = validate_target_url('http://127.0.0.1:5000/demo-weak', allow_localhost=True)
    assert ok_allowed is True
    assert norm_allowed == 'http://127.0.0.1:5000/demo-weak'

    ok_blocked, _, err = validate_target_url('http://127.0.0.1:5000/demo-weak', allow_localhost=False)
    assert ok_blocked is False
    assert 'Localhost' in err or 'blocked' in err.lower()


def test_dns_resolution_to_metadata_ip_is_blocked():
    fake_addrinfo = [(2, 1, 6, '', ('169.254.169.254', 80))]
    with patch('scanner.validator.socket.getaddrinfo', return_value=fake_addrinfo):
        ok, _, err = validate_target_url('http://evil-rebind.example/')
    assert ok is False
    assert '169.254.169.254' in err


def test_redirect_to_ssrf_is_blocked_before_requesting():
    redirect_resp = MagicMock()
    redirect_resp.status_code = 302
    redirect_resp.headers = {'Location': 'http://169.254.169.254/latest/meta-data/'}

    budget = RequestBudget(max_requests=5)
    fake_public = [(2, 1, 6, '', ('93.184.216.34', 80))]

    def fake_getaddrinfo(host, port, type=None):  # noqa: A002
        if host == '169.254.169.254':
            return [(2, 1, 6, '', ('169.254.169.254', 80))]
        return fake_public

    with (
        patch('scanner.validator.socket.getaddrinfo', side_effect=fake_getaddrinfo),
        patch('scanner.validator.requests.request', return_value=redirect_resp) as req_mock,
    ):
        with pytest.raises(SafeRequestError) as exc_info:
            safe_request('GET', 'http://public-example.test/start', budget)

    assert 'Blocked redirect' in str(exc_info.value)
    # Only the initial URL was requested; the redirect target was never fetched
    assert req_mock.call_count == 1
    assert budget.used == 1


def test_request_budget_enforces_cap():
    budget = RequestBudget(max_requests=2)
    budget.consume()
    budget.consume()
    assert budget.remaining == 0
    with pytest.raises(SafeRequestError):
        budget.consume()
