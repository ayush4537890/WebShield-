"""Safe URL validation, DNS/IP SSRF blocking, request budgeting, and redirect-safe HTTP wrapper."""

from __future__ import annotations

import ipaddress
import socket
import urllib.parse
from typing import Any

import requests

import config

BLOCKED_NETWORKS = (
    ipaddress.ip_network('169.254.0.0/16'),  # Link-local & Cloud Metadata (169.254.169.254)
    ipaddress.ip_network('0.0.0.0/8'),       # Unspecified
    ipaddress.ip_network('224.0.0.0/4'),     # Multicast
    ipaddress.ip_network('fe80::/10'),       # IPv6 Link-local
    ipaddress.ip_network('::/128'),          # IPv6 Unspecified
)

LOCALHOST_NETWORKS = (
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('::1/128'),
)

REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}


class SafeRequestError(Exception):
    """Raised when a target URL or outbound HTTP probe is unsafe or fails cleanly."""


class RequestBudget:
    """Per-scan counter enforcing MAX_REQUESTS_PER_SCAN across all audit modules."""

    def __init__(self, max_requests: int = config.MAX_REQUESTS_PER_SCAN) -> None:
        self.max_requests = max_requests
        self.used = 0

    @property
    def remaining(self) -> int:
        return max(0, self.max_requests - self.used)

    def consume(self) -> None:
        if self.used >= self.max_requests:
            raise SafeRequestError(
                f'Request budget exhausted ({self.max_requests} requests maximum per scan).'
            )
        self.used += 1


def _is_ip_blocked(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_localhost: bool) -> str | None:
    """Return a reason string if an IP address belongs to a blocked network, else None."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_ip_blocked(ip_obj.ipv4_mapped, allow_localhost=allow_localhost)

    for network in BLOCKED_NETWORKS:
        if ip_obj in network:
            return f'Resolved IP {ip_obj} falls within blocked network {network}.'

    if not allow_localhost:
        for local_net in LOCALHOST_NETWORKS:
            if ip_obj in local_net:
                return f'Localhost target IP {ip_obj} is blocked by policy.'

    return None


def validate_target_url(raw_url: str, allow_localhost: bool = True) -> tuple[bool, str, str]:
    """Validate URL syntax, enforce http/https, resolve DNS, and reject blocked SSRF networks."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        return False, '', 'Please enter a target URL to audit.'

    cleaned = raw_url.strip()
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return False, '', 'Malformed URL syntax.'

    scheme = parsed.scheme.lower()
    if scheme not in ('http', 'https'):
        return False, '', 'Only http:// and https:// URLs are supported.'

    if parsed.username is not None or parsed.password is not None or '@' in parsed.netloc:
        return False, '', 'URLs containing embedded credentials are not permitted.'

    hostname = parsed.hostname
    if not hostname:
        return False, '', 'Target URL must include a valid hostname.'

    try:
        explicit_port = parsed.port
    except ValueError:
        return False, '', 'Target URL contains an invalid port number.'

    if explicit_port is not None and not (1 <= explicit_port <= 65535):
        return False, '', 'Target URL port must be between 1 and 65535.'

    # Check direct IP literal first (catches 0.0.0.0 even when OS DNS rejects it)
    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        reason = _is_ip_blocked(literal_ip, allow_localhost=allow_localhost)
        if reason:
            return False, '', f'Target blocked by SSRF guard: {reason}'

    lookup_port = explicit_port or (443 if scheme == 'https' else 80)
    try:
        addr_infos = socket.getaddrinfo(hostname, lookup_port, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError) as exc:
        return False, '', f'DNS lookup failed for "{hostname}": {exc}'

    resolved_ips: list[str] = []
    for info in addr_infos:
        sockaddr = info[4]
        raw_ip = sockaddr[0].split('%', 1)[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        resolved_ips.append(str(ip_obj))
        reason = _is_ip_blocked(ip_obj, allow_localhost=allow_localhost)
        if reason:
            return False, '', f'Target blocked by SSRF guard: {reason}'

    if not resolved_ips:
        return False, '', f'No valid network addresses resolved for "{hostname}".'

    # Reconstruct normalized URL (drop fragments, lowercase scheme/host)
    if ':' in hostname and not hostname.startswith('['):
        host_part = f'[{hostname.lower()}]'
    else:
        host_part = hostname.lower()

    netloc = f'{host_part}:{explicit_port}' if explicit_port is not None else host_part
    normalized_path = parsed.path or '/'
    normalized_url = urllib.parse.urlunsplit((scheme, netloc, normalized_path, parsed.query, ''))
    return True, normalized_url, ''


def safe_request(
    method: str,
    url: str,
    budget: RequestBudget,
    *,
    allow_localhost: bool = config.ALLOW_LOCALHOST,
    follow_redirects: bool = True,
    **kwargs: Any,
) -> requests.Response:
    """Execute a budgeted HTTP request with manual redirect validation to prevent SSRF bypass."""
    is_valid, current_url, err = validate_target_url(url, allow_localhost=allow_localhost)
    if not is_valid:
        raise SafeRequestError(err)

    timeout = kwargs.pop('timeout', config.REQUEST_TIMEOUT)
    custom_headers = dict(kwargs.pop('headers', {}) or {})
    headers = {'User-Agent': config.USER_AGENT}
    headers.update(custom_headers)

    # Never allow requests' implicit redirect handling
    kwargs.pop('allow_redirects', None)

    current_method = method.upper()
    redirects_followed = 0
    retried_transient = False
    redirect_chain: list[dict[str, Any]] = []

    while True:
        budget.consume()
        try:
            response = requests.request(
                method=current_method,
                url=current_url,
                headers=headers,
                timeout=timeout,
                allow_redirects=False,
                **kwargs,
            )
        except (requests.Timeout, requests.ConnectionError) as exc:
            if (
                current_method in ('GET', 'OPTIONS')
                and not retried_transient
                and budget.remaining > 0
            ):
                retried_transient = True
                continue
            raise SafeRequestError(f'HTTP request to {current_url} failed: {exc}') from exc
        except requests.RequestException as exc:
            raise SafeRequestError(f'HTTP request to {current_url} failed: {exc}') from exc

        resp_scheme = urllib.parse.urlsplit(current_url).scheme.lower()
        has_hsts = any(str(k).lower() == 'strict-transport-security' for k in dict(response.headers or {}))
        location = response.headers.get('Location')

        if not follow_redirects or response.status_code not in REDIRECT_STATUS_CODES or not location:
            redirect_chain.append(
                {
                    'url': current_url,
                    'status_code': int(response.status_code),
                    'scheme': resp_scheme,
                    'has_hsts': has_hsts,
                    'location': None,
                }
            )
            try:
                setattr(response, '_ws_redirect_chain', redirect_chain)
            except Exception:
                pass
            return response

        if redirects_followed >= config.MAX_REDIRECTS:
            raise SafeRequestError(
                f'Stopped after exceeding maximum redirect limit ({config.MAX_REDIRECTS} hops).'
            )

        next_url = urllib.parse.urljoin(current_url, location.strip())
        next_valid, normalized_next, next_err = validate_target_url(
            next_url, allow_localhost=allow_localhost
        )
        if not next_valid:
            raise SafeRequestError(f'Blocked redirect to unsafe target ({next_err})')

        redirect_chain.append(
            {
                'url': current_url,
                'status_code': int(response.status_code),
                'scheme': resp_scheme,
                'has_hsts': has_hsts,
                'location': normalized_next,
            }
        )
        redirects_followed += 1
        current_url = normalized_next
        if response.status_code == 303 and current_method not in ('GET', 'HEAD'):
            current_method = 'GET'
