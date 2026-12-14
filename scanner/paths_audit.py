"""Module 5: Custom-404 (Soft-404) baseline filter and rate-limited sensitive path audit."""

from __future__ import annotations

import re
import time
import urllib.parse
import uuid
from typing import Any

import config
from scanner import build_result, get_module_knowledge
from scanner.events import LogCallback, emit_log
from scanner.issue_keys import normalize_issue_keys
from scanner.validator import RequestBudget, SafeRequestError, safe_request

MODULE_ID = '05_exposed_paths'

ENV_LINE_RE = re.compile(r'^[A-Z][A-Z0-9_]{1,40}\s*=\s*\S+', re.MULTILINE)
DEBUG_TRACE_SIGNATURES = (
    ('Traceback (most recent call last):', 'Python stack traceback'),
    ('Werkzeug Debugger', 'Interactive Werkzeug Debugger'),
    ('You\'re seeing this error because you have <code>DEBUG = True</code>', 'Django DEBUG=True error page'),
    ('You\'re seeing this error because you have DEBUG = True', 'Django DEBUG=True error page'),
    ('Fatal error: Uncaught', 'Uncaught PHP Fatal error'),
    ('SQLSTATE[', 'Exposed SQLSTATE database error'),
    ('System.Web.HttpException', 'ASP.NET unhandled exception page'),
)


def _is_html_catchall_false_positive(probe_path: str, resp: Any, body: str) -> bool:
    """Detect SPA/login HTML catch-all pages masquerading as raw dotfile or diagnostic hits."""
    if probe_path not in {
        '/.env',
        '/.env.local',
        '/.git/config',
        '/.git/HEAD',
        '/phpinfo.php',
        '/server-status',
        '/swagger.json',
    }:
        return False

    raw_headers = {str(k).lower(): str(v).lower() for k, v in dict(getattr(resp, 'headers', {}) or {}).items()}
    ctype = raw_headers.get('content-type', '')
    stripped = (body or '').lstrip().lower()
    looks_html = 'text/html' in ctype or stripped.startswith(('<!doctype', '<html'))
    if not looks_html:
        return False

    if probe_path in {'/.env', '/.env.local'}:
        return not bool(ENV_LINE_RE.search(body or ''))
    if probe_path == '/.git/config':
        return '[core]' not in stripped and '[remote' not in stripped
    if probe_path == '/.git/HEAD':
        return 'ref:' not in stripped
    if probe_path == '/phpinfo.php':
        return 'phpinfo' not in stripped and 'php version' not in stripped
    if probe_path == '/server-status':
        return 'server status' not in stripped and 'total accesses' not in stripped
    if probe_path == '/swagger.json':
        return not (stripped.startswith('{') and ('swagger' in stripped or 'openapi' in stripped))
    return False


def _detect_debug_stack_trace(body: str) -> str | None:
    """Return a short signature label if an error response leaks debug/stack-trace internals."""
    text = body or ''
    for marker, label in DEBUG_TRACE_SIGNATURES:
        if marker in text:
            return label
    return None


def _resolve_probe_base(target_url: str) -> str:
    """Compute base URL for probing, isolating /demo-weak and /demo-secure prefixes."""
    parsed = urllib.parse.urlsplit(target_url)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc
    clean_path = parsed.path.rstrip('/')

    if clean_path.startswith('/demo-weak'):
        prefix = '/demo-weak'
    elif clean_path.startswith('/demo-secure'):
        prefix = '/demo-secure'
    else:
        prefix = clean_path

    return f'{scheme}://{netloc}{prefix}'


def _normalize_snippet(body: str, strip_token: str = '') -> str:
    """Normalize the first 300 characters of an HTTP response body for Soft-404 comparison."""
    text = body or ''
    if strip_token:
        text = text.replace(strip_token, '')
        text = text.replace(strip_token.lstrip('/'), '')
    collapsed = re.sub(r'\s+', ' ', text).strip()
    return collapsed[:300]


def _is_soft_404(
    probe_status: int,
    probe_body: str,
    probe_path: str,
    baseline_status: int | None,
    baseline_length: int,
    baseline_snippet: str,
) -> bool:
    """Determine if a probed response is a 404/410 or matches the Soft-404 baseline."""
    if probe_status in (404, 410):
        return True

    if baseline_status == 200 and probe_status == 200:
        length_diff = abs(len(probe_body) - baseline_length)
        tolerance = max(60, baseline_length * 0.15)
        if length_diff <= tolerance:
            return True
        probe_snippet = _normalize_snippet(probe_body, probe_path)
        if baseline_snippet and probe_snippet == baseline_snippet:
            return True

    return False


def run_audit(
    target_url: str,
    initial_response: Any,  # noqa: ARG001 - consistent module interface
    budget: RequestBudget,
    *,
    log: LogCallback | None = None,
) -> dict[str, Any]:
    """Run Custom-404 baseline capture followed by rate-limited sensitive path checks."""
    knowledge = get_module_knowledge(MODULE_ID)
    module_name = knowledge.get('module_name', 'Exposed Paths & Files')
    owasp_category = knowledge.get('owasp_category', 'A02:2025 - Security Misconfiguration')
    default_remediation = list(knowledge.get('remediation', []))
    paths_cfg = knowledge.get('sensitive_paths', {})

    critical_paths = list(paths_cfg.get('critical', ['/.env', '/.git/config', '/phpinfo.php', '/server-status']))
    medium_paths = list(paths_cfg.get('medium', ['/admin']))
    info_paths = list(paths_cfg.get('info', ['/robots.txt', '/.well-known/security.txt']))

    probe_base = _resolve_probe_base(target_url)
    path_issue_map = {
        '/.env': 'exposed_env',
        '/.env.local': 'exposed_env',
        '/.git/config': 'exposed_git',
        '/.git/HEAD': 'exposed_git',
        '/phpinfo.php': 'exposed_phpinfo',
        '/server-status': 'exposed_server_status',
        '/admin': 'exposed_admin',
        '/swagger.json': 'exposed_admin',
    }

    # 1. Custom-404 baseline check BEFORE sensitive paths
    nonce_segment = f'webshield-nonexistent-{uuid.uuid4().hex[:10]}'
    baseline_url = f'{probe_base}/{nonce_segment}'
    baseline_status: int | None = None
    baseline_length = 0
    baseline_snippet = ''
    baseline_body = ''
    baseline_error: str | None = None

    emit_log(log, 'info', f'Running Custom-404 baseline probe under {probe_base}')
    try:
        baseline_resp = safe_request('GET', baseline_url, budget, follow_redirects=False)
        baseline_status = baseline_resp.status_code
        baseline_body = baseline_resp.text or ''
        baseline_length = len(baseline_body)
        baseline_snippet = _normalize_snippet(baseline_body, nonce_segment)
        emit_log(log, 'info', f'Baseline 404 probe returned status {baseline_status}')
    except SafeRequestError as exc:
        baseline_error = str(exc)
        emit_log(log, 'warn', f'Baseline 404 probe failed: {exc}')

    exposed_critical: list[str] = []
    exposed_medium: list[str] = []
    soft_404_filtered: list[str] = []
    info_found: list[str] = []
    issue_keys: list[str] = []
    probe_details: dict[str, dict[str, Any]] = {}
    findings: list[str] = [
        (
            f'Custom-404 baseline probe ({nonce_segment}) returned HTTP {baseline_status} ({baseline_length} bytes).'
            if baseline_status is not None
            else f'Custom-404 baseline probe encountered an error: {baseline_error}'
        )
    ]

    debug_leak_label = _detect_debug_stack_trace(baseline_body)
    if debug_leak_label:
        issue_keys.append('paths_debug_leak')
        findings.append(
            f'CRITICAL error-handling leak (A10:2025): error response exposed "{debug_leak_label}".'
        )
        emit_log(log, 'error', f'Exposed debug/stack-trace signature detected: {debug_leak_label}')

    all_probes = (
        [(p, 'critical', False) for p in critical_paths]
        + [(p, 'medium', False) for p in medium_paths]
        + [(p, 'info', False) for p in info_paths]
        + [('/.env.local', 'critical', True), ('/swagger.json', 'medium', True)]
    )

    emit_log(log, 'info', f'Probing {len(all_probes)} sensitive and informational paths with rate limiting')
    for probe_path, tier, is_optional in all_probes:
        if budget.remaining <= (3 if is_optional else 0):
            if not is_optional:
                findings.append('Stopped remaining path probes because scan request budget reached its cap.')
                emit_log(log, 'warn', 'Path probing stopped early because request budget reached cap')
            break

        if config.PATH_PROBE_DELAY > 0:
            time.sleep(config.PATH_PROBE_DELAY)

        probe_url = f'{probe_base}{probe_path}'
        try:
            resp = safe_request('GET', probe_url, budget, follow_redirects=False)
        except SafeRequestError as exc:
            probe_details[probe_path] = {'tier': tier, 'error': str(exc)}
            continue

        status_code = resp.status_code
        body = resp.text or ''

        if status_code in (404, 410):
            probe_details[probe_path] = {'tier': tier, 'status_code': status_code, 'exposed': False, 'filtered_reason': f'HTTP {status_code}'}
            continue

        if baseline_status == 200 and _is_soft_404(
            status_code,
            body,
            probe_path,
            baseline_status,
            baseline_length,
            baseline_snippet,
        ):
            soft_404_filtered.append(probe_path)
            probe_details[probe_path] = {
                'tier': tier,
                'status_code': status_code,
                'exposed': False,
                'filtered_reason': 'soft_404_baseline_match',
                'length': len(body),
            }
            continue

        if status_code == 200 and _is_html_catchall_false_positive(probe_path, resp, body):
            soft_404_filtered.append(probe_path)
            probe_details[probe_path] = {
                'tier': tier,
                'status_code': status_code,
                'exposed': False,
                'filtered_reason': 'html_catchall_false_positive',
                'length': len(body),
            }
            continue

        is_exposed_200 = status_code == 200
        probe_details[probe_path] = {
            'tier': tier,
            'status_code': status_code,
            'exposed': is_exposed_200,
            'length': len(body),
        }

        if is_exposed_200:
            if tier == 'critical':
                exposed_critical.append(probe_path)
                if probe_path in path_issue_map:
                    issue_keys.append(path_issue_map[probe_path])
                findings.append(f'CRITICAL exposure: {probe_path} is publicly accessible (HTTP 200, {len(body)} bytes).')
                emit_log(log, 'error', f'Exposed critical path detected: {probe_path}')
            elif tier == 'medium':
                exposed_medium.append(probe_path)
                if probe_path in path_issue_map:
                    issue_keys.append(path_issue_map[probe_path])
                findings.append(f'Medium exposure: administrative route {probe_path} returned HTTP 200.')
                emit_log(log, 'warn', f'Exposed administrative route detected: {probe_path}')
            else:
                info_found.append(probe_path)
                if probe_path == '/.well-known/security.txt':
                    findings.append('Positive practice: /.well-known/security.txt is present (HTTP 200).')
                else:
                    findings.append(f'Informational file present: {probe_path} (HTTP 200).')

    if soft_404_filtered:
        findings.append(
            f'Soft-404 baseline filter eliminated {len(soft_404_filtered)} false positive path(s): {", ".join(soft_404_filtered)}.'
        )

    if '/.well-known/security.txt' not in info_found:
        issue_keys.append('missing_security_txt')
        findings.append('Optional security hygiene: /.well-known/security.txt was not found (recommended for vulnerability disclosure).')

    if not exposed_critical and not exposed_medium:
        findings.append('No sensitive configuration, source-control, or exposed admin paths were detected.')

    if exposed_critical:
        status = 'FAIL'
        severity = 'High'
        deduction = 20
        summary = f'Exposed critical path(s) detected: {", ".join(exposed_critical)}.'
        remediation = default_remediation
    elif debug_leak_label:
        status = 'FAIL'
        severity = 'High'
        deduction = 20
        summary = f'Debug stack trace or internal error leak detected ({debug_leak_label}).'
        remediation = default_remediation
    elif exposed_medium:
        status = 'WARN'
        severity = 'Medium'
        deduction = 10
        summary = f'Exposed sensitive/admin path(s) detected: {", ".join(exposed_medium)}.'
        remediation = default_remediation
    else:
        status = 'PASS'
        severity = 'Info'
        deduction = 0
        summary = 'No sensitive files or exposed administrative endpoints detected after Soft-404 filtering.'
        remediation = (
            ['Consider publishing /.well-known/security.txt per RFC 9116.']
            if '/.well-known/security.txt' not in info_found
            else []
        )

    return build_result(
        module_id=MODULE_ID,
        module_name=module_name,
        status=status,
        severity=severity,
        score_deduction=deduction,
        owasp_category=owasp_category,
        summary=summary,
        findings=findings,
        remediation=remediation,
        evidence={
            'probe_base': probe_base,
            'baseline': {
                'checked': True,
                'url': baseline_url,
                'baseline_status': baseline_status,
                'baseline_length': baseline_length,
                'debug_leak_detected': debug_leak_label,
                'error': baseline_error,
            },
            'soft_404_filtered_count': len(soft_404_filtered),
            'soft_404_filtered_paths': soft_404_filtered,
            'exposed_critical': exposed_critical,
            'exposed_medium': exposed_medium,
            'info_paths_found': info_found,
            'probes': probe_details,
            'issue_keys': normalize_issue_keys(MODULE_ID, issue_keys),
        },
    )
