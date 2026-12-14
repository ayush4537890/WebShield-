"""Module 6: Server and backend framework version banner disclosure audit."""

from __future__ import annotations

import re
from typing import Any

from bs4 import BeautifulSoup

from scanner import build_result, get_module_knowledge
from scanner.events import LogCallback, emit_log
from scanner.issue_keys import normalize_issue_keys
from scanner.validator import RequestBudget

MODULE_ID = '06_version_disclosure'

VERSION_PATTERN = re.compile(r'(?:/\s*\d+(?:\.\d+)*|\b\d+\.\d+(?:\.\d+)*\b)')
FRAMEWORK_SERVER_TOKENS = ('werkzeug', 'apache', 'nginx', 'iis', 'gunicorn', 'uvicorn', 'openresty', 'lighttpd', 'python', 'php', 'jetty', 'tomcat', 'express')

CURATED_VERSION_ADVISORIES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r'\bApache/2\.4\.49\b', re.IGNORECASE),
        'Apache HTTP Server 2.4.49',
        'CVE-2021-41773 (Critical Path Traversal / RCE in 2.4.49)',
    ),
    (
        re.compile(r'\bApache/2\.4\.50\b', re.IGNORECASE),
        'Apache HTTP Server 2.4.50',
        'CVE-2021-42013 (Path Traversal bypass / RCE in 2.4.50)',
    ),
    (
        re.compile(r'\bPHP/[57]\.\d+(?:\.\d+)*\b', re.IGNORECASE),
        'PHP 5.x / 7.x',
        'End-of-Life PHP branch no longer receiving security patches',
    ),
    (
        re.compile(r'\bnginx/1\.(?:0?\d|1\d)\.\d+\b', re.IGNORECASE),
        'Legacy Nginx 1.x',
        'Legacy Nginx release; verify DNS resolver/HTTP CVEs (e.g., CVE-2021-23017)',
    ),
    (
        re.compile(r'\bWerkzeug/(?:0\.|1\.|2\.[0-2]\.)\d*', re.IGNORECASE),
        'Older Werkzeug',
        'Review CVE-2023-25577 / CVE-2024-34069 and disable interactive debugger in production',
    ),
)


def _match_version_advisories(banner_values: list[str]) -> list[dict[str, str]]:
    """Match exposed banner values against a curated advisory list for known risky versions."""
    combined = ' '.join(v for v in banner_values if v)
    advisories: list[dict[str, str]] = []
    for pattern, product, detail in CURATED_VERSION_ADVISORIES:
        match = pattern.search(combined)
        if match:
            advisories.append(
                {
                    'matched_token': match.group(0),
                    'product': product,
                    'advisory': detail,
                }
            )
    return advisories


def _has_explicit_version(value: str) -> bool:
    """Return True if the banner value discloses numeric version identifiers."""
    return bool(VERSION_PATTERN.search(value))


def run_audit(
    target_url: str,  # noqa: ARG001 - consistent module interface
    initial_response: Any,
    budget: RequestBudget,  # noqa: ARG001 - consistent module interface
    *,
    log: LogCallback | None = None,
) -> dict[str, Any]:
    """Inspect Server, X-Powered-By, X-AspNet-Version, and X-Generator banners."""
    knowledge = get_module_knowledge(MODULE_ID)
    module_name = knowledge.get('module_name', 'Server Banner & Version Disclosure')
    owasp_category = knowledge.get('owasp_category', 'A02:2025 - Security Misconfiguration')
    default_remediation = list(knowledge.get('remediation', []))

    raw_headers = dict(getattr(initial_response, 'headers', {}) or {})
    headers = {str(k).lower(): str(v).strip() for k, v in raw_headers.items()}

    emit_log(log, 'info', 'Inspecting Server, X-Powered-By, and runtime generator banners')

    server_val = headers.get('server', '')
    x_powered_by = headers.get('x-powered-by', '')
    x_aspnet = headers.get('x-aspnet-version', '')
    x_generator = headers.get('x-generator', '')

    disclosed: list[str] = []
    findings: list[str] = []
    issue_keys: list[str] = []

    server_leaks_version = False
    if server_val:
        has_ver = _has_explicit_version(server_val)
        has_known_stack = any(tok in server_val.lower() for tok in FRAMEWORK_SERVER_TOKENS) and has_ver
        if has_ver or has_known_stack:
            server_leaks_version = True
            disclosed.append('Server')
            issue_keys.append('banner_server')
            findings.append(f'Server header discloses exact software/version banner: "{server_val}".')
        else:
            findings.append(f'Server header "{server_val}" is generic and hides software version numbers.')
    else:
        findings.append('Server header is omitted or stripped.')

    x_powered_leaked = False
    if x_powered_by:
        x_powered_leaked = True
        disclosed.append('X-Powered-By')
        issue_keys.append('banner_framework')
        findings.append(f'X-Powered-By header exposes backend technology: "{x_powered_by}".')

    if x_aspnet:
        disclosed.append('X-AspNet-Version')
        issue_keys.append('banner_framework')
        findings.append(f'X-AspNet-Version header exposes runtime version: "{x_aspnet}".')

    if x_generator:
        disclosed.append('X-Generator')
        issue_keys.append('banner_framework')
        findings.append(f'X-Generator header exposes platform banner: "{x_generator}".')

    meta_generator = ''
    raw_html = str(getattr(initial_response, 'text', '') or '')
    if '<meta' in raw_html.lower():
        soup = BeautifulSoup(raw_html, 'html.parser')
        for meta in soup.find_all('meta'):
            if str(meta.get('name') or '').strip().lower() == 'generator':
                meta_generator = str(meta.get('content') or '').strip()
                break
    if meta_generator:
        disclosed.append('Meta-Generator')
        issue_keys.append('banner_framework')
        findings.append(f'HTML <meta name="generator"> discloses platform/version: "{meta_generator}".')

    cve_advisories = _match_version_advisories(
        [server_val, x_powered_by, x_aspnet, x_generator, meta_generator]
    )
    for adv in cve_advisories:
        findings.append(
            f"Known security advisory for {adv['matched_token']} ({adv['product']}): {adv['advisory']}."
        )

    if server_leaks_version and x_powered_leaked:
        status = 'WARN'
        severity = 'Medium'
        deduction = 10
        summary = 'Both Server version and X-Powered-By framework banners are disclosed.'
        remediation = default_remediation
        emit_log(log, 'warn', 'Detected both Server version and X-Powered-By banner leaks')
    elif disclosed:
        status = 'WARN'
        severity = 'Low'
        deduction = 5
        summary = f'Technology or version banner disclosed via {", ".join(disclosed)}.'
        remediation = default_remediation
        emit_log(log, 'warn', f'Banner disclosure detected in {", ".join(disclosed)}')
    else:
        status = 'PASS'
        severity = 'Info'
        deduction = 0
        summary = 'No detailed server version or backend framework banners are disclosed.'
        remediation = []
        emit_log(log, 'info', 'No server version numbers or framework headers disclosed')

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
            'headers': {
                'Server': server_val or None,
                'X-Powered-By': x_powered_by or None,
                'X-AspNet-Version': x_aspnet or None,
                'X-Generator': x_generator or None,
            },
            'disclosed_headers': disclosed,
            'server_leaks_version': server_leaks_version,
            'cve_advisories': cve_advisories,
            'issue_keys': normalize_issue_keys(MODULE_ID, issue_keys),
        },
    )
