"""Module 7: Passive anti-CSRF form inspection and benign GET reflection heuristic."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from bs4 import BeautifulSoup

from scanner import build_result, get_module_knowledge
from scanner.events import LogCallback, emit_log
from scanner.issue_keys import normalize_issue_keys
from scanner.validator import RequestBudget, SafeRequestError, safe_request

MODULE_ID = '07_forms_hygiene'
DEFAULT_CSRF_IDENTIFIERS = ('csrf', 'xsrf', '_token', 'authenticity_token', 'nonce')
DEFAULT_CANARY_PARAM = 'ws_check'
DEFAULT_CANARY_VALUE = 'wsProbe7391"\'<>'
DEFAULT_HEURISTIC_NOTE = (
    'Heuristic check only: Passive form inspection and benign canary reflection '
    'highlight potential risks but require manual developer confirmation to prove exploitability.'
)

OUTDATED_JS_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r'jquery(?:[-/.]|%2[fF])(?:1\.|2\.|3\.[0-4]\.)\d+', re.IGNORECASE), 'jQuery < 3.5.0 (known XSS CVEs)'),
    (re.compile(r'bootstrap(?:[-/.@]|\b)3\.\d+\.\d+', re.IGNORECASE), 'Bootstrap 3.x (EOL / XSS advisories)'),
    (re.compile(r'lodash(?:\.min)?(?:[-/.@])(?:[1-3]\.|4\.(?:[0-9]|1[0-6]|17\.(?:[0-9]|1\d|20))\b)', re.IGNORECASE), 'Lodash < 4.17.21 (prototype pollution CVEs)'),
)


def _inspect_passive_supply_chain(
    soup: BeautifulSoup,
    page_url: str,
) -> dict[str, Any]:
    """Passively inspect external script SRI, mixed content, outdated JS libs, forms, and iframes."""
    parsed_page = urllib.parse.urlsplit(page_url)
    page_scheme = parsed_page.scheme.lower()
    page_host = (parsed_page.hostname or '').lower()

    mixed_content_scripts: list[str] = []
    mixed_content_css: list[str] = []
    scripts_missing_sri: list[str] = []
    outdated_js_libs: list[str] = []
    insecure_password_forms: list[str] = []
    insecure_form_actions: list[str] = []
    unsandboxed_iframes: list[str] = []
    script_hosts: list[dict[str, Any]] = []

    for script in soup.find_all('script', src=True):
        raw_src = str(script.get('src') or '').strip()
        if not raw_src:
            continue

        resolved = urllib.parse.urljoin(page_url, raw_src)
        parsed_src = urllib.parse.urlsplit(resolved)
        src_scheme = parsed_src.scheme.lower()
        src_host = (parsed_src.hostname or '').lower()
        is_external = bool(src_scheme in {'http', 'https'} and src_host and src_host != page_host)
        is_mixed = page_scheme == 'https' and src_scheme == 'http'
        has_sri = bool(str(script.get('integrity') or '').strip())
        outdated_label: str | None = None

        if is_mixed:
            mixed_content_scripts.append(raw_src)

        if is_external and not has_sri:
            scripts_missing_sri.append(raw_src)

        for pattern, label in OUTDATED_JS_PATTERNS:
            if pattern.search(raw_src):
                outdated_label = label
                outdated_js_libs.append(f'{raw_src} ({label})')
                break

        script_hosts.append(
            {
                'host': src_host or page_host or 'inline',
                'src': raw_src[:120],
                'external': is_external,
                'sri_present': has_sri,
                'mixed_http': is_mixed,
                'outdated_label': outdated_label,
            }
        )

    for link in soup.find_all('link', href=True):
        rels = [str(r).lower() for r in (link.get('rel') or [])]
        if 'stylesheet' not in rels:
            continue
        raw_href = str(link.get('href') or '').strip()
        resolved_css = urllib.parse.urljoin(page_url, raw_href)
        if page_scheme == 'https' and urllib.parse.urlsplit(resolved_css).scheme.lower() == 'http':
            mixed_content_css.append(raw_href)

    for form in soup.find_all('form'):
        raw_action = str(form.get('action') or '').strip()
        if not raw_action:
            continue
        action_resolved = urllib.parse.urljoin(page_url, raw_action)
        if page_scheme == 'https' and urllib.parse.urlsplit(action_resolved).scheme.lower() == 'http':
            insecure_form_actions.append(raw_action)

    for iframe in soup.find_all('iframe', src=True):
        raw_iframe = str(iframe.get('src') or '').strip()
        if not raw_iframe:
            continue
        resolved_iframe = urllib.parse.urljoin(page_url, raw_iframe)
        iframe_host = (urllib.parse.urlsplit(resolved_iframe).hostname or '').lower()
        if iframe_host and iframe_host != page_host and iframe.get('sandbox') is None:
            unsandboxed_iframes.append(raw_iframe)

    for pw_input in soup.find_all('input'):
        if str(pw_input.get('type') or '').strip().lower() != 'password':
            continue
        parent_form = pw_input.find_parent('form')
        raw_action = str(parent_form.get('action') or '').strip() if parent_form else ''
        action_resolved = urllib.parse.urljoin(page_url, raw_action) if raw_action else page_url
        action_scheme = urllib.parse.urlsplit(action_resolved).scheme.lower()
        if page_scheme == 'http' or action_scheme == 'http':
            insecure_password_forms.append(raw_action or '(current HTTP page)')

    return {
        'mixed_content_scripts': mixed_content_scripts,
        'mixed_content_css': mixed_content_css,
        'scripts_missing_sri': scripts_missing_sri,
        'outdated_js_libs': outdated_js_libs,
        'insecure_password_forms': insecure_password_forms,
        'insecure_form_actions': insecure_form_actions,
        'unsandboxed_iframes': unsandboxed_iframes,
        'script_hosts': script_hosts[:12],
    }


def _find_get_probe_param(soup: BeautifulSoup, default_param: str) -> str:
    """Return the first text-like input name from an existing GET form, else default_param."""
    for form in soup.find_all('form'):
        method = (form.get('method') or 'get').strip().lower()
        if method != 'get':
            continue
        for inp in form.find_all('input'):
            inp_type = (inp.get('type') or 'text').strip().lower()
            inp_name = (inp.get('name') or '').strip()
            if inp_name and inp_type in {'', 'text', 'search', 'email', 'url'}:
                return inp_name
    return default_param


def _append_canary_param(target_url: str, param_name: str, canary_value: str) -> str:
    """Safely append or update a query parameter with the benign reflection canary."""
    parsed = urllib.parse.urlsplit(target_url)
    query_items = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        if k != param_name
    ]
    query_items.append((param_name, canary_value))
    new_query = urllib.parse.urlencode(query_items)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, ''))


def run_audit(
    target_url: str,
    initial_response: Any,
    budget: RequestBudget,
    *,
    log: LogCallback | None = None,
) -> dict[str, Any]:
    """Inspect HTML POST forms for CSRF tokens and send one benign GET reflection check."""
    knowledge = get_module_knowledge(MODULE_ID)
    module_name = knowledge.get('module_name', 'Forms, CSRF & Reflection Hygiene')
    owasp_category = knowledge.get('owasp_category', 'A05:2025 - Injection / CSRF Hygiene')
    default_remediation = list(knowledge.get('remediation', []))
    csrf_identifiers = tuple(knowledge.get('csrf_identifiers', DEFAULT_CSRF_IDENTIFIERS))
    canary_param = str(knowledge.get('canary_param', DEFAULT_CANARY_PARAM))
    canary_value = str(knowledge.get('canary_value', DEFAULT_CANARY_VALUE))
    heuristic_note = str(knowledge.get('heuristic_note', DEFAULT_HEURISTIC_NOTE))

    emit_log(log, 'info', 'Parsing HTML POST forms passively for anti-CSRF hidden tokens')
    html = getattr(initial_response, 'text', '') or ''
    soup = BeautifulSoup(html, 'html.parser')

    post_forms = []
    missing_csrf_forms: list[dict[str, Any]] = []
    issue_keys: list[str] = []

    for index, form in enumerate(soup.find_all('form'), start=1):
        method = (form.get('method') or 'get').strip().lower()
        if method != 'post':
            continue

        action = (form.get('action') or '').strip() or '(current page)'
        has_csrf_token = False
        for inp in form.find_all('input'):
            inp_type = (inp.get('type') or '').strip().lower()
            inp_name = (inp.get('name') or '').strip().lower()
            if inp_type == 'hidden' and any(ident in inp_name for ident in csrf_identifiers):
                has_csrf_token = True
                break

        form_info = {'form_index': index, 'action': action, 'has_csrf_token': has_csrf_token}
        post_forms.append(form_info)
        if not has_csrf_token:
            missing_csrf_forms.append(form_info)

    findings: list[str] = []
    if not post_forms:
        findings.append('No HTML POST forms found on the initial page.')
    elif missing_csrf_forms:
        issue_keys.append('forms_csrf_missing')
        actions = ', '.join(f['action'] for f in missing_csrf_forms)
        findings.append(
            f'Detected {len(missing_csrf_forms)} POST form(s) lacking a hidden anti-CSRF token input (action: {actions}).'
        )
    else:
        findings.append(f'All {len(post_forms)} POST form(s) include an anti-CSRF hidden token input.')

    final_url = str(getattr(initial_response, 'url', target_url) or target_url)
    supply_chain = _inspect_passive_supply_chain(soup, final_url)
    if supply_chain['insecure_password_forms']:
        issue_keys.append('forms_supply_chain_sri')
        findings.append(
            'Plaintext password form exposure: <input type="password"> served or submitted over unencrypted http://.'
        )
        emit_log(log, 'error', 'Password input field detected over plaintext HTTP transport')

    if supply_chain['mixed_content_scripts']:
        issue_keys.append('forms_supply_chain_sri')
        findings.append(
            f"Mixed-content script risk (A03/A08): {len(supply_chain['mixed_content_scripts'])} http:// <script> tag(s) loaded inside HTTPS page."
        )
        emit_log(log, 'warn', 'Mixed-content http:// script tags detected on HTTPS page')

    if supply_chain['outdated_js_libs']:
        issue_keys.append('forms_supply_chain_sri')
        findings.append(
            f"Outdated frontend library risk (A03:2025): {', '.join(supply_chain['outdated_js_libs'][:3])}."
        )
        emit_log(log, 'warn', 'Outdated JavaScript library signature detected in script src')

    if supply_chain['scripts_missing_sri']:
        issue_keys.append('forms_supply_chain_sri')
        findings.append(
            f"Third-party script integrity (A08:2025): {len(supply_chain['scripts_missing_sri'])} external CDN <script> tag(s) lack Subresource Integrity (integrity=)."
        )
        emit_log(log, 'warn', 'External third-party scripts missing SRI integrity attributes')

    if supply_chain['mixed_content_css']:
        issue_keys.append('forms_supply_chain_sri')
        findings.append(
            f"Mixed-content stylesheet (A02/A04): {len(supply_chain['mixed_content_css'])} http:// stylesheet(s) loaded on HTTPS page."
        )

    if supply_chain['insecure_form_actions']:
        issue_keys.append('forms_supply_chain_sri')
        findings.append(
            f"Insecure form target: {len(supply_chain['insecure_form_actions'])} HTTPS form(s) submit to plain http:// action URLs."
        )

    if supply_chain['unsandboxed_iframes']:
        issue_keys.append('forms_supply_chain_sri')
        findings.append(
            f"Unsandboxed cross-origin iframe(s): {len(supply_chain['unsandboxed_iframes'])} third-party <iframe> tag(s) omit sandbox restrictions."
        )

    # Benign GET reflection check (NEVER submit POST forms)
    probe_param = _find_get_probe_param(soup, canary_param)
    probe_url = _append_canary_param(target_url, probe_param, canary_value)
    unencoded_reflection = False
    probe_error: str | None = None

    emit_log(log, 'info', f'Sending single benign GET reflection canary via parameter "{probe_param}"')
    if budget.remaining > 0:
        try:
            probe_resp = safe_request('GET', probe_url, budget)
            probe_body = probe_resp.text or ''
            if canary_value in probe_body:
                unencoded_reflection = True
                issue_keys.append('forms_unencoded_reflection')
                findings.append(
                    f'Unencoded reflection detected: benign canary via GET parameter "{probe_param}" appeared verbatim with raw quotes/angle brackets.'
                )
                emit_log(log, 'error', f'Unencoded canary reflection observed on parameter "{probe_param}"')
            else:
                findings.append(
                    f'Benign GET canary via "{probe_param}" was either not reflected or properly HTML-encoded.'
                )
        except SafeRequestError as exc:
            probe_error = str(exc)
            findings.append(f'Benign GET reflection probe did not complete: {exc}')
            emit_log(log, 'warn', f'GET reflection probe did not complete: {exc}')
    else:
        findings.append('Benign GET reflection probe skipped because scan request budget reached its cap.')
        emit_log(log, 'warn', 'Skipped GET reflection check because request budget was exhausted')

    has_supply_chain_warn = bool(
        supply_chain['mixed_content_scripts']
        or supply_chain['mixed_content_css']
        or supply_chain['scripts_missing_sri']
        or supply_chain['outdated_js_libs']
        or supply_chain['insecure_form_actions']
        or supply_chain['unsandboxed_iframes']
    )

    if unencoded_reflection or supply_chain['insecure_password_forms']:
        status = 'FAIL'
        severity = 'High'
        deduction = 20
        summary = (
            'Unencoded canary reflection or insecure HTTP password form detected.'
            if (unencoded_reflection and supply_chain['insecure_password_forms'])
            else (
                'Unencoded canary reflection detected in HTTP GET response; verify contextual output escaping.'
                if unencoded_reflection
                else 'Password input served or submitted over unencrypted plaintext HTTP.'
            )
        )
        remediation = default_remediation
    elif missing_csrf_forms or has_supply_chain_warn:
        status = 'WARN'
        severity = 'Medium'
        deduction = 10
        if missing_csrf_forms and has_supply_chain_warn:
            summary = f'{len(missing_csrf_forms)} POST form(s) lack anti-CSRF tokens and third-party script integrity issues were found.'
        elif missing_csrf_forms:
            summary = f'{len(missing_csrf_forms)} POST form(s) appear to lack an anti-CSRF hidden token.'
        else:
            summary = 'Third-party script integrity (missing SRI), outdated JS library, or mixed-content script risk detected.'
        remediation = [default_remediation[0]] if default_remediation else []
    else:
        status = 'PASS'
        severity = 'Info'
        deduction = 0
        summary = 'POST forms include CSRF tokens (or none present) and benign GET canary is safely handled.'
        remediation = []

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
        heuristic_note=heuristic_note,
        evidence={
            'post_forms_checked': len(post_forms),
            'missing_csrf_forms': missing_csrf_forms,
            'supply_chain': supply_chain,
            'reflection_probe': {
                'param': probe_param,
                'url': probe_url,
                'unencoded_reflection': unencoded_reflection,
                'error': probe_error,
            },
            'issue_keys': normalize_issue_keys(MODULE_ID, issue_keys),
        },
    )
