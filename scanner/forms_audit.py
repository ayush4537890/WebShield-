"""Module 7: Passive anti-CSRF form inspection and benign GET reflection heuristic."""

from __future__ import annotations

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

    if unencoded_reflection:
        status = 'FAIL'
        severity = 'High'
        deduction = 20
        summary = 'Unencoded canary reflection detected in HTTP GET response; verify contextual output escaping.'
        remediation = default_remediation
    elif missing_csrf_forms:
        status = 'WARN'
        severity = 'Medium'
        deduction = 10
        summary = f'{len(missing_csrf_forms)} POST form(s) appear to lack an anti-CSRF hidden token.'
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
            'reflection_probe': {
                'param': probe_param,
                'url': probe_url,
                'unencoded_reflection': unencoded_reflection,
                'error': probe_error,
            },
            'issue_keys': normalize_issue_keys(MODULE_ID, issue_keys),
        },
    )
