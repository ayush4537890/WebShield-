"""Normalized report model builder, redaction filter, filename sanitizer, and results view merger."""

from __future__ import annotations

import logging
import re
import urllib.parse
from typing import Any

import config
import db
from scanner import load_concepts, load_fixes
from scanner.issue_keys import normalize_issue_keys

logger = logging.getLogger(__name__)

SENSITIVE_KEY_TOKENS = ('cookie', 'authorization', 'token', 'secret', 'password', 'api_key')
BODY_KEY_TOKENS = ('body', 'response_text', 'raw_html')
SECRET_KV_RE = re.compile(
    r'(?i)([A-Za-z0-9_]*(?:password|passwd|secret|token|api_key))(\s*[:=]\s*)'
    r'(?:"[^"]*"|\'[^\']*\'|[^\s;,&\r\n]+)'
)

STACK_USAGE_GUIDE = {
    'nginx': {
        'role': 'Web Server / Reverse Proxy',
        'file': 'nginx.conf or /etc/nginx/sites-available/<your-site>',
        'where': 'Open nginx.conf (or sites-available/<site>), paste inside server { ... }, then run nginx -t and reload Nginx.',
    },
    'apache': {
        'role': 'Web Server / Reverse Proxy',
        'file': '.htaccess or <VirtualHost> config',
        'where': 'Open your site .htaccess (or <VirtualHost> block), paste inside, then run apachectl configtest and reload Apache.',
    },
    'express': {
        'role': 'Node.js Backend App',
        'file': 'app.js or server.js (main Express entrypoint)',
        'where': 'Open app.js / server.js, paste near the top before your route definitions, then restart Node.',
    },
    'flask': {
        'role': 'Python Backend App',
        'file': 'app.py (or Flask create_app() factory)',
        'where': 'Open app.py (where app = Flask(...) is defined), paste before routes, then restart Python/Flask.',
    },
}

REPORT_DISCLAIMER = (
    'Authorized-use and heuristic check disclaimer: WebShield performs strictly read-only, '
    'non-intrusive HTTP/TLS checks only against targets authorized by the operator. '
    'Heuristic checks (including Module 07 passive form inspection and benign canary reflection) '
    'highlight potential exposure indicators and require manual developer verification.'
)


def _redact_set_cookie_string(raw_cookie: str) -> str:
    """Keep cookie name and attributes while replacing the cookie value with [REDACTED]."""
    parts = [part.strip() for part in str(raw_cookie).split(';')]
    if not parts:
        return '[REDACTED]'
    first = parts[0]
    if '=' in first:
        cookie_name, _ = first.split('=', 1)
        redacted_first = f'{cookie_name.strip()}=[REDACTED]'
    else:
        redacted_first = '[REDACTED]'
    tail = [p for p in parts[1:] if p]
    return '; '.join([redacted_first, *tail]) if tail else redacted_first


def _redact_string(text: str, *, max_len: int = 500) -> str:
    """Mask inline credential key-value strings and truncate overly long text."""
    cleaned = SECRET_KV_RE.sub(r'\1\2[REDACTED]', text)
    if len(cleaned) > max_len:
        return cleaned[:max_len] + '...[truncated]'
    return cleaned


def redact(value: Any, *, key_name: str = '') -> Any:
    """Recursively redact sensitive keys, Set-Cookie values, credential strings, and response bodies."""
    key_lower = key_name.lower()

    if any(tok in key_lower for tok in BODY_KEY_TOKENS):
        return '[OMITTED]'

    if 'snippet' in key_lower and isinstance(value, str):
        clipped = value[:80]
        return _redact_string(clipped, max_len=80)

    if isinstance(value, dict):
        return {str(k): redact(v, key_name=str(k)) for k, v in value.items()}

    if isinstance(value, list):
        if 'cookie' in key_lower and all(isinstance(item, str) for item in value):
            return [_redact_set_cookie_string(item) for item in value]
        if 'cookie' in key_lower and all(isinstance(item, dict) for item in value):
            return [redact(item, key_name='') for item in value]
        if any(tok in key_lower for tok in SENSITIVE_KEY_TOKENS) and key_lower != 'cookie_count':
            return '[REDACTED]'
        return [redact(item, key_name='') for item in value]

    if any(tok in key_lower for tok in SENSITIVE_KEY_TOKENS) and key_lower != 'cookie_count':
        return '[REDACTED]'

    if isinstance(value, str):
        return _redact_string(value, max_len=500)

    return value


def sanitize_download_filename(target_url: str, scan_id: int, ext: str) -> str:
    """Build a safe Content-Disposition attachment filename derived from target hostname."""
    parsed = urllib.parse.urlsplit(target_url or '')
    raw_host = parsed.hostname or 'target'
    safe_host = re.sub(r'[^A-Za-z0-9._-]', '_', raw_host).strip('._-') or 'target'
    safe_ext = re.sub(r'[^A-Za-z0-9]', '', ext).lower() or 'dat'
    return f'webshield-{safe_host}-{int(scan_id)}.{safe_ext}'


def _split_scannable_findings(findings: list[str], module_status: str) -> tuple[list[dict[str, str]], list[str]]:
    """Split module findings into scannable primary items (bold lead-in + body) and muted metadata notes."""
    primary: list[dict[str, str]] = []
    meta_notes: list[str] = []

    meta_prefixes = (
        'Custom-404 baseline',
        'Optional security hygiene:',
        'Soft-404 baseline filter eliminated',
        'No sensitive configuration,',
        'No cookies issued on initial response',
        'No HTML POST forms found',
        'Server header is omitted',
        'No permissive Access-Control-Allow-Origin',
        'OPTIONS returned HTTP',
        'Allowed HTTP methods are restricted',
        'Benign GET canary via',
    )

    for raw in findings:
        text = str(raw).strip()
        if not text:
            continue

        if any(text.startswith(prefix) for prefix in meta_prefixes):
            meta_notes.append(text)
            continue

        lower = text.lower()
        if (
            text.startswith('CRITICAL')
            or 'vulnerable:' in lower
            or 'unencoded reflection' in lower
            or 'plaintext http' in lower
            or 'failed' in lower
            or 'critical cors' in lower
            or 'expired' in lower
            or 'no strict-transport-security' in lower
        ):
            tone = 'fail'
        elif (
            text.startswith('Missing ')
            or text.startswith('Medium exposure:')
            or 'weak ' in lower
            or 'discloses ' in lower
            or 'exposes ' in lower
            or 'lacking ' in lower
            or 'wildcard cors' in lower
            or 'permissive cors' in lower
            or 'risky http' in lower
            or 'under 30 days' in lower
            or 'loopback' in lower
            or 'below recommended' in lower
        ):
            tone = 'warn' if module_status != 'FAIL' else 'fail'
        elif (
            text.startswith('Positive practice:')
            or ('configured' in lower and not lower.startswith('no '))
            or 'include an anti-csrf' in lower
            or 'sets httponly' in lower
            or 'generic and hides' in lower
            or text.startswith('Negotiated TLS')
            or text.startswith('Clickjacking protection')
        ):
            tone = 'pass'
        else:
            tone = 'info'

        if ': ' in text and text.index(': ') < 42:
            lead, rest = text.split(': ', 1)
            primary.append({'tone': tone, 'lead': lead.strip(), 'text': rest.strip()})
        elif text.startswith('Missing '):
            rest = text[len('Missing '):]
            primary.append({'tone': tone, 'lead': 'Missing', 'text': rest})
        elif text.startswith('Detected '):
            rest = text[len('Detected '):]
            primary.append({'tone': tone, 'lead': 'Detected', 'text': rest})
        else:
            primary.append({'tone': tone, 'lead': '', 'text': text})

    if not primary and meta_notes:
        first_note = meta_notes.pop(0)
        primary.append({'tone': 'pass' if module_status == 'PASS' else 'info', 'lead': 'Verified', 'text': first_note})

    return primary, meta_notes


def build_report_model(scan_id: int, db_path: str | None = None) -> dict[str, Any] | None:
    """Load scan + findings from SQLite and return the shared normalized report model."""
    scan = db.get_scan(scan_id, db_path=db_path)
    if scan is None:
        return None

    concepts_modules = load_concepts().get('modules', {})
    modules_out: list[dict[str, Any]] = []
    for item in scan['results']:
        raw_evidence = dict(item.get('evidence') or {})
        raw_issue_keys = list(raw_evidence.get('issue_keys') or [])
        valid_keys = normalize_issue_keys(item['module_id'], raw_issue_keys)
        concept_obj = concepts_modules.get(item['module_id']) or {}
        if_not_fixed = list(concept_obj.get('if_not_fixed') or [])
        impact_note = (
            if_not_fixed[0]
            if item.get('status') in ('FAIL', 'WARN') and if_not_fixed
            else ''
        )
        modules_out.append(
            {
                'module_id': item['module_id'],
                'module_name': item['module_name'],
                'status': item['status'],
                'severity': item['severity'],
                'score_deduction': item['score_deduction'],
                'owasp_category': item['owasp_category'],
                'summary': item['summary'],
                'impact_note': impact_note,
                'findings': list(item.get('findings') or []),
                'remediation': list(item.get('remediation') or []),
                'heuristic_note': item.get('heuristic_note'),
                'issue_keys': valid_keys,
                'evidence': redact(raw_evidence),
            }
        )

    return {
        'tool': {
            'name': 'WebShield',
            'version': config.APP_VERSION,
        },
        'report_schema_version': '2.0',
        'scan': {
            'id': scan['id'],
            'target_url': scan['target_url'],
            'scanned_at': scan['created_at'],
            'score': scan['score'],
            'grade': scan['grade'],
            'counts': dict(scan['summary_counts']),
            'duration_ms': scan.get('duration_ms'),
            'requests_used': scan.get('requests_used'),
        },
        'modules': modules_out,
        'disclaimer': REPORT_DISCLAIMER,
    }


def _build_module_ai_prompt(
    target_url: str,
    module_name: str,
    owasp_category: str,
    findings: list[str],
    fix_items: list[dict[str, Any]],
) -> str:
    """Build a beginner-ready prompt to paste into ChatGPT, Cursor, Claude, or Antigravity."""
    if not fix_items:
        return ''

    lines = [
        'I ran a WebShield security check on my website and need help fixing this issue safely.',
        f'Target URL: {target_url}',
        f'Check: {module_name} ({owasp_category})',
        '',
        'Issues detected:',
    ]
    for finding in findings[:6]:
        cleaned = _redact_string(str(finding).strip(), max_len=240)
        if cleaned:
            lines.append(f'- {cleaned}')

    lines.extend(['', 'Required security fixes to apply:'])
    for fi in fix_items:
        lines.append(f"- {fi['title']}: {fi['explain']}")
        lines.append(f"  Verify target: {fi['verify']}")

    lines.extend([
        '',
        'Please inspect my existing codebase (whether Next.js, React, Express, Flask, Nginx, Apache, or Vercel),',
        'tell me which exact file(s) need changes, update them without breaking existing features or demo routes,',
        'and tell me how to verify the fix after updating.',
    ])
    return '\n'.join(lines)


def _build_master_ai_prompt(scan: dict[str, Any], ordered_cards: list[dict[str, Any]]) -> str:
    """Build one combined AI prompt covering all FAIL/WARN modules for the audited site."""
    failing = [card for card in ordered_cards if card.get('status') in ('FAIL', 'WARN') and card.get('fix_items')]
    if not failing:
        return ''

    lines = [
        'I scanned my website with WebShield and want you to fix all detected security issues in my codebase.',
        f"Target URL: {scan['target_url']}",
        f"Current Score: {scan['score']}/100 (Grade {scan['grade']})",
        '',
        'Fix every item below in priority order:',
    ]
    for card in failing:
        lines.append('')
        lines.append(f"## {card['module_name']} [{card['status']} · {card['severity']} · -{card['score_deduction']} pts]")
        for fi in card['fix_items']:
            lines.append(f"- {fi['title']}: {fi['explain']}")
            lines.append(f"  Expected check: {fi['verify']}")

    lines.extend([
        '',
        'Instructions:',
        '1. Detect my framework/host setup (e.g., Flask, Express, Next.js, Vercel, Nginx, Apache).',
        '2. Update the exact project files cleanly without breaking existing routes or functionality.',
        '3. List every modified file and how I can re-test on WebShield to confirm a higher score.',
    ])
    return '\n'.join(lines)


def build_results_view(scan_id: int, db_path: str | None = None) -> dict[str, Any] | None:
    """Merge scan findings with Learn-the-Concept explainers, scannable UI rows, and fix packs."""
    scan = db.get_scan(scan_id, db_path=db_path)
    if scan is None:
        return None

    concepts_data = load_concepts()
    fixes_data = load_fixes()
    concepts_modules = concepts_data.get('modules', {})
    fixes_issues = fixes_data.get('issues', {})
    stacks = list(fixes_data.get('stacks', ['nginx', 'apache', 'express', 'flask']))
    stack_labels = dict(fixes_data.get('stack_labels', {}))
    comment_prefix = dict(fixes_data.get('comment_prefix', {}))

    severity_rank = {'High': 0, 'Medium': 1, 'Low': 2, 'Info': 3}
    status_rank = {'FAIL': 0, 'WARN': 1, 'ERROR': 2, 'INFO': 3, 'PASS': 4}

    enriched_results: list[dict[str, Any]] = []
    priority_candidates: list[dict[str, Any]] = []

    for item in scan['results']:
        module_id = item['module_id']
        evidence = item.get('evidence') or {}
        raw_keys = list(evidence.get('issue_keys') or [])

        fix_items: list[dict[str, Any]] = []
        for issue_key in raw_keys:
            if issue_key not in fixes_issues:
                logger.warning('Unknown issue key %r referenced by module %s', issue_key, module_id)
                continue
            issue_def = fixes_issues[issue_key]
            fix_items.append(
                {
                    'key': issue_key,
                    'title': issue_def['title'],
                    'explain': issue_def['explain'],
                    'snippets': dict(issue_def['snippets']),
                    'verify': issue_def['verify'],
                }
            )

        merged_stack_snippets: dict[str, str] = {}
        if fix_items:
            for stack in stacks:
                prefix = comment_prefix.get(stack, '#')
                blocks = [
                    f"{prefix} [{fi['key']}] {fi['title']}\n{fi['snippets'].get(stack, '')}"
                    for fi in fix_items
                    if fi['snippets'].get(stack)
                ]
                merged_stack_snippets[stack] = '\n\n'.join(blocks)

        primary_findings, meta_notes = _split_scannable_findings(
            list(item.get('findings') or []),
            str(item.get('status', 'INFO')).upper(),
        )

        concept_obj = concepts_modules.get(module_id)
        enriched = dict(item)
        enriched['short_owasp'] = str(item.get('owasp_category', '')).split(' - ')[0]
        enriched['primary_findings'] = primary_findings
        enriched['meta_notes'] = meta_notes
        enriched['concept'] = concept_obj
        enriched['plain_title'] = (concept_obj or {}).get('plain_title') or item['module_name']
        enriched['if_not_fixed'] = list((concept_obj or {}).get('if_not_fixed') or [])
        enriched['fix_items'] = fix_items
        enriched['merged_stack_snippets'] = merged_stack_snippets
        enriched['ai_prompt'] = _build_module_ai_prompt(
            scan['target_url'],
            item['module_name'],
            item['owasp_category'],
            list(item.get('findings') or []),
            fix_items,
        )
        enriched_results.append(enriched)

        if item['status'] in ('FAIL', 'WARN') and item.get('remediation'):
            priority_candidates.append(
                {
                    'module_id': module_id,
                    'module_name': item['module_name'],
                    'severity': item['severity'],
                    'score_deduction': item['score_deduction'],
                    'action': fix_items[0]['title'] if fix_items else item['remediation'][0],
                    '_rank': (
                        severity_rank.get(item['severity'], 3),
                        -int(item['score_deduction']),
                        module_id,
                    ),
                }
            )

    priority_candidates.sort(key=lambda c: c['_rank'])
    top_priorities = [
        {k: v for k, v in cand.items() if k != '_rank'}
        for cand in priority_candidates[:3]
    ]

    # Sort cards visually: failures/warnings first, passing modules neatly at bottom
    ordered_cards = sorted(
        enriched_results,
        key=lambda r: (status_rank.get(str(r.get('status', 'INFO')).upper(), 3), r['module_id']),
    )

    master_ai_prompt = _build_master_ai_prompt(scan, ordered_cards)
    scan['results'] = enriched_results
    return {
        'scan': scan,
        'ordered_cards': ordered_cards,
        'top_priorities': top_priorities,
        'master_ai_prompt': master_ai_prompt,
        'stacks': stacks,
        'stack_labels': stack_labels,
        'comment_prefix': comment_prefix,
        'stack_guide': STACK_USAGE_GUIDE,
    }
