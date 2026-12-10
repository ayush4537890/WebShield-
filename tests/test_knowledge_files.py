"""Validation tests for rules/concepts.json and rules/fixes.json including snippet truth check."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

from scanner import headers_audit, load_knowledge
from scanner.issue_keys import ALL_ISSUE_KEYS
from scanner.validator import RequestBudget

RULES_DIR = Path(__file__).resolve().parent.parent / 'rules'

ALLOWED_REFERENCE_HOSTS = {
    'developer.mozilla.org',
    'owasp.org',
    'cheatsheetseries.owasp.org',
    'securitytxt.org',
    'www.rfc-editor.org',
}

STRONG_HEADER_VALUES = {
    'hdr_csp': ("Content-Security-Policy", "default-src 'self'"),
    'hdr_hsts': ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    'hdr_xfo': ("X-Frame-Options", "DENY"),
    'hdr_xcto': ("X-Content-Type-Options", "nosniff"),
    'hdr_referrer': ("Referrer-Policy", "strict-origin-when-cross-origin"),
    'hdr_permissions': ("Permissions-Policy", "geolocation=(), camera=(), microphone=()"),
}


def test_concepts_json_completeness_word_counts_and_references():
    concepts = json.loads((RULES_DIR / 'concepts.json').read_text(encoding='utf-8'))
    knowledge = load_knowledge()

    assert concepts['schema_version'] == 1
    assert len(concepts['glossary']) >= 12
    assert set(concepts['modules'].keys()) == set(knowledge['modules'].keys())

    required_fields = {
        'title',
        'owasp',
        'one_liner',
        'what_it_is',
        'why_it_matters',
        'analogy',
        'how_it_goes_wrong',
        'check_it_yourself',
        'common_myths',
        'key_terms',
        'references',
    }

    for mod_id, mod in concepts['modules'].items():
        assert required_fields.issubset(mod.keys())
        assert mod['owasp'] == knowledge['modules'][mod_id]['owasp_category']

        words = len((mod['what_it_is'] + ' ' + mod['why_it_matters']).split())
        assert 120 <= words <= 220, f'{mod_id} word count={words}'

        assert 2 <= len(mod['how_it_goes_wrong']) <= 4
        assert 2 <= len(mod['check_it_yourself']) <= 4
        assert 1 <= len(mod['common_myths']) <= 2
        assert 2 <= len(mod['key_terms']) <= 4
        assert 2 <= len(mod['references']) <= 4

        for ref in mod['references']:
            parsed = urlsplit(ref['url'])
            assert parsed.scheme == 'https'
            assert parsed.hostname in ALLOWED_REFERENCE_HOSTS


def test_fixes_json_keys_stacks_limits_and_snippet_truth():
    fixes = json.loads((RULES_DIR / 'fixes.json').read_text(encoding='utf-8'))
    assert fixes['schema_version'] == 1
    assert fixes['stacks'] == ['nginx', 'apache', 'express', 'flask']
    assert set(fixes['issues'].keys()) == set(ALL_ISSUE_KEYS)

    for key, issue in fixes['issues'].items():
        assert issue['title'].strip()
        assert issue['explain'].strip()
        assert issue['verify'].strip()
        for stack in fixes['stacks']:
            snippet = issue['snippets'][stack]
            assert snippet.strip(), f'Empty snippet for {key}/{stack}'
            assert 'TODO' not in snippet
            assert 'csurf' not in snippet
            assert len(snippet.splitlines()) <= 30, f'Too many lines for {key}/{stack}'

    # Snippet truth test: every hdr_* snippet in all 4 stacks contains canonical /demo-secure value
    constructed_headers = {}
    for hdr_key, (hdr_name, canonical_val) in STRONG_HEADER_VALUES.items():
        for stack in fixes['stacks']:
            snippet = fixes['issues'][hdr_key]['snippets'][stack]
            assert canonical_val in snippet, f'{hdr_key}/{stack} missing {canonical_val}'
        constructed_headers[hdr_name] = canonical_val

    fake_resp = SimpleNamespace(url='https://example.com/', headers=constructed_headers)
    mod2_res = headers_audit.run_audit('https://example.com/', fake_resp, RequestBudget())
    assert mod2_res['status'] == 'PASS'
    assert mod2_res['score_deduction'] == 0
    assert mod2_res['evidence']['issue_keys'] == []
