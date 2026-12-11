"""Tests for beginner-friendly /learn, AI fix prompts, placement guides, re-scan loop, and Vercel localhost guidance."""

from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path

from bs4 import BeautifulSoup
from pypdf import PdfReader

import config
from app import create_app
from reports.model import build_results_view


RULES_DIR = Path(__file__).resolve().parent.parent / 'rules'


def test_concepts_json_has_beginner_fields_and_preserves_word_limits():
    concepts = json.loads((RULES_DIR / 'concepts.json').read_text(encoding='utf-8'))
    for mod_id, mod in concepts['modules'].items():
        assert isinstance(mod.get('plain_title'), str) and mod['plain_title'].strip()
        assert isinstance(mod.get('ten_second_summary'), str) and len(mod['ten_second_summary'].strip()) >= 20
        assert isinstance(mod.get('if_not_fixed'), list) and len(mod['if_not_fixed']) >= 2
        bad_safe = mod.get('bad_vs_safe') or {}
        assert isinstance(bad_safe.get('bad'), str) and bad_safe['bad'].strip()
        assert isinstance(bad_safe.get('safe'), str) and bad_safe['safe'].strip()
        assert isinstance(mod.get('no_code_check'), str) and mod['no_code_check'].strip()

        words = len((mod['what_it_is'] + ' ' + mod['why_it_matters']).split())
        assert 120 <= words <= 220, f'{mod_id} word count={words}'


def test_learn_page_renders_plain_english_and_collapsible_technical_details(temp_db):
    test_app = create_app()
    test_app.config['TESTING'] = True
    resp = test_app.test_client().get('/learn')
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)

    soup = BeautifulSoup(html, 'html.parser')
    assert soup.find(id='learn-mode-simple') is not None
    assert soup.find(id='learn-mode-tech') is not None
    assert 'Safe Encrypted Connection (HTTPS Lock)' in html
    assert 'if you skip this (real-world risk)' in html
    assert 'unsafe vs. safe example' in html
    assert 'quick browser check (no coding)' in html
    assert html.count('tech-deep-dive') >= 7
    assert '<script>alert' not in html


def test_results_ai_prompts_placement_tips_rescan_and_report_impact(live_server):
    import requests as req_lib

    post_resp = req_lib.post(
        f'{live_server}/scan',
        data={'target_url': f'{live_server}/demo-weak', 'authorized': 'on'},
        timeout=20,
    )
    assert post_resp.status_code == 200
    assert '/results/' in post_resp.url
    scan_id = int(post_resp.url.rsplit('/', 1)[-1])

    html = post_resp.text
    assert 're-scan this url' in html
    assert '[copy all fixes as AI prompt]' in html
    assert '[copy AI fix prompt]' in html
    assert 'Where to paste' in html
    assert 'app.py' in html
    assert 'nginx.conf' in html
    assert 'What happens if not fixed:' in html
    assert f'/?target=' in html

    # Verify view model master & per-module prompt integrity
    view = build_results_view(scan_id)
    assert view is not None
    assert 'WebShield' in view['master_ai_prompt']
    assert 'Verify target:' in view['ordered_cards'][0]['ai_prompt']

    # HTML & PDF exports include plain-English impact summary safely
    html_rep = req_lib.get(f'{live_server}/scan/{scan_id}/report.html', timeout=10)
    assert html_rep.status_code == 200
    assert 'If Not Fixed:' in html_rep.text

    pdf_rep = req_lib.get(f'{live_server}/scan/{scan_id}/report.pdf', timeout=10)
    assert pdf_rep.status_code == 200
    reader = PdfReader(BytesIO(pdf_rep.content))
    pdf_text = '\n'.join(page.extract_text() or '' for page in reader.pages)
    assert 'If Not Fixed:' in pdf_text


def test_vercel_localhost_submission_shows_friendly_guidance(temp_db, monkeypatch):
    monkeypatch.setattr(config, 'IS_VERCEL', True)
    monkeypatch.setattr(config, 'SERVERLESS_MODE', True)
    monkeypatch.setattr(config, 'ALLOW_LOCALHOST', False)

    vercel_app = create_app()
    vercel_app.config['TESTING'] = True
    client = vercel_app.test_client()

    # Synchronous POST /scan guidance page
    resp = client.post(
        '/scan',
        data={'target_url': 'http://localhost:3000', 'authorized': 'on'},
        headers={'Host': 'webshield-sec.vercel.app', 'Origin': 'null', 'Sec-Fetch-Site': 'same-origin'},
    )
    assert resp.status_code == 400
    body = resp.get_data(as_text=True)
    assert 'A cloud website cannot scan localhost on your computer directly.' in body
    assert 'cloudflared tunnel --url http://localhost:3000' in body
    assert 'python app.py' in body

    # Stream POST /scan/stream JSON guidance
    stream_err = client.post(
        '/scan/stream',
        data={'target_url': 'http://127.0.0.1:8000', 'authorized': 'on'},
        headers={'Host': 'webshield-sec.vercel.app', 'Origin': 'https://webshield-sec.vercel.app'},
    )
    assert stream_err.status_code == 400
    payload = stream_err.get_json()
    assert payload['ok'] is False
    assert 'cloudflared tunnel' in payload['error']
