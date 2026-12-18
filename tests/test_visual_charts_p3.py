"""Batch 3 Visual Charts, Header Structure, Redaction & Deep Check Tests."""

from __future__ import annotations

import os
from io import BytesIO

import requests
from bs4 import BeautifulSoup
from pypdf import PdfReader

import db
from app import create_app
from reports.model import build_results_view, compute_radar_geometry
from scanner import banners_audit, forms_audit, headers_audit, paths_audit
from scanner.validator import RequestBudget


def test_header_structure_and_nano_banana_assets_exist(temp_db, fast_probes):  # noqa: ARG001
    app = create_app(database_path=temp_db)
    client = app.test_client()

    home = client.get('/')
    assert home.status_code == 200
    html = home.data.decode('utf-8')
    soup = BeautifulSoup(html, 'html.parser')

    # 1A: Theme toggle is outside #primary-site-nav and nav has no duplicate '/' links
    nav = soup.select_one('#primary-site-nav')
    assert nav is not None
    assert nav.select_one('#theme-toggle-btn') is None
    nav_hrefs = [a.get('href') for a in nav.select('a')]
    assert nav_hrefs.count('/') == 1

    # 2B: Nano Banana hero visual + real demo benchmark present
    hero_img = soup.select_one('img[src*="hero-audit-shield.jpg"]')
    assert hero_img is not None
    assert '/demo-weak' in html
    assert '/demo-secure' in html

    # 3B: Live pipeline + budget cap bar + Batch 4 scan launch animation hooks
    assert soup.select_one('#live-budget-fill') is not None
    assert len(soup.select('[data-pipeline]')) == 7
    assert soup.select_one('#protocol-status-pill') is not None
    assert soup.select_one('#hero-reticle') is not None
    assert soup.select_one('.scan-laser-line') is not None

    # /learn Nano Banana architecture visual + 6B spotlight rail
    learn = client.get('/learn')
    assert learn.status_code == 200
    learn_soup = BeautifulSoup(learn.data.decode('utf-8'), 'html.parser')
    assert learn_soup.select_one('img[src*="architecture-safety.jpg"]') is not None
    assert len(learn_soup.select('[data-topic-focus]')) == 7
    assert learn_soup.select_one('#learn-show-all-btn') is not None

    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    hero_file = os.path.join(base_dir, 'static', 'img', 'hero-audit-shield.jpg')
    arch_file = os.path.join(base_dir, 'static', 'img', 'architecture-safety.jpg')
    assert os.path.isfile(hero_file) and os.path.getsize(hero_file) < 250_000
    assert os.path.isfile(arch_file) and os.path.getsize(arch_file) < 250_000


def test_build_results_view_redacts_evidence_and_builds_radar(temp_db):
    module_results = [
        {
            'module_id': '01_tls_ssl',
            'module_name': 'TLS / SSL Audit',
            'status': 'PASS',
            'severity': 'Info',
            'score_deduction': 0,
            'owasp_category': 'A04:2025 - Cryptographic Failures',
            'summary': 'TLS 1.3 valid',
            'findings': ['Negotiated TLS protocol: TLSv1.3.'],
            'remediation': [],
            'heuristic_note': None,
            'evidence': {
                'tls': {'protocol_version': 'TLSv1.3', 'days_remaining': 60, 'cipher': {'name': 'TLS_AES_256_GCM_SHA384', 'bits': 256}},
                'redirect_chain': [{'url': 'http://example.com/', 'status_code': 301, 'scheme': 'http', 'has_hsts': False, 'location': 'https://example.com/'}],
                'issue_keys': [],
            },
        },
        {
            'module_id': '03_cookie_security',
            'module_name': 'Cookie Security Flags',
            'status': 'FAIL',
            'severity': 'High',
            'score_deduction': 20,
            'owasp_category': 'A02:2025 - Security Misconfiguration',
            'summary': 'Cookie missing flags',
            'findings': ['Cookie sid missing HttpOnly and Secure'],
            'remediation': ['Set HttpOnly and Secure'],
            'heuristic_note': None,
            'evidence': {
                'cookie': 'sid=raw_secret_cookie_value_999',
                'set_cookie': ['sid=raw_secret_cookie_value_999; Path=/'],
                'cookies': [{'name': 'sid', 'httponly': False, 'secure': False, 'samesite': None, 'is_session_like': True}],
                'cookie_count': 1,
                'issue_keys': ['cookie_httponly'],
            },
        },
    ]
    scan_id = db.save_scan(
        target_url='https://example.com/',
        score=80,
        grade='B',
        summary_counts={'pass': 1, 'warn': 0, 'fail': 1, 'info': 0, 'total_deduction': 20},
        module_results=module_results,
        db_path=temp_db,
    )

    view = build_results_view(scan_id, db_path=temp_db)
    assert view is not None
    cookie_card = next(c for c in view['ordered_cards'] if c['module_id'] == '03_cookie_security')
    assert cookie_card['evidence']['cookie'] == '[REDACTED]'
    assert 'raw_secret_cookie_value_999' not in str(cookie_card['evidence'])
    assert view['radar']['polygon_points']
    assert len(view['radar']['axes']) == 7
    assert view['redirect_chain'][0]['status_code'] == 301


def test_results_radar_matrices_simulator_compare_and_exports(live_server):
    # Scan both demo-weak and demo-secure over live server
    r_weak = requests.post(
        f'{live_server}/scan',
        data={'target_url': f'{live_server}/demo-weak', 'authorized': 'yes'},
        headers={'Origin': live_server},
        timeout=20,
    )
    assert r_weak.status_code == 200
    weak_id = int(r_weak.url.rstrip('/').split('/')[-1])

    r_sec = requests.post(
        f'{live_server}/scan',
        data={'target_url': f'{live_server}/demo-secure', 'authorized': 'yes'},
        headers={'Origin': live_server},
        timeout=20,
    )
    assert r_sec.status_code == 200
    sec_id = int(r_sec.url.rstrip('/').split('/')[-1])

    weak_soup = BeautifulSoup(r_weak.text, 'html.parser')
    assert weak_soup.select_one('svg.radar-svg') is not None
    assert len(weak_soup.select('.header-tile')) == 6
    assert weak_soup.select_one('.matrix-table') is not None
    assert len(weak_soup.select('.probe-chip')) >= 7
    assert weak_soup.select_one('#whatif-simulator') is not None
    assert weak_soup.select_one('.severity-rail') is not None
    assert weak_soup.select_one('#print-viva-btn') is not None
    assert len(weak_soup.select('.verify-cmd-box')) >= 1
    assert len(weak_soup.select('.owasp-pill')) == 6
    assert len(weak_soup.select('[data-count-target]')) >= 2

    # History Donut & Trend charts + Compare overlay radar
    hist = requests.get(f'{live_server}/history', timeout=10)
    assert hist.status_code == 200
    hist_soup = BeautifulSoup(hist.text, 'html.parser')
    assert hist_soup.select_one('svg.donut-svg') is not None
    assert hist_soup.select_one('svg.trend-svg') is not None
    trend_poly = hist_soup.select_one('polyline.trend-line')
    assert trend_poly is not None
    assert (trend_poly.get('pathlength') or trend_poly.get('pathLength')) == '100'

    comp = requests.get(f'{live_server}/history/compare?a={weak_id}&b={sec_id}', timeout=10)
    assert comp.status_code == 200
    comp_soup = BeautifulSoup(comp.text, 'html.parser')
    assert comp_soup.select_one('polygon.radar-poly--overlay') is not None
    assert comp_soup.select_one('polygon.radar-poly--main') is not None

    # Standalone HTML inline SVG bar chart with zero img/script/link
    html_rep = requests.get(f'{live_server}/scan/{weak_id}/report.html', timeout=10)
    assert html_rep.status_code == 200
    rep_soup = BeautifulSoup(html_rep.text, 'html.parser')
    assert rep_soup.find('svg') is not None
    assert rep_soup.find_all('img') == []
    assert rep_soup.find_all('script') == []
    assert rep_soup.find_all('link') == []

    # PDF vector chart readback
    pdf_rep = requests.get(f'{live_server}/scan/{weak_id}/report.pdf', timeout=10)
    assert pdf_rep.status_code == 200
    reader = PdfReader(BytesIO(pdf_rep.content))
    txt = '\n'.join(p.extract_text() or '' for p in reader.pages)
    assert 'Module Impact Breakdown Chart' in txt


def test_new_csp_html_banner_checks_and_budget_reserve():
    class _Resp:
        def __init__(self, headers=None, text='', url='https://example.com/'):
            self.headers = headers or {}
            self.text = text
            self.url = url
            self.status_code = 200

    # CSP missing script/default-src or containing data: should be flagged
    csp_res = headers_audit.run_audit(
        'https://example.com/',
        _Resp(headers={
            'Content-Security-Policy': "default-src 'self' data:",
            'Strict-Transport-Security': 'max-age=31536000',
            'X-Frame-Options': 'DENY',
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer',
            'Permissions-Policy': 'geolocation=()',
        }),
        RequestBudget(),
    )
    assert csp_res['status'] == 'WARN'
    assert 'hdr_csp' in csp_res['evidence']['issue_keys']

    # Banners <meta name="generator"> leak check
    ban_res = banners_audit.run_audit(
        'https://example.com/',
        _Resp(text='<html><head><meta name="generator" content="WordPress 6.4.1"></head></html>'),
        RequestBudget(),
    )
    assert ban_res['status'] == 'WARN'
    assert 'banner_framework' in ban_res['evidence']['issue_keys']

    # Forms CSS mixed content + unsandboxed external iframe
    form_res = forms_audit.run_audit(
        'https://example.com/',
        _Resp(text=(
            '<html><head><link rel="stylesheet" href="http://cdn.evil.test/a.css"></head>'
            '<body><iframe src="https://ads.thirdparty.test/frame"></iframe></body></html>'
        )),
        RequestBudget(max_requests=1),  # exhaust budget cleanly
    )
    assert form_res['status'] == 'WARN'
    assert form_res['evidence']['supply_chain']['mixed_content_css']
    assert form_res['evidence']['supply_chain']['unsandboxed_iframes']


def test_quadrant_inspector_and_learn_interactive_labs(live_server):
    from reports.model import compute_priority_quadrant, get_learn_labs

    sample_cards = [
        {'module_id': '02_http_headers', 'module_name': 'HTTP Headers', 'status': 'FAIL', 'severity': 'HIGH', 'score_deduction': 22},
        {'module_id': '01_tls_ssl', 'module_name': 'TLS / SSL', 'status': 'PASS', 'severity': 'INFO', 'score_deduction': 0},
        {'module_id': '07_forms_hygiene', 'module_name': 'Forms & SRI', 'status': 'WARN', 'severity': 'MEDIUM', 'score_deduction': 8},
    ]
    nodes = compute_priority_quadrant(sample_cards)
    assert len(nodes) == 2
    for pt in nodes:
        assert 44 <= pt['x'] <= 308
        assert 14 <= pt['y'] <= 138

    labs = get_learn_labs()
    assert len(labs) == 7
    for mid, cfg in labs.items():
        assert [s['num'] for s in cfg['steps']] == [1, 2, 3]
        assert cfg['wipe']['safe_line'] and cfg['wipe']['bad_line']
        assert len(cfg['playground']['checks']) >= 2

    # Verify /learn renders all interactive labs, spotlight chrome, clean jump pills, and unique IDs
    resp = requests.get(f'{live_server}/learn', timeout=10)
    assert resp.status_code == 200
    soup = BeautifulSoup(resp.text, 'html.parser')
    assert soup.select_one('.learn-search-wrap .url-input-wrap #learn-search-input') is not None
    pills = soup.select('.learn-jump-pills a')
    assert len(pills) == 8
    assert all(',' not in a.get_text() for a in pills)
    assert len(soup.select('svg.svg-flow')) == 7
    assert len(soup.select('[data-scrubber]')) == 7
    assert len(soup.select('[data-wipe-slider]')) == 7
    assert len(soup.select('[data-playground]')) == 7
    assert soup.select_one('#learn-progress-wrap') is not None
    assert len(soup.select('[data-topic-done]')) == 7
    assert len(soup.select('[data-topic-nav]')) >= 6

    all_ids = [el['id'] for el in soup.find_all(id=True)]
    assert len(all_ids) == len(set(all_ids)), 'Duplicate id attribute detected on /learn'

    # Verify /results/<id> renders Priority Quadrant SVG and Interactive 6-Header Tile Inspector
    r_weak = requests.post(
        f'{live_server}/scan',
        data={'target_url': f'{live_server}/demo-weak', 'authorized': 'yes'},
        headers={'Origin': live_server},
        timeout=20,
    )
    assert r_weak.status_code == 200
    res_soup = BeautifulSoup(r_weak.text, 'html.parser')
    assert res_soup.select_one('svg.quadrant-svg') is not None
    assert len(res_soup.select('a.quadrant-node')) >= 7
    inspect_tiles = res_soup.select('button.header-tile[data-header-inspect="1"]')
    assert len(inspect_tiles) == 6
    assert res_soup.select_one('#header-inspector-drawer') is not None
    assert res_soup.select_one('[data-inspector-jump-fix="02_http_headers"]') is not None

    # Verify Non-Technical View naming + clickable triangle card accordion controls
    assert 'Non-Technical View' in r_weak.text
    assert 'Teacher / Simple View' not in r_weak.text
    home_html = requests.get(f'{live_server}/', timeout=10).text
    assert 'Non-Technical View' in home_html
    assert 'Teacher / Simple View' not in home_html
    assert res_soup.select_one('details.scorecard-drawer') is not None
    assert res_soup.select_one('#expand-all-cards-btn') is not None
    assert res_soup.select_one('#collapse-all-cards-btn') is not None
    assert len(res_soup.select('button[data-card-toggle]')) == 7
    assert len(res_soup.select('button[data-card-toggle] .audit-triangle')) == 7
    assert len(res_soup.select('.card-collapsed-strip')) == 7

    # Verify Unified Pill Search Bar + Mobile Bottom Nav (5 links) on Homepage
    home_soup = BeautifulSoup(home_html, 'html.parser')
    assert home_soup.select_one('#url-input-wrap.url-pill-bar #run-audit-btn') is not None
    assert len(home_soup.select('.mobile-bottom-nav a.mobile-bottom-nav__link')) == 5
    assert len(home_soup.select('#primary-site-nav a.site-nav__link')) == 5

    # Verify Audit Analyst Verdict, Offline Q&A Box, Interactive Radar Morph Hooks & GitHub SVG Badge
    assert res_soup.select_one('.analyst-verdict-card') is not None
    assert res_soup.select_one('#scan-qa-box[data-qa-json]') is not None
    assert len(res_soup.select('[data-qa-preset]')) == 4
    assert res_soup.select_one('[data-radar-interactive="1"] .radar-vertex[data-module-id]') is not None
    assert res_soup.select_one('[data-whatif-check][data-module-id]') is not None
    badge_btn = res_soup.select_one('#copy-badge-md-btn[data-copy-badge]')
    assert badge_btn is not None and '.svg)' in badge_btn['data-copy-badge']

    weak_id = int(r_weak.url.rstrip('/').split('/')[-1])
    badge_ok = requests.get(f'{live_server}/badge/{weak_id}.svg', timeout=10)
    assert badge_ok.status_code == 200
    assert 'image/svg+xml' in badge_ok.headers.get('Content-Type', '')
    assert '0/100 Grade F' in badge_ok.text
    assert 'Set-Cookie' not in badge_ok.headers

    badge_404 = requests.get(f'{live_server}/badge/999999.svg', timeout=10)
    assert badge_404.status_code == 404
    assert 'image/svg+xml' in badge_404.headers.get('Content-Type', '')

    # Verify Linux Live Console placement above showcase + Results Terminal View mode
    assert home_soup.select_one('.hero-scan-section #live-console #live-hold-btn') is not None
    banner_action = home_soup.select_one('#live-status-banner #live-status-banner-action')
    assert banner_action is not None and banner_action.name == 'div' and not banner_action.has_attr('hidden')
    assert home_html.index('id="live-console"') < home_html.index('class="showcase-banner"')
    assert res_soup.select_one('#audience-terminal-btn[data-audience-mode="terminal"]') is not None
    cli_pre = res_soup.select_one('#terminal-cli-view #terminal-cli-pre')
    assert cli_pre is not None
    assert '$ webshield audit' in cli_pre.get_text()
    assert '01_tls_ssl' in cli_pre.get_text()
    assert 'EXIT_CODE=1' in cli_pre.get_text()

    # Verify Option 1 4-Tab Workspace Structure on /results/<id>
    assert res_soup.select_one('#results-workspace-tabs') is not None
    assert len(res_soup.select('[data-ws-tab]')) == 4
    assert len(res_soup.select('[data-ws-pane]')) == 4
    assert res_soup.select_one('#overview-radar-slot [data-radar-interactive="1"]') is not None
    assert res_soup.select_one('#simulate-radar-slot') is not None
    assert len(res_soup.select('.triage-chip')) == 7
    assert len(res_soup.select('[data-open-fix-mod]')) >= 6





