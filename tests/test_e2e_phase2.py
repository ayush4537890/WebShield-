"""End-to-end Phase 2 verification against a live threaded server."""

from __future__ import annotations

import json
from io import BytesIO

import requests
from bs4 import BeautifulSoup
from pypdf import PdfReader

import db


def _parse_sse_stream(resp: requests.Response) -> list[tuple[str | None, str, str]]:
    events: list[tuple[str | None, str, str]] = []
    cur_id = None
    cur_event = None
    cur_data: list[str] = []

    for raw_line in resp.iter_lines(decode_unicode=True):
        if raw_line is None:
            continue
        line = raw_line.rstrip('\r')
        if line == '':
            if cur_event is not None:
                events.append((cur_id, cur_event, '\n'.join(cur_data)))
            cur_id = None
            cur_event = None
            cur_data = []
        elif line.startswith(':'):
            continue
        elif line.startswith('id:'):
            cur_id = line[3:].strip()
        elif line.startswith('event:'):
            cur_event = line[6:].strip()
        elif line.startswith('data:'):
            cur_data.append(line[5:].strip())

    return events


def test_e2e_sse_reports_history_security_and_fallback(live_server, temp_db):
    origin_headers = {'Origin': live_server}

    # 1. Live SSE scan on /demo-weak
    start_weak = requests.post(
        f'{live_server}/scan/start',
        data={'target_url': f'{live_server}/demo-weak', 'authorized': 'on'},
        headers=origin_headers,
        timeout=10,
    )
    assert start_weak.status_code == 200
    weak_job = start_weak.json()
    assert weak_job['ok'] is True

    with requests.get(f"{live_server}{weak_job['stream_url']}", stream=True, timeout=30) as sse_resp:
        assert sse_resp.status_code == 200
        weak_events = _parse_sse_stream(sse_resp)

    assert weak_events[0][1] == 'scan_started'
    assert weak_events[-1][1] == 'scan_finished'

    mod_started = [json.loads(d) for _, ev, d in weak_events if ev == 'module_started']
    mod_finished = [json.loads(d) for _, ev, d in weak_events if ev == 'module_finished']
    logs_by_mod: dict[str, list[dict]] = {}
    for _, ev, d in weak_events:
        if ev == 'log':
            item = json.loads(d)
            logs_by_mod.setdefault(item['module_id'], []).append(item)

    assert len(mod_started) == 7
    assert len(mod_finished) == 7
    for m in mod_started:
        assert len(logs_by_mod.get(m['module_id'], [])) >= 2

    weak_done = json.loads(weak_events[-1][2])
    assert weak_done['grade'] == 'F'
    assert weak_done['score'] < 40
    weak_id = weak_done['scan_id']

    weak_page = requests.get(f"{live_server}{weak_done['result_url']}", timeout=10)
    assert weak_page.status_code == 200
    soup_weak = BeautifulSoup(weak_page.text, 'html.parser')
    assert len(soup_weak.select('details.concept-panel')) == 7
    assert len(soup_weak.select('[data-fix-pack]')) >= 6
    assert 'Heuristic check only' in weak_page.text

    # 2. Live SSE scan on /demo-secure
    start_sec = requests.post(
        f'{live_server}/scan/start',
        data={'target_url': f'{live_server}/demo-secure', 'authorized': 'on'},
        headers=origin_headers,
        timeout=10,
    )
    assert start_sec.status_code == 200
    sec_job = start_sec.json()

    with requests.get(f"{live_server}{sec_job['stream_url']}", stream=True, timeout=30) as sse_resp:
        assert sse_resp.status_code == 200
        sec_events = _parse_sse_stream(sse_resp)

    assert sec_events[-1][1] == 'scan_finished'
    sec_done = json.loads(sec_events[-1][2])
    assert sec_done['grade'] == 'A'
    assert sec_done['score'] >= 90
    sec_id = sec_done['scan_id']

    sec_page = requests.get(f"{live_server}{sec_done['result_url']}", timeout=10)
    assert sec_page.status_code == 200
    soup_sec = BeautifulSoup(sec_page.text, 'html.parser')
    fix_packs_sec = soup_sec.select('[data-fix-pack]')
    assert len(fix_packs_sec) == 1
    assert fix_packs_sec[0]['data-fix-pack'] == '01_tls_ssl'

    # 3. Reports for both scans + unknown 404
    for sid, expected_grade in [(weak_id, 'F'), (sec_id, 'A')]:
        rj = requests.get(f'{live_server}/scan/{sid}/report.json', timeout=10)
        assert rj.status_code == 200
        assert 'attachment; filename=' in rj.headers['Content-Disposition']
        assert 'demo123' not in rj.text

        rh = requests.get(f'{live_server}/scan/{sid}/report.html', timeout=10)
        assert rh.status_code == 200
        sh = BeautifulSoup(rh.text, 'html.parser')
        assert sh.find_all('script') == []
        assert sh.find_all('link') == []

        rp = requests.get(f'{live_server}/scan/{sid}/report.pdf', timeout=10)
        assert rp.status_code == 200
        assert rp.content.startswith(b'%PDF-')
        pdf_reader = PdfReader(BytesIO(rp.content))
        assert len(pdf_reader.pages) >= 2
        pdf_text = '\n'.join(p.extract_text() or '' for p in pdf_reader.pages)
        assert f'Grade {expected_grade}' in pdf_text

    assert requests.get(f'{live_server}/scan/99999/report.pdf', timeout=10).status_code == 404

    # 4. History listing, filters, literal %, and delete cascade
    hist = requests.get(f'{live_server}/history', timeout=10)
    assert hist.status_code == 200
    hist_targets = [el.get_text(strip=True) for el in BeautifulSoup(hist.text, 'html.parser').select('.history-target')]
    assert any('/demo-weak' in t for t in hist_targets)
    assert any('/demo-secure' in t for t in hist_targets)

    hist_filtered = requests.get(f'{live_server}/history?q=demo-weak&grade=F', timeout=10)
    filt_targets = [el.get_text(strip=True) for el in BeautifulSoup(hist_filtered.text, 'html.parser').select('.history-target')]
    assert len(filt_targets) == 1 and '/demo-weak' in filt_targets[0]

    hist_pct = requests.get(f'{live_server}/history?q=%25', timeout=10)
    pct_targets = [el.get_text(strip=True) for el in BeautifulSoup(hist_pct.text, 'html.parser').select('.history-target')]
    assert pct_targets == []

    del_resp = requests.post(
        f'{live_server}/history/{weak_id}/delete',
        headers=origin_headers,
        allow_redirects=False,
        timeout=10,
    )
    assert del_resp.status_code == 303
    assert '/history?msg=deleted' in del_resp.headers['Location']
    assert db.get_scan(weak_id, db_path=temp_db) is None
    assert db.get_findings(weak_id, db_path=temp_db) == []

    # 5. Failure paths
    for bad_payload in [
        {'target_url': 'http://169.254.169.254/', 'authorized': 'on'},
        {'target_url': f'{live_server}/demo-weak'},
        {'target_url': 'file:///etc/passwd', 'authorized': 'on'},
    ]:
        bad_r = requests.post(f'{live_server}/scan/start', data=bad_payload, headers=origin_headers, timeout=10)
        assert bad_r.status_code == 400
        assert bad_r.json()['ok'] is False
        assert 'Traceback' not in bad_r.text

    bad_origin = requests.post(
        f'{live_server}/scan/start',
        data={'target_url': f'{live_server}/demo-weak', 'authorized': 'on'},
        headers={'Origin': 'https://evil.example'},
        timeout=10,
    )
    assert bad_origin.status_code == 403

    assert requests.get(f'{live_server}/scan/stream/doesnotexist', timeout=10).status_code == 404
    assert requests.get(f'{live_server}/history', headers={'Host': 'evil.example'}, timeout=10).status_code == 400

    # 6. Classic no-JS fallback POST /scan
    classic = requests.post(
        f'{live_server}/scan',
        data={'target_url': f'{live_server}/demo-weak', 'authorized': 'on'},
        timeout=20,
    )
    assert classic.status_code == 200
    assert 'Grade F' in classic.text or 'grade-badge--F' in classic.text
