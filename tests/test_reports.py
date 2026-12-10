"""Tests for report model building, redaction, JSON/HTML/PDF formats, and download headers."""

from __future__ import annotations

import json
from io import BytesIO

from bs4 import BeautifulSoup
from pypdf import PdfReader

import db
from app import create_app
from reports.model import build_report_model, redact, sanitize_download_filename


def _seed_hostile_scan(db_path: str) -> int:
    module_results = [
        {
            'module_id': '01_tls_ssl',
            'module_name': 'TLS / SSL Audit',
            'status': 'FAIL',
            'severity': 'High',
            'score_deduction': 20,
            'owasp_category': 'A04:2025 - Cryptographic Failures',
            'summary': 'Plaintext HTTP with hostile <script>alert(1)</script> & test → ✓ 🚀.',
            'findings': ['Detected <b>raw</b> & unencrypted traffic → ✓ 🚀'],
            'remediation': ['Enable TLS 1.3 & redirect HTTP -> HTTPS'],
            'heuristic_note': None,
            'evidence': {
                'issue_keys': ['tls_no_https'],
                'authorization': 'Bearer super_secret_token_999',
                'cookie': 'sid=raw_secret_cookie',
                'set_cookie': ['session_id=demo123; Path=/; HttpOnly'],
                'api_key': 'sk-live-secret',
                'body': '<html><body>full html body should never export</body></html>',
                'body_snippet': 'A' * 70 + ' DB_PASSWORD=demo_secret_tail_that_exceeds_80_chars',
                'long_text': 'X' * 600,
                'env_dump': 'DB_PASSWORD=demo_secret\nJWT_SECRET=abc123',
            },
        }
    ]
    return db.save_scan(
        target_url='http://127.0.0.1:5000/demo-weak?q=<script>alert(1)</script>',
        score=40,
        grade='F',
        summary_counts={'pass': 0, 'warn': 0, 'fail': 1, 'info': 0, 'total_deduction': 20},
        module_results=module_results,
        db_path=db_path,
        duration_ms=123,
        requests_used=5,
        app_version='2.0.0',
    )


def test_redact_rules_and_filename_sanitizer():
    sample = {
        'cookie': 'abc=123',
        'set_cookie': ['session_id=demo123; Path=/; HttpOnly'],
        'authorization': 'Bearer topsecret',
        'token': 'tok_123',
        'secret': 'sec_123',
        'password': 'pw',
        'api_key': 'key_123',
        'body': '<html>secret body</html>',
        'snippet': 'prefix DB_PASSWORD=demo_secret ' + ('Z' * 100),
        'long_field': 'L' * 550,
        'env_line': 'DB_PASSWORD=demo_secret',
    }
    redacted = redact(sample)
    assert redacted['cookie'] == '[REDACTED]'
    assert redacted['set_cookie'] == ['session_id=[REDACTED]; Path=/; HttpOnly']
    assert redacted['authorization'] == '[REDACTED]'
    assert redacted['token'] == '[REDACTED]'
    assert redacted['secret'] == '[REDACTED]'
    assert redacted['password'] == '[REDACTED]'
    assert redacted['api_key'] == '[REDACTED]'
    assert redacted['body'] == '[OMITTED]'
    assert len(redacted['snippet']) <= 80
    assert 'demo_secret' not in redacted['snippet']
    assert redacted['long_field'].endswith('...[truncated]')
    assert redacted['env_line'] == 'DB_PASSWORD=[REDACTED]'

    dirty_name = sanitize_download_filename('http://evil\r\n/../host:8080/test', 7, 'pdf')
    assert '\r' not in dirty_name and '\n' not in dirty_name and '/' not in dirty_name
    assert dirty_name.startswith('webshield-') and dirty_name.endswith('-7.pdf')


def test_json_html_and_pdf_reports_with_hostile_and_non_ascii_data(temp_db):
    scan_id = _seed_hostile_scan(temp_db)
    model = build_report_model(scan_id, db_path=temp_db)
    assert model is not None
    assert model['report_schema_version'] == '2.0'
    assert model['modules'][0]['issue_keys'] == ['tls_no_https']

    test_app = create_app()
    test_app.config['TESTING'] = True
    client = test_app.test_client()

    # Unknown scan -> 404
    assert client.get('/scan/99999/report.json').status_code == 404
    assert client.get('/scan/99999/report.html').status_code == 404
    assert client.get('/scan/99999/report.pdf').status_code == 404

    # JSON report
    json_resp = client.get(f'/scan/{scan_id}/report.json')
    assert json_resp.status_code == 200
    assert json_resp.headers['Content-Type'] == 'application/json; charset=utf-8'
    assert json_resp.headers['Cache-Control'] == 'no-store'
    assert 'attachment; filename=' in json_resp.headers['Content-Disposition']
    parsed_json = json.loads(json_resp.get_data(as_text=True))
    assert 'demo123' not in json_resp.get_data(as_text=True)
    assert 'demo_secret' not in json_resp.get_data(as_text=True)
    assert 'evidence' in parsed_json['modules'][0]

    # Standalone HTML report
    html_resp = client.get(f'/scan/{scan_id}/report.html')
    assert html_resp.status_code == 200
    assert html_resp.headers['Content-Type'] == 'text/html; charset=utf-8'
    assert html_resp.headers['Cache-Control'] == 'no-store'
    html_text = html_resp.get_data(as_text=True)
    soup = BeautifulSoup(html_text, 'html.parser')
    assert soup.find_all('script') == []
    assert soup.find_all('img') == []
    assert soup.find_all('link') == []
    assert '<script>alert(1)</script>' not in html_text
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in html_text

    inline_html = client.get(f'/scan/{scan_id}/report.html?inline=1')
    assert inline_html.headers['Content-Disposition'].startswith('inline;')

    # PDF report (ReportLab + pypdf readback)
    pdf_resp = client.get(f'/scan/{scan_id}/report.pdf')
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers['Content-Type'] == 'application/pdf'
    assert pdf_resp.headers['Cache-Control'] == 'no-store'
    pdf_bytes = pdf_resp.get_data()
    assert pdf_bytes.startswith(b'%PDF-')

    reader = PdfReader(BytesIO(pdf_bytes))
    assert len(reader.pages) >= 2
    full_pdf_text = '\n'.join(page.extract_text() or '' for page in reader.pages)
    assert '127.0.0.1' in full_pdf_text
    assert 'Grade F' in full_pdf_text
    assert 'WebShield v2.0.0' in full_pdf_text
