"""Automated tests for GitHub Repo Secret Checker (/repo-audit) and Methodology Hub (/about)."""

from __future__ import annotations

import json
import os
from types import SimpleNamespace

from bs4 import BeautifulSoup

from app import create_app
from scanner import repo_audit


def test_parse_github_repo_url_valid_and_ssrf_blocks():
    for raw, exp_url, exp_branch in (
        ('https://github.com/ayush4537890/WebShield-', 'https://github.com/ayush4537890/WebShield-', ''),
        ('https://github.com/owner/repo.git', 'https://github.com/owner/repo', ''),
        ('https://www.github.com/my-org/my_app/tree/main', 'https://github.com/my-org/my_app', 'main'),
    ):
        ok, meta, err = repo_audit.parse_github_repo_url(raw)
        assert ok is True, f'Expected valid for {raw}: {err}'
        assert meta['normalized_url'] == exp_url
        assert meta['requested_branch'] == exp_branch

    for bad in (
        '',
        'http://github.com/owner/repo',
        'https://user:pass@github.com/owner/repo',
        'https://gitlab.com/owner/repo',
        'https://169.254.169.254/owner/repo',
        'https://127.0.0.1/owner/repo',
        'https://github.com:8443/owner/repo',
        'https://github.com/only-owner',
        'https://github.com/owner/../etc',
    ):
        ok, _, _ = repo_audit.parse_github_repo_url(bad)
        assert ok is False, f'Expected rejection for {bad}'


def test_mask_secret_and_placeholder_exclusion():
    raw_google = 'AIza' + 'SyFakeUnit92' + 'Z' * 25
    raw_aws = 'AKIA' + 'IOSFODNN7EXAMPL1'
    raw_gh = 'ghp_' + ('x1y2' * 9)
    raw_stripe = 'sk_' + 'live_' + ('9a8b7c6d' * 3)
    raw_db = 'SuperSecret' + 'DbPass42'
    raw_jwt = 'hardcoded' + 'JwtSecret999'

    masked = repo_audit.mask_secret(raw_google)
    assert masked.startswith('AIza****...')
    assert raw_google not in masked

    risky_code = '\n'.join([
        f'GEMINI_KEY = "{raw_google}"',
        f'AWS_ID = "{raw_aws}"',
        f'GH_TOKEN = "{raw_gh}"',
        f'STRIPE_KEY = "{raw_stripe}"',
        f'DB_URL = "postgres://admin:{raw_db}@prod.db.internal:5432/webshield"',
        f'JWT_SECRET = "{raw_jwt}"',
    ])
    hits = repo_audit.scan_text_for_secrets('config.py', risky_code)
    assert len(hits) == 6
    combined_output = json.dumps(hits)
    for raw_secret in (raw_google, raw_aws, raw_gh, raw_stripe, raw_db, raw_jwt):
        assert raw_secret not in combined_output

    safe_code = '\n'.join([
        'import os',
        'GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")',
        'OPENAI_API_KEY = process.env.OPENAI_API_KEY',
        'STRIPE_SECRET = "your_stripe_key_here"',
        'JWT_SECRET = "changeme_placeholder"',
        'API_KEY = "xxxxxxxxxxxx"',
    ])
    assert repo_audit.scan_text_for_secrets('settings.py', safe_code) == []


def test_evaluate_repo_files_layer_a_and_gitignore():
    report_clean = repo_audit.evaluate_repo_files(
        repo_url='https://github.com/org/clean-app',
        owner='org',
        repo='clean-app',
        branch='main',
        tree_paths=['.gitignore', '.env.example', '.env.template', 'app.py'],
        gitignore_text='*.pyc\n.env\n.env.*\n',
        inspected_files={'app.py': 'import os\nKEY = os.getenv("KEY")\n'},
    )
    assert report_clean['score'] == 100
    assert report_clean['grade'] == 'A'
    assert report_clean['gitignore_ok'] is True
    assert report_clean['exposed_files'] == []

    report_leaky = repo_audit.evaluate_repo_files(
        repo_url='https://github.com/org/leaky-app',
        owner='org',
        repo='leaky-app',
        branch='main',
        tree_paths=['.env', 'certs/private.pem', 'db/local.sqlite', 'README.md'],
        gitignore_text='__pycache__/\n',
        inspected_files={},
    )
    assert len(report_leaky['exposed_files']) == 3
    assert report_leaky['gitignore_ok'] is False
    assert report_leaky['score'] == 0
    assert report_leaky['grade'] == 'F'


def test_mocked_audit_github_repo_success_and_error_cases(monkeypatch):
    fake_secret = 'AIza' + 'MockedSecret' + 'Q' * 25
    calls: list[dict] = []

    def fake_safe_request(method, url, budget, **kwargs):
        calls.append({'method': method, 'url': url, 'allow_localhost': kwargs.get('allow_localhost')})
        if url == 'https://api.github.com/repos/test-owner/test-repo':
            return SimpleNamespace(
                status_code=200,
                headers={},
                text='',
                json=lambda: {'default_branch': 'main'},
            )
        if 'git/trees/main?recursive=1' in url:
            return SimpleNamespace(
                status_code=200,
                headers={},
                text='',
                json=lambda: {
                    'truncated': False,
                    'tree': [
                        {'type': 'blob', 'path': '.gitignore', 'size': 30},
                        {'type': 'blob', 'path': 'config.py', 'size': 120},
                        {'type': 'blob', 'path': '.env', 'size': 80},
                    ],
                },
            )
        if url.endswith('/.gitignore'):
            return SimpleNamespace(status_code=200, headers={}, text='.venv/\n')
        if url.endswith('/.env'):
            return SimpleNamespace(status_code=200, headers={}, text=f'GEMINI_API_KEY={fake_secret}\n')
        if url.endswith('/config.py'):
            return SimpleNamespace(status_code=200, headers={}, text='DEBUG = False\n')
        return SimpleNamespace(status_code=404, headers={}, text='')

    monkeypatch.setattr(repo_audit, 'safe_request', fake_safe_request)
    ok, report, err = repo_audit.audit_github_repo('https://github.com/test-owner/test-repo')
    assert ok is True, err
    assert report is not None
    assert report['grade'] == 'F'
    assert report['gitignore_ok'] is False
    assert all(c['allow_localhost'] is False for c in calls)
    assert fake_secret not in json.dumps(report)

    # Blocked external redirect must fail safely
    def fake_evil_redirect(method, url, budget, **kwargs):  # noqa: ARG001
        return SimpleNamespace(status_code=302, headers={'Location': 'http://169.254.169.254/latest'}, text='')

    monkeypatch.setattr(repo_audit, 'safe_request', fake_evil_redirect)
    ok_redir, _, err_redir = repo_audit.audit_github_repo('https://github.com/test-owner/test-repo')
    assert ok_redir is False
    assert 'allowlist' in err_redir.lower()

    # Friendly rate limit handling
    def fake_rate_limit(method, url, budget, **kwargs):  # noqa: ARG001
        return SimpleNamespace(status_code=403, headers={'X-RateLimit-Remaining': '0'}, text='')

    monkeypatch.setattr(repo_audit, 'safe_request', fake_rate_limit)
    ok_rl, _, err_rl = repo_audit.audit_github_repo('https://github.com/test-owner/test-repo')
    assert ok_rl is False
    assert 'rate limit' in err_rl.lower()


def test_repo_audit_and_about_routes_and_security_gates(temp_db):
    app = create_app(database_path=temp_db)
    app.config['TESTING'] = True
    client = app.test_client()

    # GET checks (0 Set-Cookie + defensive headers + home links)
    for path in ('/', '/repo-audit', '/about'):
        res = client.get(path)
        assert res.status_code == 200
        assert 'Set-Cookie' not in res.headers
        assert res.headers.get('X-Frame-Options') == 'DENY'
        assert res.headers.get('X-Content-Type-Options') == 'nosniff'

    home_html = client.get('/').data.decode('utf-8')
    assert '/repo-audit' in home_html
    assert '/about' in home_html

    # Cross-origin POST block on /repo-audit
    x_origin = client.post(
        '/repo-audit',
        data={'repo_url': 'https://github.com/owner/repo', 'authorized': 'yes'},
        headers={'Origin': 'https://evil.example'},
    )
    assert x_origin.status_code == 403
    assert b'ORIGIN_CHECK_FAILED' in x_origin.data

    # Auth checkbox required
    no_auth = client.post('/repo-audit', data={'repo_url': 'https://github.com/owner/repo'})
    assert no_auth.status_code == 400
    assert b'confirm permission' in no_auth.data

    # Offline weak demo repo
    weak_res = client.post('/repo-audit', data={'demo_mode': 'weak'})
    assert weak_res.status_code == 200
    weak_html = weak_res.data.decode('utf-8')
    assert 'grade-badge--F' in weak_html
    assert 'AIza****...' in weak_html
    assert 'certs/server.key' in weak_html
    assert 'data-copy-target="repo-ai-prompt-pre"' in weak_html

    # Offline secure demo repo
    secure_res = client.post('/repo-audit', data={'demo_mode': 'secure'})
    assert secure_res.status_code == 200
    secure_html = secure_res.data.decode('utf-8')
    assert 'grade-badge--A' in secure_html
    assert '100/100' in secure_html
    assert '.gitignore: .env ignored' in secure_html

    # About page 3D visual showcase & honesty matrix
    about_html = client.get('/about').data.decode('utf-8')
    about_soup = BeautifulSoup(about_html, 'html.parser')
    about_text = about_soup.get_text()
    assert 'Web Audit Modules' in about_text
    assert 'Tracked Issue Rules' in about_text
    for idx in range(1, 11):
        assert f'A{idx:02d}:2025' in about_text
    assert 'Advantages' in about_text
    assert 'Honest Limitations' in about_text

    assert 'about_showcase.css' in about_html
    assert 'about_showcase.js' in about_html
    assert about_soup.select_one('#hero-3d-stage') is not None
    assert about_soup.select_one('#pipe-trace-toggle') is not None
    assert len(about_soup.select('[data-pipe-mode]')) == 2
    assert len(about_soup.select('[data-mod-tile]')) == 7
    assert len(about_soup.select('[data-owasp-tile]')) == 10
    assert len(about_soup.select('.cap-meter')) == 4
    assert about_soup.select_one('details.about-reference-drawer') is not None

    # Verify Sun/Moon SVG theme toggle & Small UX Polish controls across pages
    assert about_soup.select_one('#theme-toggle-btn svg.theme-icon--sun') is not None
    assert about_soup.select_one('#theme-toggle-btn svg.theme-icon--moon') is not None
    assert about_soup.select_one('#theme-toggle-btn .theme-toggle-label') is not None
    assert len(about_soup.select('.mobile-bottom-nav__icon svg')) == 5

    home_soup = BeautifulSoup(home_html, 'html.parser')
    assert home_soup.select_one('#target-url-clear[data-clear-input="target-url-input"]') is not None
    assert BeautifulSoup(client.get('/repo-audit').data.decode('utf-8'), 'html.parser').select_one('#repo-url-clear[data-clear-input="repo-url-input"]') is not None
    assert BeautifulSoup(weak_html, 'html.parser').select_one('[data-copy-target="repo-ai-prompt-pre"] .svg-check-icon') is not None
    assert BeautifulSoup(client.get('/learn').data.decode('utf-8'), 'html.parser').select_one('.search-kbd-hint') is not None
    assert BeautifulSoup(client.get('/history').data.decode('utf-8'), 'html.parser').select_one('.history-search-wrap .search-kbd-hint') is not None

    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for img_name in ('about-3d-engine.jpg', 'about-3d-perimeter.jpg'):
        img_path = os.path.join(base_dir, 'static', 'img', img_name)
        assert os.path.isfile(img_path), f'Missing 3D visual {img_path}'
        size_bytes = os.path.getsize(img_path)
        assert 5000 < size_bytes <= 153600, f'Unexpected image size {size_bytes} for {img_name}'
