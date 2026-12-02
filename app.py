"""WebShield v1.0 Phase 1 Flask application and offline demo targets."""

from __future__ import annotations

from flask import Flask, Response, make_response, redirect, render_template, request, url_for
from markupsafe import escape
from werkzeug.serving import WSGIRequestHandler

import config
import db
from scanner import controller, load_knowledge


class WebShieldRequestHandler(WSGIRequestHandler):
    """Custom WSGI handler that removes default Werkzeug/Python version banners."""

    server_version = 'WebShield'
    sys_version = ''

    def send_header(self, keyword: str, value: str) -> None:
        if keyword.lower() == 'server' and hasattr(self, '_headers_buffer'):
            self._headers_buffer = [
                line
                for line in self._headers_buffer
                if not line.lower().startswith(b'server:')
            ]
        super().send_header(keyword, value)


def create_app(database_path: str | None = None) -> Flask:
    """Application factory creating and configuring the WebShield Flask app."""
    flask_app = Flask(__name__)
    flask_app.config['DATABASE_PATH'] = database_path or config.DATABASE_PATH
    db.init_db(db_path=flask_app.config['DATABASE_PATH'])

    def _apply_demo_weak_headers(resp: Response) -> Response:
        resp.headers['Server'] = 'Apache/2.4.49 (DemoWeak)'
        resp.headers['X-Powered-By'] = 'PHP/7.4.3'
        resp.headers['Access-Control-Allow-Origin'] = '*'
        return resp

    def _apply_demo_secure_headers(resp: Response) -> Response:
        resp.headers['Content-Security-Policy'] = "default-src 'self'"
        resp.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        resp.headers['X-Frame-Options'] = 'DENY'
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        resp.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        resp.headers['Permissions-Policy'] = 'geolocation=(), camera=(), microphone=()'
        resp.headers['Server'] = 'WebShield-Hardened'
        resp.headers.pop('X-Powered-By', None)
        return resp

    @flask_app.route('/', methods=['GET'])
    def index():
        knowledge = load_knowledge()
        modules = knowledge.get('modules', {})
        ordered_modules = [
            {'module_id': mod_id, **modules[mod_id]}
            for mod_id in sorted(modules.keys())
        ]
        return render_template('index.html', modules=ordered_modules)

    @flask_app.route('/scan', methods=['POST'])
    def run_audit_scan():
        target_url = (request.form.get('target_url') or '').strip()
        authorized_raw = (request.form.get('authorized') or '').strip().lower()
        is_authorized = authorized_raw in {'on', 'true', '1', 'yes'}

        if not is_authorized:
            return (
                render_template(
                    'error.html',
                    error_title='Authorization Required',
                    error_code='AUTH_GATE_BLOCKED',
                    error_message=(
                        'You must confirm explicit authorization to test the target URL '
                        'before WebShield can send any audit requests.'
                    ),
                    target_url=target_url,
                ),
                400,
            )

        try:
            scan_data = controller.run_scan(
                target_url,
                allow_localhost=config.ALLOW_LOCALHOST,
                db_path=flask_app.config['DATABASE_PATH'],
            )
        except controller.ScanExecutionError as exc:
            return (
                render_template(
                    'error.html',
                    error_title='Audit Target Rejected or Unreachable',
                    error_code='SCAN_BLOCKED_OR_FAILED',
                    error_message=str(exc),
                    target_url=target_url,
                ),
                400,
            )

        return redirect(url_for('scan_results', scan_id=scan_data['id']))

    @flask_app.route('/results/<int:scan_id>', methods=['GET'])
    def scan_results(scan_id: int):
        scan_data = db.get_scan(scan_id, db_path=flask_app.config['DATABASE_PATH'])
        if scan_data is None:
            return (
                render_template(
                    'error.html',
                    error_title='Scan Record Not Found',
                    error_code='SCAN_NOT_FOUND',
                    error_message=f'No audit record exists for scan ID #{scan_id}.',
                    target_url='',
                ),
                404,
            )
        return render_template('results.html', scan=scan_data)

    # ------------------------------------------------------------------
    # Built-in Offline Demo Target 1: /demo-weak (Grade F, Score < 40)
    # ------------------------------------------------------------------
    @flask_app.route('/demo-weak', methods=['GET', 'POST', 'OPTIONS'])
    def demo_weak():
        if request.method == 'OPTIONS':
            resp = make_response('', 204)
            resp.headers['Allow'] = 'GET, POST, PUT, DELETE, TRACE, OPTIONS'
            resp.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, TRACE, OPTIONS'
            return _apply_demo_weak_headers(resp)

        raw_query = request.args.get('ws_check', '')
        # Intentionally unescaped reflection on /demo-weak ONLY to verify Module 7 detection
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>DemoWeak — Intentionally Vulnerable Offline Target</title>
</head>
<body>
  <main>
    <h1>DemoWeak Offline Target</h1>
    <p>Intentionally misconfigured baseline target for WebShield Phase 1 verification.</p>
    <div id="echo-box">Search query: {raw_query}</div>
    <form method="POST" action="/demo-weak">
      <label for="username">Username</label>
      <input id="username" type="text" name="username" value="">
      <button type="submit">Submit Feedback</button>
    </form>
  </main>
</body>
</html>"""
        resp = make_response(html, 200)
        resp.headers['Content-Type'] = 'text/html; charset=utf-8'
        resp.headers.add('Set-Cookie', 'session_id=demo123; Path=/')
        return _apply_demo_weak_headers(resp)

    @flask_app.route('/demo-weak/.env', methods=['GET'])
    def demo_weak_env():
        body = (
            'APP_ENV=development\n'
            'DB_HOST=127.0.0.1\n'
            'DB_PASSWORD=demo_secret\n'
            'JWT_SECRET=demo_insecure_placeholder\n'
        )
        resp = make_response(body, 200)
        resp.headers['Content-Type'] = 'text/plain; charset=utf-8'
        return _apply_demo_weak_headers(resp)

    @flask_app.route('/demo-weak/.git/config', methods=['GET'])
    def demo_weak_git():
        body = (
            '[core]\n'
            '\trepositoryformatversion = 0\n'
            '\tfilemode = false\n'
            '\tbare = false\n'
        )
        resp = make_response(body, 200)
        resp.headers['Content-Type'] = 'text/plain; charset=utf-8'
        return _apply_demo_weak_headers(resp)

    @flask_app.route('/demo-weak/admin', methods=['GET'])
    def demo_weak_admin():
        body = '<html><body><h1>DemoWeak Admin Panel</h1><p>Unauthenticated admin dashboard.</p></body></html>'
        resp = make_response(body, 200)
        resp.headers['Content-Type'] = 'text/html; charset=utf-8'
        return _apply_demo_weak_headers(resp)

    @flask_app.route('/demo-weak/<path:subpath>', methods=['GET'])
    def demo_weak_not_found(subpath: str):
        resp = make_response(f'404 Not Found: /{escape(subpath)}', 404)
        resp.headers['Content-Type'] = 'text/plain; charset=utf-8'
        return _apply_demo_weak_headers(resp)

    # ------------------------------------------------------------------
    # Built-in Offline Demo Target 2: /demo-secure (Grade A, 90-100/100)
    # ------------------------------------------------------------------
    @flask_app.route('/demo-secure', methods=['GET', 'HEAD', 'OPTIONS'])
    def demo_secure():
        if request.method == 'OPTIONS':
            resp = make_response('', 204)
            resp.headers['Allow'] = 'GET, HEAD, OPTIONS'
            return _apply_demo_secure_headers(resp)

        safe_query = escape(request.args.get('ws_check', ''))
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>DemoSecure — Hardened Offline Target</title>
</head>
<body>
  <main>
    <h1>DemoSecure Hardened Target</h1>
    <p>Hardened baseline target with CSP, HSTS, CSRF protection, and strict cookie flags.</p>
    <div id="echo-box">Search query: {safe_query}</div>
    <form method="POST" action="/demo-secure">
      <input type="hidden" name="csrf_token" value="demo_secure_token_9821">
      <label for="username">Username</label>
      <input id="username" type="text" name="username" value="">
      <button type="submit">Submit Feedback</button>
    </form>
  </main>
</body>
</html>"""
        resp = make_response(html, 200)
        resp.headers['Content-Type'] = 'text/html; charset=utf-8'
        resp.headers.add(
            'Set-Cookie',
            'session_id=hardened999; HttpOnly; Secure; SameSite=Strict; Path=/demo-secure',
        )
        return _apply_demo_secure_headers(resp)

    @flask_app.route('/demo-secure/.well-known/security.txt', methods=['GET'])
    def demo_secure_security_txt():
        body = (
            'Contact: mailto:security@webshield-demo.local\n'
            'Preferred-Languages: en\n'
            'Expires: 2027-12-31T23:59:59Z\n'
        )
        resp = make_response(body, 200)
        resp.headers['Content-Type'] = 'text/plain; charset=utf-8'
        return _apply_demo_secure_headers(resp)

    @flask_app.route('/demo-secure/<path:subpath>', methods=['GET'])
    def demo_secure_not_found(subpath: str):
        resp = make_response(f'404 Not Found: /{escape(subpath)}', 404)
        resp.headers['Content-Type'] = 'text/plain; charset=utf-8'
        return _apply_demo_secure_headers(resp)

    return flask_app


app = create_app()


if __name__ == '__main__':
    app.run(
        host='127.0.0.1',
        port=5000,
        debug=True,
        threaded=True,
        request_handler=WebShieldRequestHandler,
    )
