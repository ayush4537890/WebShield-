"""WebShield v2.0 Flask application, SSE streaming endpoints, reports, history, and offline demos."""

from __future__ import annotations

import json
import logging
import math
import os
import queue
import threading
import urllib.parse
from typing import Any

from flask import (
    Flask,
    Response,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_from_directory,
    stream_with_context,
    url_for,
)
from markupsafe import escape
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.serving import WSGIRequestHandler

import config
import db
from reports.html_report import generate_html_report
from reports.json_report import generate_json_report
from reports.model import (
    build_comparison_view,
    build_history_charts,
    build_results_view,
    get_learn_labs,
    sanitize_download_filename,
)
from reports.pdf_report import generate_pdf_report
from scanner import controller, load_concepts, load_knowledge
from scanner.events import EVENT_SCAN_ERROR, TERMINAL_EVENTS
from scanner.issue_keys import ALL_ISSUE_KEYS, ISSUE_KEYS_BY_MODULE
from scanner.jobs import iter_sse_stream, job_manager
from scanner.repo_audit import audit_github_repo, run_demo_repo_audit
from scanner.validator import validate_target_url

logger = logging.getLogger(__name__)

HISTORY_MESSAGES = {
    'deleted': 'Scan record and all associated findings were permanently deleted.',
    'not_found': 'The requested scan record could not be found.',
}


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


def _is_demo_path(path: str | None) -> bool:
    """Return True when the request targets /demo-weak or /demo-secure."""
    p = path or '/'
    return (
        p == '/demo-weak'
        or p.startswith('/demo-weak/')
        or p == '/demo-secure'
        or p.startswith('/demo-secure/')
    )


def _extract_host_hostname(host_header: str) -> str:
    """Safely parse the hostname portion (port stripped) of an HTTP Host header."""
    raw = (host_header or '').strip()
    if not raw or '/' in raw or '@' in raw:
        return ''
    try:
        parsed = urllib.parse.urlsplit(f'http://{raw}')
        return (parsed.hostname or '').lower()
    except ValueError:
        return ''


def _is_allowed_hostname(hostname: str) -> bool:
    """Allow configured hostnames locally, plus Vercel preview/production domains on Vercel."""
    if not hostname:
        return False
    if hostname in config.ALLOWED_HOSTNAMES:
        return True
    if config.IS_VERCEL and hostname.endswith('.vercel.app'):
        return True
    return False


def _is_same_origin_post() -> bool:
    """Validate Sec-Fetch-Site and Origin on state-changing non-demo POST requests."""
    sec_fetch = (request.headers.get('Sec-Fetch-Site') or '').strip().lower()
    if sec_fetch == 'cross-site':
        return False

    origin = request.headers.get('Origin')
    if origin is None:
        return True

    cleaned_origin = origin.strip()
    if not cleaned_origin:
        return False
    if cleaned_origin.lower() == 'null':
        # Browsers with Referrer-Policy: no-referrer send Origin: null alongside
        # Sec-Fetch-Site: same-origin on same-origin HTML <form method="POST"> submissions.
        return sec_fetch == 'same-origin'

    try:
        orig_parsed = urllib.parse.urlsplit(cleaned_origin)
        orig_port = orig_parsed.port
    except ValueError:
        return False

    orig_scheme = orig_parsed.scheme.lower()
    if config.IS_VERCEL and orig_scheme != 'https':
        return False

    orig_netloc = orig_parsed.netloc.lower()
    req_scheme = (request.scheme or 'http').lower()
    req_netloc = (request.host or '').lower()
    if orig_scheme == req_scheme and orig_netloc == req_netloc:
        return True

    if config.IS_VERCEL and orig_scheme == 'https' and orig_port in (None, 443):
        orig_host = (orig_parsed.hostname or '').lower()
        orig_env = request.environ.get('werkzeug.proxy_fix.orig') or {}
        request_hosts = {
            _extract_host_hostname(request.host),
            _extract_host_hostname(request.headers.get('X-Forwarded-Host', '')),
            _extract_host_hostname(request.headers.get('X-Vercel-Deployment-Url', '')),
            _extract_host_hostname(str(orig_env.get('HTTP_HOST') or '')),
            *(config.ALLOWED_HOSTNAMES - {'127.0.0.1', 'localhost'}),
        }
        request_hosts.discard('')
        if orig_host and _is_allowed_hostname(orig_host):
            if orig_host in request_hosts or sec_fetch == 'same-origin':
                return True

    return False


def _parse_scan_payload() -> tuple[str, Any]:
    """Extract target_url and authorized flag from JSON or form POST payload."""
    if request.is_json:
        payload = request.get_json(silent=True) or {}
        return str(payload.get('target_url') or '').strip(), payload.get('authorized')
    return (request.form.get('target_url') or '').strip(), request.form.get('authorized')


def _validate_scan_submission(
    target_url: str,
    authorized_raw: Any,
) -> tuple[bool, str, str]:
    """Shared validation for both /scan and /scan/start: auth gate -> URL syntax -> DNS/SSRF."""
    if isinstance(authorized_raw, bool):
        is_authorized = authorized_raw
    else:
        is_authorized = str(authorized_raw or '').strip().lower() in {'on', 'true', '1', 'yes'}

    if not is_authorized:
        return (
            False,
            '',
            'You must confirm explicit authorization to test the target URL '
            'before WebShield can send any audit requests.',
        )

    is_valid, normalized_url, err_msg = validate_target_url(
        target_url,
        allow_localhost=config.ALLOW_LOCALHOST,
    )
    if not is_valid:
        if config.IS_VERCEL and 'blocked by policy' in err_msg.lower():
            return (
                False,
                '',
                'A cloud website cannot scan localhost on your computer directly. '
                'Expose your local port with a free tunnel (cloudflared tunnel --url http://localhost:3000) '
                'OR run WebShield locally on your PC (python app.py).',
            )
        return False, '', err_msg
    return True, normalized_url, ''


BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def create_app(database_path: str | None = None) -> Flask:
    """Application factory creating and configuring the WebShield Flask app."""
    flask_app = Flask(
        __name__,
        template_folder=os.path.join(BASE_DIR, 'templates'),
        static_folder=os.path.join(BASE_DIR, 'static'),
    )
    flask_app.config['DATABASE_PATH'] = database_path
    if config.IS_VERCEL or os.environ.get('WEBSHIELD_TRUST_PROXY', '').strip().lower() in {'1', 'true', 'yes'}:
        flask_app.wsgi_app = ProxyFix(flask_app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)
    db.init_db(db_path=database_path)

    def _db_path() -> str | None:
        return flask_app.config.get('DATABASE_PATH')

    def _render_error(
        title: str,
        code: str,
        message: str,
        status_code: int,
        target_url: str = '',
        show_localhost_cloud_help: bool = False,
    ) -> tuple[str, int]:
        return (
            render_template(
                'error.html',
                error_title=title,
                error_code=code,
                error_message=message,
                target_url=target_url,
                show_localhost_cloud_help=show_localhost_cloud_help,
            ),
            status_code,
        )

    @flask_app.before_request
    def _enforce_host_and_origin_guards():
        if _is_demo_path(request.path):
            return None

        hostname = _extract_host_hostname(request.host)
        if not _is_allowed_hostname(hostname):
            return _render_error(
                'Host Not Allowed',
                'HOST_NOT_ALLOWED',
                'This local WebShield instance only accepts requests for allowed local hostnames.',
                400,
            )
        return None

    @flask_app.after_request
    def _apply_security_headers(resp: Response) -> Response:
        if _is_demo_path(request.path):
            return resp

        resp.headers['X-Content-Type-Options'] = 'nosniff'
        resp.headers['X-Frame-Options'] = 'DENY'
        resp.headers['Referrer-Policy'] = 'no-referrer'

        if (
            request.path == '/scan/start'
            or request.path.startswith('/scan/stream/')
            or (request.path.startswith('/scan/') and '/report.' in request.path)
        ):
            if request.path.startswith('/scan/stream/'):
                resp.headers['Cache-Control'] = 'no-cache, no-store, no-transform'
            else:
                resp.headers['Cache-Control'] = 'no-store'

        return resp

    @flask_app.errorhandler(400)
    def handle_400(err):  # noqa: ARG001
        return _render_error(
            'Bad Request',
            'HTTP_400',
            'The request could not be processed because required parameters were missing or invalid.',
            400,
        )

    @flask_app.errorhandler(403)
    def handle_403(err):  # noqa: ARG001
        return _render_error(
            'Forbidden Origin',
            'HTTP_403',
            'Cross-origin state-changing requests are blocked by WebShield origin protection.',
            403,
        )

    @flask_app.errorhandler(404)
    def handle_404(err):  # noqa: ARG001
        return _render_error(
            'Page Not Found',
            'HTTP_404',
            'The requested WebShield route or audit record does not exist.',
            404,
        )

    @flask_app.errorhandler(405)
    def handle_405(err):  # noqa: ARG001
        return _render_error(
            'Method Not Allowed',
            'HTTP_405',
            'The HTTP method used is not supported for this WebShield endpoint.',
            405,
        )

    @flask_app.errorhandler(500)
    def handle_500(err):
        logger.exception('Unhandled server error: %s', err)
        return _render_error(
            'Internal Server Error',
            'HTTP_500',
            'WebShield encountered an unexpected internal error while processing your request.',
            500,
        )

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
        prefill_target = (request.args.get('target') or '').strip()
        return render_template(
            'index.html',
            modules=ordered_modules,
            prefill_target=prefill_target,
            serverless_mode=config.SERVERLESS_MODE,
        )

    @flask_app.route('/favicon.ico', methods=['GET'])
    def favicon():
        return send_from_directory(
            flask_app.static_folder or os.path.join(BASE_DIR, 'static'),
            'favicon.svg',
            mimetype='image/svg+xml',
        )

    @flask_app.route('/scan', methods=['POST'])
    def run_audit_scan():
        if not _is_same_origin_post():
            return _render_error(
                'Cross-Origin Request Blocked',
                'ORIGIN_CHECK_FAILED',
                'Cross-origin POST requests to /scan are not permitted.',
                403,
            )

        target_url = (request.form.get('target_url') or '').strip()
        authorized_raw = request.form.get('authorized')
        ok, normalized_url, err_msg = _validate_scan_submission(target_url, authorized_raw)

        if not ok:
            code = 'AUTH_GATE_BLOCKED' if 'authorization' in err_msg.lower() else 'SCAN_BLOCKED_OR_FAILED'
            title = 'Authorization Required' if code == 'AUTH_GATE_BLOCKED' else 'Audit Target Rejected or Unreachable'
            show_local_help = config.IS_VERCEL and 'cannot scan localhost' in err_msg.lower()
            return _render_error(
                title,
                code,
                err_msg,
                400,
                target_url=target_url,
                show_localhost_cloud_help=show_local_help,
            )

        try:
            scan_data = controller.run_scan(
                normalized_url,
                allow_localhost=config.ALLOW_LOCALHOST,
                db_path=_db_path(),
            )
        except controller.ScanExecutionError as exc:
            return _render_error(
                'Audit Target Rejected or Unreachable',
                'SCAN_BLOCKED_OR_FAILED',
                str(exc),
                400,
                target_url=target_url,
            )

        return redirect(url_for('scan_results', scan_id=scan_data['id']))

    @flask_app.route('/scan/start', methods=['POST'])
    def start_live_scan():
        if not _is_same_origin_post():
            return (
                jsonify({'ok': False, 'error': 'Cross-origin requests are not allowed.'}),
                403,
            )

        target_url, authorized_raw = _parse_scan_payload()

        ok, normalized_url, err_msg = _validate_scan_submission(target_url, authorized_raw)
        if not ok:
            return jsonify({'ok': False, 'error': err_msg}), 400

        job = job_manager.start_background_scan(
            normalized_url,
            controller.run_scan,
            allow_localhost=config.ALLOW_LOCALHOST,
            db_path=_db_path(),
            scan_error_cls=controller.ScanExecutionError,
        )
        if job is None:
            resp = jsonify(
                {
                    'ok': False,
                    'error': f'Maximum of {config.SCAN_MAX_CONCURRENT_JOBS} concurrent scans already running. Retry shortly.',
                }
            )
            resp.status_code = 429
            resp.headers['Retry-After'] = '5'
            return resp

        return jsonify(
            {
                'ok': True,
                'job_id': job.id,
                'stream_url': url_for('stream_scan_job', job_id=job.id),
            }
        )

    @flask_app.route('/scan/stream/<job_id>', methods=['GET'])
    def stream_scan_job(job_id: str):
        job = job_manager.get(job_id)
        if job is None:
            return jsonify({'ok': False, 'error': 'Scan job not found or expired.'}), 404

        raw_last_id = (request.headers.get('Last-Event-ID') or '').strip()
        try:
            last_event_id = max(0, int(raw_last_id)) if raw_last_id else 0
        except ValueError:
            last_event_id = 0

        headers = {
            'Cache-Control': 'no-cache, no-store, no-transform',
            'X-Accel-Buffering': 'no',
            'Connection': 'keep-alive',
        }
        return Response(
            stream_with_context(iter_sse_stream(job, last_event_id=last_event_id)),
            mimetype='text/event-stream',
            headers=headers,
        )

    @flask_app.route('/scan/stream', methods=['POST'])
    def stream_single_request_scan():
        """Run and stream scan progress within one HTTP request (serverless-compatible)."""
        if not _is_same_origin_post():
            return (
                jsonify({'ok': False, 'error': 'Cross-origin requests are not allowed.'}),
                403,
            )

        target_url, authorized_raw = _parse_scan_payload()
        ok, normalized_url, err_msg = _validate_scan_submission(target_url, authorized_raw)
        if not ok:
            return jsonify({'ok': False, 'error': err_msg}), 400

        db_path_val = _db_path()
        allow_local = config.ALLOW_LOCALHOST
        event_queue: queue.Queue[tuple[str, dict[str, Any]] | None] = queue.Queue()

        def _progress(ev_name: str, ev_data: dict[str, Any]) -> None:
            event_queue.put((ev_name, ev_data))

        def _worker() -> None:
            try:
                controller.run_scan(
                    normalized_url,
                    allow_localhost=allow_local,
                    db_path=db_path_val,
                    progress=_progress,
                )
            except controller.ScanExecutionError as exc:
                _progress(EVENT_SCAN_ERROR, {'code': 'SCAN_FAILED', 'message': str(exc)})
            except Exception:
                logger.exception('Unexpected error in /scan/stream for %s', normalized_url)
                _progress(
                    EVENT_SCAN_ERROR,
                    {
                        'code': 'INTERNAL_ERROR',
                        'message': 'An unexpected error occurred while running the audit.',
                    },
                )
            finally:
                event_queue.put(None)

        def _generate():
            worker = threading.Thread(target=_worker, daemon=True)
            worker.start()
            while True:
                try:
                    item = event_queue.get(timeout=config.SSE_HEARTBEAT_SECONDS)
                except queue.Empty:
                    yield '{"event":"ping","data":{}}\n'
                    continue
                if item is None:
                    break
                ev_name, ev_data = item
                yield json.dumps({'event': ev_name, 'data': ev_data}) + '\n'
                if ev_name in TERMINAL_EVENTS:
                    break

        return Response(
            stream_with_context(_generate()),
            mimetype='application/x-ndjson',
            headers={
                'Cache-Control': 'no-cache, no-store, no-transform',
                'X-Accel-Buffering': 'no',
            },
        )

    @flask_app.route('/results/<int:scan_id>', methods=['GET'])
    def scan_results(scan_id: int):
        view_data = build_results_view(scan_id, db_path=_db_path())
        if view_data is None:
            return _render_error(
                'Scan Record Not Found',
                'SCAN_NOT_FOUND',
                f'No audit record exists for scan ID #{scan_id}.',
                404,
            )
        return render_template('results.html', **view_data)

    @flask_app.route('/history', methods=['GET'])
    def scan_history():
        raw_page = request.args.get('page', '1')
        try:
            page = max(1, int(raw_page))
        except (TypeError, ValueError):
            page = 1

        q = (request.args.get('q') or '').strip()[: config.HISTORY_MAX_QUERY_LEN]
        raw_grade = (request.args.get('grade') or '').strip().upper()
        grade = raw_grade if raw_grade in db.VALID_GRADES else ''

        msg_code = (request.args.get('msg') or '').strip()
        banner_msg = HISTORY_MESSAGES.get(msg_code)

        per_page = config.HISTORY_PAGE_SIZE
        scans, total = db.list_scans(
            page=page,
            per_page=per_page,
            q=q,
            grade=grade,
            db_path=_db_path(),
        )
        total_pages = max(1, math.ceil(total / per_page)) if total > 0 else 1
        if page > total_pages and total > 0:
            page = total_pages
            scans, total = db.list_scans(
                page=page,
                per_page=per_page,
                q=q,
                grade=grade,
                db_path=_db_path(),
            )

        stats = db.history_stats(db_path=_db_path())
        trend_series = db.get_trend_series(limit=14, target_filter=q, db_path=_db_path())
        compare_pairs = db.get_target_compare_pairs(db_path=_db_path())
        history_charts = build_history_charts(stats, trend_series)
        return render_template(
            'history.html',
            scans=scans,
            total=total,
            page=page,
            total_pages=total_pages,
            q=q,
            grade=grade,
            banner_msg=banner_msg,
            banner_code=msg_code if banner_msg else '',
            stats=stats,
            history_charts=history_charts,
            compare_pairs=compare_pairs,
        )

    @flask_app.route('/history/compare', methods=['GET'])
    def compare_scans():
        raw_a = (request.args.get('a') or '').strip()
        raw_b = (request.args.get('b') or '').strip()
        try:
            id_a = int(raw_a)
            id_b = int(raw_b)
        except (TypeError, ValueError):
            return _render_error(
                'Invalid Comparison Request',
                'COMPARE_INVALID_IDS',
                'Select two valid scan records to compare side by side.',
                400,
            )

        if id_a <= 0 or id_b <= 0:
            return _render_error(
                'Invalid Comparison Request',
                'COMPARE_INVALID_IDS',
                'Scan comparison IDs must be positive integers.',
                400,
            )

        comp = build_comparison_view(id_a, id_b, db_path=_db_path())
        if comp is None:
            return _render_error(
                'Scan Record Not Found',
                'SCAN_NOT_FOUND',
                'One or both selected audit records no longer exist.',
                404,
            )
        return render_template('compare.html', **comp)

    @flask_app.route('/history/<int:scan_id>/delete', methods=['POST'])
    def delete_history_scan(scan_id: int):
        if not _is_same_origin_post():
            return _render_error(
                'Cross-Origin Request Blocked',
                'ORIGIN_CHECK_FAILED',
                'Cross-origin POST requests to delete history items are not permitted.',
                403,
            )

        deleted = db.delete_scan(scan_id, db_path=_db_path())
        msg_code = 'deleted' if deleted else 'not_found'
        return redirect(url_for('scan_history', msg=msg_code), code=303)

    @flask_app.route('/learn', methods=['GET'])
    def learn_concepts():
        concepts_data = load_concepts()
        modules_dict = concepts_data.get('modules', {})
        ordered_modules = [
            {'module_id': mod_id, **modules_dict[mod_id]}
            for mod_id in sorted(modules_dict.keys())
        ]
        glossary = sorted(
            concepts_data.get('glossary', []),
            key=lambda item: str(item.get('term', '')).lower(),
        )
        return render_template(
            'learn.html',
            modules=ordered_modules,
            glossary=glossary,
            labs=get_learn_labs(),
        )

    @flask_app.route('/repo-audit', methods=['GET', 'POST'])
    def repo_audit():
        if request.method == 'POST':
            if not _is_same_origin_post():
                return _render_error(
                    'Cross-Origin Request Blocked',
                    'ORIGIN_CHECK_FAILED',
                    'Cross-origin POST requests to /repo-audit are not permitted.',
                    403,
                )

            demo_mode = (request.form.get('demo_mode') or '').strip().lower()
            if demo_mode in ('weak', 'secure'):
                report = run_demo_repo_audit(demo_mode)
                return render_template(
                    'repo_audit.html',
                    repo_url=report['repo_url'],
                    report=report,
                    error_msg='',
                    max_files=config.REPO_AUDIT_MAX_FILES,
                )

            repo_url = (request.form.get('repo_url') or '').strip()
            authorized_raw = request.form.get('authorized')
            is_authorized = str(authorized_raw or '').strip().lower() in {'on', 'true', '1', 'yes'}
            if not is_authorized:
                return (
                    render_template(
                        'repo_audit.html',
                        repo_url=repo_url,
                        report=None,
                        error_msg='Please confirm permission to audit this public repository before WebShield fetches GitHub files.',
                        max_files=config.REPO_AUDIT_MAX_FILES,
                    ),
                    400,
                )

            ok, report, err_msg = audit_github_repo(repo_url)
            if not ok or report is None:
                return (
                    render_template(
                        'repo_audit.html',
                        repo_url=repo_url,
                        report=None,
                        error_msg=err_msg,
                        max_files=config.REPO_AUDIT_MAX_FILES,
                    ),
                    400,
                )

            return render_template(
                'repo_audit.html',
                repo_url=report['repo_url'],
                report=report,
                error_msg='',
                max_files=config.REPO_AUDIT_MAX_FILES,
            )

        prefill_repo = (request.args.get('repo') or '').strip()
        return render_template(
            'repo_audit.html',
            repo_url=prefill_repo,
            report=None,
            error_msg='',
            max_files=config.REPO_AUDIT_MAX_FILES,
        )

    @flask_app.route('/about', methods=['GET'])
    def about_project():
        knowledge = load_knowledge()
        concepts_data = load_concepts()
        modules_dict = knowledge.get('modules', {})
        max_ded_map = {
            '01_tls_ssl': 20,
            '02_http_headers': 20,
            '03_cookie_security': 20,
            '04_cors_methods': 20,
            '05_exposed_paths': 20,
            '06_version_disclosure': 10,
            '07_forms_hygiene': 20,
        }
        short_labels = {
            '01_tls_ssl': 'TLS / SSL',
            '02_http_headers': 'HTTP Headers',
            '03_cookie_security': 'Cookies',
            '04_cors_methods': 'CORS & Methods',
            '05_exposed_paths': 'Exposed Paths',
            '06_version_disclosure': 'Server Banners',
            '07_forms_hygiene': 'Forms & SRI',
        }
        ordered_modules = []
        for mod_id in sorted(modules_dict.keys()):
            mod_meta = modules_dict[mod_id]
            rc = len(ISSUE_KEYS_BY_MODULE.get(mod_id, ()))
            ordered_modules.append(
                {
                    'module_id': mod_id,
                    'module_num': mod_id[:2],
                    'short_label': short_labels.get(mod_id, mod_meta.get('module_name', mod_id)),
                    'short_owasp': str(mod_meta.get('owasp_category', '')).split(' - ')[0],
                    'rule_count': rc,
                    'rule_pct': round((rc / 7.0) * 100),
                    'max_deduction': max_ded_map.get(mod_id, 20),
                    **mod_meta,
                }
            )

        owasp_rows = [
            {
                'code': 'A02:2025',
                'name': 'Security Misconfiguration',
                'coverage': 'Modules 02, 03, 04, 05, 06 — Security headers, cookies, CORS/OPTIONS, Soft-404 filtered paths, server banners.',
            },
            {
                'code': 'A03:2025',
                'name': 'Software Supply Chain Failures',
                'coverage': 'Module 07 — Passive outdated jQuery/Bootstrap/Lodash advisory signatures & third-party CDN risk cues.',
            },
            {
                'code': 'A04:2025',
                'name': 'Cryptographic Failures',
                'coverage': 'Module 01 + Repo Scan — TLS 1.2/1.3 cipher checks, X.509 trust/expiry, HTTP->HTTPS redirects, plus exposed keys.',
            },
            {
                'code': 'A05:2025',
                'name': 'Injection / CSRF Hygiene',
                'coverage': 'Module 07 — POST form anti-CSRF token presence + benign single-canary HTML reflection check.',
            },
            {
                'code': 'A08:2025',
                'name': 'Software or Data Integrity Failures',
                'coverage': 'Module 07 — External <script src> Subresource Integrity (SRI integrity="") audit.',
            },
            {
                'code': 'A10:2025',
                'name': 'Mishandled Exceptional Conditions',
                'coverage': 'Module 05 — Passive error/stack-trace signature detection (Werkzeug, Django, PHP, SQLSTATE) on 404 probes.',
            },
        ]

        owasp_matrix = [
            {
                'code': 'A01:2025',
                'name': 'Broken Access Control',
                'state': 'boundary',
                'badge': 'BOUNDARY',
                'modules': 'Out of Scope',
                'note': 'Requires authenticated multi-user logins and session roles.',
            },
            {
                'code': 'A02:2025',
                'name': 'Security Misconfiguration',
                'state': 'active',
                'badge': 'ACTIVE',
                'modules': 'Mod 02 · 03 · 04 · 05 · 06',
                'note': 'Audits headers, cookies, CORS/OPTIONS, Soft-404 paths, and server banners.',
            },
            {
                'code': 'A03:2025',
                'name': 'Software Supply Chain',
                'state': 'active',
                'badge': 'ACTIVE',
                'modules': 'Mod 07',
                'note': 'Detects passive outdated JS library signatures (jQuery, Bootstrap, Lodash).',
            },
            {
                'code': 'A04:2025',
                'name': 'Cryptographic Failures',
                'state': 'active',
                'badge': 'ACTIVE',
                'modules': 'Mod 01 + Repo Scan',
                'note': 'Verifies TLS 1.2/1.3, certificate trust/expiry, redirects, and private keys.',
            },
            {
                'code': 'A05:2025',
                'name': 'Injection / CSRF Hygiene',
                'state': 'active',
                'badge': 'ACTIVE',
                'modules': 'Mod 07',
                'note': 'Checks POST form CSRF tokens and benign GET canary HTML encoding.',
            },
            {
                'code': 'A06:2025',
                'name': 'Insecure Design',
                'state': 'boundary',
                'badge': 'BOUNDARY',
                'modules': 'Out of Scope',
                'note': 'Architecture threat modeling requires human review.',
            },
            {
                'code': 'A07:2025',
                'name': 'Authentication Failures',
                'state': 'boundary',
                'badge': 'BOUNDARY',
                'modules': 'Out of Scope',
                'note': 'Passive audit intentionally skips brute-force or credential attacks.',
            },
            {
                'code': 'A08:2025',
                'name': 'Software & Data Integrity',
                'state': 'active',
                'badge': 'ACTIVE',
                'modules': 'Mod 07',
                'note': 'Verifies external <script src> Subresource Integrity (SRI) attributes.',
            },
            {
                'code': 'A09:2025',
                'name': 'Security Logging & Alerting',
                'state': 'boundary',
                'badge': 'BOUNDARY',
                'modules': 'Out of Scope',
                'note': 'Server-side logs are internal to hosting infrastructure.',
            },
            {
                'code': 'A10:2025',
                'name': 'Mishandled Exceptions',
                'state': 'active',
                'badge': 'ACTIVE',
                'modules': 'Mod 05',
                'note': 'Detects Werkzeug, Django, PHP Fatal, and SQLSTATE stack leaks on 404.',
            },
        ]

        pipeline_modes = {
            'website': {
                'title': 'Live Website Audit Flow',
                'subtitle': 'Non-intrusive surface inspection capped at 20 requests and 6s timeout.',
                'steps': [
                    {
                        'num': '01',
                        'title': 'Auth & URL Gate',
                        'badge': 'SAME-ORIGIN',
                        'trace': 'post /scan/start -> authorized=true · scheme=https:// validated',
                        'detail': 'Confirms explicit test consent and strips fragments or embedded @ creds.',
                    },
                    {
                        'num': '02',
                        'title': 'SSRF & IP Guard',
                        'badge': 'DNS BLOCK',
                        'trace': 'validate_target_url -> 169.254.169.254 / 0.0.0.0 / localhost [BLOCKED]',
                        'detail': 'Re-validates DNS and every redirect hop against private & metadata ranges.',
                    },
                    {
                        'num': '03',
                        'title': '7 Passive Probes',
                        'badge': 'MAX 20 REQ',
                        'trace': 'audit 01..07 -> TLS 1.3 OK · CSP missing · Soft-404 filtered -> 20 req cap',
                        'detail': 'Runs 7 read-only modules with Custom-404 noise filtering and SSE logs.',
                    },
                    {
                        'num': '04',
                        'title': 'Redact & Remediate',
                        'badge': '4 STACKS + AI',
                        'trace': 'redact(evidence) -> grade B (82/100) -> Nginx/Flask snippet + PDF ready',
                        'detail': 'Masks tokens in exports and outputs 4-stack code fixes & AI prompts.',
                    },
                ],
            },
            'repo': {
                'title': 'GitHub Repo Secret Flow',
                'subtitle': 'SSRF-guarded public repository check for .env files & leaked keys.',
                'steps': [
                    {
                        'num': '01',
                        'title': 'GitHub Allowlist',
                        'badge': 'HTTPS ONLY',
                        'trace': 'parse_github_repo_url -> https://github.com/owner/repo normalized',
                        'detail': 'Permits only https://github.com/<owner>/<repo>; rejects custom ports & IPs.',
                    },
                    {
                        'num': '02',
                        'title': 'Layer A Tree Check',
                        'badge': '.GITIGNORE',
                        'trace': 'git/trees/main -> .env flagged · certs/*.key flagged · .gitignore checked',
                        'detail': 'Scans committed tree paths while ignoring safe .env.example templates.',
                    },
                    {
                        'num': '03',
                        'title': 'Layer B Key Scan',
                        'badge': 'TOP 15 FILES',
                        'trace': 'raw.githubusercontent -> config.py scanned (placeholders skipped)',
                        'detail': 'Inspects up to 15 priority text files (<100 KB) for AI/cloud/DB key literals.',
                    },
                    {
                        'num': '04',
                        'title': 'Mask & AI Cleanup',
                        'badge': 'ZERO RAW ECHO',
                        'trace': 'mask_secret -> AIza****...9k2Q -> 4-step cleanup + AI prompt generated',
                        'detail': 'Redacts every match immediately so full keys never touch HTML or storage.',
                    },
                ],
            },
        }

        capability_meters = [
            {
                'label': 'Read-Only Safety (Zero Exploit Payloads)',
                'value_label': '100% Passive',
                'pct': 100,
                'tone': 'emerald',
            },
            {
                'label': 'Mandatory Secret & Token Masking',
                'value_label': '100% Redacted',
                'pct': 100,
                'tone': 'cyan',
            },
            {
                'label': 'Active Attack / Brute-Force Fuzzing',
                'value_label': '0% Intentional',
                'pct': 0,
                'tone': 'amber',
            },
            {
                'label': 'Private Repo / Auth Portal Crawling',
                'value_label': '0% Public-Only',
                'pct': 0,
                'tone': 'amber',
            },
        ]

        stats = {
            'web_modules': len(ordered_modules),
            'issue_rules': len(ALL_ISSUE_KEYS),
            'owasp_categories': len(owasp_rows),
            'glossary_terms': len(concepts_data.get('glossary', [])),
            'fix_stacks': 4,
            'max_requests': config.MAX_REQUESTS_PER_SCAN,
            'max_repo_files': config.REPO_AUDIT_MAX_FILES,
        }
        return render_template(
            'about.html',
            modules=ordered_modules,
            owasp_rows=owasp_rows,
            owasp_matrix=owasp_matrix,
            pipeline_modes=pipeline_modes,
            capability_meters=capability_meters,
            stats=stats,
            serverless_mode=config.SERVERLESS_MODE,
        )

    @flask_app.route('/scan/<int:scan_id>/report.json', methods=['GET'])
    def download_report_json(scan_id: int):
        payload, model = generate_json_report(scan_id, db_path=_db_path())
        if payload is None or model is None:
            return _render_error(
                'Scan Record Not Found',
                'SCAN_NOT_FOUND',
                f'No audit record exists for scan ID #{scan_id}.',
                404,
            )
        filename = sanitize_download_filename(model['scan']['target_url'], scan_id, 'json')
        resp = make_response(payload, 200)
        resp.headers['Content-Type'] = 'application/json; charset=utf-8'
        resp.headers['Content-Disposition'] = f'attachment; filename={filename}'
        return resp

    @flask_app.route('/scan/<int:scan_id>/report.html', methods=['GET'])
    def download_report_html(scan_id: int):
        html, model = generate_html_report(scan_id, db_path=_db_path())
        if html is None or model is None:
            return _render_error(
                'Scan Record Not Found',
                'SCAN_NOT_FOUND',
                f'No audit record exists for scan ID #{scan_id}.',
                404,
            )
        filename = sanitize_download_filename(model['scan']['target_url'], scan_id, 'html')
        disposition = 'inline' if request.args.get('inline') == '1' else 'attachment'
        resp = make_response(html, 200)
        resp.headers['Content-Type'] = 'text/html; charset=utf-8'
        resp.headers['Content-Disposition'] = f'{disposition}; filename={filename}'
        return resp

    @flask_app.route('/scan/<int:scan_id>/report.pdf', methods=['GET'])
    def download_report_pdf(scan_id: int):
        try:
            pdf_bytes, model = generate_pdf_report(scan_id, db_path=_db_path())
        except Exception:
            logger.exception('PDF generation failed for scan_id=%s', scan_id)
            return _render_error(
                'Report Generation Failed',
                'PDF_BUILD_ERROR',
                'WebShield could not generate the PDF report for this scan.',
                500,
            )

        if pdf_bytes is None or model is None:
            return _render_error(
                'Scan Record Not Found',
                'SCAN_NOT_FOUND',
                f'No audit record exists for scan ID #{scan_id}.',
                404,
            )

        filename = sanitize_download_filename(model['scan']['target_url'], scan_id, 'pdf')
        disposition = 'inline' if request.args.get('inline') == '1' else 'attachment'
        resp = make_response(pdf_bytes, 200)
        resp.headers['Content-Type'] = 'application/pdf'
        resp.headers['Content-Disposition'] = f'{disposition}; filename={filename}'
        return resp

    @flask_app.route('/badge/<int:scan_id>.svg', methods=['GET'])
    def scan_badge_svg(scan_id: int):
        scan = db.get_scan(scan_id, db_path=_db_path())
        if scan is None:
            svg_404 = (
                '<svg xmlns="http://www.w3.org/2000/svg" width="166" height="20" role="img" '
                'aria-label="WebShield: not found"><title>WebShield: not found</title>'
                '<rect width="74" height="20" rx="3" fill="#1e293b"/>'
                '<rect x="74" width="92" height="20" rx="3" fill="#64748b"/>'
                '<g fill="#ffffff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
                '<text x="37" y="14" font-weight="700">WebShield</text>'
                '<text x="120" y="14">not found</text></g></svg>'
            )
            resp = make_response(svg_404, 404)
            resp.headers['Content-Type'] = 'image/svg+xml; charset=utf-8'
            return resp

        score = max(0, min(100, int(scan.get('score', 0))))
        raw_grade = str(scan.get('grade', 'F')).strip().upper()[:1]
        grade = raw_grade if raw_grade in ('A', 'B', 'C', 'D', 'F') else 'F'
        grade_colors = {
            'A': '#059669',
            'B': '#10b981',
            'C': '#d97706',
            'D': '#ea580c',
            'F': '#dc2626',
        }
        badge_color = grade_colors[grade]
        right_label = escape(f'{score}/100 Grade {grade}')
        aria_txt = escape(f'WebShield: {score}/100 Grade {grade}')
        svg_badge = (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="176" height="20" role="img" '
            f'aria-label="{aria_txt}"><title>{aria_txt}</title>'
            '<clipPath id="ws-b"><rect width="176" height="20" rx="4" fill="#fff"/></clipPath>'
            '<g clip-path="url(#ws-b)">'
            '<rect width="74" height="20" fill="#1e293b"/>'
            f'<rect x="74" width="102" height="20" fill="{badge_color}"/>'
            '</g>'
            '<g fill="#ffffff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
            '<text x="37" y="14" font-weight="700">WebShield</text>'
            f'<text x="125" y="14" font-weight="700">{right_label}</text>'
            '</g></svg>'
        )
        resp = make_response(svg_badge, 200)
        resp.headers['Content-Type'] = 'image/svg+xml; charset=utf-8'
        return resp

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
        debug=config.DEBUG,
        threaded=True,
        use_reloader=False,
        request_handler=WebShieldRequestHandler,
    )
