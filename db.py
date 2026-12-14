"""SQLite persistence and Phase 2 migration layer for WebShield scans and findings."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

import config

VALID_GRADES = frozenset({'A', 'B', 'C', 'D', 'F'})


@contextmanager
def get_connection(db_path: str | None = None) -> Iterator[sqlite3.Connection]:
    """Yield a fresh SQLite connection with Row factory, foreign keys, and WAL mode."""
    target_path = db_path or config.DATABASE_PATH
    conn = sqlite3.connect(target_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    try:
        conn.execute('PRAGMA journal_mode = WAL')
    except sqlite3.OperationalError:
        pass
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _migrate_connection(conn: sqlite3.Connection) -> None:
    """Apply idempotent schema migrations using PRAGMA user_version."""
    version_row = conn.execute('PRAGMA user_version').fetchone()
    current_version = int(version_row[0]) if version_row else 0

    if current_version < 1:
        existing_cols = {
            row['name'] for row in conn.execute('PRAGMA table_info(scans)').fetchall()
        }
        if 'duration_ms' not in existing_cols:
            conn.execute('ALTER TABLE scans ADD COLUMN duration_ms INTEGER')
        if 'requests_used' not in existing_cols:
            conn.execute('ALTER TABLE scans ADD COLUMN requests_used INTEGER')
        if 'app_version' not in existing_cols:
            conn.execute('ALTER TABLE scans ADD COLUMN app_version TEXT')

        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC, id DESC)'
        )
        conn.execute('CREATE INDEX IF NOT EXISTS idx_scans_grade ON scans(grade)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id)')
        conn.execute('PRAGMA user_version = 1')


def migrate_db(db_path: str | None = None) -> None:
    """Run idempotent schema migrations on an existing SQLite database."""
    with get_connection(db_path) as conn:
        _migrate_connection(conn)


def init_db(db_path: str | None = None) -> None:
    """Create scans and findings tables if missing, then apply pending migrations."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                score INTEGER NOT NULL,
                grade TEXT NOT NULL,
                summary_counts_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                module_id TEXT NOT NULL,
                module_name TEXT NOT NULL,
                status TEXT NOT NULL,
                severity TEXT NOT NULL,
                score_deduction INTEGER NOT NULL,
                owasp_category TEXT NOT NULL,
                summary TEXT NOT NULL,
                findings_json TEXT NOT NULL,
                remediation_json TEXT NOT NULL,
                heuristic_note TEXT,
                evidence_json TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            )
            """
        )
        _migrate_connection(conn)


def save_scan(
    target_url: str,
    score: int,
    grade: str,
    summary_counts: dict[str, int],
    module_results: list[dict[str, Any]],
    db_path: str | None = None,
    *,
    duration_ms: int | None = None,
    requests_used: int | None = None,
    app_version: str | None = None,
) -> int:
    """Persist a completed scan and its module findings, returning the new scan ID."""
    created_at = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                target_url,
                score,
                grade,
                summary_counts_json,
                created_at,
                duration_ms,
                requests_used,
                app_version
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                target_url,
                int(score),
                grade,
                json.dumps(summary_counts),
                created_at,
                int(duration_ms) if duration_ms is not None else None,
                int(requests_used) if requests_used is not None else None,
                app_version,
            ),
        )
        scan_id = int(cursor.lastrowid)

        for item in module_results:
            conn.execute(
                """
                INSERT INTO findings (
                    scan_id,
                    module_id,
                    module_name,
                    status,
                    severity,
                    score_deduction,
                    owasp_category,
                    summary,
                    findings_json,
                    remediation_json,
                    heuristic_note,
                    evidence_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    item['module_id'],
                    item['module_name'],
                    item['status'],
                    item['severity'],
                    int(item['score_deduction']),
                    item['owasp_category'],
                    item['summary'],
                    json.dumps(item.get('findings', [])),
                    json.dumps(item.get('remediation', [])),
                    item.get('heuristic_note'),
                    json.dumps(item.get('evidence', {})),
                ),
            )

    return scan_id


def _deserialize_finding(row: sqlite3.Row) -> dict[str, Any]:
    return {
        'id': row['id'],
        'scan_id': row['scan_id'],
        'module_id': row['module_id'],
        'module_name': row['module_name'],
        'status': row['status'],
        'severity': row['severity'],
        'score_deduction': row['score_deduction'],
        'owasp_category': row['owasp_category'],
        'summary': row['summary'],
        'findings': json.loads(row['findings_json']),
        'remediation': json.loads(row['remediation_json']),
        'heuristic_note': row['heuristic_note'],
        'evidence': json.loads(row['evidence_json']),
    }


def _deserialize_scan(row: sqlite3.Row) -> dict[str, Any]:
    row_keys = set(row.keys())
    return {
        'id': row['id'],
        'target_url': row['target_url'],
        'score': row['score'],
        'grade': row['grade'],
        'summary_counts': json.loads(row['summary_counts_json']),
        'created_at': row['created_at'],
        'duration_ms': row['duration_ms'] if 'duration_ms' in row_keys else None,
        'requests_used': row['requests_used'] if 'requests_used' in row_keys else None,
        'app_version': row['app_version'] if 'app_version' in row_keys else None,
    }


def get_findings(scan_id: int, db_path: str | None = None) -> list[dict[str, Any]]:
    """Fetch ordered findings for a single scan."""
    with get_connection(db_path) as conn:
        finding_rows = conn.execute(
            """
            SELECT id, scan_id, module_id, module_name, status, severity,
                   score_deduction, owasp_category, summary, findings_json,
                   remediation_json, heuristic_note, evidence_json
            FROM findings
            WHERE scan_id = ?
            ORDER BY module_id ASC, id ASC
            """,
            (scan_id,),
        ).fetchall()
    return [_deserialize_finding(row) for row in finding_rows]


def get_scan(scan_id: int, db_path: str | None = None) -> dict[str, Any] | None:
    """Load a scan record along with its ordered findings."""
    with get_connection(db_path) as conn:
        scan_row = conn.execute(
            """
            SELECT id, target_url, score, grade, summary_counts_json, created_at,
                   duration_ms, requests_used, app_version
            FROM scans
            WHERE id = ?
            """,
            (scan_id,),
        ).fetchone()

        if scan_row is None:
            return None

        finding_rows = conn.execute(
            """
            SELECT id, scan_id, module_id, module_name, status, severity,
                   score_deduction, owasp_category, summary, findings_json,
                   remediation_json, heuristic_note, evidence_json
            FROM findings
            WHERE scan_id = ?
            ORDER BY module_id ASC, id ASC
            """,
            (scan_id,),
        ).fetchall()

    scan_dict = _deserialize_scan(scan_row)
    scan_dict['results'] = [_deserialize_finding(row) for row in finding_rows]
    return scan_dict


def list_scans(
    page: int = 1,
    per_page: int | None = None,
    q: str = '',
    grade: str = '',
    db_path: str | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Return a paginated list of scans newest first plus total filtered count."""
    try:
        safe_page = max(1, int(page))
    except (TypeError, ValueError):
        safe_page = 1

    try:
        safe_per_page = max(1, int(per_page if per_page is not None else config.HISTORY_PAGE_SIZE))
    except (TypeError, ValueError):
        safe_per_page = config.HISTORY_PAGE_SIZE

    clean_q = (q or '').strip()[: config.HISTORY_MAX_QUERY_LEN]
    clean_grade = (grade or '').strip().upper()
    if clean_grade not in VALID_GRADES:
        clean_grade = ''

    clauses: list[str] = []
    params: list[Any] = []

    if clean_q:
        escaped_q = _escape_like(clean_q)
        clauses.append("target_url LIKE ? ESCAPE '\\'")
        params.append(f'%{escaped_q}%')

    if clean_grade:
        clauses.append('grade = ?')
        params.append(clean_grade)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ''
    offset = (safe_page - 1) * safe_per_page

    with get_connection(db_path) as conn:
        total_row = conn.execute(
            f'SELECT COUNT(*) AS cnt FROM scans {where_sql}',
            params,
        ).fetchone()
        total = int(total_row['cnt']) if total_row else 0

        rows = conn.execute(
            f"""
            SELECT id, target_url, score, grade, summary_counts_json, created_at,
                   duration_ms, requests_used, app_version
            FROM scans
            {where_sql}
            ORDER BY created_at DESC, id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, safe_per_page, offset],
        ).fetchall()

    return [_deserialize_scan(row) for row in rows], total


def history_stats(db_path: str | None = None) -> dict[str, Any]:
    """Return aggregate statistics and grade distribution across all stored scans."""
    grade_counts = {g: 0 for g in ('A', 'B', 'C', 'D', 'F')}
    with get_connection(db_path) as conn:
        agg = conn.execute(
            """
            SELECT COUNT(*) AS total,
                   AVG(score) AS avg_score,
                   MAX(created_at) AS latest_scan_at
            FROM scans
            """
        ).fetchone()

        dist_rows = conn.execute(
            'SELECT grade, COUNT(*) AS cnt FROM scans GROUP BY grade'
        ).fetchall()
        latest_row = conn.execute(
            'SELECT created_at FROM scans ORDER BY created_at DESC, id DESC LIMIT 1'
        ).fetchone()

    total = int(agg['total']) if agg else 0
    avg_raw = agg['avg_score'] if agg else None
    average_score = round(float(avg_raw), 1) if (total > 0 and avg_raw is not None) else None

    for row in dist_rows:
        g = str(row['grade']).upper()
        if g in grade_counts:
            grade_counts[g] = int(row['cnt'])

    latest_scan_at = latest_row['created_at'] if latest_row is not None else None
    return {
        'total': total,
        'average_score': average_score,
        'grade_counts': grade_counts,
        'latest_scan_at': latest_scan_at,
    }


def delete_scan(scan_id: int, db_path: str | None = None) -> bool:
    """Delete a scan and cascade-delete its findings, returning True if deleted."""
    with get_connection(db_path) as conn:
        cursor = conn.execute('DELETE FROM scans WHERE id = ?', (int(scan_id),))
        return cursor.rowcount > 0


def get_previous_scan(
    scan_id: int,
    target_url: str,
    db_path: str | None = None,
) -> dict[str, Any] | None:
    """Return the most recent earlier scan matching target_url with id < scan_id, else None."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, target_url, score, grade, summary_counts_json, created_at,
                   duration_ms, requests_used, app_version
            FROM scans
            WHERE target_url = ? AND id < ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (target_url, int(scan_id)),
        ).fetchone()
    if row is None:
        return None
    return _deserialize_scan(row)


def _escape_like(raw_query: str) -> str:
    """Escape SQLite LIKE special wildcards backslash, percent, and underscore."""
    return raw_query.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')


def get_trend_series(
    limit: int = 12,
    target_filter: str = '',
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    """Return up to `limit` most recent scans in chronological order (oldest -> newest) for SVG sparklines."""
    safe_limit = max(1, min(50, int(limit)))
    where_sql = ''
    params: list[Any] = []
    cleaned = (target_filter or '').strip()
    if cleaned:
        escaped = _escape_like(cleaned)
        where_sql = "WHERE target_url LIKE ? ESCAPE '\\'"
        params.append(f'%{escaped}%')

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT id, target_url, score, grade, created_at
            FROM scans
            {where_sql}
            ORDER BY id DESC
            LIMIT ?
            """,
            [*params, safe_limit],
        ).fetchall()

    ordered = list(reversed(rows))
    return [
        {
            'id': int(r['id']),
            'target_url': str(r['target_url']),
            'score': int(r['score']),
            'grade': str(r['grade']),
            'created_at': str(r['created_at']),
        }
        for r in ordered
    ]


def get_target_compare_pairs(db_path: str | None = None) -> list[dict[str, Any]]:
    """Return unique target_url groups with >= 2 scans for 1-click First vs Latest comparison."""
    with get_connection(db_path) as conn:
        groups = conn.execute(
            """
            SELECT target_url,
                   MIN(id) AS first_id,
                   MAX(id) AS latest_id,
                   COUNT(*) AS scan_count
            FROM scans
            GROUP BY target_url
            HAVING COUNT(*) >= 2
            ORDER BY MAX(id) DESC
            LIMIT 6
            """
        ).fetchall()

        pairs: list[dict[str, Any]] = []
        for g in groups:
            first_row = conn.execute(
                'SELECT id, score, grade FROM scans WHERE id = ?',
                (int(g['first_id']),),
            ).fetchone()
            latest_row = conn.execute(
                'SELECT id, score, grade FROM scans WHERE id = ?',
                (int(g['latest_id']),),
            ).fetchone()
            if first_row and latest_row:
                pairs.append(
                    {
                        'target_url': str(g['target_url']),
                        'first_id': int(first_row['id']),
                        'latest_id': int(latest_row['id']),
                        'first_score': int(first_row['score']),
                        'latest_score': int(latest_row['score']),
                        'first_grade': str(first_row['grade']),
                        'latest_grade': str(latest_row['grade']),
                        'delta': int(latest_row['score']) - int(first_row['score']),
                        'scan_count': int(g['scan_count']),
                    }
                )
    return pairs
