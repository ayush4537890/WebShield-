"""SQLite persistence layer for WebShield scans and findings."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

import config


@contextmanager
def get_connection(db_path: str | None = None) -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection with Row factory and foreign keys enabled."""
    target_path = db_path or config.DATABASE_PATH
    conn = sqlite3.connect(target_path)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str | None = None) -> None:
    """Create scans and findings tables if they do not exist."""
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


def save_scan(
    target_url: str,
    score: int,
    grade: str,
    summary_counts: dict[str, int],
    module_results: list[dict[str, Any]],
    db_path: str | None = None,
) -> int:
    """Persist a completed scan and its 7 module findings, returning the new scan ID."""
    created_at = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (target_url, score, grade, summary_counts_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                target_url,
                int(score),
                grade,
                json.dumps(summary_counts),
                created_at,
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


def get_scan(scan_id: int, db_path: str | None = None) -> dict[str, Any] | None:
    """Load a scan record along with its ordered findings."""
    with get_connection(db_path) as conn:
        scan_row = conn.execute(
            """
            SELECT id, target_url, score, grade, summary_counts_json, created_at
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

    results = []
    for row in finding_rows:
        results.append(
            {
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
        )

    return {
        'id': scan_row['id'],
        'target_url': scan_row['target_url'],
        'score': scan_row['score'],
        'grade': scan_row['grade'],
        'summary_counts': json.loads(scan_row['summary_counts_json']),
        'created_at': scan_row['created_at'],
        'results': results,
    }
