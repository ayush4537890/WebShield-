"""Standalone self-contained HTML report builder."""

from __future__ import annotations

from typing import Any

from flask import render_template

from reports.model import build_report_model


def generate_html_report(scan_id: int, db_path: str | None = None) -> tuple[str, dict[str, Any]] | tuple[None, None]:
    """Render standalone HTML report without external assets, scripts, or raw evidence."""
    model = build_report_model(scan_id, db_path=db_path)
    if model is None:
        return None, None

    # Exclude raw evidence from standalone HTML presentation (JSON-only per spec)
    display_model = {
        **model,
        'modules': [
            {k: v for k, v in mod.items() if k != 'evidence'}
            for mod in model['modules']
        ],
    }
    html = render_template('report.html', report=display_model)
    return html, model
