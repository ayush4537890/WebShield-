"""JSON report builder including redacted technical evidence."""

from __future__ import annotations

import json
from typing import Any

from reports.model import build_report_model


def generate_json_report(scan_id: int, db_path: str | None = None) -> tuple[str, dict[str, Any]] | tuple[None, None]:
    """Return formatted JSON string and normalized report model for scan_id."""
    model = build_report_model(scan_id, db_path=db_path)
    if model is None:
        return None, None
    payload = json.dumps(model, indent=2, ensure_ascii=False)
    return payload, model
