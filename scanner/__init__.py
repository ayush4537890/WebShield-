"""WebShield non-intrusive security scanner package and knowledge loaders."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

RULES_DIR = Path(__file__).resolve().parent.parent / 'rules'
KNOWLEDGE_PATH = RULES_DIR / 'knowledge.json'
CONCEPTS_PATH = RULES_DIR / 'concepts.json'
FIXES_PATH = RULES_DIR / 'fixes.json'


@lru_cache(maxsize=1)
def load_knowledge() -> dict[str, Any]:
    """Load and cache rules/knowledge.json metadata."""
    with KNOWLEDGE_PATH.open('r', encoding='utf-8') as handle:
        return json.load(handle)


@lru_cache(maxsize=1)
def load_concepts() -> dict[str, Any]:
    """Load and cache rules/concepts.json Learn-the-Concept explainers and glossary."""
    with CONCEPTS_PATH.open('r', encoding='utf-8') as handle:
        return json.load(handle)


@lru_cache(maxsize=1)
def load_fixes() -> dict[str, Any]:
    """Load and cache rules/fixes.json 4-stack remediation snippets."""
    with FIXES_PATH.open('r', encoding='utf-8') as handle:
        return json.load(handle)


def get_module_knowledge(module_id: str) -> dict[str, Any]:
    """Return metadata for a specific audit module ID."""
    data = load_knowledge()
    return data.get('modules', {}).get(module_id, {})


def build_result(
    *,
    module_id: str,
    module_name: str,
    status: str,
    severity: str,
    score_deduction: int,
    owasp_category: str,
    summary: str,
    findings: list[str],
    remediation: list[str],
    heuristic_note: str | None = None,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct a standardized Phase 1-3 compatible audit module result dictionary."""
    clamped_deduction = max(0, min(20, int(score_deduction)))
    return {
        'module_id': module_id,
        'module_name': module_name,
        'status': status,
        'severity': severity,
        'score_deduction': clamped_deduction,
        'owasp_category': owasp_category,
        'summary': summary,
        'findings': list(findings),
        'remediation': list(remediation),
        'heuristic_note': heuristic_note,
        'evidence': dict(evidence or {}),
    }
