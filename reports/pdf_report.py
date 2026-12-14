"""ReportLab Platypus A4 PDF report generator with XML escaping and WinAnsi safety."""

from __future__ import annotations

from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

import config
from reports.model import build_report_model

UNICODE_ASCII_MAP = {
    '\u2192': '->',
    '\u2190': '<-',
    '\u2194': '<->',
    '\u2014': '-',
    '\u2013': '-',
    '\u2026': '...',
    '\u2713': '[OK]',
    '\u2714': '[OK]',
    '\u2717': '[X]',
    '\u2718': '[X]',
    '\u2022': '*',
    '\u00b7': '|',
    '\u201c': '"',
    '\u201d': '"',
    '\u2018': "'",
    '\u2019': "'",
}

GRADE_COLORS = {
    'A': '#10b981',
    'B': '#10b981',
    'C': '#f59e0b',
    'D': '#f59e0b',
    'F': '#ef4444',
}


def sanitize_pdf_text(text: Any) -> str:
    """Convert non-WinAnsi symbols/emoji to ASCII safely and XML-escape for ReportLab Paragraph."""
    raw = '' if text is None else str(text)
    for src, dst in UNICODE_ASCII_MAP.items():
        raw = raw.replace(src, dst)
    ascii_safe = raw.encode('ascii', errors='replace').decode('ascii')
    return xml_escape(ascii_safe)


def _build_penalty_chart(modules: list[dict[str, Any]]) -> Drawing:
    """Create a pure ReportLab vector bar chart summarizing module statuses and point deductions."""
    row_h = 15
    height = max(36, 18 + (len(modules) * row_h))
    width = 174 * mm
    drawing = Drawing(width, height)

    bar_x = 64 * mm
    max_bar_w = 78 * mm
    status_hex = {'PASS': '#10b981', 'WARN': '#f59e0b', 'FAIL': '#ef4444', 'INFO': '#64748b', 'ERROR': '#64748b'}

    for idx, mod in enumerate(modules):
        y = height - 16 - (idx * row_h)
        st = str(mod.get('status', 'INFO')).upper()
        ded = max(0, int(mod.get('score_deduction', 0)))
        label = sanitize_pdf_text(f"{mod['module_id'][:2]} {mod['module_name']}"[:28])

        drawing.add(String(2, y + 3, label, fontName='Helvetica', fontSize=8, fillColor=colors.HexColor('#1f2937')))
        drawing.add(Rect(bar_x, y + 1, max_bar_w, 9, fillColor=colors.HexColor('#e5e7eb'), strokeWidth=0))

        fill_w = max(5 * mm, (min(20, ded) / 20.0) * max_bar_w) if ded > 0 else (18 * mm if st == 'PASS' else 8 * mm)
        drawing.add(
            Rect(
                bar_x,
                y + 1,
                fill_w,
                9,
                fillColor=colors.HexColor(status_hex.get(st, '#64748b')),
                strokeWidth=0,
            )
        )
        ded_txt = f'[{st}] -{ded} pts' if ded > 0 else f'[{st}] 0 pts'
        drawing.add(String(bar_x + max_bar_w + 4 * mm, y + 3, ded_txt, fontName='Courier', fontSize=7.5, fillColor=colors.HexColor('#374151')))

    return drawing


def _draw_footer(canvas, doc, disclaimer: str) -> None:
    """Render consistent footer on every PDF page."""
    canvas.saveState()
    page_num = canvas.getPageNumber()
    canvas.setStrokeColor(colors.HexColor('#d1d5db'))
    canvas.setLineWidth(0.5)
    canvas.line(18 * mm, 15 * mm, A4[0] - 18 * mm, 15 * mm)

    canvas.setFont('Helvetica', 8)
    canvas.setFillColor(colors.HexColor('#374151'))
    header_line = sanitize_pdf_text(f'WebShield v{config.APP_VERSION} - page {page_num}')
    canvas.drawString(18 * mm, 11 * mm, header_line)
    short_disc = sanitize_pdf_text(disclaimer[:130])
    canvas.drawRightString(A4[0] - 18 * mm, 11 * mm, short_disc)
    canvas.restoreState()


def generate_pdf_report(scan_id: int, db_path: str | None = None) -> tuple[bytes, dict[str, Any]] | tuple[None, None]:
    """Build an A4 PDF audit report using built-in Helvetica and Courier fonts."""
    model = build_report_model(scan_id, db_path=db_path)
    if model is None:
        return None, None

    scan = model['scan']
    modules = model['modules']
    disclaimer = model['disclaimer']

    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=20 * mm,
        title=f"WebShield Audit Report #{scan['id']}",
        author='WebShield Security Auditor',
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        'WS_Title',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=18,
        leading=22,
        textColor=colors.HexColor('#111827'),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        'WS_Subtitle',
        parent=styles['Normal'],
        fontName='Courier',
        fontSize=9,
        leading=12,
        textColor=colors.HexColor('#4b5563'),
        wordWrap='CJK',
        spaceAfter=10,
    )
    body_style = ParagraphStyle(
        'WS_Body',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor('#1f2937'),
        wordWrap='CJK',
    )
    mono_style = ParagraphStyle(
        'WS_Mono',
        parent=styles['Normal'],
        fontName='Courier',
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor('#111827'),
        wordWrap='CJK',
    )
    section_head_style = ParagraphStyle(
        'WS_SectionHead',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=11.5,
        leading=15,
        textColor=colors.HexColor('#111827'),
        wordWrap='CJK',
        spaceBefore=8,
        spaceAfter=3,
    )
    grade_letter_style = ParagraphStyle(
        'WS_Grade',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=28,
        leading=32,
        alignment=1,
        textColor=colors.white,
    )
    score_big_style = ParagraphStyle(
        'WS_ScoreBig',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=16,
        leading=20,
        textColor=colors.HexColor('#111827'),
        wordWrap='CJK',
    )

    story: list[Any] = []
    story.append(Paragraph(sanitize_pdf_text('WEBSHIELD SECURITY AUDIT REPORT'), title_style))
    story.append(
        Paragraph(
            sanitize_pdf_text(
                f"Report Schema v{model['report_schema_version']} | Scan #{scan['id']} | Non-Intrusive Audit"
            ),
            subtitle_style,
        )
    )

    grade_color = colors.HexColor(GRADE_COLORS.get(scan['grade'], '#94a3b8'))
    counts = scan['counts']
    meta_lines = (
        f"<b>{scan['score']} / 100</b> (Grade {sanitize_pdf_text(scan['grade'])})<br/>"
        f"<b>Target:</b> {sanitize_pdf_text(scan['target_url'])}<br/>"
        f"<b>Scanned:</b> {sanitize_pdf_text(scan['scanned_at'])}<br/>"
        f"<b>Counts:</b> PASS {counts.get('pass', 0)} | WARN {counts.get('warn', 0)} | "
        f"FAIL {counts.get('fail', 0)} | Deductions -{counts.get('total_deduction', 0)} pts"
    )
    if scan.get('requests_used') is not None:
        meta_lines += f" | Requests {scan['requests_used']}"

    cover_table = Table(
        [
            [
                Paragraph(sanitize_pdf_text(scan['grade']), grade_letter_style),
                Paragraph(meta_lines, body_style),
            ]
        ],
        colWidths=[28 * mm, A4[0] - 36 * mm - 28 * mm],
    )
    cover_table.setStyle(
        TableStyle(
            [
                ('BACKGROUND', (0, 0), (0, 0), grade_color),
                ('BACKGROUND', (1, 0), (1, 0), colors.HexColor('#f9fafb')),
                ('BOX', (0, 0), (-1, -1), 0.75, colors.HexColor('#d1d5db')),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                ('LEFTPADDING', (0, 0), (-1, -1), 8),
                ('RIGHTPADDING', (0, 0), (-1, -1), 8),
                ('TOPPADDING', (0, 0), (-1, -1), 10),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
            ]
        )
    )
    story.append(cover_table)
    story.append(Spacer(1, 10))

    # One-page summary table of all 7 modules
    story.append(Paragraph(sanitize_pdf_text('Audit Summary Overview'), section_head_style))
    summary_rows = [
        [
            Paragraph('<b>Module</b>', body_style),
            Paragraph('<b>Status</b>', body_style),
            Paragraph('<b>Severity</b>', body_style),
            Paragraph('<b>Deduction</b>', body_style),
        ]
    ]
    status_bg_map = {
        'PASS': colors.HexColor('#dcfce7'),
        'WARN': colors.HexColor('#fef3c7'),
        'FAIL': colors.HexColor('#fee2e2'),
        'INFO': colors.HexColor('#f1f5f9'),
        'ERROR': colors.HexColor('#f1f5f9'),
    }
    status_fg_map = {
        'PASS': '#065f46',
        'WARN': '#92400e',
        'FAIL': '#991b1b',
        'INFO': '#334155',
        'ERROR': '#334155',
    }
    table_styles = [
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e5e7eb')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#d1d5db')),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('LEFTPADDING', (0, 0), (-1, -1), 7),
        ('RIGHTPADDING', (0, 0), (-1, -1), 7),
        ('TOPPADDING', (0, 0), (-1, -1), 7),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 7),
    ]
    for row_idx, mod in enumerate(modules, start=1):
        ded = f"-{mod['score_deduction']} pts" if mod['score_deduction'] > 0 else '0 pts'
        st = str(mod['status']).upper()
        fg_hex = status_fg_map.get(st, '#334155')
        bg_col = status_bg_map.get(st, colors.HexColor('#f9fafb'))
        if row_idx % 2 == 0:
            table_styles.append(('BACKGROUND', (0, row_idx), (0, row_idx), colors.HexColor('#f9fafb')))
            table_styles.append(('BACKGROUND', (2, row_idx), (3, row_idx), colors.HexColor('#f9fafb')))
        table_styles.append(('BACKGROUND', (1, row_idx), (1, row_idx), bg_col))
        summary_rows.append(
            [
                Paragraph(sanitize_pdf_text(f"{mod['module_id']} - {mod['module_name']}"), body_style),
                Paragraph(f'<font color="{fg_hex}"><b>{sanitize_pdf_text(st)}</b></font>', mono_style),
                Paragraph(sanitize_pdf_text(mod['severity']), body_style),
                Paragraph(sanitize_pdf_text(ded), mono_style),
            ]
        )

    summary_table = Table(
        summary_rows,
        colWidths=[88 * mm, 28 * mm, 28 * mm, 30 * mm],
        repeatRows=1,
    )
    summary_table.setStyle(TableStyle(table_styles))
    story.append(summary_table)
    story.append(Spacer(1, 8))
    if modules:
        story.append(Paragraph(sanitize_pdf_text('Module Impact Breakdown Chart'), section_head_style))
        story.append(_build_penalty_chart(modules))
        story.append(Spacer(1, 8))
    story.append(Paragraph(sanitize_pdf_text(disclaimer), body_style))

    # Page 2+: detailed per-module breakdown
    story.append(PageBreak())
    story.append(Paragraph(sanitize_pdf_text('Detailed Module Findings'), title_style))

    max_lines = config.PDF_MAX_LINES_PER_MODULE
    for mod in modules:
        ded_label = f"-{mod['score_deduction']} pts" if mod['score_deduction'] > 0 else '0 pts'
        head_block = [
            Paragraph(
                sanitize_pdf_text(
                    f"{mod['module_id']} - {mod['module_name']} [{mod['status']} | {mod['severity']} | {ded_label}]"
                ),
                section_head_style,
            ),
            Paragraph(sanitize_pdf_text(f"OWASP: {mod['owasp_category']}"), mono_style),
            Paragraph(sanitize_pdf_text(mod['summary']), body_style),
        ]
        if mod.get('impact_note'):
            head_block.append(
                Paragraph(
                    f"<b>If Not Fixed:</b> {sanitize_pdf_text(mod['impact_note'])}",
                    body_style,
                )
            )
        story.append(KeepTogether(head_block))

        findings = list(mod.get('findings') or [])[:max_lines]
        if findings:
            story.append(Paragraph('<b>Observations:</b>', body_style))
            for line in findings:
                story.append(Paragraph(sanitize_pdf_text(f'* {line}'), body_style))

        if mod.get('heuristic_note'):
            story.append(
                Paragraph(
                    f"<b>[Heuristic Note]</b> {sanitize_pdf_text(mod['heuristic_note'])}",
                    body_style,
                )
            )

        remediation = list(mod.get('remediation') or [])[:max_lines]
        if remediation:
            story.append(Paragraph('<b>Remediation:</b>', body_style))
            for step in remediation:
                story.append(Paragraph(sanitize_pdf_text(f'> {step}'), body_style))

        story.append(Spacer(1, 6))

    doc.build(
        story,
        onFirstPage=lambda c, d: _draw_footer(c, d, disclaimer),
        onLaterPages=lambda c, d: _draw_footer(c, d, disclaimer),
    )
    return buf.getvalue(), model
