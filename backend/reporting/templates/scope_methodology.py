"""Scope and methodology section builder."""

from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import HRFlowable, Paragraph, Spacer, Table, TableStyle

from backend.reporting.report_data import ReportData

ACCENT = colors.HexColor("#E94560")
LIGHT_BG = colors.HexColor("#F7F7F7")
HEADER_BG = colors.HexColor("#1A1A2E")

_H1 = ParagraphStyle("SMH1", fontName="Helvetica-Bold", fontSize=16,
                      textColor=HEADER_BG, spaceAfter=6, spaceBefore=12)
_H2 = ParagraphStyle("SMH2", fontName="Helvetica-Bold", fontSize=12,
                      textColor=HEADER_BG, spaceAfter=4, spaceBefore=10)
_BODY = ParagraphStyle("SMBody", fontName="Helvetica", fontSize=9,
                        textColor=colors.HexColor("#333333"), spaceAfter=6, leading=14)
_TABLE_H = ParagraphStyle("SMTH", fontName="Helvetica-Bold", fontSize=9,
                           textColor=colors.white)
_TABLE_C = ParagraphStyle("SMTC", fontName="Helvetica", fontSize=9,
                           textColor=colors.HexColor("#333333"))


def _th(text: str) -> Paragraph:
    return Paragraph(text, _TABLE_H)


def _tc(text: str) -> Paragraph:
    return Paragraph(str(text), _TABLE_C)


_TABLE_STYLE = TableStyle([
    ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
    ("TOPPADDING", (0, 0), (-1, -1), 5),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
    ("VALIGN", (0, 0), (-1, -1), "TOP"),
])


def build_scope_methodology(data: ReportData) -> list:
    flowables: list = []

    flowables.append(Paragraph("Scope &amp; Methodology", _H1))
    flowables.append(HRFlowable(width="100%", thickness=1, color=ACCENT))
    flowables.append(Spacer(1, 10))

    # Scope table
    flowables.append(Paragraph("Scope", _H2))
    scope_rows = [[_th("Type"), _th("Value"), _th("Included"), _th("Description")]]
    for e in data.scope_entries:
        scope_rows.append([
            _tc(e.get("type", "").replace("_", " ").title()),
            _tc(e.get("value", "")),
            _tc("Yes" if e.get("allowed") else "No"),
            _tc(e.get("description") or "—"),
        ])
    if len(scope_rows) == 1:
        scope_rows.append([_tc(data.target_url), _tc(""), _tc("Yes"), _tc("Primary target")])

    page_w = 17 * cm
    scope_table = Table(scope_rows, colWidths=[3 * cm, 6 * cm, 2 * cm, page_w - 11 * cm])
    scope_table.setStyle(_TABLE_STYLE)
    flowables.append(scope_table)
    flowables.append(Spacer(1, 8))

    # Excluded assets
    excluded = [e for e in data.scope_entries if not e.get("allowed")]
    flowables.append(Paragraph("Excluded Assets", _H2))
    if excluded:
        excl_rows = [[_th("Type"), _th("Value"), _th("Reason")]]
        for e in excluded:
            excl_rows.append([
                _tc(e.get("type", "").replace("_", " ").title()),
                _tc(e.get("value", "")),
                _tc(e.get("description") or "—"),
            ])
        excl_table = Table(excl_rows, colWidths=[3 * cm, 7 * cm, 7 * cm])
        excl_table.setStyle(_TABLE_STYLE)
        flowables.append(excl_table)
    else:
        flowables.append(Paragraph("No assets were explicitly excluded from scope.", _BODY))
    flowables.append(Spacer(1, 8))

    # Tools used
    flowables.append(Paragraph("Tools Used", _H2))
    executed_tools = [t for t in data.tools_used if t.get("status") == "executed"]
    if executed_tools:
        tool_rows = [[_th("Tool"), _th("Purpose"), _th("Status")]]
        for t in executed_tools:
            tool_rows.append([
                _tc(t.get("name", "")),
                _tc(t.get("purpose", "")),
                _tc(t.get("status", "").title()),
            ])
        tool_table = Table(tool_rows, colWidths=[5 * cm, 8 * cm, 4 * cm])
        tool_table.setStyle(_TABLE_STYLE)
        flowables.append(tool_table)
    else:
        flowables.append(Paragraph("No external tools were executed during this assessment.", _BODY))
    flowables.append(Spacer(1, 8))

    # Scan profile
    flowables.append(Paragraph("Scan Profile", _H2))
    profile_descriptions = {
        "passive": (
            "Passive — Non-intrusive checks only. No active probing or request injection. "
            "Header analysis, technology fingerprinting, and information disclosure detection."
        ),
        "standard": (
            "Standard — Moderate active testing including endpoint enumeration, common "
            "vulnerability checks, and authentication testing."
        ),
        "comprehensive": (
            "Comprehensive — Full active assessment including fuzzing, injection testing, "
            "authentication bypass, and business logic analysis."
        ),
    }
    flowables.append(Paragraph(
        profile_descriptions.get(data.scan_profile, data.scan_profile.title()),
        _BODY,
    ))

    # Testing period
    flowables.append(Paragraph("Testing Period", _H2))
    started = data.started_at.strftime("%d %B %Y %H:%M UTC") if data.started_at else "Not recorded"
    completed = data.completed_at.strftime("%d %B %Y %H:%M UTC") if data.completed_at else "Not recorded"
    flowables.append(Paragraph(f"<b>Start:</b> {started}", _BODY))
    flowables.append(Paragraph(f"<b>End:</b> {completed}", _BODY))

    # Limitations
    flowables.append(Paragraph("Limitations", _H2))
    flowables.append(Paragraph(
        "This assessment was conducted within the agreed scope and time constraints. The following "
        "limitations apply: (1) Testing was limited to the target URLs and domains listed above. "
        "(2) Authentication-protected areas were not assessed unless credentials were explicitly "
        "provided. (3) The passive scan profile limits active exploitation attempts. "
        "(4) Results reflect the state of the application at the time of testing.",
        _BODY,
    ))

    flowables.append(Spacer(1, 12))
    return flowables
