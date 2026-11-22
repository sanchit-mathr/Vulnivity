"""Remediation roadmap section builder."""

from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import HRFlowable, Paragraph, Spacer, Table, TableStyle

from backend.reporting.report_data import ReportData

ACCENT = colors.HexColor("#E94560")
HEADER_BG = colors.HexColor("#1A1A2E")
LIGHT_BG = colors.HexColor("#F7F7F7")

_H1 = ParagraphStyle("RRH1", fontName="Helvetica-Bold", fontSize=16,
                      textColor=HEADER_BG, spaceAfter=6, spaceBefore=12)
_H2 = ParagraphStyle("RRH2", fontName="Helvetica-Bold", fontSize=12,
                      textColor=HEADER_BG, spaceAfter=4, spaceBefore=10)
_BODY = ParagraphStyle("RRBody", fontName="Helvetica", fontSize=9,
                        textColor=colors.HexColor("#333333"), spaceAfter=5, leading=14)
_TABLE_H = ParagraphStyle("RRTH", fontName="Helvetica-Bold", fontSize=9, textColor=colors.white)
_TABLE_C = ParagraphStyle("RRTC", fontName="Helvetica", fontSize=9,
                           textColor=colors.HexColor("#333333"))

PRIORITY_COLOURS = {
    "immediate": colors.HexColor("#D32F2F"),
    "short_term": colors.HexColor("#F57C00"),
    "long_term": colors.HexColor("#388E3C"),
}

PRIORITY_LABELS = {
    "immediate": "Immediate (< 7 days)",
    "short_term": "Short-Term (7–30 days)",
    "long_term": "Long-Term (30–90 days)",
}


def _priority_for_severity(severity: str) -> str:
    if severity in ("critical", "high"):
        return "immediate"
    if severity == "medium":
        return "short_term"
    return "long_term"


def build_remediation_roadmap(data: ReportData) -> list:
    flowables: list = []

    flowables.append(Paragraph("Remediation Roadmap", _H1))
    flowables.append(HRFlowable(width="100%", thickness=1, color=ACCENT))
    flowables.append(Spacer(1, 10))

    flowables.append(Paragraph(
        "Findings are grouped into remediation priorities based on severity. "
        "Critical and High severity issues require immediate attention. "
        "Medium severity issues should be addressed within 30 days. "
        "Low and Informational findings may be scheduled for routine maintenance.",
        _BODY,
    ))
    flowables.append(Spacer(1, 8))

    # Group findings by priority
    groups: dict[str, list] = {"immediate": [], "short_term": [], "long_term": []}
    for f in data.findings:
        priority = _priority_for_severity(f.severity)
        groups[priority].append(f)

    for priority_key in ("immediate", "short_term", "long_term"):
        findings_in_group = groups[priority_key]
        label = PRIORITY_LABELS[priority_key]
        p_colour = PRIORITY_COLOURS[priority_key]

        # Priority header
        priority_header = Table(
            [[Paragraph(f"<font color='white'><b>{label}</b></font>",
                        ParagraphStyle("PH", fontName="Helvetica-Bold", fontSize=11,
                                       textColor=colors.white))]],
            colWidths=[17 * cm],
        )
        priority_header.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), p_colour),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ]))
        flowables.append(priority_header)
        flowables.append(Spacer(1, 4))

        if not findings_in_group:
            flowables.append(Paragraph("No findings in this priority group.", _BODY))
            flowables.append(Spacer(1, 8))
            continue

        rows = [[
            Paragraph("<b>Code</b>", _TABLE_H),
            Paragraph("<b>Title</b>", _TABLE_H),
            Paragraph("<b>Severity</b>", _TABLE_H),
            Paragraph("<b>Endpoint</b>", _TABLE_H),
            Paragraph("<b>Retest</b>", _TABLE_H),
        ]]
        for f in findings_in_group:
            rows.append([
                Paragraph(f.finding_code, _TABLE_C),
                Paragraph(f.title, _TABLE_C),
                Paragraph(f.severity.title(), _TABLE_C),
                Paragraph(f.affected_endpoint or "—", _TABLE_C),
                Paragraph(f.retest_status.replace("_", " ").title(), _TABLE_C),
            ])

        road_table = Table(
            rows,
            colWidths=[2.5 * cm, 5.5 * cm, 2.5 * cm, 5 * cm, 3 * cm],
            repeatRows=1,
            splitByRow=True,
        )
        road_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        flowables.append(road_table)
        flowables.append(Spacer(1, 12))

    return flowables
