"""Risk summary section builder."""

from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import HRFlowable, Paragraph, Spacer, Table, TableStyle

from backend.reporting.report_data import ReportData

ACCENT = colors.HexColor("#E94560")
HEADER_BG = colors.HexColor("#1A1A2E")
LIGHT_BG = colors.HexColor("#F7F7F7")

SEVERITY_COLOURS = {
    "critical": colors.HexColor("#FF4444"),
    "high": colors.HexColor("#FF8800"),
    "medium": colors.HexColor("#FFCC00"),
    "low": colors.HexColor("#44AAFF"),
    "informational": colors.HexColor("#AAAAAA"),
}

_H1 = ParagraphStyle("RSH1", fontName="Helvetica-Bold", fontSize=16,
                      textColor=HEADER_BG, spaceAfter=6, spaceBefore=12)
_H2 = ParagraphStyle("RSH2", fontName="Helvetica-Bold", fontSize=12,
                      textColor=HEADER_BG, spaceAfter=4, spaceBefore=10)
_BODY = ParagraphStyle("RSBody", fontName="Helvetica", fontSize=9,
                        textColor=colors.HexColor("#333333"), spaceAfter=6, leading=14)
_TABLE_H = ParagraphStyle("RSTH", fontName="Helvetica-Bold", fontSize=9, textColor=colors.white)
_TABLE_C = ParagraphStyle("RSTC", fontName="Helvetica", fontSize=9,
                           textColor=colors.HexColor("#333333"))


def _determine_overall_risk(counts: dict[str, int]) -> tuple[str, colors.Color]:
    """Deterministic overall risk level from severity counts."""
    if counts.get("critical", 0) > 0:
        return "CRITICAL", SEVERITY_COLOURS["critical"]
    if counts.get("high", 0) > 0:
        return "HIGH", SEVERITY_COLOURS["high"]
    if counts.get("medium", 0) > 0:
        return "MEDIUM", SEVERITY_COLOURS["medium"]
    if counts.get("low", 0) > 0:
        return "LOW", SEVERITY_COLOURS["low"]
    if counts.get("informational", 0) > 0:
        return "INFORMATIONAL", SEVERITY_COLOURS["informational"]
    return "NONE", colors.HexColor("#AAAAAA")


def build_risk_summary(data: ReportData) -> list:
    flowables: list = []

    flowables.append(Paragraph("Risk Summary", _H1))
    flowables.append(HRFlowable(width="100%", thickness=1, color=ACCENT))
    flowables.append(Spacer(1, 10))

    # Overall risk level (deterministic)
    overall_label, overall_colour = _determine_overall_risk(data.finding_counts)
    overall_table = Table(
        [[
            Paragraph("Overall Risk Level", ParagraphStyle(
                "ORLabel", fontName="Helvetica-Bold", fontSize=11, textColor=colors.white)),
            Paragraph(overall_label, ParagraphStyle(
                "ORValue", fontName="Helvetica-Bold", fontSize=18, textColor=colors.white,
                alignment=2)),
        ]],
        colWidths=[8 * cm, 9 * cm],
    )
    overall_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), overall_colour),
        ("TOPPADDING", (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
        ("LEFTPADDING", (0, 0), (-1, -1), 16),
        ("RIGHTPADDING", (0, 0), (-1, -1), 16),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    flowables.append(overall_table)
    flowables.append(Spacer(1, 12))

    # Severity count table
    flowables.append(Paragraph("Finding Counts by Severity", _H2))
    sev_order = ["critical", "high", "medium", "low", "informational"]
    total = sum(data.finding_counts.values())

    rows = [[
        Paragraph("<b>Severity</b>", _TABLE_H),
        Paragraph("<b>Count</b>", _TABLE_H),
        Paragraph("<b>Percentage</b>", _TABLE_H),
    ]]
    for sev in sev_order:
        count = data.finding_counts.get(sev, 0)
        pct = f"{count / total * 100:.1f}%" if total > 0 else "0%"
        rows.append([
            Paragraph(sev.title(), _TABLE_C),
            Paragraph(str(count), _TABLE_C),
            Paragraph(pct, _TABLE_C),
        ])
    rows.append([
        Paragraph("<b>Total</b>", ParagraphStyle("TotLabel", fontName="Helvetica-Bold",
                                                  fontSize=9, textColor=colors.HexColor("#333333"))),
        Paragraph(f"<b>{total}</b>", ParagraphStyle("TotVal", fontName="Helvetica-Bold",
                                                      fontSize=9, textColor=colors.HexColor("#333333"))),
        Paragraph("100%" if total > 0 else "0%", _TABLE_C),
    ])

    sev_table = Table(rows, colWidths=[5 * cm, 3 * cm, 4 * cm], hAlign="LEFT")
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
        ("ROWBACKGROUNDS", (0, 1), (-1, -2), [colors.white, LIGHT_BG]),
        ("BACKGROUND", (0, -1), (-1, -1), colors.HexColor("#EEEEEE")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("ALIGN", (1, 0), (2, -1), "CENTER"),
    ]
    for i, sev in enumerate(sev_order, start=1):
        count = data.finding_counts.get(sev, 0)
        if count > 0:
            sev_colour = SEVERITY_COLOURS.get(sev, colors.HexColor("#AAAAAA"))
            style_cmds.append(("BACKGROUND", (0, i), (0, i), sev_colour))
            dark_bg = sev in ("critical", "high")
            tc = colors.white if dark_bg else colors.HexColor("#222222")
            style_cmds.append(("TEXTCOLOR", (0, i), (0, i), tc))
            style_cmds.append(("FONTNAME", (0, i), (0, i), "Helvetica-Bold"))
    sev_table.setStyle(TableStyle(style_cmds))
    flowables.append(sev_table)
    flowables.append(Spacer(1, 12))

    # Finding status breakdown
    flowables.append(Paragraph("Finding Status Breakdown", _H2))
    status_counts: dict[str, int] = {}
    for f in data.findings:
        status_counts[f.validation_status] = status_counts.get(f.validation_status, 0) + 1

    if status_counts:
        status_rows = [[Paragraph("<b>Validation Status</b>", _TABLE_H),
                        Paragraph("<b>Count</b>", _TABLE_H)]]
        for st, cnt in sorted(status_counts.items()):
            status_rows.append([
                Paragraph(st.replace("_", " ").title(), _TABLE_C),
                Paragraph(str(cnt), _TABLE_C),
            ])
        status_table = Table(status_rows, colWidths=[7 * cm, 3 * cm], hAlign="LEFT")
        status_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("ALIGN", (1, 0), (1, -1), "CENTER"),
        ]))
        flowables.append(status_table)
    else:
        flowables.append(Paragraph("No findings recorded.", _BODY))

    flowables.append(Spacer(1, 12))
    return flowables
