"""Cover page section builder."""

from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm, mm
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from backend.reporting.report_data import ReportData

PAGE_W, PAGE_H = A4

DARK_HEADER = colors.HexColor("#1A1A2E")
ACCENT = colors.HexColor("#E94560")
TEXT_LIGHT = colors.white
TEXT_DARK = colors.HexColor("#2C2C2C")
RULE_COLOUR = colors.HexColor("#E94560")

_LABEL_STYLE = ParagraphStyle(
    "CoverLabel",
    fontName="Helvetica",
    fontSize=8,
    textColor=colors.HexColor("#888888"),
    spaceAfter=2,
)
_VALUE_STYLE = ParagraphStyle(
    "CoverValue",
    fontName="Helvetica-Bold",
    fontSize=10,
    textColor=TEXT_DARK,
    spaceAfter=8,
)
_TITLE_STYLE = ParagraphStyle(
    "CoverTitle",
    fontName="Helvetica-Bold",
    fontSize=28,
    textColor=TEXT_LIGHT,
    spaceAfter=4,
    leading=34,
)
_SUBTITLE_STYLE = ParagraphStyle(
    "CoverSubtitle",
    fontName="Helvetica",
    fontSize=14,
    textColor=colors.HexColor("#CCCCCC"),
    spaceAfter=0,
)
_SECTION_HEADER = ParagraphStyle(
    "CoverSectionHeader",
    fontName="Helvetica-Bold",
    fontSize=9,
    textColor=ACCENT,
    spaceAfter=4,
    spaceBefore=16,
    textTransform="uppercase",
)


def _report_type_label(report_type: str) -> str:
    if report_type == "executive_summary":
        return "Executive Summary"
    return "Full Technical Report"


def build_cover_page(data: ReportData) -> list:
    """Return flowables that make up the cover page."""
    flowables: list = []

    # Dark header block (simulated with a table)
    header_text = [
        Paragraph("VAPT ASSESSMENT REPORT", _TITLE_STYLE),
        Paragraph(_report_type_label(data.report_type), _SUBTITLE_STYLE),
    ]
    header_table = Table(
        [[header_text]],
        colWidths=[PAGE_W - 4 * cm],
    )
    header_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), DARK_HEADER),
        ("TOPPADDING", (0, 0), (-1, -1), 32),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 32),
        ("LEFTPADDING", (0, 0), (-1, -1), 24),
        ("RIGHTPADDING", (0, 0), (-1, -1), 24),
    ]))
    flowables.append(header_table)
    flowables.append(Spacer(1, 20))

    # Classification badge
    cls_colour = {
        "CONFIDENTIAL": colors.HexColor("#D32F2F"),
        "RESTRICTED": colors.HexColor("#F57C00"),
        "INTERNAL": colors.HexColor("#1976D2"),
        "PUBLIC": colors.HexColor("#388E3C"),
    }.get(data.classification.upper(), colors.HexColor("#757575"))

    cls_table = Table(
        [[Paragraph(
            f'<font color="white"><b>{data.classification}</b></font>',
            ParagraphStyle("cls", fontName="Helvetica-Bold", fontSize=10,
                           textColor=colors.white),
        )]],
        colWidths=[120],
    )
    cls_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), cls_colour),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
    ]))
    flowables.append(cls_table)
    flowables.append(Spacer(1, 12))
    flowables.append(HRFlowable(width="100%", thickness=1, color=RULE_COLOUR))
    flowables.append(Spacer(1, 20))

    # Detail table
    started = data.started_at.strftime("%d %B %Y") if data.started_at else "—"
    completed = data.completed_at.strftime("%d %B %Y") if data.completed_at else "—"
    generated = data.generated_at.strftime("%d %B %Y %H:%M UTC")

    rows = [
        ("Organisation", data.organization),
        ("Assessment Code", data.assessment_code),
        ("Target", data.target_url),
        ("Environment", data.environment.title()),
        ("Testing Period", f"{started} — {completed}"),
        ("Report Type", _report_type_label(data.report_type)),
        ("Report Version", f"v{data.report_version}.0"),
        ("Prepared By", data.prepared_by),
        ("Generated At", generated),
        ("Classification", data.classification),
    ]

    label_style = _LABEL_STYLE
    value_style = _VALUE_STYLE
    table_data = []
    for label, value in rows:
        table_data.append([
            Paragraph(label.upper(), label_style),
            Paragraph(str(value), value_style),
        ])

    detail_table = Table(
        table_data,
        colWidths=[4 * cm, PAGE_W - 4 * cm - 4 * cm],
        hAlign="LEFT",
    )
    detail_table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("LINEBELOW", (0, -1), (-1, -1), 0.5, colors.HexColor("#EEEEEE")),
    ]))
    flowables.append(detail_table)
    flowables.append(Spacer(1, 20))
    flowables.append(HRFlowable(width="100%", thickness=1, color=RULE_COLOUR))

    return flowables
