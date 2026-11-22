"""OWASP Top 10 coverage section builder."""

from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import HRFlowable, Paragraph, Spacer, Table, TableStyle

from backend.reporting.report_data import ReportData

ACCENT = colors.HexColor("#E94560")
HEADER_BG = colors.HexColor("#1A1A2E")
LIGHT_BG = colors.HexColor("#F7F7F7")

_H1 = ParagraphStyle("OWH1", fontName="Helvetica-Bold", fontSize=16,
                      textColor=HEADER_BG, spaceAfter=6, spaceBefore=12)
_H2 = ParagraphStyle("OWH2", fontName="Helvetica-Bold", fontSize=12,
                      textColor=HEADER_BG, spaceAfter=4, spaceBefore=10)
_BODY = ParagraphStyle("OWBody", fontName="Helvetica", fontSize=9,
                        textColor=colors.HexColor("#333333"), spaceAfter=6, leading=14)
_TABLE_H = ParagraphStyle("OWTH", fontName="Helvetica-Bold", fontSize=9, textColor=colors.white)
_TABLE_C = ParagraphStyle("OWTC", fontName="Helvetica", fontSize=9,
                           textColor=colors.HexColor("#333333"))

STATUS_COLOURS = {
    "tested": colors.HexColor("#4CAF50"),
    "finding_detected": colors.HexColor("#FF8800"),
    "manual_review_required": colors.HexColor("#9C27B0"),
    "not_assessed": colors.HexColor("#9E9E9E"),
    "not_applicable": colors.HexColor("#607D8B"),
    "test_failed": colors.HexColor("#F44336"),
}

# OWASP Top 10:2025 categories (fallback when DB has no coverage data)
OWASP_2025_CATEGORIES = [
    ("A01:2025", "Broken Access Control"),
    ("A02:2025", "Cryptographic Failures"),
    ("A03:2025", "Injection"),
    ("A04:2025", "Insecure Design"),
    ("A05:2025", "Security Misconfiguration"),
    ("A06:2025", "Vulnerable and Outdated Components"),
    ("A07:2025", "Identification and Authentication Failures"),
    ("A08:2025", "Software and Data Integrity Failures"),
    ("A09:2025", "Security Logging and Monitoring Failures"),
    ("A10:2025", "Server-Side Request Forgery (SSRF)"),
]


def _status_label(status: str) -> str:
    return {
        "tested": "Tested",
        "finding_detected": "Finding Detected",
        "manual_review_required": "Manual Review Required",
        "not_assessed": "Not Assessed",
        "not_applicable": "Not Applicable",
        "test_failed": "Test Failed",
    }.get(status, status.replace("_", " ").title())


def build_owasp_coverage(data: ReportData) -> list:
    flowables: list = []

    flowables.append(Paragraph("OWASP Top 10 Coverage", _H1))
    flowables.append(HRFlowable(width="100%", thickness=1, color=ACCENT))
    flowables.append(Spacer(1, 10))

    flowables.append(Paragraph(
        "The table below summarises the coverage status for each OWASP Top 10:2025 category.",
        _BODY,
    ))

    # Build coverage lookup from DB data
    cov_lookup: dict[str, dict] = {}
    for entry in data.coverage_entries:
        cov_lookup[entry["category_id"]] = entry

    # Also map findings to categories
    finding_cats: dict[str, int] = {}
    for f in data.findings:
        for mapping in f.owasp_mappings:
            cat_id = mapping.split(":")[0] + ":" + mapping.split(":")[1] if ":" in mapping else mapping
            finding_cats[cat_id] = finding_cats.get(cat_id, 0) + 1

    rows = [[
        Paragraph("<b>ID</b>", _TABLE_H),
        Paragraph("<b>Category</b>", _TABLE_H),
        Paragraph("<b>Coverage Status</b>", _TABLE_H),
        Paragraph("<b>Findings</b>", _TABLE_H),
    ]]

    for cat_id, cat_name in OWASP_2025_CATEGORIES:
        db_entry = cov_lookup.get(cat_id)
        if db_entry:
            status = db_entry["status"]
        elif cat_id in finding_cats:
            status = "finding_detected"
        else:
            status = "not_assessed"

        finding_count = finding_cats.get(cat_id, 0)
        status_label = _status_label(status)
        st_colour = STATUS_COLOURS.get(status, colors.HexColor("#9E9E9E"))

        rows.append([
            Paragraph(cat_id, _TABLE_C),
            Paragraph(cat_name, _TABLE_C),
            Paragraph(f'<font color="white"><b>{status_label}</b></font>',
                      ParagraphStyle("stlbl", fontName="Helvetica-Bold", fontSize=8,
                                     textColor=colors.white)),
            Paragraph(str(finding_count) if finding_count > 0 else "—", _TABLE_C),
        ])

    page_w = 17 * cm
    cov_table = Table(
        rows,
        colWidths=[2.5 * cm, 7 * cm, 5 * cm, 2.5 * cm],
        repeatRows=1,
    )
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (3, 0), (3, -1), "CENTER"),
    ]
    for i, (cat_id, _) in enumerate(OWASP_2025_CATEGORIES, start=1):
        db_entry = cov_lookup.get(cat_id)
        if db_entry:
            status = db_entry["status"]
        elif cat_id in finding_cats:
            status = "finding_detected"
        else:
            status = "not_assessed"
        st_colour = STATUS_COLOURS.get(status, colors.HexColor("#9E9E9E"))
        style_cmds.append(("BACKGROUND", (2, i), (2, i), st_colour))

    cov_table.setStyle(TableStyle(style_cmds))
    flowables.append(cov_table)
    flowables.append(Spacer(1, 8))

    # Legend
    legend_items = [
        ("Tested", STATUS_COLOURS["tested"]),
        ("Finding Detected", STATUS_COLOURS["finding_detected"]),
        ("Manual Review Required", STATUS_COLOURS["manual_review_required"]),
        ("Not Assessed", STATUS_COLOURS["not_assessed"]),
        ("Not Applicable", STATUS_COLOURS["not_applicable"]),
    ]
    legend_row = []
    for label, colour in legend_items:
        cell = Table(
            [[Paragraph(label, ParagraphStyle("leg", fontName="Helvetica", fontSize=7,
                                               textColor=colors.white))]],
            colWidths=[3 * cm],
        )
        cell.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colour),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ]))
        legend_row.append(cell)

    legend_table = Table([legend_row], colWidths=[3 * cm] * len(legend_items), hAlign="LEFT")
    legend_table.setStyle(TableStyle([
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 2),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    flowables.append(legend_table)
    flowables.append(Spacer(1, 12))
    return flowables
