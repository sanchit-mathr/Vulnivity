"""OWASP Top 10 coverage section builder."""

from __future__ import annotations
from xml.sax.saxutils import escape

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

def recorded_categories(data: ReportData) -> tuple[dict[str, str], dict[str, int]]:
    """Keep the stored edition and count a finding once per category."""
    names = {row["category_id"]: row.get("category_name") or "Unnamed"
             for row in data.coverage_entries}
    counts: dict[str, int] = {}
    for finding in data.findings:
        for key in {":".join(m.split(":")[:2]) for m in finding.owasp_mappings if m}:
            names.setdefault(key, "Mapping only")
            counts[key] = counts.get(key, 0) + 1
    return dict(sorted(names.items())), counts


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
        "Only recorded categories are shown. A finding mapping alone cannot establish testing coverage.",
        _BODY,
    ))

    # Build coverage lookup from DB data
    cov_lookup: dict[str, dict] = {}
    for entry in data.coverage_entries:
        cov_lookup[entry["category_id"]] = entry

    categories, finding_cats = recorded_categories(data)
    if not categories:
        return flowables + [Paragraph("No category records available.", _TABLE_C)]

    rows = [[
        Paragraph("<b>ID</b>", _TABLE_H),
        Paragraph("<b>Category</b>", _TABLE_H),
        Paragraph("<b>Coverage Status</b>", _TABLE_H),
        Paragraph("<b>Findings</b>", _TABLE_H),
    ]]

    for cat_id, cat_name in categories.items():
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
            Paragraph(escape(cat_id), _TABLE_C),
            Paragraph(escape(cat_name), _TABLE_C),
            Paragraph(f'<font color="white"><b>{escape(status_label)}</b></font>',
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
    for i, (cat_id, _) in enumerate(categories.items(), start=1):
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

    # Legend — single flat table with aligned cell heights
    legend_items = [
        ("Tested", STATUS_COLOURS["tested"]),
        ("Finding Detected", STATUS_COLOURS["finding_detected"]),
        ("Manual Review Required", STATUS_COLOURS["manual_review_required"]),
        ("Not Assessed", STATUS_COLOURS["not_assessed"]),
        ("Not Applicable", STATUS_COLOURS["not_applicable"]),
    ]
    legend_style_p = ParagraphStyle(
        "leg", fontName="Helvetica-Bold", fontSize=7.5,
        textColor=colors.white, alignment=1, leading=10,
    )
    legend_row = [Paragraph(label, legend_style_p) for label, _ in legend_items]
    legend_table = Table(
        [legend_row],
        colWidths=[2.6 * cm, 3.4 * cm, 4.4 * cm, 3.3 * cm, 3.3 * cm],
        hAlign="LEFT",
    )
    legend_cmds = [
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("GRID", (0, 0), (-1, -1), 1, colors.white),
    ]
    for col_idx, (_, colour) in enumerate(legend_items):
        legend_cmds.append(("BACKGROUND", (col_idx, 0), (col_idx, 0), colour))
    legend_table.setStyle(TableStyle(legend_cmds))
    flowables.append(legend_table)
    flowables.append(Spacer(1, 12))
    return flowables
