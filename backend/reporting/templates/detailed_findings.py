"""Detailed findings section builder."""

from __future__ import annotations

import hashlib
from io import BytesIO
from xml.sax.saxutils import escape

from PIL import Image as Raster
from backend.core.evidence_manager import get_evidence_content

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    Image,
    HRFlowable,
    KeepTogether,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from backend.reporting.report_data import ReportData, ReportFinding

ACCENT = colors.HexColor("#E94560")
HEADER_BG = colors.HexColor("#1A1A2E")
LIGHT_BG = colors.HexColor("#F7F7F7")
PLACEHOLDER_COLOUR = colors.HexColor("#FF6B35")

SEVERITY_COLOURS = {
    "critical": colors.HexColor("#FF4444"),
    "high": colors.HexColor("#FF8800"),
    "medium": colors.HexColor("#FFCC00"),
    "low": colors.HexColor("#44AAFF"),
    "informational": colors.HexColor("#AAAAAA"),
}

_H1 = ParagraphStyle("DFH1", fontName="Helvetica-Bold", fontSize=16,
                      textColor=HEADER_BG, spaceAfter=6, spaceBefore=12)
_H2 = ParagraphStyle("DFH2", fontName="Helvetica-Bold", fontSize=13,
                      textColor=HEADER_BG, spaceAfter=4, spaceBefore=10)
_H3 = ParagraphStyle("DFH3", fontName="Helvetica-Bold", fontSize=10,
                      textColor=HEADER_BG, spaceAfter=3, spaceBefore=6)
_BODY = ParagraphStyle("DFBody", fontName="Helvetica", fontSize=9,
                        textColor=colors.HexColor("#333333"), spaceAfter=5, leading=14)
_CODE = ParagraphStyle("DFCode", fontName="Courier", fontSize=8,
                        textColor=colors.HexColor("#222222"), spaceAfter=4, leading=12,
                        backColor=colors.HexColor("#F5F5F5"))
_LABEL = ParagraphStyle("DFLabel", fontName="Helvetica-Bold", fontSize=8,
                         textColor=colors.HexColor("#666666"), spaceAfter=2)
_PLACEHOLDER = ParagraphStyle("DFPlaceholder", fontName="Helvetica-Oblique", fontSize=9,
                                textColor=PLACEHOLDER_COLOUR, spaceAfter=5, leading=14)
_TABLE_H = ParagraphStyle("DFTH", fontName="Helvetica-Bold", fontSize=9, textColor=colors.white)
_TABLE_C = ParagraphStyle("DFTC", fontName="Helvetica", fontSize=9,
                           textColor=colors.HexColor("#333333"))


def _sev_text_colour(sev: str) -> colors.Color:
    return colors.white if sev in ("critical", "high") else colors.HexColor("#222222")


def _preview(ev: dict):
    """Render a bounded raster preview only when the stored hash matches."""
    data = get_evidence_content(ev["file_path"])
    if not data or hashlib.sha256(data).hexdigest() != ev.get("file_hash"):
        return None
    try:
        with Raster.open(BytesIO(data), formats=["PNG", "JPEG", "GIF", "WEBP"]) as image:
            if image.width * image.height > 16_000_000:
                return None
            image.thumbnail((1200, 900))
            buf = BytesIO()
            image.convert("RGB").save(buf, "PNG")
            buf.seek(0)
            return Image(buf, width=15 * cm, height=10 * cm, kind="proportional")
    except (OSError, ValueError, Raster.DecompressionBombError):
        return None


def _render_field(label: str, value: str) -> list:
    """Render a labelled field, using placeholder style if the value is a placeholder."""
    items = [Paragraph(label.upper(), _LABEL)]
    is_placeholder = value == "Requires reviewer input"
    style = _PLACEHOLDER if is_placeholder else _BODY
    items.append(Paragraph(escape(value).replace("\n", "<br/>"), style))
    return items


def _build_finding_block(finding: ReportFinding, index: int) -> list:
    """Build all flowables for one finding."""
    flowables: list = []

    sev_colour = SEVERITY_COLOURS.get(finding.severity, colors.HexColor("#AAAAAA"))
    text_colour = _sev_text_colour(finding.severity)

    # Finding header
    header_data = [[
        Paragraph(
            f'<font color="white"><b>Finding {index}: {escape(finding.title)}</b></font>',
            ParagraphStyle("FHdr", fontName="Helvetica-Bold", fontSize=11, textColor=colors.white),
        ),
        Paragraph(
            f'<font color="{text_colour.hexval() if hasattr(text_colour, "hexval") else "#FFFFFF"}">'
            f'<b>{finding.severity.upper()}</b></font>',
            ParagraphStyle("FSev", fontName="Helvetica-Bold", fontSize=11,
                           textColor=text_colour, alignment=2),
        ),
    ]]
    header_table = Table(header_data, colWidths=[13 * cm, 4 * cm])
    header_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), HEADER_BG),
        ("BACKGROUND", (1, 0), (1, 0), sev_colour),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    flowables.append(header_table)
    flowables.append(Spacer(1, 6))

    # Metadata row
    meta_data = [
        [Paragraph("Finding Code", _LABEL), Paragraph("Endpoint", _LABEL),
         Paragraph("CVSS Score", _LABEL), Paragraph("Status", _LABEL)],
        [Paragraph(finding.finding_code, _TABLE_C),
         Paragraph(escape(finding.affected_endpoint) or "—", _TABLE_C),
         Paragraph(str(finding.cvss_score) if finding.cvss_score is not None else "—", _TABLE_C),
         Paragraph(finding.validation_status.replace("_", " ").title(), _TABLE_C)],
    ]
    meta_table = Table(meta_data, colWidths=[3.5 * cm, 7 * cm, 2.5 * cm, 4 * cm])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EEEEEE")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    flowables.append(meta_table)
    flowables.append(Spacer(1, 6))

    # 1. Description
    flowables.extend(_render_field("1. Description", finding.description))

    # 2. Technical Details (CVSS, CWE, CVE)
    flowables.append(Paragraph("2. TECHNICAL DETAILS", _LABEL))
    tech_lines = []
    if finding.derived_fields:
        tech_lines.append("Suggested from saved observation: " + ", ".join(
            key.replace("_", " ") for key in finding.derived_fields
        ))
    for label, value in (("Asset", finding.affected_asset), ("Category", finding.category),
                         ("Source", finding.discovered_by)):
        if value:
            tech_lines.append(f"{label}: {value}")
    if finding.severity_rationale:
        tech_lines.append("Severity rationale: " + finding.severity_rationale)
    if finding.cvss_score is not None:
        tech_lines.append(
            f"CVSS {finding.cvss_version or 'version unrecorded'}: {finding.cvss_score} — {finding.cvss_vector or 'N/A'}"
        )
    else:
        tech_lines.append("CVSS score not recorded.")
        if finding.cvss_vector:
            tech_lines.append(f"Recorded vector: {finding.cvss_vector}")
    if finding.cwe_ids:
        tech_lines.append("CWE: " + ", ".join(finding.cwe_ids))
    if finding.cve_ids:
        tech_lines.append("CVE: " + ", ".join(finding.cve_ids))
    if finding.owasp_mappings:
        tech_lines.append("OWASP: " + ", ".join(finding.owasp_mappings))
    if finding.affected_parameter:
        tech_lines.append(f"Affected Parameter: {finding.affected_parameter}")
    if finding.confidence:
        tech_lines.append(f"Confidence: {finding.confidence.title()}")
    if tech_lines:
        for line in tech_lines:
            flowables.append(Paragraph(escape(line), _BODY))
    else:
        flowables.append(Paragraph("No additional technical details recorded.", _BODY))

    # 3. Evidence
    flowables.append(Paragraph("3. EVIDENCE", _LABEL))
    if finding.evidence_items:
        for ev in finding.evidence_items:
            ev_type = ev.get("type", "").replace("_", " ").title()
            ev_desc = escape(ev.get("description") or "")

            if ev.get("file_path"):
                flowables.append(Paragraph(
                    f"• [{ev_type}] {ev_desc} (Evidence ID: {ev.get('id')})",
                    _BODY,
                ))
                if ev.get("type") == "screenshot":
                    preview = _preview(ev)
                    flowables.append(preview or Paragraph("Screenshot preview unavailable.", _BODY))
            elif ev.get("content"):
                # Show up to 500 chars of inline content (HTTP requests/responses, notes)
                content_preview = ev["content"][:500]
                if len(ev["content"]) > 500:
                    content_preview += "\n... [truncated]"
                flowables.append(Paragraph(f"[{ev_type}] {ev_desc}", _BODY))
                flowables.append(Paragraph(escape(content_preview), _CODE))
            else:
                flowables.append(Paragraph(f"• [{ev_type}] {ev_desc}", _BODY))
    else:
        flowables.append(Paragraph("No evidence items recorded.", _BODY))

    # 4. Reproduction Steps
    step_label = ("4. Saved evidence review steps" if "reproduction_steps" in finding.derived_fields
                  else "4. Reproduction Steps")
    flowables.extend(_render_field(step_label, finding.reproduction_steps))

    # 5. Impact
    flowables.extend(_render_field("5. Technical Impact", finding.technical_impact))

    # 6. Business Impact
    flowables.extend(_render_field("6. Business Impact", finding.business_impact))

    # 7. Likelihood / Risk
    flowables.append(Paragraph("7. LIKELIHOOD / RISK", _LABEL))
    likelihood = getattr(finding, "likelihood", None) or "Not assessed"
    flowables.append(Paragraph(
        f"Severity: {finding.severity.title()} | Likelihood: {likelihood}",
        _BODY,
    ))

    # 8. Root Cause
    flowables.extend(_render_field("8. Root Cause", finding.root_cause))

    # 9. Remediation
    flowables.extend(_render_field("9. Remediation Guidance", finding.remediation_guidance))

    # 10. References
    flowables.append(Paragraph("10. REFERENCES", _LABEL))
    if finding.references:
        for ref in finding.references:
            flowables.append(Paragraph(f"• {escape(ref)}", _BODY))
    else:
        flowables.append(Paragraph("No external references provided.", _BODY))

    # 11. Retest Status
    flowables.append(Paragraph("11. RETEST STATUS", _LABEL))
    flowables.append(Paragraph(
        finding.retest_status.replace("_", " ").title(),
        _BODY,
    ))
    if finding.validation_notes:
        flowables.append(Paragraph(
            f"Notes: {finding.validation_notes}",
            _BODY,
        ))

    flowables.append(Spacer(1, 8))
    flowables.append(HRFlowable(width="100%", thickness=0.5,
                                 color=colors.HexColor("#DDDDDD")))
    flowables.append(Spacer(1, 12))

    return flowables


def build_detailed_findings(data: ReportData) -> list:
    flowables: list = []

    flowables.append(Paragraph("Detailed Findings", _H1))
    flowables.append(HRFlowable(width="100%", thickness=1, color=ACCENT))
    flowables.append(Spacer(1, 10))

    if not data.findings:
        flowables.append(Paragraph("No findings were recorded for this assessment.", _BODY))
        return flowables

    for i, finding in enumerate(data.findings, start=1):
        block = _build_finding_block(finding, i)
        # Try to keep the header + metadata together
        try:
            flowables.append(KeepTogether(block[:4]))
            flowables.extend(block[4:])
        except Exception:
            flowables.extend(block)

    return flowables
