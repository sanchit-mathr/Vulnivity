"""Executive summary section builder."""

from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import HRFlowable, Paragraph, Spacer, Table, TableStyle

from backend.reporting.report_data import ReportData

ACCENT = colors.HexColor("#E94560")
LIGHT_BG = colors.HexColor("#F7F7F7")

_H1 = ParagraphStyle(
    "ExecH1",
    fontName="Helvetica-Bold",
    fontSize=16,
    textColor=colors.HexColor("#1A1A2E"),
    spaceAfter=6,
    spaceBefore=12,
)
_H2 = ParagraphStyle(
    "ExecH2",
    fontName="Helvetica-Bold",
    fontSize=12,
    textColor=colors.HexColor("#1A1A2E"),
    spaceAfter=4,
    spaceBefore=10,
)
_BODY = ParagraphStyle(
    "ExecBody",
    fontName="Helvetica",
    fontSize=9,
    textColor=colors.HexColor("#333333"),
    spaceAfter=6,
    leading=14,
)
_BULLET = ParagraphStyle(
    "ExecBullet",
    fontName="Helvetica",
    fontSize=9,
    textColor=colors.HexColor("#333333"),
    spaceAfter=3,
    leading=14,
    leftIndent=12,
    bulletIndent=0,
)

_SEVERITY_COLOURS = {
    "critical": colors.HexColor("#FF4444"),
    "high": colors.HexColor("#FF8800"),
    "medium": colors.HexColor("#FFCC00"),
    "low": colors.HexColor("#44AAFF"),
    "informational": colors.HexColor("#AAAAAA"),
}


def _sev_text_colour(sev: str) -> colors.Color:
    dark_bg = {"critical", "high"}
    return colors.white if sev in dark_bg else colors.HexColor("#222222")


def build_executive_summary(data: ReportData) -> list:
    flowables: list = []

    flowables.append(Paragraph("Executive Summary", _H1))
    flowables.append(HRFlowable(width="100%", thickness=1, color=ACCENT))
    flowables.append(Spacer(1, 10))

    # Why assessed
    flowables.append(Paragraph("Purpose of Assessment", _H2))
    flowables.append(Paragraph(
        f"This {('executive summary' if data.report_type == 'executive_summary' else 'full technical')} "
        f"report presents the findings of a web application security assessment conducted against "
        f"<b>{data.target_url}</b> on behalf of <b>{data.organization}</b>. "
        f"The assessment was performed under assessment code <b>{data.assessment_code}</b> using "
        f"the <b>{data.scan_profile}</b> scan profile in a <b>{data.environment}</b> environment.",
        _BODY,
    ))

    # What was assessed
    flowables.append(Paragraph("Scope Summary", _H2))
    target_items = []
    for e in data.scope_entries[:10]:
        label = "✓ In-Scope" if e.get("allowed") else "✗ Excluded"
        target_items.append(Paragraph(
            f"• {e.get('value', '')} ({e.get('type', '')}) — {label}",
            _BULLET,
        ))
    if not target_items:
        target_items.append(Paragraph(f"• {data.target_url}", _BULLET))
    flowables.extend(target_items)
    flowables.append(Spacer(1, 6))

    # Methodology
    flowables.append(Paragraph("Methodology", _H2))
    flowables.append(Paragraph(
        "The assessment followed a structured methodology aligned with OWASP Testing Guide v4 and "
        "the applicable OWASP Top 10 categories. Testing phases included: reconnaissance and "
        "asset discovery, endpoint enumeration, technology fingerprinting, automated vulnerability "
        "scanning, manual validation, and evidence collection.",
        _BODY,
    ))

    # Findings overview
    flowables.append(Paragraph("Findings Overview", _H2))
    total = sum(data.finding_counts.values())
    flowables.append(Paragraph(
        f"A total of <b>{total}</b> finding(s) were identified during this assessment.",
        _BODY,
    ))

    sev_order = ["critical", "high", "medium", "low", "informational"]
    sev_rows = [
        [
            Paragraph("<b>Severity</b>", ParagraphStyle("th", fontName="Helvetica-Bold",
                                                         fontSize=9, textColor=colors.white)),
            Paragraph("<b>Count</b>", ParagraphStyle("th", fontName="Helvetica-Bold",
                                                      fontSize=9, textColor=colors.white)),
        ]
    ]
    for sev in sev_order:
        count = data.finding_counts.get(sev, 0)
        sev_rows.append([
            Paragraph(sev.title(), _BODY),
            Paragraph(str(count), _BODY),
        ])

    sev_table = Table(sev_rows, colWidths=[6 * cm, 3 * cm], hAlign="LEFT")
    style_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1A1A2E")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("ALIGN", (1, 0), (1, -1), "CENTER"),
    ]
    for i, sev in enumerate(sev_order, start=1):
        count = data.finding_counts.get(sev, 0)
        if count > 0:
            sev_colour = _SEVERITY_COLOURS.get(sev, colors.HexColor("#AAAAAA"))
            style_cmds.append(("BACKGROUND", (0, i), (0, i), sev_colour))
            style_cmds.append(("TEXTCOLOR", (0, i), (0, i), _sev_text_colour(sev)))
            style_cmds.append(("FONTNAME", (0, i), (0, i), "Helvetica-Bold"))
    sev_table.setStyle(TableStyle(style_cmds))
    flowables.append(sev_table)
    flowables.append(Spacer(1, 10))

    # Key risks
    flowables.append(Paragraph("Key Risks", _H2))
    critical_high = [
        f for f in data.findings if f.severity in ("critical", "high")
    ]
    if critical_high:
        for f in critical_high[:5]:
            flowables.append(Paragraph(
                f"• <b>[{f.severity.upper()}]</b> {f.title} — {f.affected_endpoint}",
                _BULLET,
            ))
    else:
        flowables.append(Paragraph(
            "No critical or high severity findings were identified in this assessment.",
            _BODY,
        ))
    flowables.append(Spacer(1, 6))

    # Remediation priorities
    flowables.append(Paragraph("Remediation Priorities", _H2))
    if critical_high:
        flowables.append(Paragraph(
            "Immediate action is recommended for all Critical and High severity findings. "
            "These should be addressed before the system is promoted to production or before "
            "the next business cycle, whichever is sooner.",
            _BODY,
        ))
    medium_findings = [f for f in data.findings if f.severity == "medium"]
    if medium_findings:
        flowables.append(Paragraph(
            f"Medium severity findings ({len(medium_findings)}) should be scheduled for "
            "remediation within 30 days.",
            _BODY,
        ))
    low_info = [f for f in data.findings if f.severity in ("low", "informational")]
    if low_info:
        flowables.append(Paragraph(
            f"Low and Informational findings ({len(low_info)}) may be addressed during the "
            "next scheduled maintenance window.",
            _BODY,
        ))
    if not data.findings:
        flowables.append(Paragraph("No findings requiring remediation were identified.", _BODY))

    flowables.append(Spacer(1, 12))
    return flowables
