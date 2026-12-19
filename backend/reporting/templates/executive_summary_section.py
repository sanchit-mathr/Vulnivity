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
        f"Assessment <b>{data.assessment_code}</b> requested the <b>{data.scan_profile}</b> "
        f"profile in a <b>{data.environment}</b> environment.",
        _BODY,
    ))

    flowables.append(Paragraph("Execution coverage", _H2))
    flowables.append(Paragraph(
        "Finding counts do not establish coverage. A returned result alone does not "
        "confirm successful execution. Historical job states may lack tool evidence.", _BODY,
    ))
    from xml.sax.saxutils import escape
    if not data.phase_summary:
        flowables.append(Paragraph("No phase records available. Coverage unknown.", _BODY))
    for phase in data.phase_summary:
        state = phase["status"]
        label = getattr(state, "value", state)
        flowables.append(Paragraph(escape(f"{phase['module']} — {label}"), _BODY))
        if phase.get("result_summary"):
            flowables.append(Paragraph(escape(phase["result_summary"]), _BODY))
        if phase.get("error_code"):
            flowables.append(Paragraph(escape(phase["error_code"] + " — " +
                                              (phase.get("error") or "Review job history.")), _BODY))
    if not data.tools_used:
        flowables.append(Paragraph("Tool participation unknown. No execution records available.", _BODY))
    for tool in data.tools_used:
        flowables.append(Paragraph(escape(f"{tool['name']} — {tool['status']}"), _BODY))

    # What was assessed
    flowables.append(Paragraph("Scope Summary", _H2))
    target_items = []
    for e in data.scope_entries[:10]:
        label = "✓ In-Scope" if e.get("allowed") else "✗ Excluded"
        target_items.append(Paragraph(
            escape(f"• {e.get('value', '')} ({e.get('type', '')}) — {label}"),
            _BULLET,
        ))
    if not target_items:
        target_items.append(Paragraph(escape(f"• {data.target_url}"), _BULLET))
    flowables.extend(target_items)
    flowables.append(Spacer(1, 6))

    # Methodology
    flowables.append(Paragraph("Methodology", _H2))
    flowables.append(Paragraph(
        "Coverage reflects the recorded job states above. Skipped and failed phases leave gaps. "
        "Findings include potential issues. Check each finding's validation status before treating it as confirmed.",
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

    sev_table = Table(sev_rows, splitByRow=0, colWidths=[6 * cm, 3 * cm], hAlign="LEFT")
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
