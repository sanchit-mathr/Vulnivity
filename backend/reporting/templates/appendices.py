"""Appendices section builder."""

from __future__ import annotations

from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import HRFlowable, Paragraph, Spacer, Table, TableStyle

from backend.reporting.report_data import ReportData
from backend.reporting.templates.owasp_coverage import OWASP_2025_CATEGORIES

ACCENT = colors.HexColor("#E94560")
HEADER_BG = colors.HexColor("#1A1A2E")
LIGHT_BG = colors.HexColor("#F7F7F7")

_H1 = ParagraphStyle("APH1", fontName="Helvetica-Bold", fontSize=16,
                      textColor=HEADER_BG, spaceAfter=6, spaceBefore=12)
_H2 = ParagraphStyle("APH2", fontName="Helvetica-Bold", fontSize=12,
                      textColor=HEADER_BG, spaceAfter=4, spaceBefore=10)
_BODY = ParagraphStyle("APBody", fontName="Helvetica", fontSize=9,
                        textColor=colors.HexColor("#333333"), spaceAfter=5, leading=14)
_TABLE_H = ParagraphStyle("APTH", fontName="Helvetica-Bold", fontSize=9, textColor=colors.white)
_TABLE_C = ParagraphStyle("APTC", fontName="Helvetica", fontSize=9,
                           textColor=colors.HexColor("#333333"))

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

GLOSSARY = [
    ("CVSS", "Common Vulnerability Scoring System — a standardised framework for rating the severity of vulnerabilities."),
    ("CWE", "Common Weakness Enumeration — a community-developed list of software and hardware weakness types."),
    ("CVE", "Common Vulnerabilities and Exposures — a list of publicly disclosed information-security vulnerabilities."),
    ("OWASP", "Open Web Application Security Project — a nonprofit that works to improve software security."),
    ("XSS", "Cross-Site Scripting — injection of client-side scripts into web pages viewed by other users."),
    ("SQLi", "SQL Injection — insertion of SQL code into a query that an application passes to its database."),
    ("SSRF", "Server-Side Request Forgery — an attacker causes the server to make requests to internal resources."),
    ("CORS", "Cross-Origin Resource Sharing — a mechanism that uses HTTP headers to restrict cross-origin HTTP requests."),
    ("VAPT", "Vulnerability Assessment and Penetration Testing — a security-testing methodology."),
    ("PoC", "Proof of Concept — a demonstration that a vulnerability can be exploited."),
    ("IOC", "Indicator of Compromise — artefacts that suggest a system has been breached."),
    ("TLS", "Transport Layer Security — cryptographic protocol for secure communications over a network."),
    ("CSP", "Content Security Policy — a security header that helps prevent XSS and data injection attacks."),
    ("HSTS", "HTTP Strict Transport Security — forces browsers to use HTTPS."),
]


def build_appendices(data: ReportData) -> list:
    flowables: list = []

    flowables.append(Paragraph("Appendices", _H1))
    flowables.append(HRFlowable(width="100%", thickness=1, color=ACCENT))
    flowables.append(Spacer(1, 10))

    # A. Tool Inventory
    flowables.append(Paragraph("Appendix A — Tool Inventory", _H2))
    if data.tools_used:
        tool_rows = [[
            Paragraph("<b>Tool</b>", _TABLE_H),
            Paragraph("<b>Purpose</b>", _TABLE_H),
            Paragraph("<b>Status</b>", _TABLE_H),
        ]]
        for t in data.tools_used:
            tool_rows.append([
                Paragraph(t.get("name", ""), _TABLE_C),
                Paragraph(t.get("purpose", ""), _TABLE_C),
                Paragraph(t.get("status", "").title(), _TABLE_C),
            ])
        tool_table = Table(tool_rows, colWidths=[5 * cm, 8 * cm, 4 * cm])
        tool_table.setStyle(_TABLE_STYLE)
        flowables.append(tool_table)
    else:
        flowables.append(Paragraph("No tools recorded.", _BODY))
    flowables.append(Spacer(1, 10))

    # B. OWASP Category Mapping
    flowables.append(Paragraph("Appendix B — OWASP Top 10:2025 Category Reference", _H2))
    owasp_rows = [[
        Paragraph("<b>ID</b>", _TABLE_H),
        Paragraph("<b>Category</b>", _TABLE_H),
        Paragraph("<b>Findings</b>", _TABLE_H),
    ]]
    finding_cats: dict[str, int] = {}
    for f in data.findings:
        for mapping in f.owasp_mappings:
            cat_id = mapping.split(":")[0] + ":" + mapping.split(":")[1] if ":" in mapping else mapping
            finding_cats[cat_id] = finding_cats.get(cat_id, 0) + 1

    for cat_id, cat_name in OWASP_2025_CATEGORIES:
        count = finding_cats.get(cat_id, 0)
        owasp_rows.append([
            Paragraph(cat_id, _TABLE_C),
            Paragraph(cat_name, _TABLE_C),
            Paragraph(str(count) if count > 0 else "—", _TABLE_C),
        ])
    owasp_table = Table(owasp_rows, colWidths=[2.5 * cm, 11 * cm, 3.5 * cm])
    owasp_table.setStyle(_TABLE_STYLE)
    flowables.append(owasp_table)
    flowables.append(Spacer(1, 10))

    # C. Evidence Index
    flowables.append(Paragraph("Appendix C — Evidence Index", _H2))
    all_evidence = []
    for f in data.findings:
        for ev in f.evidence_items:
            all_evidence.append((f.finding_code, f.title, ev))

    if all_evidence:
        ev_rows = [[
            Paragraph("<b>Finding</b>", _TABLE_H),
            Paragraph("<b>Type</b>", _TABLE_H),
            Paragraph("<b>Description</b>", _TABLE_H),
            Paragraph("<b>Evidence ID</b>", _TABLE_H),
        ]]
        for code, title, ev in all_evidence:
            ev_rows.append([
                Paragraph(code, _TABLE_C),
                Paragraph(ev.get("type", "").replace("_", " ").title(), _TABLE_C),
                Paragraph(escape(ev.get("description", "")[:80]), _TABLE_C),
                Paragraph(ev.get("id") or "Unrecorded", _TABLE_C),
            ])
        ev_table = Table(ev_rows, colWidths=[2.5 * cm, 3 * cm, 7 * cm, 4.5 * cm],
                         repeatRows=1, splitByRow=True)
        ev_table.setStyle(_TABLE_STYLE)
        flowables.append(ev_table)
    else:
        flowables.append(Paragraph("No evidence items were collected during this assessment.", _BODY))
    flowables.append(Spacer(1, 10))

    # D. Glossary
    flowables.append(Paragraph("Appendix D — Glossary", _H2))
    gloss_rows = [[
        Paragraph("<b>Term</b>", _TABLE_H),
        Paragraph("<b>Definition</b>", _TABLE_H),
    ]]
    for term, definition in GLOSSARY:
        gloss_rows.append([
            Paragraph(term, _TABLE_C),
            Paragraph(definition, _TABLE_C),
        ])
    gloss_table = Table(gloss_rows, colWidths=[3 * cm, 14 * cm])
    gloss_table.setStyle(_TABLE_STYLE)
    flowables.append(gloss_table)
    flowables.append(Spacer(1, 10))

    # E. Limitations
    flowables.append(Paragraph("Appendix E — Assessment Limitations", _H2))
    flowables.append(Paragraph(
        "This report reflects the security posture of the assessed application at the time of "
        "testing. Security is not a static property: vulnerabilities discovered after the testing "
        "period are not covered by this report. The absence of a finding in this report does not "
        "guarantee that no vulnerability exists. This report is intended for the named "
        "organisation only and must be handled in accordance with the stated classification.",
        _BODY,
    ))

    flowables.append(Spacer(1, 12))
    return flowables
