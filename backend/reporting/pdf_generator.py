"""
Master PDF builder.

Assembles cover page + section builders into a complete A4 PDF document.
Supports two report types: ``executive_summary`` and ``full_technical``.
"""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import IO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

from backend.reporting.report_data import ReportData
from backend.reporting.templates.cover_page import build_cover_page
from backend.reporting.templates.executive_summary_section import build_executive_summary
from backend.reporting.templates.scope_methodology import build_scope_methodology
from backend.reporting.templates.risk_summary import build_risk_summary
from backend.reporting.templates.owasp_coverage import build_owasp_coverage
from backend.reporting.templates.detailed_findings import build_detailed_findings
from backend.reporting.templates.remediation_roadmap import build_remediation_roadmap
from backend.reporting.templates.appendices import build_appendices

logger = logging.getLogger("Hacktivity.reporting.pdf_generator")

PAGE_W, PAGE_H = A4
MARGIN = 2 * cm

HEADER_BG = colors.HexColor("#1A1A2E")
ACCENT = colors.HexColor("#E94560")


class _HacktivityDocTemplate(BaseDocTemplate):
    """Custom doc template with header, footer, and TOC support."""

    def __init__(
        self,
        filename_or_buffer: str | Path | IO[bytes],
        report_data: ReportData,
        **kwargs,
    ) -> None:
        self.report_data = report_data
        self.toc = TableOfContents()
        self.toc.levelStyles = [
            ParagraphStyle(
                "TOC1",
                fontName="Helvetica-Bold",
                fontSize=11,
                textColor=colors.HexColor("#1A1A2E"),
                spaceAfter=4,
                leftIndent=0,
            ),
            ParagraphStyle(
                "TOC2",
                fontName="Helvetica",
                fontSize=9,
                textColor=colors.HexColor("#555555"),
                spaceAfter=2,
                leftIndent=12,
            ),
        ]
        super().__init__(str(filename_or_buffer), **kwargs)

        cover_frame = Frame(
            MARGIN, MARGIN,
            PAGE_W - 2 * MARGIN, PAGE_H - 2 * MARGIN,
            id="cover",
            leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0,
        )
        body_frame = Frame(
            MARGIN, MARGIN + 1.2 * cm,
            PAGE_W - 2 * MARGIN, PAGE_H - 2 * MARGIN - 1.2 * cm,
            id="body",
            leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0,
        )
        self.addPageTemplates([
            PageTemplate(id="Cover", frames=[cover_frame]),
            PageTemplate(
                id="Body",
                frames=[body_frame],
                onPage=self._draw_header_footer,
            ),
        ])

    def afterFlowable(self, flowable) -> None:
        """Notify TOC about headings."""
        if isinstance(flowable, Paragraph):
            style_name = flowable.style.name
            text = flowable.getPlainText()
            if style_name in ("ExecH1", "SMH1", "RSH1", "OWH1", "DFH1", "RRH1", "APH1"):
                self.notify("TOCEntry", (0, text, self.page))
            elif style_name in ("ExecH2", "SMH2", "RSH2", "OWH2", "DFH2", "RRH2", "APH2"):
                self.notify("TOCEntry", (1, text, self.page))

    def _draw_header_footer(self, canvas, doc) -> None:
        canvas.saveState()
        # Header bar
        canvas.setFillColor(HEADER_BG)
        canvas.rect(MARGIN, PAGE_H - MARGIN - 0.6 * cm,
                    PAGE_W - 2 * MARGIN, 0.6 * cm, fill=1, stroke=0)
        # Header text
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.white)
        canvas.drawString(
            MARGIN + 4,
            PAGE_H - MARGIN - 0.42 * cm,
            f"Hacktivity VAPT Report — {self.report_data.assessment_code}",
        )
        canvas.drawRightString(
            PAGE_W - MARGIN - 4,
            PAGE_H - MARGIN - 0.42 * cm,
            self.report_data.classification,
        )

        # Footer line
        canvas.setStrokeColor(ACCENT)
        canvas.setLineWidth(0.5)
        canvas.line(MARGIN, MARGIN + 0.5 * cm, PAGE_W - MARGIN, MARGIN + 0.5 * cm)

        # Footer text
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#555555"))
        canvas.drawString(MARGIN, MARGIN + 0.2 * cm, f"Classification: {self.report_data.classification}")
        canvas.drawCentredString(PAGE_W / 2, MARGIN + 0.2 * cm,
                                  self.report_data.organization)
        canvas.drawRightString(PAGE_W - MARGIN, MARGIN + 0.2 * cm, f"Page {doc.page}")

        canvas.restoreState()


def _build_toc_section(toc: TableOfContents) -> list:
    toc_title = Paragraph(
        "Table of Contents",
        ParagraphStyle("TOCTitle", fontName="Helvetica-Bold", fontSize=16,
                        textColor=colors.HexColor("#1A1A2E"), spaceAfter=12),
    )
    return [toc_title, toc, PageBreak()]


def _build_story(doc: "_HacktivityDocTemplate", data: ReportData) -> list:
    """Assemble the flowable story list for the given report type."""
    story: list = []

    # Cover page (no header/footer)
    story.append(NextPageTemplate("Cover"))
    story.extend(build_cover_page(data))
    story.append(PageBreak())

    # Switch to body template for all subsequent pages
    story.append(NextPageTemplate("Body"))

    # Table of Contents
    story.extend(_build_toc_section(doc.toc))

    # Executive summary is always included
    story.extend(build_executive_summary(data))
    story.append(PageBreak())

    if data.report_type == "full_technical":
        story.extend(build_scope_methodology(data))
        story.append(PageBreak())

        story.extend(build_risk_summary(data))
        story.append(PageBreak())

        story.extend(build_owasp_coverage(data))
        story.append(PageBreak())

        story.extend(build_detailed_findings(data))
        story.append(PageBreak())

        story.extend(build_remediation_roadmap(data))
        story.append(PageBreak())

        story.extend(build_appendices(data))
    else:
        # Executive summary only: include risk table and roadmap
        story.extend(build_risk_summary(data))
        story.append(PageBreak())

        story.extend(build_remediation_roadmap(data))

    return story


def generate_pdf(
    data: ReportData,
    output_path: str | Path | None = None,
) -> bytes:
    """
    Build the PDF and return its bytes.
    If output_path is given, also write to that path.

    ReportLab's BaseDocTemplate requires a real file path (not a BytesIO) on
    all platforms when using multiBuild.  We write to a temporary file and
    read the bytes back so callers always get the PDF as bytes regardless of
    whether output_path is set.
    """
    # Determine where to write the PDF
    if output_path is not None:
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = str(dest)
        use_temp = False
    else:
        tmp_fd, tmp_path = tempfile.mkstemp(suffix=".pdf")
        import os
        os.close(tmp_fd)
        use_temp = True

    try:
        doc = _HacktivityDocTemplate(
            tmp_path,
            report_data=data,
            pagesize=A4,
            rightMargin=MARGIN,
            leftMargin=MARGIN,
            topMargin=MARGIN,
            bottomMargin=MARGIN,
        )

        story = _build_story(doc, data)
        doc.multiBuild(story)

        pdf_bytes = Path(tmp_path).read_bytes()

        if output_path is not None:
            logger.info("PDF written to %s (%d bytes)", tmp_path, len(pdf_bytes))

        return pdf_bytes

    finally:
        if use_temp:
            try:
                Path(tmp_path).unlink(missing_ok=True)
            except OSError:
                pass
