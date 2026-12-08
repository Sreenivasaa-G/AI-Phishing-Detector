"""
components/pdf_generator.py
----------------------------
Generates a professional PDF threat report for a single email analysis
using ReportLab. Includes prediction, probability, risk score, sender
analysis, URLs, attachments, recommendations, and a timestamp.
"""

from __future__ import annotations

import io
import os
from datetime import datetime
from typing import List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, ListFlowable, ListItem
)

import config
from predict import AnalysisResult

ACCENT = colors.HexColor("#0F6FA8")   # print-safe darker cyan
DANGER = colors.HexColor("#C41E3A")
WARNING = colors.HexColor("#B8860B")
SUCCESS = colors.HexColor("#1E8449")
DARK_TEXT = colors.HexColor("#1A1A1A")
MUTED = colors.HexColor("#666666")

LEVEL_COLORS = {"Low": SUCCESS, "Medium": WARNING, "High": DANGER, "Critical": colors.HexColor("#7A0021")}


def _styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="TitleBrand", fontSize=22, leading=26, textColor=ACCENT,
                               fontName="Helvetica-Bold", spaceAfter=2))
    styles.add(ParagraphStyle(name="Tagline", fontSize=10, textColor=MUTED, spaceAfter=14))
    styles.add(ParagraphStyle(name="SectionHeader", fontSize=13, textColor=ACCENT,
                               fontName="Helvetica-Bold", spaceBefore=14, spaceAfter=6))
    styles.add(ParagraphStyle(name="BodyDark", fontSize=10, textColor=DARK_TEXT, leading=14))
    styles.add(ParagraphStyle(name="Muted", fontSize=9, textColor=MUTED))
    return styles


def build_pdf_report(result: AnalysisResult, recommendations: List[str], logo_path: str = None) -> bytes:
    """Build the PDF report and return it as raw bytes (for Streamlit download_button)."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        leftMargin=20 * mm, rightMargin=20 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
        title=f"{config.APP_NAME} - Threat Report",
    )
    styles = _styles()
    story = []

    # ---- Header ----
    if logo_path and os.path.exists(logo_path):
        from reportlab.platypus import Image
        story.append(Image(logo_path, width=32 * mm, height=32 * mm))
        story.append(Spacer(1, 6))

    story.append(Paragraph(config.APP_NAME, styles["TitleBrand"]))
    story.append(Paragraph(config.APP_TAGLINE, styles["Tagline"]))
    story.append(HRFlowable(width="100%", color=ACCENT, thickness=1.2))
    story.append(Spacer(1, 10))

    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    story.append(Paragraph(f"<b>Report generated:</b> {scan_time}", styles["BodyDark"]))
    story.append(Spacer(1, 10))

    # ---- Verdict summary ----
    level_color = LEVEL_COLORS.get(result.risk.level, ACCENT)
    verdict_data = [
        ["Prediction", result.prediction_label],
        ["Phishing Probability", f"{result.probability * 100:.1f}%"],
        ["Model Confidence", f"{result.confidence * 100:.1f}%"],
        ["Risk Score", f"{result.risk.score} / 100"],
        ["Risk Level", result.risk.level],
    ]
    verdict_table = Table(verdict_data, colWidths=[55 * mm, 100 * mm])
    verdict_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F0F3F7")),
        ("TEXTCOLOR", (0, 0), (-1, -1), DARK_TEXT),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#D5DBE3")),
        ("TEXTCOLOR", (1, 4), (1, 4), level_color),
        ("FONTNAME", (1, 4), (1, 4), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#FAFBFC")]),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(verdict_table)
    story.append(Spacer(1, 8))

    # ---- Email metadata ----
    story.append(Paragraph("Email Metadata", styles["SectionHeader"]))
    meta_data = [
        ["Subject", result.parsed.subject or "(no subject)"],
        ["Sender (From)", result.parsed.sender or "(unknown)"],
        ["Reply-To", result.parsed.reply_to or "(none)"],
        ["Return-Path", result.parsed.return_path or "(none)"],
        ["SPF", result.header_analysis.get("spf", "Not Found")],
        ["DKIM", result.header_analysis.get("dkim", "Not Found")],
    ]
    meta_table = Table(meta_data, colWidths=[40 * mm, 115 * mm])
    meta_table.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TEXTCOLOR", (0, 0), (-1, -1), DARK_TEXT),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#E1E5EA")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(meta_table)

    # ---- Header/spoofing findings ----
    story.append(Paragraph("Sender & Header Analysis", styles["SectionHeader"]))
    findings = result.header_analysis.get("findings", [])
    story.append(ListFlowable(
        [ListItem(Paragraph(f, styles["BodyDark"])) for f in findings],
        bulletType="bullet", start="circle",
    ))

    # ---- URLs ----
    story.append(Paragraph("URL Analysis", styles["SectionHeader"]))
    if result.url_analyses:
        url_rows = [["URL", "Classification", "Signals"]]
        for u in result.url_analyses:
            url_rows.append([
                Paragraph(u["url"], styles["Muted"]),
                u["classification"],
                Paragraph("; ".join(u["signals"]) or "None", styles["Muted"]),
            ])
        url_table = Table(url_rows, colWidths=[55 * mm, 25 * mm, 75 * mm])
        url_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), ACCENT),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#E1E5EA")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#FAFBFC")]),
        ]))
        story.append(url_table)
    else:
        story.append(Paragraph("No URLs found in this email.", styles["BodyDark"]))

    # ---- Attachments ----
    story.append(Paragraph("Attachment Analysis", styles["SectionHeader"]))
    attachments = result.attachment_analysis.get("all_attachments", [])
    if attachments:
        dangerous_names = {a["filename"] for a in result.attachment_analysis.get("dangerous_attachments", [])}
        rows = [["Filename", "Status"]]
        for fname in attachments:
            status = "DANGEROUS" if fname in dangerous_names else "OK"
            rows.append([fname, status])
        att_table = Table(rows, colWidths=[100 * mm, 55 * mm])
        att_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), ACCENT),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#E1E5EA")),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(att_table)
    else:
        story.append(Paragraph("No attachments found in this email.", styles["BodyDark"]))

    # ---- Risk reasons (explainability) ----
    story.append(Paragraph("Explainable AI — Why This Verdict", styles["SectionHeader"]))
    story.append(ListFlowable(
        [ListItem(Paragraph(r, styles["BodyDark"])) for r in result.risk.reasons],
        bulletType="bullet", start="circle",
    ))
    if result.top_indicator_words:
        story.append(Spacer(1, 4))
        story.append(Paragraph(
            f"<b>Top model-weighted indicator terms:</b> {', '.join(result.top_indicator_words)}",
            styles["BodyDark"],
        ))

    # ---- Recommendations ----
    story.append(Paragraph("Recommendations", styles["SectionHeader"]))
    story.append(ListFlowable(
        [ListItem(Paragraph(r, styles["BodyDark"])) for r in recommendations],
        bulletType="bullet", start="circle",
    ))

    # ---- Footer ----
    story.append(Spacer(1, 16))
    story.append(HRFlowable(width="100%", color=colors.HexColor("#D5DBE3"), thickness=0.6))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        f"Generated by {config.APP_NAME} v{config.APP_VERSION} — Automated analysis; "
        "always apply human judgement before acting on high-risk verdicts.",
        styles["Muted"],
    ))

    doc.build(story)
    return buffer.getvalue()
