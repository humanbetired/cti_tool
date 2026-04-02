"""
PDF Generator
Render data report ke file PDF menggunakan ReportLab
"""

import os
import sys
from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak
)
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

# ── Color palette ─────────────────────────────────────────────────────────────
C_BG        = colors.HexColor("#0d0f12")
C_SURFACE   = colors.HexColor("#13161b")
C_ACCENT    = colors.HexColor("#6366f1")
C_CRITICAL  = colors.HexColor("#e8453c")
C_HIGH      = colors.HexColor("#f59e0b")
C_MEDIUM    = colors.HexColor("#3b82f6")
C_LOW       = colors.HexColor("#10b981")
C_TEXT      = colors.HexColor("#e2e6ef")
C_MUTED     = colors.HexColor("#6b7280")
C_WHITE     = colors.white
C_RANSOM    = colors.HexColor("#a855f7")

TIER_COLORS = {
    "CRITICAL": C_CRITICAL,
    "HIGH":     C_HIGH,
    "MEDIUM":   C_MEDIUM,
    "LOW":      C_LOW,
}

# ── Styles ────────────────────────────────────────────────────────────────────

def build_styles():
    base = getSampleStyleSheet()

    styles = {
        "cover_title": ParagraphStyle(
            "cover_title",
            fontName="Helvetica-Bold",
            fontSize=28,
            textColor=C_WHITE,
            leading=36,
            spaceAfter=12,
        ),
        "cover_sub": ParagraphStyle(
            "cover_sub",
            fontName="Helvetica",
            fontSize=13,
            textColor=C_MUTED,
            leading=20,
            spaceAfter=6,
        ),
        "cover_meta": ParagraphStyle(
            "cover_meta",
            fontName="Helvetica",
            fontSize=11,
            textColor=C_MUTED,
            leading=16,
        ),
        "section_title": ParagraphStyle(
            "section_title",
            fontName="Helvetica-Bold",
            fontSize=16,
            textColor=C_WHITE,
            leading=22,
            spaceBefore=18,
            spaceAfter=8,
        ),
        "body": ParagraphStyle(
            "body",
            fontName="Helvetica",
            fontSize=10,
            textColor=C_TEXT,
            leading=16,
            spaceAfter=6,
        ),
        "label": ParagraphStyle(
            "label",
            fontName="Helvetica-Bold",
            fontSize=9,
            textColor=C_MUTED,
            leading=14,
        ),
        "cve_id": ParagraphStyle(
            "cve_id",
            fontName="Courier-Bold",
            fontSize=9,
            textColor=C_ACCENT,
            leading=14,
        ),
        "finding": ParagraphStyle(
            "finding",
            fontName="Helvetica",
            fontSize=10,
            textColor=C_TEXT,
            leading=15,
            leftIndent=12,
            spaceAfter=4,
        ),
    }
    return styles


# ── Helpers ───────────────────────────────────────────────────────────────────

def tier_color(tier: str) -> colors.Color:
    return TIER_COLORS.get(tier, C_MUTED)


def hr(color=C_ACCENT, thickness=0.5):
    return HRFlowable(width="100%", thickness=thickness,
                      color=color, spaceAfter=10, spaceBefore=4)


def metric_table(stats: dict) -> Table:
    """Buat tabel metric 5 kolom untuk summary stats"""
    data = [
        ["TOTAL CVE", "CRITICAL", "HIGH", "RANSOMWARE", "OVERDUE"],
        [
            str(stats["total"]),
            str(stats["critical"]),
            str(stats["high"]),
            str(stats["ransomware"]),
            str(stats["overdue"]),
        ]
    ]

    col_colors = [C_ACCENT, C_CRITICAL, C_HIGH, C_RANSOM, C_MUTED]
    col_w = [2.8*cm] * 5

    t = Table(data, colWidths=col_w)
    t.setStyle(TableStyle([
        ("BACKGROUND",  (0, 0), (-1, 0), C_SURFACE),
        ("BACKGROUND",  (0, 1), (-1, 1), C_SURFACE),
        ("ALIGN",       (0, 0), (-1, -1), "CENTER"),
        ("FONTNAME",    (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",    (0, 0), (-1, 0), 8),
        ("TEXTCOLOR",   (0, 0), (-1, 0), C_MUTED),
        ("FONTNAME",    (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE",    (0, 1), (-1, 1), 22),
        ("TOPPADDING",  (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("GRID",        (0, 0), (-1, -1), 0.3, C_SURFACE),
        ("ROUNDEDCORNERS", [4, 4, 4, 4]),
    ]))

    # Warnai angka per kolom
    for i, c in enumerate(col_colors):
        t.setStyle(TableStyle([("TEXTCOLOR", (i, 1), (i, 1), c)]))

    return t


def cve_table(rows: list, s: dict) -> Table:
    """Buat tabel CVE"""
    header = ["CVE ID", "Vendor", "Product", "Score", "Tier", "Due Date", "Ransomware"]
    table_data = [header]

    for r in rows:
        overdue = ""
        if r["days_until_due"] < 0:
            overdue = f"Overdue {abs(r['days_until_due'])}d"
        else:
            overdue = r.get("due_date", "--") or "--"

        table_data.append([
            Paragraph(r["cve_id"], s["cve_id"]),
            Paragraph(r.get("vendor_project", "--") or "--", s["body"]),
            Paragraph((r.get("product", "--") or "--")[:30], s["body"]),
            Paragraph(f"{r['urgency_score']:.0f}", s["body"]),
            Paragraph(r["priority_tier"], s["label"]),
            Paragraph(overdue, s["body"]),
            Paragraph("Yes" if r["known_ransomware"] == "Known" else "--", s["body"]),
        ])

    col_w = [3.2*cm, 3.0*cm, 3.5*cm, 1.5*cm, 2.0*cm, 2.5*cm, 2.0*cm]
    t = Table(table_data, colWidths=col_w, repeatRows=1)

    style = [
        # Header
        ("BACKGROUND",    (0, 0), (-1, 0), C_SURFACE),
        ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",      (0, 0), (-1, 0), 8),
        ("TEXTCOLOR",     (0, 0), (-1, 0), C_MUTED),
        ("ALIGN",         (0, 0), (-1, 0), "LEFT"),
        ("TOPPADDING",    (0, 0), (-1, 0), 8),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 8),
        # Rows
        ("FONTNAME",      (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE",      (0, 1), (-1, -1), 9),
        ("TEXTCOLOR",     (0, 1), (-1, -1), C_TEXT),
        ("ROWBACKGROUNDS",(0, 1), (-1, -1), [C_BG, C_SURFACE]),
        ("TOPPADDING",    (0, 1), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 6),
        ("GRID",          (0, 0), (-1, -1), 0.3, colors.HexColor("#1a1e26")),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
    ]

    # Warnai tier text
    for i, r in enumerate(rows, 1):
        c = tier_color(r["priority_tier"])
        style.append(("TEXTCOLOR", (4, i), (4, i), c))
        if r["known_ransomware"] == "Known":
            style.append(("TEXTCOLOR", (6, i), (6, i), C_RANSOM))
        if r["days_until_due"] < 0:
            style.append(("TEXTCOLOR", (5, i), (5, i), C_CRITICAL))

    t.setStyle(TableStyle(style))
    return t


# ── Cover page ────────────────────────────────────────────────────────────────

def build_cover(story: list, stats: dict, s: dict):
    story.append(Spacer(1, 3*cm))
    story.append(Paragraph("CTI VULNERABILITY", s["cover_title"]))
    story.append(Paragraph("INTELLIGENCE REPORT", s["cover_title"]))
    story.append(Spacer(1, 0.5*cm))
    story.append(hr(C_ACCENT, 1.5))
    story.append(Spacer(1, 0.5*cm))
    story.append(Paragraph("Powered by CISA Known Exploited Vulnerabilities (KEV) Feed", s["cover_sub"]))
    story.append(Spacer(1, 1.5*cm))
    story.append(Paragraph(f"Generated   {stats['generated_at']}", s["cover_meta"]))
    story.append(Paragraph(f"Source      CISA KEV Catalog", s["cover_meta"]))
    story.append(Spacer(1, 2*cm))
    story.append(metric_table(stats))
    story.append(PageBreak())


# ── Executive summary ─────────────────────────────────────────────────────────

def build_executive_summary(story: list, data: dict, s: dict):
    stats = data["stats"]

    story.append(Paragraph("Executive Summary", s["section_title"]))
    story.append(hr())

    findings = []

    if stats["critical"] > 0:
        findings.append(
            f"There are <b>{stats['critical']} CRITICAL</b> vulnerabilities requiring immediate attention."
        )
    if stats["ransomware"] > 0:
        findings.append(
            f"<b>{stats['ransomware']} CVEs</b> are linked to active ransomware campaigns."
        )
    if stats["overdue"] > 0:
        findings.append(
            f"<b>{stats['overdue']} vulnerabilities</b> have passed their CISA remediation deadline."
        )

    top_vendors = data["top_vendors"]
    if top_vendors:
        vendor_names = ", ".join(v["vendor_project"] for v in top_vendors[:3])
        findings.append(
            f"The most affected vendors are: <b>{vendor_names}</b>."
        )

    if not findings:
        findings.append("No significant vulnerabilities detected in the current dataset.")

    story.append(Paragraph("Key Findings", s["label"]))
    story.append(Spacer(1, 0.2*cm))

    for f in findings:
        story.append(Paragraph(f"— {f}", s["finding"]))

    story.append(Spacer(1, 0.5*cm))
    story.append(Paragraph("Recommendations", s["label"]))
    story.append(Spacer(1, 0.2*cm))

    recs = [
        "Prioritize patching of all CRITICAL and HIGH tier vulnerabilities immediately.",
        "Isolate or apply compensating controls for systems affected by ransomware-linked CVEs.",
        "Review and remediate all overdue CISA KEV items without delay.",
        "Run this report weekly to track new entries added to the KEV catalog.",
    ]
    for r in recs:
        story.append(Paragraph(f"— {r}", s["finding"]))

    story.append(PageBreak())


# ── Top CVE table ─────────────────────────────────────────────────────────────

def build_top_cves(story: list, data: dict, s: dict):
    story.append(Paragraph("Top 20 Priority Vulnerabilities", s["section_title"]))
    story.append(hr())
    story.append(Paragraph(
        "Ranked by urgency score. Score combines ransomware association, "
        "proximity to CISA due date, and recency.",
        s["body"]
    ))
    story.append(Spacer(1, 0.4*cm))
    story.append(cve_table(data["top_cves"], s))
    story.append(PageBreak())


# ── Tier breakdown ────────────────────────────────────────────────────────────

def build_tier_breakdown(story: list, data: dict, s: dict):
    story.append(Paragraph("Vulnerability Breakdown by Tier", s["section_title"]))
    story.append(hr())

    breakdown = data["tier_breakdown"]

    for tier in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        cves = breakdown.get(tier, [])
        color = tier_color(tier)

        story.append(Spacer(1, 0.3*cm))
        story.append(Paragraph(
            f'<font color="#{color.hexval()[2:]}"><b>{tier}</b></font>'
            f'  —  {len(cves)} vulnerabilities',
            s["body"]
        ))
        story.append(HRFlowable(width="100%", thickness=0.3, color=color,
                                spaceAfter=6, spaceBefore=2))

        if not cves:
            story.append(Paragraph("No vulnerabilities in this tier.", s["body"]))
            continue

        # Tabel ringkas per tier
        header = ["CVE ID", "Vendor", "Product", "Score", "Due Date"]
        rows   = [header]
        for r in cves[:15]:
            rows.append([
                Paragraph(r["cve_id"], s["cve_id"]),
                Paragraph(r.get("vendor_project", "--") or "--", s["body"]),
                Paragraph((r.get("product", "--") or "--")[:28], s["body"]),
                Paragraph(f"{r['urgency_score']:.0f}", s["body"]),
                Paragraph(r.get("due_date", "--") or "--", s["body"]),
            ])

        col_w = [3.5*cm, 3.5*cm, 4.5*cm, 2.0*cm, 3.0*cm]
        t = Table(rows, colWidths=col_w, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, 0), C_SURFACE),
            ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",      (0, 0), (-1, 0), 8),
            ("TEXTCOLOR",     (0, 0), (-1, 0), C_MUTED),
            ("FONTNAME",      (0, 1), (-1, -1), "Helvetica"),
            ("FONTSIZE",      (0, 1), (-1, -1), 9),
            ("TEXTCOLOR",     (0, 1), (-1, -1), C_TEXT),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [C_BG, C_SURFACE]),
            ("TOPPADDING",    (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("GRID",          (0, 0), (-1, -1), 0.3, colors.HexColor("#1a1e26")),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(t)

        if len(cves) > 15:
            story.append(Paragraph(
                f"  ... and {len(cves) - 15} more {tier} vulnerabilities.",
                s["body"]
            ))

    story.append(PageBreak())


# ── Main generate ─────────────────────────────────────────────────────────────

def generate(data: dict, output_path: str = "reports/cti_report.pdf"):
    os.makedirs("reports", exist_ok=True)

    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=2*cm,
        rightMargin=2*cm,
        topMargin=2*cm,
        bottomMargin=2*cm,
        title="CTI Vulnerability Intelligence Report",
        author="CTI Platform",
    )

    s     = build_styles()
    story = []

    build_cover(story, data["stats"], s)
    build_executive_summary(story, data, s)
    build_top_cves(story, data, s)
    build_tier_breakdown(story, data, s)

    # Background hitam untuk semua halaman
    def on_page(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(C_BG)
        canvas.rect(0, 0, A4[0], A4[1], fill=True, stroke=False)
        canvas.restoreState()

    doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
    print(f"[PDF] Report disimpan → {output_path}")
    return output_path