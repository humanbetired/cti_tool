"""
DOCX Generator
Render data report ke file Word (.docx)
"""

import os
import sys
from datetime import datetime
from docx import Document
from docx.shared import Pt, RGBColor, Cm, Inches
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

# ── Color helpers ─────────────────────────────────────────────────────────────

TIER_RGB = {
    "CRITICAL": RGBColor(0xe8, 0x45, 0x3c),
    "HIGH":     RGBColor(0xf5, 0x9e, 0x0b),
    "MEDIUM":   RGBColor(0x3b, 0x82, 0xf6),
    "LOW":      RGBColor(0x10, 0xb8, 0x81),
}

C_ACCENT  = RGBColor(0x63, 0x66, 0xf1)
C_MUTED   = RGBColor(0x6b, 0x72, 0x80)
C_TEXT    = RGBColor(0x1f, 0x2a, 0x3c)
C_RANSOM  = RGBColor(0xa8, 0x55, 0xf7)
C_WHITE   = RGBColor(0xff, 0xff, 0xff)
C_BG_HDR  = RGBColor(0x13, 0x16, 0x1b)
C_BG_ROW1 = RGBColor(0xf8, 0xf9, 0xfa)
C_BG_ROW2 = RGBColor(0xff, 0xff, 0xff)


def set_cell_bg(cell, hex_color: str):
    """Set background color pada cell tabel"""
    tc   = cell._tc
    tcPr = tc.get_or_add_tcPr()
    shd  = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    tcPr.append(shd)


def set_cell_border(cell, **kwargs):
    """Set border pada cell"""
    tc   = cell._tc
    tcPr = tc.get_or_add_tcPr()
    tcBorders = OxmlElement("w:tcBorders")
    for edge in ("top", "left", "bottom", "right"):
        tag = OxmlElement(f"w:{edge}")
        tag.set(qn("w:val"), "single")
        tag.set(qn("w:sz"), "4")
        tag.set(qn("w:space"), "0")
        tag.set(qn("w:color"), kwargs.get("color", "E5E7EB"))
        tcBorders.append(tag)
    tcPr.append(tcBorders)


# ── Style helpers ─────────────────────────────────────────────────────────────

def style_heading(para, text: str, size: int = 16, color: RGBColor = C_TEXT, bold: bool = True):
    para.clear()
    run = para.add_run(text)
    run.bold = bold
    run.font.size = Pt(size)
    run.font.color.rgb = color


def add_section_title(doc: Document, text: str):
    para = doc.add_paragraph()
    para.paragraph_format.space_before = Pt(18)
    para.paragraph_format.space_after  = Pt(4)
    run = para.add_run(text)
    run.bold = True
    run.font.size = Pt(14)
    run.font.color.rgb = C_TEXT

    # Border bawah
    pPr  = para._p.get_or_add_pPr()
    pBdr = OxmlElement("w:pBdr")
    bot  = OxmlElement("w:bottom")
    bot.set(qn("w:val"), "single")
    bot.set(qn("w:sz"), "6")
    bot.set(qn("w:space"), "4")
    bot.set(qn("w:color"), "6366F1")
    pBdr.append(bot)
    pPr.append(pBdr)


def add_metric_row(doc: Document, stats: dict):
    """Buat tabel metric summary"""
    items = [
        ("TOTAL CVE",  str(stats["total"]),     "6366F1"),
        ("CRITICAL",   str(stats["critical"]),   "E8453C"),
        ("HIGH",       str(stats["high"]),       "F59E0B"),
        ("RANSOMWARE", str(stats["ransomware"]), "A855F7"),
        ("OVERDUE",    str(stats["overdue"]),    "6B7280"),
    ]

    table = doc.add_table(rows=2, cols=5)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER

    for i, (label, value, hex_c) in enumerate(items):
        # Label row
        lbl_cell = table.rows[0].cells[i]
        lbl_cell.text = label
        lbl_cell.paragraphs[0].runs[0].font.size = Pt(8)
        lbl_cell.paragraphs[0].runs[0].bold = True
        lbl_cell.paragraphs[0].runs[0].font.color.rgb = RGBColor(0x6b, 0x72, 0x80)
        lbl_cell.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
        set_cell_bg(lbl_cell, "13161B")
        set_cell_border(lbl_cell, color="1A1E26")

        # Value row
        val_cell = table.rows[1].cells[i]
        val_cell.text = value
        val_cell.paragraphs[0].runs[0].font.size = Pt(22)
        val_cell.paragraphs[0].runs[0].bold = True
        r, g, b = int(hex_c[:2], 16), int(hex_c[2:4], 16), int(hex_c[4:], 16)
        val_cell.paragraphs[0].runs[0].font.color.rgb = RGBColor(r, g, b)
        val_cell.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
        set_cell_bg(val_cell, "13161B")
        set_cell_border(val_cell, color="1A1E26")


# ── Sections ──────────────────────────────────────────────────────────────────

def build_cover(doc: Document, stats: dict):
    doc.add_paragraph()
    doc.add_paragraph()

    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.LEFT
    run = title.add_run("CTI Vulnerability Intelligence Report")
    run.bold = True
    run.font.size = Pt(26)
    run.font.color.rgb = C_TEXT

    sub = doc.add_paragraph()
    run = sub.add_run("Powered by CISA Known Exploited Vulnerabilities (KEV) Feed")
    run.font.size = Pt(12)
    run.font.color.rgb = C_MUTED

    doc.add_paragraph()

    meta = doc.add_paragraph()
    meta.add_run(f"Generated: {stats['generated_at']}").font.color.rgb = C_MUTED
    meta.add_run("    |    ").font.color.rgb = C_MUTED
    meta.add_run("Source: CISA KEV Catalog").font.color.rgb = C_MUTED

    doc.add_paragraph()
    add_metric_row(doc, stats)
    doc.add_page_break()


def build_executive_summary(doc: Document, data: dict):
    add_section_title(doc, "Executive Summary")
    stats = data["stats"]

    findings = []
    if stats["critical"] > 0:
        findings.append(f"{stats['critical']} CRITICAL vulnerabilities require immediate attention.")
    if stats["ransomware"] > 0:
        findings.append(f"{stats['ransomware']} CVEs are linked to active ransomware campaigns.")
    if stats["overdue"] > 0:
        findings.append(f"{stats['overdue']} vulnerabilities have passed their CISA remediation deadline.")

    top_vendors = data["top_vendors"]
    if top_vendors:
        names = ", ".join(v["vendor_project"] for v in top_vendors[:3])
        findings.append(f"Most affected vendors: {names}.")

    lbl = doc.add_paragraph()
    lbl.add_run("Key Findings").bold = True
    lbl.paragraph_format.space_before = Pt(10)

    for f in findings:
        p = doc.add_paragraph(style="List Bullet")
        p.add_run(f).font.size = Pt(10)

    lbl2 = doc.add_paragraph()
    lbl2.add_run("Recommendations").bold = True
    lbl2.paragraph_format.space_before = Pt(10)

    recs = [
        "Prioritize patching of all CRITICAL and HIGH tier vulnerabilities immediately.",
        "Isolate or apply compensating controls for ransomware-linked CVEs.",
        "Review and remediate all overdue CISA KEV items without delay.",
        "Run this report weekly to track new KEV entries.",
    ]
    for r in recs:
        p = doc.add_paragraph(style="List Bullet")
        p.add_run(r).font.size = Pt(10)

    doc.add_page_break()


def build_top_cves(doc: Document, data: dict):
    add_section_title(doc, "Top 20 Priority Vulnerabilities")

    desc = doc.add_paragraph()
    desc.add_run(
        "Ranked by urgency score. Score combines ransomware association, "
        "proximity to CISA due date, and recency."
    ).font.color.rgb = C_MUTED

    doc.add_paragraph()

    headers = ["CVE ID", "Vendor", "Product", "Score", "Tier", "Due Date", "Ransomware"]
    col_w   = [Cm(3.2), Cm(3.0), Cm(3.5), Cm(1.5), Cm(2.0), Cm(2.5), Cm(2.3)]

    table = doc.add_table(rows=1, cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.LEFT

    for i, (h, w) in enumerate(zip(headers, col_w)):
        cell = table.rows[0].cells[i]
        cell.width = w
        cell.text  = h
        cell.paragraphs[0].runs[0].bold = True
        cell.paragraphs[0].runs[0].font.size = Pt(8)
        cell.paragraphs[0].runs[0].font.color.rgb = C_WHITE
        set_cell_bg(cell, "13161B")
        set_cell_border(cell, color="1A1E26")

    for idx, r in enumerate(data["top_cves"]):
        row  = table.add_row()
        bg   = "F8F9FA" if idx % 2 == 0 else "FFFFFF"
        vals = [
            r["cve_id"],
            r.get("vendor_project", "--") or "--",
            (r.get("product", "--") or "--")[:28],
            f"{r['urgency_score']:.0f}",
            r["priority_tier"],
            r.get("due_date", "--") or "--",
            "Yes" if r["known_ransomware"] == "Known" else "--",
        ]

        for i, (cell, val) in enumerate(zip(row.cells, vals)):
            cell.text = val
            run = cell.paragraphs[0].runs[0]
            run.font.size = Pt(9)
            set_cell_bg(cell, bg)
            set_cell_border(cell, color="E5E7EB")

            if i == 0:
                run.font.color.rgb = C_ACCENT
                run.font.name = "Courier New"
            elif i == 4:
                run.font.color.rgb = TIER_RGB.get(r["priority_tier"], C_MUTED)
                run.bold = True
            elif i == 6 and r["known_ransomware"] == "Known":
                run.font.color.rgb = C_RANSOM
                run.bold = True

    doc.add_page_break()


# ── Main generate ─────────────────────────────────────────────────────────────

def generate(data: dict, output_path: str = "reports/cti_report.docx"):
    os.makedirs("reports", exist_ok=True)
    doc = Document()

    # Page margin
    for section in doc.sections:
        section.top_margin    = Cm(2)
        section.bottom_margin = Cm(2)
        section.left_margin   = Cm(2.5)
        section.right_margin  = Cm(2.5)

    build_cover(doc, data["stats"])
    build_executive_summary(doc, data)
    build_top_cves(doc, data)

    doc.save(output_path)
    print(f"[DOCX] Report disimpan → {output_path}")
    return output_path