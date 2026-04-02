"""
CTI Platform - Processor
Menganalisis data CISA KEV, menghitung urgency score,
dan mengklasifikasikan setiap CVE ke priority tier
"""

import sqlite3
import os
import sys
import json
from datetime import datetime, date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from database import get_connection, log_run


# ─── SCORING LOGIC ────────────────────────────────────────────────────────────
#
# Urgency Score dihitung dari 3 faktor:
#
#  1. Ransomware flag  (+40 poin)  — CVE dipakai ransomware = sangat berbahaya
#  2. Days until due   (0–40 poin) — Makin dekat deadline CISA, makin urgent
#  3. Recency          (0–20 poin) — CVE baru ditambahkan ke KEV = lebih aktif
#
#  Total max = 100 poin
#
# Priority Tier:
#  CRITICAL  : score >= 70
#  HIGH      : score >= 40
#  MEDIUM    : score >= 20
#  LOW       : score < 20
# ──────────────────────────────────────────────────────────────────────────────

RANSOMWARE_BONUS   = 40
MAX_DUE_SCORE      = 40
MAX_RECENCY_SCORE  = 20
DUE_DATE_WINDOW    = 30   # Hari — due date dalam 30 hari = skor penuh
RECENCY_WINDOW     = 90   # Hari — ditambahkan dalam 90 hari terakhir = skor penuh


def parse_date(date_str: str):
    """Parse date string ke object date, return None jika gagal"""
    if not date_str:
        return None
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(date_str, fmt).date()
        except ValueError:
            continue
    return None


def score_due_date(due_date_str: str) -> tuple[float, int]:
    """
    Hitung skor berdasarkan kedekatan due date CISA
    Return (score, days_until_due)
    """
    today    = date.today()
    due_date = parse_date(due_date_str)

    if not due_date:
        return 0.0, 999

    days_left = (due_date - today).days

    if days_left < 0:
        # Sudah melewati deadline — tetap skor penuh karena harusnya sudah patch
        return MAX_DUE_SCORE, days_left
    elif days_left == 0:
        return MAX_DUE_SCORE, 0
    elif days_left <= DUE_DATE_WINDOW:
        # Linear: makin dekat = makin tinggi skornya
        score = MAX_DUE_SCORE * (1 - days_left / DUE_DATE_WINDOW)
        return round(score, 2), days_left
    else:
        return 0.0, days_left


def score_recency(date_added_str: str) -> float:
    """
    Hitung skor berdasarkan seberapa baru CVE ditambahkan ke KEV
    """
    today      = date.today()
    date_added = parse_date(date_added_str)

    if not date_added:
        return 0.0

    days_ago = (today - date_added).days

    if days_ago <= RECENCY_WINDOW:
        score = MAX_RECENCY_SCORE * (1 - days_ago / RECENCY_WINDOW)
        return round(score, 2)

    return 0.0


def classify_tier(score: float) -> str:
    """Klasifikasikan CVE ke priority tier berdasarkan urgency score"""
    if score >= 70:
        return "CRITICAL"
    elif score >= 40:
        return "HIGH"
    elif score >= 20:
        return "MEDIUM"
    return "LOW"


def calculate_urgency(row: dict) -> dict:
    """
    Hitung urgency score lengkap untuk satu CVE
    Return dict berisi semua komponen score
    """
    # Komponen 1: Ransomware
    is_ransomware   = row.get("known_ransomware", "Unknown") == "Known"
    ransomware_score = RANSOMWARE_BONUS if is_ransomware else 0

    # Komponen 2: Due date
    due_score, days_until_due = score_due_date(row.get("due_date", ""))

    # Komponen 3: Recency
    recency_score = score_recency(row.get("date_added", ""))

    # Total
    total_score = ransomware_score + due_score + recency_score
    total_score = round(min(total_score, 100.0), 2)  # Cap di 100

    tier = classify_tier(total_score)

    return {
        "cve_id":            row["cve_id"],
        "vendor_project":    row.get("vendor_project", ""),
        "product":           row.get("product", ""),
        "vulnerability_name": row.get("vulnerability_name", ""),
        "date_added":        row.get("date_added", ""),
        "due_date":          row.get("due_date", ""),
        "known_ransomware":  row.get("known_ransomware", "Unknown"),
        "urgency_score":     total_score,
        "priority_tier":     tier,
        "days_until_due":    days_until_due,
        # Detail komponen (untuk transparency)
        "_ransomware_score": ransomware_score,
        "_due_score":        due_score,
        "_recency_score":    recency_score,
    }


# ─── DB OPERATIONS ────────────────────────────────────────────────────────────

def fetch_kev_from_db() -> list:
    """Ambil semua data KEV dari database"""
    conn   = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT cve_id, vendor_project, product, vulnerability_name,
               date_added, due_date, known_ransomware
        FROM cisa_kev
        ORDER BY date_added DESC
    """)
    rows = cursor.fetchall()
    conn.close()

    columns = ["cve_id", "vendor_project", "product", "vulnerability_name",
               "date_added", "due_date", "known_ransomware"]
    return [dict(zip(columns, row)) for row in rows]


def save_scored_to_db(scored_list: list) -> int:
    """Simpan hasil scoring ke tabel intel_scored"""
    conn   = get_connection()
    cursor = conn.cursor()
    saved  = 0

    for item in scored_list:
        try:
            cursor.execute("""
                INSERT INTO intel_scored
                    (cve_id, vendor_project, product, vulnerability_name,
                     date_added, due_date, known_ransomware,
                     urgency_score, priority_tier, days_until_due)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    urgency_score  = excluded.urgency_score,
                    priority_tier  = excluded.priority_tier,
                    days_until_due = excluded.days_until_due,
                    scored_at      = CURRENT_TIMESTAMP
            """, (
                item["cve_id"],
                item["vendor_project"],
                item["product"],
                item["vulnerability_name"],
                item["date_added"],
                item["due_date"],
                item["known_ransomware"],
                item["urgency_score"],
                item["priority_tier"],
                item["days_until_due"],
            ))
            saved += 1
        except Exception as e:
            print(f"[PROCESSOR] Error saving {item['cve_id']}: {e}")

    conn.commit()
    conn.close()
    return saved


def save_processed_json(scored_list: list):
    """Simpan hasil scoring ke file JSON untuk referensi"""
    os.makedirs("data/processed", exist_ok=True)
    today = datetime.utcnow().strftime("%Y%m%d_%H%M")
    path  = f"data/processed/scored_{today}.json"

    # Hapus komponen detail sebelum simpan (opsional, untuk keringkasan)
    export = [
        {k: v for k, v in item.items() if not k.startswith("_")}
        for item in scored_list
    ]

    with open(path, "w") as f:
        json.dump(export, f, indent=2)
    print(f"[PROCESSOR] Processed data disimpan → {path}")


# ─── SUMMARY ──────────────────────────────────────────────────────────────────

def print_summary(scored_list: list):
    """Tampilkan ringkasan hasil scoring"""
    total     = len(scored_list)
    critical  = sum(1 for x in scored_list if x["priority_tier"] == "CRITICAL")
    high      = sum(1 for x in scored_list if x["priority_tier"] == "HIGH")
    medium    = sum(1 for x in scored_list if x["priority_tier"] == "MEDIUM")
    low       = sum(1 for x in scored_list if x["priority_tier"] == "LOW")
    ransomware = sum(1 for x in scored_list if x["known_ransomware"] == "Known")
    overdue   = sum(1 for x in scored_list if x["days_until_due"] < 0)

    print("\n[PROCESSOR] ── SUMMARY ──────────────────────────────────")
    print(f"  Total CVE diproses   : {total}")
    print(f"  🔴 CRITICAL          : {critical}")
    print(f"  🟠 HIGH              : {high}")
    print(f"  🟡 MEDIUM            : {medium}")
    print(f"  🟢 LOW               : {low}")
    print(f"  ☠  Ransomware-linked : {ransomware}")
    print(f"  ⏰ Overdue (past due) : {overdue}")
    print()

    # Top 10 paling urgent
    top10 = sorted(scored_list, key=lambda x: x["urgency_score"], reverse=True)[:10]
    print("[PROCESSOR] Top 10 CVE Paling Urgent:")
    print("─" * 80)
    print(f"  {'CVE ID':<20} {'Score':>6}  {'Tier':<10} {'Vendor':<18} {'Due Date'}")
    print("─" * 80)
    for item in top10:
        ransomware_flag = "☠" if item["known_ransomware"] == "Known" else " "
        print(
            f"  {item['cve_id']:<20} "
            f"{item['urgency_score']:>5.1f}  "
            f"{item['priority_tier']:<10} "
            f"{item['vendor_project'][:17]:<18} "
            f"{item['due_date']:<12} {ransomware_flag}"
        )
    print("─" * 80)


# ─── MAIN ─────────────────────────────────────────────────────────────────────

def process() -> int:
    """
    Main function — jalankan processor
    Ambil data KEV dari DB, score, klasifikasi, simpan hasil
    """
    print("=" * 60)
    print("  PROCESSOR — CTI Platform")
    print("=" * 60)

    # Ambil data dari DB
    kev_data = fetch_kev_from_db()
    if not kev_data:
        print("[PROCESSOR] ✗ Tidak ada data di database!")
        print("[PROCESSOR]   Jalankan collector dulu: python main.py --collect")
        log_run("PROCESSOR", "FAILED", 0, "Tidak ada data KEV di database")
        return 0

    print(f"[PROCESSOR] Data KEV ditemukan: {len(kev_data)} entri")
    print(f"[PROCESSOR] Menghitung urgency score...")

    # Scoring
    scored_list = [calculate_urgency(row) for row in kev_data]

    # Simpan ke DB & JSON
    saved = save_scored_to_db(scored_list)
    save_processed_json(scored_list)

    # Log
    critical_count = sum(1 for x in scored_list if x["priority_tier"] == "CRITICAL")
    log_run(
        "PROCESSOR", "SUCCESS", saved,
        f"{saved} CVE scored | {critical_count} CRITICAL"
    )

    # Tampilkan summary
    print_summary(scored_list)

    print(f"[PROCESSOR] ✓ Selesai! {saved} CVE berhasil di-score")
    print("=" * 60)
    return saved


if __name__ == "__main__":
    from database import init_db
    init_db()
    print()
    process()
