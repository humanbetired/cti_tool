"""
CTI Platform - CISA KEV Collector
Mengambil Known Exploited Vulnerabilities catalog dari CISA
Tidak butuh API key — public feed
Docs: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
"""

import requests
import json
import os
import sys
from datetime import datetime

# Pastikan database.py bisa diimport dari folder parent
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from database import get_connection, log_run

# ─── CONFIG ───────────────────────────────────────────────────────────────────
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


# ─── FETCH ────────────────────────────────────────────────────────────────────

def fetch_kev_feed() -> dict:
    """Fetch CISA KEV JSON feed dari internet"""
    try:
        print("[KEV] Menghubungi CISA KEV feed...")
        response = requests.get(CISA_KEV_URL, timeout=30)
        response.raise_for_status()
        return response.json()

    except requests.exceptions.HTTPError as e:
        print(f"[KEV] HTTP Error: {e}")
        return {}
    except requests.exceptions.ConnectionError:
        print("[KEV] Gagal konek — cek koneksi internet kamu")
        return {}
    except requests.exceptions.Timeout:
        print("[KEV] Request timeout — coba lagi beberapa saat")
        return {}


# ─── SAVE ─────────────────────────────────────────────────────────────────────

def save_raw(data: dict):
    """Simpan raw KEV data ke file JSON"""
    os.makedirs("data/raw", exist_ok=True)
    today = datetime.utcnow().strftime("%Y%m%d_%H%M")
    path  = f"data/raw/cisa_kev_{today}.json"
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    print(f"[KEV] Raw data disimpan → {path}")


def save_to_db(vulnerabilities: list) -> int:
    """Simpan semua KEV entries ke database, return jumlah yang tersimpan"""
    conn   = get_connection()
    cursor = conn.cursor()
    saved  = 0

    for vuln in vulnerabilities:
        cve_id = vuln.get("cveID", "")
        if not cve_id:
            continue

        try:
            cursor.execute("""
                INSERT INTO cisa_kev
                    (cve_id, vendor_project, product, vulnerability_name,
                     date_added, short_description, required_action,
                     due_date, known_ransomware)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    required_action  = excluded.required_action,
                    due_date         = excluded.due_date,
                    known_ransomware = excluded.known_ransomware,
                    collected_at     = CURRENT_TIMESTAMP
            """, (
                cve_id,
                vuln.get("vendorProject", ""),
                vuln.get("product", ""),
                vuln.get("vulnerabilityName", ""),
                vuln.get("dateAdded", ""),
                vuln.get("shortDescription", ""),
                vuln.get("requiredAction", ""),
                vuln.get("dueDate", ""),
                vuln.get("knownRansomwareCampaignUse", "Unknown")
            ))
            saved += 1

        except Exception as e:
            print(f"[KEV] Error saving {cve_id}: {e}")

    conn.commit()
    conn.close()
    return saved


# ─── DISPLAY ──────────────────────────────────────────────────────────────────

def print_preview(vulnerabilities: list, n: int = 5):
    """Tampilkan preview N entri terbaru"""
    recent = sorted(
        vulnerabilities,
        key=lambda x: x.get("dateAdded", ""),
        reverse=True
    )[:n]

    print(f"\n[KEV] Preview {n} entri terbaru:")
    print("─" * 72)
    print(f"  {'CVE ID':<20} {'Vendor':<18} {'Date Added':<12} {'Ransomware'}")
    print("─" * 72)
    for v in recent:
        ransomware = "⚠ YES" if v.get("knownRansomwareCampaignUse", "") == "Known" else "No"
        print(
            f"  {v.get('cveID',''):<20} "
            f"{v.get('vendorProject',''):<18} "
            f"{v.get('dateAdded',''):<12} "
            f"{ransomware}"
        )
    print("─" * 72)


# ─── MAIN ─────────────────────────────────────────────────────────────────────

def collect() -> int:
    """
    Main function — jalankan CISA KEV collector
    Return jumlah entri yang berhasil disimpan
    """
    print("=" * 60)
    print("  CISA KEV COLLECTOR — CTI Platform")
    print("=" * 60)

    # Fetch
    data = fetch_kev_feed()
    if not data:
        log_run("CISA_KEV", "FAILED", 0, "Gagal fetch KEV feed")
        print("[KEV] ✗ Gagal mengambil data")
        return 0

    # Metadata katalog
    catalog_version = data.get("catalogVersion", "N/A")
    date_released   = data.get("dateReleased", "N/A")
    total_count     = data.get("count", 0)
    vulnerabilities = data.get("vulnerabilities", [])

    print(f"[KEV] Catalog Version  : {catalog_version}")
    print(f"[KEV] Date Released    : {date_released}")
    print(f"[KEV] Total KEV entries: {total_count}")

    # Simpan raw & ke DB
    save_raw(data)
    saved = save_to_db(vulnerabilities)

    # Hitung berapa yang terkait ransomware
    ransomware_count = sum(
        1 for v in vulnerabilities
        if v.get("knownRansomwareCampaignUse", "") == "Known"
    )

    # Log
    log_run(
        "CISA_KEV", "SUCCESS", saved,
        f"Catalog v{catalog_version} | {saved} saved | {ransomware_count} ransomware-linked"
    )

    # Preview
    print_preview(vulnerabilities)

    print(f"\n[KEV] ✓ Selesai!")
    print(f"[KEV]   Total tersimpan    : {saved} entri")
    print(f"[KEV]   Terkait ransomware : {ransomware_count} CVE")
    print("=" * 60)
    return saved


if __name__ == "__main__":
    from database import init_db
    init_db()
    print()
    collect()
