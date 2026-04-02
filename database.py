"""
CTI Platform - Database Setup
SQLite database untuk menyimpan hasil collection & processing CISA KEV
"""

import sqlite3
import os

DB_PATH = "data/cti_intel.db"

def init_db():
    """Inisialisasi database dan buat semua tabel"""
    os.makedirs("data", exist_ok=True)
    os.makedirs("data/raw", exist_ok=True)
    os.makedirs("data/processed", exist_ok=True)
    os.makedirs("reports", exist_ok=True)
    os.makedirs("playbooks", exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # Tabel utama: data mentah dari CISA KEV
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS cisa_kev (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id              TEXT UNIQUE NOT NULL,
            vendor_project      TEXT,
            product             TEXT,
            vulnerability_name  TEXT,
            date_added          TEXT,
            short_description   TEXT,
            required_action     TEXT,
            due_date            TEXT,
            known_ransomware    TEXT,
            collected_at        TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Tabel hasil scoring & klasifikasi (diisi Phase 2 - Processor)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS intel_scored (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id              TEXT UNIQUE NOT NULL,
            vendor_project      TEXT,
            product             TEXT,
            vulnerability_name  TEXT,
            date_added          TEXT,
            due_date            TEXT,
            known_ransomware    TEXT,
            urgency_score       REAL DEFAULT 0.0,
            priority_tier       TEXT,
            days_until_due      INTEGER DEFAULT 0,
            scored_at           TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Tabel log setiap kali module dijalankan
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS run_log (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            module    TEXT NOT NULL,
            status    TEXT NOT NULL,
            records   INTEGER DEFAULT 0,
            message   TEXT,
            run_at    TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()
    print("[DB] Database initialized ✓")
    print(f"[DB] Location: {os.path.abspath(DB_PATH)}")


def get_connection():
    """Return koneksi ke database"""
    return sqlite3.connect(DB_PATH)


def log_run(module: str, status: str, records: int = 0, message: str = ""):
    """Catat setiap kali module dijalankan"""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO run_log (module, status, records, message)
        VALUES (?, ?, ?, ?)
    """, (module, status, records, message))
    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
