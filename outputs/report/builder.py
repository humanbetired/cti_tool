"""
Report Builder
Mengambil dan menyusun data dari database untuk kebutuhan report
"""

import sqlite3
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from database import get_connection


def get_summary_stats() -> dict:
    conn   = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM intel_scored")
    total = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM intel_scored WHERE priority_tier = 'CRITICAL'")
    critical = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM intel_scored WHERE priority_tier = 'HIGH'")
    high = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM intel_scored WHERE priority_tier = 'MEDIUM'")
    medium = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM intel_scored WHERE priority_tier = 'LOW'")
    low = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM intel_scored WHERE known_ransomware = 'Known'")
    ransomware = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM intel_scored WHERE days_until_due < 0")
    overdue = cursor.fetchone()[0]

    conn.close()

    return {
        "total":      total,
        "critical":   critical,
        "high":       high,
        "medium":     medium,
        "low":        low,
        "ransomware": ransomware,
        "overdue":    overdue,
        "generated_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
    }


def get_top_cves(limit: int = 20) -> list:
    conn   = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT cve_id, vendor_project, product, vulnerability_name,
               urgency_score, priority_tier, days_until_due,
               known_ransomware, date_added, due_date
        FROM intel_scored
        ORDER BY urgency_score DESC
        LIMIT ?
    """, (limit,))
    cols = [d[0] for d in cursor.description]
    rows = [dict(zip(cols, row)) for row in cursor.fetchall()]
    conn.close()
    return rows


def get_tier_breakdown() -> dict:
    """Return CVE dikelompokkan per tier"""
    conn   = get_connection()
    cursor = conn.cursor()
    result = {}

    for tier in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        cursor.execute("""
            SELECT cve_id, vendor_project, product, vulnerability_name,
                   urgency_score, days_until_due, known_ransomware, due_date
            FROM intel_scored
            WHERE priority_tier = ?
            ORDER BY urgency_score DESC
        """, (tier,))
        cols = [d[0] for d in cursor.description]
        result[tier] = [dict(zip(cols, row)) for row in cursor.fetchall()]

    conn.close()
    return result


def get_top_vendors(limit: int = 10) -> list:
    conn   = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT vendor_project, COUNT(*) as count,
               SUM(CASE WHEN priority_tier = 'CRITICAL' THEN 1 ELSE 0 END) as critical_count
        FROM intel_scored
        GROUP BY vendor_project
        ORDER BY count DESC
        LIMIT ?
    """, (limit,))
    cols = [d[0] for d in cursor.description]
    rows = [dict(zip(cols, row)) for row in cursor.fetchall()]
    conn.close()
    return rows


def build_report_data() -> dict:
    """Kumpulkan semua data yang dibutuhkan untuk report"""
    return {
        "stats":        get_summary_stats(),
        "top_cves":     get_top_cves(20),
        "tier_breakdown": get_tier_breakdown(),
        "top_vendors":  get_top_vendors(10),
    }