"""
Playbook Builder
Menyusun konten playbook berdasarkan data dari database
"""

import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from database import get_connection


def get_cves_by_tier(tier: str) -> list:
    conn   = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT cve_id, vendor_project, product, vulnerability_name,
               urgency_score, days_until_due, known_ransomware,
               date_added, due_date
        FROM intel_scored
        WHERE priority_tier = ?
        ORDER BY urgency_score DESC
    """, (tier,))
    cols = [d[0] for d in cursor.description]
    rows = [dict(zip(cols, row)) for row in cursor.fetchall()]
    conn.close()
    return rows


def get_ransomware_cves() -> list:
    conn   = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT cve_id, vendor_project, product, vulnerability_name,
               urgency_score, priority_tier, days_until_due, due_date,
               known_ransomware
        FROM intel_scored
        WHERE known_ransomware = 'Known'
        ORDER BY urgency_score DESC
    """)
    cols = [d[0] for d in cursor.description]
    rows = [dict(zip(cols, row)) for row in cursor.fetchall()]
    conn.close()
    return rows


def build_playbook_data() -> dict:
    return {
        "generated_at": datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
        "critical":     get_cves_by_tier("CRITICAL"),
        "high":         get_cves_by_tier("HIGH"),
        "medium":       get_cves_by_tier("MEDIUM"),
        "low":          get_cves_by_tier("LOW"),
        "ransomware":   get_ransomware_cves(),
    }