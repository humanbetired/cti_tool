import os
import sys
from datetime import datetime
import gspread
from google.oauth2.service_account import Credentials
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from database import get_connection

SCOPES = [
    "https://www.googleapis.com/auth/spreadsheets",
    "https://www.googleapis.com/auth/drive"
]

CREDENTIALS_FILE = os.path.join(BASE_DIR, "credentials.json")
SPREADSHEET_ID   = os.getenv("GOOGLE_SHEETS_ID")


def get_client():
    creds = Credentials.from_service_account_file(CREDENTIALS_FILE, scopes=SCOPES)
    return gspread.authorize(creds)


def query(sql, params=()):
    conn = get_connection()
    conn.row_factory = __import__("sqlite3").Row
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def sync():
    print("[Sheets] Connecting to Google Sheets...")
    client = get_client()
    sh     = client.open_by_key(SPREADSHEET_ID)

    # ── Sheet 1: CVE Summary ──────────────────────────────────────────────
    print("[Sheets] Syncing CVE Summary...")
    try:
        ws = sh.worksheet("CVE Summary")
        ws.clear()
    except gspread.WorksheetNotFound:
        ws = sh.add_worksheet(title="CVE Summary", rows=2000, cols=10)

    header = ["CVE ID", "Vendor", "Product", "Urgency Score",
              "Priority Tier", "Due Date", "Days Until Due",
              "Ransomware", "Date Added"]
    ws.append_row(header, value_input_option="RAW")

    cves = query("""
        SELECT cve_id, vendor_project, product, urgency_score,
               priority_tier, due_date, days_until_due,
               known_ransomware, date_added
        FROM intel_scored
        ORDER BY urgency_score DESC
        LIMIT 1000
    """)

    rows = [[
        c["cve_id"], c["vendor_project"], c["product"],
        round(c["urgency_score"], 2), c["priority_tier"],
        c["due_date"], c["days_until_due"],
        c["known_ransomware"], c["date_added"]
    ] for c in cves]

    if rows:
        ws.append_rows(rows, value_input_option="RAW")
    print(f"[Sheets] CVE Summary — {len(rows)} rows synced")

    # ── Sheet 2: Stats ────────────────────────────────────────────────────
    print("[Sheets] Syncing Stats...")
    try:
        ws2 = sh.worksheet("Stats")
        ws2.clear()
    except gspread.WorksheetNotFound:
        ws2 = sh.add_worksheet(title="Stats", rows=20, cols=2)

    def scalar(sql):
        conn = get_connection()
        r = conn.execute(sql).fetchone()
        conn.close()
        return r[0] if r else 0

    stats = [
        ["Metric", "Value"],
        ["Total CVE",          scalar("SELECT COUNT(*) FROM intel_scored")],
        ["Critical",           scalar("SELECT COUNT(*) FROM intel_scored WHERE priority_tier='CRITICAL'")],
        ["High",               scalar("SELECT COUNT(*) FROM intel_scored WHERE priority_tier='HIGH'")],
        ["Medium",             scalar("SELECT COUNT(*) FROM intel_scored WHERE priority_tier='MEDIUM'")],
        ["Low",                scalar("SELECT COUNT(*) FROM intel_scored WHERE priority_tier='LOW'")],
        ["Ransomware-linked",  scalar("SELECT COUNT(*) FROM intel_scored WHERE known_ransomware='Known'")],
        ["Overdue",            scalar("SELECT COUNT(*) FROM intel_scored WHERE days_until_due < 0")],
        ["Last Synced",        datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
    ]

    ws2.append_rows(stats, value_input_option="RAW")
    print("[Sheets] Stats — synced")

    # ── Sheet 3: Top Vendors ──────────────────────────────────────────────
    print("[Sheets] Syncing Top Vendors...")
    try:
        ws3 = sh.worksheet("Top Vendors")
        ws3.clear()
    except gspread.WorksheetNotFound:
        ws3 = sh.add_worksheet(title="Top Vendors", rows=100, cols=3)

    ws3.append_row(["Vendor", "Critical CVE Count"], value_input_option="RAW")
    vendors = query("""
        SELECT vendor_project, COUNT(*) as count
        FROM intel_scored WHERE priority_tier = 'CRITICAL'
        GROUP BY vendor_project ORDER BY count DESC LIMIT 20
    """)
    vendor_rows = [[v["vendor_project"], v["count"]] for v in vendors]
    if vendor_rows:
        ws3.append_rows(vendor_rows, value_input_option="RAW")
    print(f"[Sheets] Top Vendors — {len(vendor_rows)} rows synced")

    print("[Sheets] All done! ✅")


if __name__ == "__main__":
    sync()