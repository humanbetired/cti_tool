import sys
import os
import importlib.util
import threading
from datetime import datetime
import pytz
from flask import Flask, render_template, jsonify, send_file, abort, request
import json
import anthropic
from dotenv import load_dotenv

load_dotenv()

BASE_DIR       = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COLLECTORS_DIR = os.path.join(BASE_DIR, "collectors")
PROCESSORS_DIR = os.path.join(BASE_DIR, "processors")
OUTPUTS_DIR    = os.path.join(BASE_DIR, "outputs")
REPORT_DIR     = os.path.join(OUTPUTS_DIR, "report")
PLAYBOOK_DIR   = os.path.join(OUTPUTS_DIR, "playbook")
SNAPSHOT_FILE  = os.path.join(BASE_DIR, "data", "snapshot.json")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")

jakarta_tz = pytz.timezone("Asia/Jakarta")

for p in [BASE_DIR, COLLECTORS_DIR, PROCESSORS_DIR]:
    if p not in sys.path:
        sys.path.insert(0, p)

app = Flask(__name__, 
    template_folder=os.path.join(OUTPUTS_DIR, "templates"),
    static_folder=os.path.join(OUTPUTS_DIR, "static")
)

# ── State pipeline ─────────────────────────────────────────────────────────
pipeline_status = {
    "running":    False,
    "done":       False,
    "step":       "",
    "error":      "",
    "started_at": "",
}


def load_module(name, filepath):
    spec   = importlib.util.spec_from_file_location(name, filepath)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_pipeline():
    global pipeline_status
    pipeline_status.update({
        "running": True, "done": False,
        "started_at": datetime.now(jakarta_tz).strftime("%Y-%m-%d %H:%M WIB")
    })
    try:
        from database import init_db
        init_db()

        pipeline_status["step"] = "Collecting CISA KEV feed..."
        import cisa_kev_collector
        cisa_kev_collector.collect()

        pipeline_status["step"] = "Processing & scoring vulnerabilities..."
        import processor
        processor.process()

        pipeline_status["step"] = "Collecting threat news feeds..."
        sys.path.insert(0, COLLECTORS_DIR)
        import rss_collector
        rss_collector.collect()

        pipeline_status["step"] = "Syncing to Google Sheets..."
        sheets_exporter = load_module("sheets_exporter", os.path.join(OUTPUTS_DIR, "sheets_exporter.py"))
        sheets_exporter.sync()

        pipeline_status["step"] = "Done"
        pipeline_status["done"]    = True
        pipeline_status["running"] = False

    except Exception as e:
        pipeline_status["error"]   = str(e)
        pipeline_status["running"] = False
        pipeline_status["step"]    = "Error"


# ── DB helpers ──────────────────────────────────────────────────────────────

from database import get_connection

def query(sql, params=()):
    conn = get_connection()
    conn.row_factory = __import__("sqlite3").Row
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def scalar(sql, params=()):
    conn = get_connection()
    r = conn.execute(sql, params).fetchone()
    conn.close()
    return r[0] if r else 0


# ── Routes: pipeline ────────────────────────────────────────────────────────

@app.route("/api/pipeline/status")
def api_pipeline_status():
    return jsonify(pipeline_status)

@app.route("/api/pipeline/run", methods=["POST"])
def api_pipeline_run():
    if pipeline_status["running"]:
        return jsonify({"message": "Pipeline already running"}), 409
    t = threading.Thread(target=run_pipeline, daemon=True)
    t.start()
    return jsonify({"message": "Pipeline started"})


# ── Routes: stats & data ────────────────────────────────────────────────────

@app.route("/api/stats")
def api_stats():
    return jsonify({
        "total":      scalar("SELECT COUNT(*) FROM intel_scored"),
        "critical":   scalar("SELECT COUNT(*) FROM intel_scored WHERE priority_tier='CRITICAL'"),
        "high":       scalar("SELECT COUNT(*) FROM intel_scored WHERE priority_tier='HIGH'"),
        "medium":     scalar("SELECT COUNT(*) FROM intel_scored WHERE priority_tier='MEDIUM'"),
        "low":        scalar("SELECT COUNT(*) FROM intel_scored WHERE priority_tier='LOW'"),
        "ransomware": scalar("SELECT COUNT(*) FROM intel_scored WHERE known_ransomware='Known'"),
        "overdue":    scalar("SELECT COUNT(*) FROM intel_scored WHERE days_until_due < 0"),
    })

@app.route("/api/tier-distribution")
def api_tier_dist():
    return jsonify(query("""
        SELECT priority_tier, COUNT(*) as count FROM intel_scored
        GROUP BY priority_tier
        ORDER BY CASE priority_tier
            WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2
            WHEN 'MEDIUM' THEN 3 ELSE 4 END
    """))

@app.route("/api/top-vendors")
def api_top_vendors():
    return jsonify(query("""
        SELECT vendor_project, COUNT(*) as count FROM intel_scored
        GROUP BY vendor_project ORDER BY count DESC LIMIT 10
    """))

@app.route("/api/trend")
def api_trend():
    rows = query("""
        SELECT substr(date_added,1,7) as month, COUNT(*) as count
        FROM intel_scored WHERE date_added != ''
        GROUP BY month ORDER BY month DESC LIMIT 12
    """)
    rows.reverse()
    return jsonify(rows)

@app.route("/api/cves")
def api_cves():
    urgency = request.args.get("urgency", "ALL")
    base_query = """
        SELECT cve_id, vendor_project, product, vulnerability_name,
               urgency_score, priority_tier, days_until_due,
               known_ransomware, date_added, due_date,
               priority_tier AS urgency
        FROM intel_scored
    """
    params = []
    if urgency != "ALL":
        if urgency == "RANSOMWARE":
            base_query += " WHERE known_ransomware = 'Known'"
        else:
            base_query += " WHERE priority_tier = ?"
            params.append(urgency)
    base_query += " ORDER BY urgency_score DESC LIMIT 200"
    return jsonify(query(base_query, params))

@app.route("/api/last-run")
def api_last_run():
    rows = query("SELECT module, status, records, run_at FROM run_log ORDER BY run_at DESC LIMIT 1")
    return jsonify(rows[0] if rows else {})

@app.route("/api/summary")
def api_summary():
    stats = {
        "total":      scalar("SELECT COUNT(*) FROM intel_scored"),
        "critical":   scalar("SELECT COUNT(*) FROM intel_scored WHERE priority_tier='CRITICAL'"),
        "high":       scalar("SELECT COUNT(*) FROM intel_scored WHERE priority_tier='HIGH'"),
        "ransomware": scalar("SELECT COUNT(*) FROM intel_scored WHERE known_ransomware='Known'"),
        "overdue":    scalar("SELECT COUNT(*) FROM intel_scored WHERE days_until_due < 0"),
    }
    top_critical = query("""
        SELECT cve_id, vendor_project, product, urgency_score, known_ransomware
        FROM intel_scored WHERE priority_tier = 'CRITICAL'
        ORDER BY urgency_score DESC LIMIT 5
    """)
    stats["top_critical"] = top_critical
    stats["generated_at"] = datetime.now(jakarta_tz).strftime("%Y-%m-%d %H:%M WIB")
    return jsonify(stats)

@app.route("/api/top-cves")
def api_top_cves():
    critical = query("""
        SELECT cve_id, vendor_project, product, urgency_score
        FROM intel_scored WHERE priority_tier = 'CRITICAL'
        ORDER BY urgency_score DESC LIMIT 3
    """)
    high = query("""
        SELECT cve_id, vendor_project, product, urgency_score
        FROM intel_scored WHERE priority_tier = 'HIGH'
        ORDER BY urgency_score DESC LIMIT 3
    """)
    return jsonify({"critical": critical, "high": high})

@app.route("/api/snapshot")
def api_snapshot():
    if not os.path.exists(SNAPSHOT_FILE):
        return jsonify({"critical": 0})
    with open(SNAPSHOT_FILE, "r") as f:
        return jsonify(json.load(f))

@app.route("/api/snapshot/save", methods=["POST"])
def api_snapshot_save():
    data = request.get_json()
    os.makedirs(os.path.dirname(SNAPSHOT_FILE), exist_ok=True)
    with open(SNAPSHOT_FILE, "w") as f:
        json.dump(data, f)
    return jsonify({"message": "Snapshot saved"})

@app.route("/api/rss")
def api_rss():
    source = request.args.get("source", "ALL")
    base_query = """
        SELECT source, title, link, summary, published, collected_at
        FROM rss_feed
    """
    params = []
    if source != "ALL":
        base_query += " WHERE source = ?"
        params.append(source)
    base_query += " ORDER BY collected_at DESC LIMIT 60"
    return jsonify(query(base_query, params))

@app.route("/api/sync-sheets", methods=["POST"])
def api_sync_sheets():
    try:
        sheets_exporter = load_module("sheets_exporter", os.path.join(OUTPUTS_DIR, "sheets_exporter.py"))
        sheets_exporter.sync()
        return jsonify({"message": "Synced successfully"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/narrative")
def api_narrative():
    try:
        stats = {
            "total":      scalar("SELECT COUNT(*) FROM intel_scored"),
            "critical":   scalar("SELECT COUNT(*) FROM intel_scored WHERE priority_tier='CRITICAL'"),
            "high":       scalar("SELECT COUNT(*) FROM intel_scored WHERE priority_tier='HIGH'"),
            "ransomware": scalar("SELECT COUNT(*) FROM intel_scored WHERE known_ransomware='Known'"),
            "overdue":    scalar("SELECT COUNT(*) FROM intel_scored WHERE days_until_due < 0"),
        }
        top_cves = query("""
            SELECT cve_id, vendor_project, product, urgency_score, known_ransomware
            FROM intel_scored WHERE priority_tier = 'CRITICAL'
            ORDER BY urgency_score DESC LIMIT 10
        """)
        top_vendors = query("""
            SELECT vendor_project, COUNT(*) as count
            FROM intel_scored WHERE priority_tier = 'CRITICAL'
            GROUP BY vendor_project ORDER BY count DESC LIMIT 5
        """)

        prompt = f"""
Kamu adalah seorang Senior Threat Intelligence Analyst.
Berdasarkan data vulnerability intelligence berikut, tulis laporan narasi eksekutif
dalam Bahasa Indonesia yang profesional, tajam, dan actionable.
Maksimal 4 paragraf. Jangan gunakan bullet point. Gunakan gaya penulisan laporan intelijen profesional.

DATA INTELIJEN:
- Total CVE aktif: {stats['total']}
- Critical: {stats['critical']}
- High: {stats['high']}
- Ransomware-linked: {stats['ransomware']}
- Overdue (melewati deadline CISA): {stats['overdue']}

TOP 10 CVE CRITICAL (berdasarkan urgency score):
{chr(10).join([f"- {c['cve_id']} | {c['vendor_project']} | {c['product']} | Score: {c['urgency_score']} | Ransomware: {c['known_ransomware']}" for c in top_cves])}

TOP 5 VENDOR PALING TERDAMPAK:
{chr(10).join([f"- {v['vendor_project']}: {v['count']} CVE Critical" for v in top_vendors])}

Tanggal laporan: {datetime.now(jakarta_tz).strftime('%d %B %Y')}

Tulis narasi intelijen eksekutif sekarang:
"""
        client  = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
        message = client.messages.create(
            model="claude-opus-4-5",
            max_tokens=1024,
            messages=[{"role": "user", "content": prompt}]
        )
        return jsonify({
            "narrative":     message.content[0].text,
            "generated_at":  datetime.now(jakarta_tz).strftime("%Y-%m-%d %H:%M WIB")
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Routes: file generation & serving ───────────────────────────────────────

@app.route("/api/generate/pdf")
def generate_pdf():
    try:
        report_builder = load_module("report_builder", os.path.join(REPORT_DIR, "builder.py"))
        pdf_gen        = load_module("pdf_generator",  os.path.join(REPORT_DIR, "pdf_generator.py"))
        data = report_builder.build_report_data()
        path = pdf_gen.generate(data)
        return jsonify({"path": path, "filename": os.path.basename(path)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/generate/docx")
def generate_docx():
    try:
        report_builder = load_module("report_builder",  os.path.join(REPORT_DIR, "builder.py"))
        docx_gen       = load_module("docx_generator",  os.path.join(REPORT_DIR, "docx_generator.py"))
        data = report_builder.build_report_data()
        path = docx_gen.generate(data)
        return jsonify({"path": path, "filename": os.path.basename(path)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/generate/playbook")
def generate_playbook():
    try:
        pb_builder = load_module("playbook_builder",   os.path.join(PLAYBOOK_DIR, "builder.py"))
        pb_gen     = load_module("playbook_generator", os.path.join(PLAYBOOK_DIR, "generator.py"))
        data   = pb_builder.build_playbook_data()
        paths  = pb_gen.generate(data)
        master = paths.get("master", "")
        return jsonify({"path": master, "filename": os.path.basename(master), "all": paths})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/download/<path:filename>")
def download_file(filename):
    full = os.path.join(BASE_DIR, filename)
    if not os.path.exists(full):
        abort(404)
    return send_file(full, as_attachment=True)

@app.route("/preview/pdf/<path:filename>")
def preview_pdf(filename):
    full = os.path.join(BASE_DIR, filename)
    if not os.path.exists(full):
        abort(404)
    return send_file(full, mimetype="application/pdf")

@app.route("/preview/playbook/<path:filename>")
def preview_playbook(filename):
    full = os.path.join(BASE_DIR, filename)
    if not os.path.exists(full):
        abort(404)
    with open(full, "r", encoding="utf-8") as f:
        content = f.read()
    return jsonify({"content": content})


# ── Main route ───────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


if __name__ == "__main__":
    from database import init_db
    init_db()
    print("[CTI] Dashboard berjalan di http://127.0.0.1:5000")
    app.run(debug=False, port=5000)