"""
CTI Platform - Dashboard
Flask web app dengan auto-run pipeline setiap kali dibuka
"""

import sys
import os
import importlib.util
import threading
import time
from datetime import datetime
import pytz
from flask import Flask, render_template_string, jsonify, send_file, abort, request

BASE_DIR       = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COLLECTORS_DIR = os.path.join(BASE_DIR, "collectors")
PROCESSORS_DIR = os.path.join(BASE_DIR, "processors")
OUTPUTS_DIR    = os.path.join(BASE_DIR, "outputs")
REPORT_DIR     = os.path.join(OUTPUTS_DIR, "report")
PLAYBOOK_DIR   = os.path.join(OUTPUTS_DIR, "playbook")

jakarta_tz = pytz.timezone("Asia/Jakarta")

for p in [BASE_DIR, COLLECTORS_DIR, PROCESSORS_DIR]:
    if p not in sys.path:
        sys.path.insert(0, p)

app = Flask(__name__)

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

        pipeline_status["step"] = "Done"
        pipeline_status["done"]    = True
        pipeline_status["running"] = False

    except Exception as e:
        pipeline_status["error"]   = str(e)
        pipeline_status["running"] = False
        pipeline_status["step"]    = "Error"


# ── API: pipeline ───────────────────────────────────────────────────────────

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


# ── API: stats & data ───────────────────────────────────────────────────────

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


# ── Generate & serve files ──────────────────────────────────────────────────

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
        data  = pb_builder.build_playbook_data()
        paths = pb_gen.generate(data)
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


# ── HTML ────────────────────────────────────────────────────────────────────

HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CTI Vulnerability Intelligence</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    --bg: #0d0f12; --surface: #13161b; --surface2: #1a1e26;
    --border: rgba(255,255,255,0.07); --text: #e2e6ef; --muted: #6b7280;
    --critical: #e8453c; --high: #f59e0b; --medium: #3b82f6; --low: #10b981;
    --accent: #6366f1; --ransom: #a855f7;
    --font: 'Inter', system-ui, sans-serif;
  }
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');

  body { background: var(--bg); color: var(--text); font-family: var(--font); font-size: 14px; line-height: 1.6; min-height: 100vh; }

  .shell { display: flex; min-height: 100vh; }

  .sidebar {
    width: 220px; min-width: 220px; background: var(--surface);
    border-right: 1px solid var(--border); padding: 24px 0;
    display: flex; flex-direction: column;
    position: fixed; top: 0; left: 0; height: 100vh;
  }
  .sidebar-brand { padding: 0 20px 24px; border-bottom: 1px solid var(--border); margin-bottom: 16px; }
  .sidebar-brand h1 { font-size: 13px; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase; color: var(--accent); }
  .sidebar-brand p { font-size: 11px; color: var(--muted); margin-top: 2px; }
  .nav-item {
    display: flex; align-items: center; gap: 10px;
    padding: 9px 20px; font-size: 13px; color: var(--muted);
    cursor: pointer; border-left: 2px solid transparent;
    transition: all 0.15s; text-decoration: none;
  }
  .nav-item:hover { color: var(--text); background: var(--surface2); }
  .nav-item.active { color: var(--text); border-left-color: var(--accent); background: var(--surface2); }
  .nav-dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; opacity: 0.5; }
  .sidebar-footer { margin-top: auto; padding: 16px 20px; border-top: 1px solid var(--border); font-size: 11px; color: var(--muted); }

  .main { margin-left: 220px; flex: 1; padding: 32px; max-width: 1200px; }

  .page-header { display: flex; align-items: flex-start; justify-content: space-between; margin-bottom: 28px; }
  .page-header h2 { font-size: 20px; font-weight: 600; }
  .page-header p { font-size: 13px; color: var(--muted); margin-top: 3px; }

  /* Pipeline loader */
  .pipeline-bar {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 10px; padding: 16px 20px; margin-bottom: 24px;
    display: flex; align-items: center; gap: 16px;
  }
  .pipeline-bar.done { border-color: rgba(16,185,129,0.3); }
  .pipeline-bar.error { border-color: rgba(232,69,60,0.3); }
  .spinner {
    width: 18px; height: 18px; border: 2px solid var(--border);
    border-top-color: var(--accent); border-radius: 50%;
    animation: spin 0.8s linear infinite; flex-shrink: 0;
  }
  @keyframes spin { to { transform: rotate(360deg); } }
  .pipeline-text { font-size: 13px; color: var(--muted); flex: 1; }
  .pipeline-text span { color: var(--text); font-weight: 500; }
  .dot-done { width: 10px; height: 10px; border-radius: 50%; background: var(--low); flex-shrink: 0; }
  .dot-error { width: 10px; height: 10px; border-radius: 50%; background: var(--critical); flex-shrink: 0; }

  /* Metrics */
  .metrics { display: grid; grid-template-columns: repeat(7, 1fr); gap: 10px; margin-bottom: 24px; }
  .metric { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; position: relative; overflow: hidden; }
  .metric::before { content: ''; position: absolute; top: 0; left: 0; right: 0; height: 2px; }
  .metric.m-total::before   { background: var(--accent); }
  .metric.m-critical::before { background: var(--critical); }
  .metric.m-high::before    { background: var(--high); }
  .metric.m-medium::before  { background: var(--medium); }
  .metric.m-low::before     { background: var(--low); }
  .metric.m-ransom::before  { background: var(--ransom); }
  .metric.m-overdue::before { background: var(--muted); }
  .metric-label { font-size: 10px; font-weight: 500; letter-spacing: 0.05em; text-transform: uppercase; color: var(--muted); margin-bottom: 6px; }
  .metric-value { font-size: 24px; font-weight: 600; font-family: 'JetBrains Mono', monospace; line-height: 1; }

  /* Charts */
  .charts { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 16px; margin-bottom: 24px; }
  .chart-card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 20px; }
  .chart-card.wide { grid-column: span 2; }
  .chart-title { font-size: 12px; font-weight: 500; letter-spacing: 0.05em; text-transform: uppercase; color: var(--muted); margin-bottom: 16px; }
  .chart-wrap { position: relative; height: 180px; }

  /* Table */
  .table-card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }
  .table-header { display: flex; align-items: center; justify-content: space-between; padding: 16px 20px; border-bottom: 1px solid var(--border); }
  .table-header h3 { font-size: 12px; font-weight: 500; letter-spacing: 0.05em; text-transform: uppercase; color: var(--muted); }
  .search-box { background: var(--surface2); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; font-size: 13px; color: var(--text); width: 220px; outline: none; }
  .search-box:focus { border-color: var(--accent); }
  .search-box::placeholder { color: var(--muted); }
  .filter-row { display: flex; gap: 8px; padding: 12px 20px; border-bottom: 1px solid var(--border); flex-wrap: wrap; }
  .filter-btn { padding: 4px 12px; border-radius: 20px; font-size: 12px; font-weight: 500; cursor: pointer; border: 1px solid var(--border); background: transparent; color: var(--muted); transition: all 0.15s; }
  .filter-btn:hover { color: var(--text); }
  .filter-btn.active {background: #4f46e5; color: #fff; border-color: #4f46e5;}
  .f-all      { background: var(--surface2); color: var(--text); border-color: rgba(255,255,255,0.2); }
  .f-critical { background: rgba(232,69,60,0.15); color: var(--critical); border-color: var(--critical); }
  .f-high     { background: rgba(245,158,11,0.15); color: var(--high); border-color: var(--high); }
  .f-medium   { background: rgba(59,130,246,0.15); color: var(--medium); border-color: var(--medium); }
  .f-low      { background: rgba(16,185,129,0.15); color: var(--low); border-color: var(--low); }
  table { width: 100%; border-collapse: collapse; }
  th { font-size: 11px; font-weight: 500; letter-spacing: 0.04em; text-transform: uppercase; color: var(--muted); padding: 10px 20px; text-align: left; border-bottom: 1px solid var(--border); white-space: nowrap; }
  td { padding: 11px 20px; font-size: 13px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  tr:last-child td { border-bottom: none; }
  tr:hover td { background: var(--surface2); }
  .cve-id { font-family: 'JetBrains Mono', monospace; font-size: 12px; color: var(--accent); white-space: nowrap; }
  .tier-badge { display: inline-block; padding: 2px 9px; border-radius: 4px; font-size: 11px; font-weight: 600; letter-spacing: 0.04em; }
  .tier-CRITICAL { background: rgba(232,69,60,0.15); color: var(--critical); }
  .tier-HIGH     { background: rgba(245,158,11,0.15); color: var(--high); }
  .tier-MEDIUM   { background: rgba(59,130,246,0.15); color: var(--medium); }
  .tier-LOW      { background: rgba(16,185,129,0.15); color: var(--low); }
  .ransom-badge  { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; background: rgba(168,85,247,0.15); color: var(--ransom); }
  .score-bar { display: flex; align-items: center; gap: 8px; }
  .score-track { flex: 1; height: 4px; background: var(--surface2); border-radius: 2px; overflow: hidden; min-width: 60px; }
  .score-fill { height: 100%; border-radius: 2px; }
  .score-num { font-family: 'JetBrains Mono', monospace; font-size: 12px; min-width: 32px; text-align: right; }
  .truncate { max-width: 200px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; color: var(--muted); font-size: 12px; }
  .table-footer { padding: 12px 20px; font-size: 12px; color: var(--muted); border-top: 1px solid var(--border); }
  .table-scroll { max-height: 520px; overflow-y: auto; }
  .table-scroll::-webkit-scrollbar { width: 4px; }
  .table-scroll::-webkit-scrollbar-thumb { background: var(--border); border-radius: 2px; }

  /* Reports section */
  .report-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 24px; }
  .report-card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 20px; display: flex; flex-direction: column; gap: 12px; }
  .report-card-title { font-size: 13px; font-weight: 600; color: var(--text); }
  .report-card-desc { font-size: 12px; color: var(--muted); line-height: 1.6; }
  .report-card-actions { display: flex; gap: 8px; margin-top: auto; }

  .btn {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 7px 14px; border-radius: 6px; font-size: 12px;
    font-weight: 500; cursor: pointer; border: 1px solid var(--border);
    background: var(--surface2); color: var(--text);
    transition: all 0.15s; text-decoration: none; white-space: nowrap;
  }
  .btn:hover { border-color: rgba(255,255,255,0.2); background: #22273a; }
  .btn:disabled { opacity: 0.4; cursor: not-allowed; }
  .btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  .btn-primary:hover { background: #5558e0; border-color: #5558e0; }
  .btn-sm { padding: 5px 10px; font-size: 11px; }

  .btn-spinner {
    width: 12px; height: 12px; border: 2px solid rgba(255,255,255,0.3);
    border-top-color: #fff; border-radius: 50%; animation: spin 0.7s linear infinite;
    display: none;
  }

  .status-msg { font-size: 12px; color: var(--muted); min-height: 18px; }
  .status-ok   { color: var(--low); }
  .status-err  { color: var(--critical); }

  /* PDF preview modal */
  .modal-overlay {
    display: none; position: fixed; inset: 0;
    background: rgba(0,0,0,0.7); z-index: 1000;
    align-items: center; justify-content: center;
  }
  .modal-overlay.open { display: flex; }
  .modal {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; width: 90vw; max-width: 960px;
    height: 88vh; display: flex; flex-direction: column;
    overflow: hidden;
  }
  .modal-header {
    display: flex; align-items: center; justify-content: space-between;
    padding: 14px 20px; border-bottom: 1px solid var(--border);
    flex-shrink: 0;
  }
  .modal-title { font-size: 14px; font-weight: 500; }
  .modal-close { background: none; border: none; color: var(--muted); font-size: 20px; cursor: pointer; line-height: 1; padding: 0 4px; }
  .modal-close:hover { color: var(--text); }
  .modal-body { flex: 1; overflow: hidden; }
  .modal-body iframe { width: 100%; height: 100%; border: none; }
  .modal-body pre {
    width: 100%; height: 100%; overflow: auto; padding: 20px;
    font-family: 'JetBrains Mono', monospace; font-size: 12px;
    color: var(--text); line-height: 1.7; white-space: pre-wrap;
    background: var(--bg);
  }
  .modal-footer {
    padding: 12px 20px; border-top: 1px solid var(--border);
    display: flex; gap: 8px; flex-shrink: 0;
  }

  .loading-row { text-align: center; padding: 60px; color: var(--muted); font-size: 13px; }
</style>
</head>
<body>
<div class="shell">

  <!-- Sidebar -->
  <nav class="sidebar">
    <div class="sidebar-brand">
      <h1>CTI Platform</h1>
      <p>Vulnerability Intelligence</p>
    </div>
    <a class="nav-item active" onclick="showSection('overview', this)">
      <span class="nav-dot"></span> Overview
    </a>
    <a class="nav-item" onclick="showSection('cves', this)">
      <span class="nav-dot"></span> CVE Table
    </a>
    <a class="nav-item" onclick="showSection('reports', this)">
      <span class="nav-dot"></span> Reports & Playbooks
    </a>
    <div class="sidebar-footer">
      Source: CISA KEV Feed<br>
      <span id="footer-date"></span>
    </div>
  </nav>

  <!-- Main -->
  <main class="main">

    <!-- Pipeline status bar -->
    <div class="pipeline-bar" id="pipeline-bar">
      <div class="spinner" id="pipeline-spinner"></div>
      <div class="dot-done" id="pipeline-dot-done" style="display:none"></div>
      <div class="dot-error" id="pipeline-dot-error" style="display:none"></div>
      <div class="pipeline-text" id="pipeline-text">Initializing pipeline...</div>
      <button class="btn btn-sm" id="btn-sync" onclick="triggerPipeline()" style="display:none">Sync Now</button>
    </div>

    <!-- Overview -->
    <div id="section-overview">
      <div class="page-header">
        <div>
          <h2>Overview</h2>
          <p>Known Exploited Vulnerabilities — scored and classified</p>
        </div>
      </div>
      <div class="metrics">
        <div class="metric m-total">   <div class="metric-label">Total CVE</div>  <div class="metric-value" id="m-total">--</div></div>
        <div class="metric m-critical"><div class="metric-label">Critical</div>   <div class="metric-value" id="m-critical">--</div></div>
        <div class="metric m-high">    <div class="metric-label">High</div>       <div class="metric-value" id="m-high">--</div></div>
        <div class="metric m-medium">  <div class="metric-label">Medium</div>     <div class="metric-value" id="m-medium">--</div></div>
        <div class="metric m-low">     <div class="metric-label">Low</div>        <div class="metric-value" id="m-low">--</div></div>
        <div class="metric m-ransom">  <div class="metric-label">Ransomware</div><div class="metric-value" id="m-ransom">--</div></div>
        <div class="metric m-overdue"> <div class="metric-label">Overdue</div>    <div class="metric-value" id="m-overdue">--</div></div>
      </div>
      <div class="charts">
        <div class="chart-card">
          <div class="chart-title">Priority distribution</div>
          <div class="chart-wrap"><canvas id="chart-tier"></canvas></div>
        </div>
        <div class="chart-card wide">
          <div class="chart-title">CVE trend by month</div>
          <div class="chart-wrap"><canvas id="chart-trend"></canvas></div>
        </div>
        <div class="chart-card wide">
          <div class="chart-title">Top 10 vendors by CVE count</div>
          <div class="chart-wrap" style="height:200px"><canvas id="chart-vendors"></canvas></div>
        </div>
      </div>
    </div>

    <!-- CVE Table -->
    <div id="section-cves" style="display:none">
      <div class="page-header">
        <div><h2>CVE Table</h2><p>All scored vulnerabilities, sorted by urgency</p></div>
      </div>
      <div class="table-card">
        <div class="table-header">
          <h3>Vulnerabilities</h3>
          <input class="search-box" id="search-input" placeholder="Search CVE, vendor, product..." oninput="renderTable()">
        </div>
        <div class="filter-row">
            <button class="filter-btn f-all" onclick="setFilter('ALL',this)">All</button>
            <button class="filter-btn f-critical" onclick="setFilter('CRITICAL',this)">Critical</button>
            <button class="filter-btn f-high" onclick="setFilter('HIGH',this)">High</button>
            <button class="filter-btn f-medium" onclick="setFilter('MEDIUM',this)">Medium</button>
            <button class="filter-btn f-low" onclick="setFilter('LOW',this)">Low</button>
            <button class="filter-btn f-ransomware" onclick="setFilter('RANSOMWARE',this)">Ransomware only</button>
        </div>
        <div class="table-scroll">
          <table>
            <thead>
              <tr>
                <th>CVE ID</th><th>Vendor</th><th>Product</th>
                <th>Urgency</th><th>Tier</th><th>Due Date</th><th>Ransomware</th>
              </tr>
            </thead>
            <tbody id="cve-tbody"><tr><td colspan="7" class="loading-row">Waiting for pipeline...</td></tr></tbody>
          </table>
        </div>
        <div class="table-footer" id="table-footer">--</div>
      </div>
    </div>

    <!-- Reports & Playbooks -->
    <div id="section-reports" style="display:none">
      <div class="page-header">
        <div><h2>Reports & Playbooks</h2><p>Generate and download intelligence outputs</p></div>
      </div>

      <div class="report-grid">

        <!-- PDF Report -->
        <div class="report-card">
          <div class="report-card-title">Intelligence Report — PDF</div>
          <div class="report-card-desc">
            Full vulnerability intelligence report with executive summary,
            top CVE table, and tier breakdown. Preview before downloading.
          </div>
          <div class="status-msg" id="pdf-status"></div>
          <div class="report-card-actions">
            <button class="btn btn-primary" id="btn-gen-pdf" onclick="generateFile('pdf')">
              <div class="btn-spinner" id="spin-pdf"></div>
              Generate PDF
            </button>
            <button class="btn" id="btn-preview-pdf" style="display:none" onclick="previewPDF()">Preview</button>
            <a class="btn" id="btn-dl-pdf" style="display:none">Download</a>
          </div>
        </div>

        <!-- DOCX Report -->
        <div class="report-card">
          <div class="report-card-title">Intelligence Report — DOCX</div>
          <div class="report-card-desc">
            Same report content in Word format.
            Download directly to edit or share with stakeholders.
          </div>
          <div class="status-msg" id="docx-status"></div>
          <div class="report-card-actions">
            <button class="btn btn-primary" id="btn-gen-docx" onclick="generateFile('docx')">
              <div class="btn-spinner" id="spin-docx"></div>
              Generate DOCX
            </button>
            <a class="btn" id="btn-dl-docx" style="display:none">Download</a>
          </div>
        </div>

        <!-- Playbook -->
        <div class="report-card">
          <div class="report-card-title">Response Playbook — Markdown</div>
          <div class="report-card-desc">
            Tiered response playbooks (Critical, High, Medium, Low)
            with SLA, steps, escalation matrix, and CVE lists.
          </div>
          <div class="status-msg" id="playbook-status"></div>
          <div class="report-card-actions">
            <button class="btn btn-primary" id="btn-gen-playbook" onclick="generateFile('playbook')">
              <div class="btn-spinner" id="spin-playbook"></div>
              Generate Playbook
            </button>
            <button class="btn" id="btn-preview-playbook" style="display:none" onclick="previewPlaybook()">Preview</button>
            <a class="btn" id="btn-dl-playbook" style="display:none">Download</a>
          </div>
        </div>

      </div>
    </div>

  </main>
</div>

<!-- Modal -->
<div class="modal-overlay" id="modal-overlay" onclick="closeModalOutside(event)">
  <div class="modal">
    <div class="modal-header">
      <span class="modal-title" id="modal-title">Preview</span>
      <button class="modal-close" onclick="closeModal()">x</button>
    </div>
    <div class="modal-body" id="modal-body"></div>
    <div class="modal-footer" id="modal-footer"></div>
  </div>
</div>

<script>
let allCVEs      = [];
let activeFilter = 'ALL';
let pdfPath      = '';
let docxPath     = '';
let playbookPath = '';
let playbookContent = '';
let chartTier, chartTrend, chartVendors;
let chartsBuilt  = false;

// ── Sections ────────────────────────────────────────────────────────────────

function showSection(name, el) {
  ['overview','cves','reports'].forEach(s => {
    document.getElementById('section-' + s).style.display = s === name ? '' : 'none';
  });
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  if (el) el.classList.add('active');
}

// ── Pipeline ────────────────────────────────────────────────────────────────

async function triggerPipeline() {
  await fetch('/api/pipeline/run', { method: 'POST' });
  pollPipeline();
}

function setPipelineUI(state, text) {
  document.getElementById('pipeline-spinner').style.display   = state === 'running' ? '' : 'none';
  document.getElementById('pipeline-dot-done').style.display  = state === 'done'    ? '' : 'none';
  document.getElementById('pipeline-dot-error').style.display = state === 'error'   ? '' : 'none';
  document.getElementById('btn-sync').style.display           = state !== 'running' ? '' : 'none';
  document.getElementById('pipeline-text').innerHTML          = text;
  const bar = document.getElementById('pipeline-bar');
  bar.className = 'pipeline-bar' + (state === 'done' ? ' done' : state === 'error' ? ' error' : '');
}

async function pollPipeline() {
  const res  = await fetch('/api/pipeline/status');
  const data = await res.json();

  if (data.running) {
    setPipelineUI('running', `<span>${data.step}</span>`);
    setTimeout(pollPipeline, 1500);
    return;
  }

  if (data.error) {
    setPipelineUI('error', `Pipeline error: <span style="color:var(--critical)">${data.error}</span>`);
    return;
  }

  if (data.done) {
    setPipelineUI('done', `Pipeline complete — last run: <span>${data.started_at}</span>`);
    loadDashboardData();
    return;
  }

  // Belum pernah jalan
  setPipelineUI('running', '<span>Starting pipeline...</span>');
  await fetch('/api/pipeline/run', { method: 'POST' });
  setTimeout(pollPipeline, 1500);
}

// ── Dashboard data ───────────────────────────────────────────────────────────

function scoreColor(score) {
  if (score >= 70) return '#e8453c';
  if (score >= 40) return '#f59e0b';
  if (score >= 20) return '#3b82f6';
  return '#10b981';
}

async function loadDashboardData() {
  // Stats
  const stats = await fetch('/api/stats').then(r => r.json());
  document.getElementById('m-total').textContent    = stats.total;
  document.getElementById('m-critical').textContent = stats.critical;
  document.getElementById('m-high').textContent     = stats.high;
  document.getElementById('m-medium').textContent   = stats.medium;
  document.getElementById('m-low').textContent      = stats.low;
  document.getElementById('m-ransom').textContent   = stats.ransomware;
  document.getElementById('m-overdue').textContent  = stats.overdue;

  const clr = {
    critical: '#e8453c', high: '#f59e0b', medium: '#3b82f6',
    low: '#10b981', accent: '#6366f1', muted: '#6b7280', text: '#e2e6ef'
  };

  const chartBase = { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } } };

  // Destroy existing charts if any
  if (chartTier)    { chartTier.destroy();    chartTier    = null; }
  if (chartTrend)   { chartTrend.destroy();   chartTrend   = null; }
  if (chartVendors) { chartVendors.destroy(); chartVendors = null; }

  // Tier donut
  const tierData = await fetch('/api/tier-distribution').then(r => r.json());
  const tierColors = { CRITICAL: clr.critical, HIGH: clr.high, MEDIUM: clr.medium, LOW: clr.low };
  chartTier = new Chart(document.getElementById('chart-tier'), {
    type: 'doughnut',
    data: {
      labels: tierData.map(d => d.priority_tier),
      datasets: [{ data: tierData.map(d => d.count),
        backgroundColor: tierData.map(d => tierColors[d.priority_tier] || clr.muted),
        borderWidth: 0, hoverOffset: 6 }]
    },
    options: { ...chartBase, cutout: '68%',
      plugins: { legend: { display: true, position: 'right',
        labels: { color: clr.muted, font: { size: 12 }, boxWidth: 12, padding: 12 } } } }
  });

  // Trend
  const trend = await fetch('/api/trend').then(r => r.json());
  chartTrend = new Chart(document.getElementById('chart-trend'), {
    type: 'line',
    data: {
      labels: trend.map(d => d.month),
      datasets: [{ data: trend.map(d => d.count),
        borderColor: clr.accent, backgroundColor: 'rgba(99,102,241,0.08)',
        pointBackgroundColor: clr.accent, pointRadius: 3,
        tension: 0.4, fill: true, borderWidth: 2 }]
    },
    options: { ...chartBase, scales: {
      x: { ticks: { color: clr.muted, font: { size: 11 } }, grid: { color: 'rgba(255,255,255,0.04)' } },
      y: { ticks: { color: clr.muted, font: { size: 11 } }, grid: { color: 'rgba(255,255,255,0.04)' } }
    }}
  });

  // Vendors
  const vendors = await fetch('/api/top-vendors').then(r => r.json());
  chartVendors = new Chart(document.getElementById('chart-vendors'), {
    type: 'bar',
    data: {
      labels: vendors.map(d => d.vendor_project),
      datasets: [{ data: vendors.map(d => d.count),
        backgroundColor: 'rgba(99,102,241,0.75)', borderRadius: 4, borderSkipped: false }]
    },
    options: { ...chartBase, indexAxis: 'y', scales: {
      x: { ticks: { color: clr.muted, font: { size: 11 } }, grid: { color: 'rgba(255,255,255,0.04)' } },
      y: { ticks: { color: clr.text, font: { size: 12 } }, grid: { display: false } }
    }}
  });

  // CVE table
  allCVEs = await fetch('/api/cves').then(r => r.json());
  renderTable();

  document.getElementById('footer-date').textContent = new Date().toISOString().slice(0,10);
}

// ── CVE Table ────────────────────────────────────────────────────────────────
window.onload = () => {
  const btn = document.querySelector('.f-all');
  setFilter('ALL', btn);
};
let currentFilter = 'ALL';
let allData = [];

function setFilter(filter, btn) {
  currentFilter = filter;

  // update active button (optional UI)
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');

  fetchData(); //
}

function fetchData() {
  const url = `/api/cves?urgency=${currentFilter}`;

  document.getElementById("cve-tbody").innerHTML =
    `<tr><td colspan="7" class="loading-row">Loading...</td></tr>`;

  fetch(url)
    .then(res => res.json())
    .then(data => {
      allData = data;
      renderTable();
    })
    .catch(err => {
      console.error(err);
    });
}

function renderTable() {
  const q = document.getElementById('search-input').value.toLowerCase();

  const filtered = allData.filter(r => {  // ✅ FIX DI SINI
    const matchTier = currentFilter === 'ALL' ? true
      : currentFilter === 'RANSOMWARE' ? r.known_ransomware === 'Known'
      : true;

    const matchSearch = !q || [r.cve_id, r.vendor_project, r.product, r.vulnerability_name]
      .some(v => v && v.toLowerCase().includes(q));

    return matchTier && matchSearch;
  });

  document.getElementById('table-footer').textContent =
    `Showing ${filtered.length} of ${allData.length} vulnerabilities`; // ✅ FIX

  const tbody = document.getElementById('cve-tbody');

  if (!filtered.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="loading-row">No results found</td></tr>';
    return;
  }

  tbody.innerHTML = filtered.map(r => {
    const color   = scoreColor(r.urgency_score);
    const pct     = Math.round(r.urgency_score);

    const overdue = r.days_until_due < 0
      ? `<span style="color:var(--critical)">Overdue ${Math.abs(r.days_until_due)}d</span>`
      : (r.due_date || '--');

    const ransom = r.known_ransomware === 'Known'
      ? '<span class="ransom-badge">Known</span>' : '--';

    return `<tr>
      <td class="cve-id">${r.cve_id}</td>
      <td>${r.vendor_project || '--'}</td>
      <td class="truncate" title="${r.vulnerability_name || ''}">${r.product || '--'}</td>
      <td><div class="score-bar">
        <div class="score-track"><div class="score-fill" style="width:${pct}%;background:${color}"></div></div>
        <span class="score-num" style="color:${color}">${pct}</span>
      </div></td>
      <td><span class="tier-badge tier-${r.urgency}">
        ${r.urgency}
      </span></td>
      <td style="font-size:12px;white-space:nowrap">${overdue}</td>
      <td>${ransom}</td>
    </tr>`;
  }).join('');
}

// ── Generate files ───────────────────────────────────────────────────────────

async function generateFile(type) {
  const btnId    = `btn-gen-${type}`;
  const spinId   = `spin-${type}`;
  const statusId = `${type}-status`;

  document.getElementById(btnId).disabled = true;
  document.getElementById(spinId).style.display = 'block';
  document.getElementById(statusId).textContent = 'Generating...';
  document.getElementById(statusId).className   = 'status-msg';

  try {
    const res  = await fetch(`/api/generate/${type}`);
    const data = await res.json();

    if (data.error) throw new Error(data.error);

    document.getElementById(statusId).textContent = 'Generated successfully';
    document.getElementById(statusId).className   = 'status-msg status-ok';

    if (type === 'pdf') {
      pdfPath = data.path;
      document.getElementById('btn-preview-pdf').style.display = '';
      const a = document.getElementById('btn-dl-pdf');
      a.href = `/download/${data.path}`;
      a.download = data.filename;
      a.style.display = '';
    } else if (type === 'docx') {
      docxPath = data.path;
      const a = document.getElementById('btn-dl-docx');
      a.href = `/download/${data.path}`;
      a.download = data.filename;
      a.style.display = '';
    } else if (type === 'playbook') {
      playbookPath = data.path;
      document.getElementById('btn-preview-playbook').style.display = '';
      const a = document.getElementById('btn-dl-playbook');
      a.href = `/download/${data.path}`;
      a.download = data.filename;
      a.style.display = '';
    }

  } catch (e) {
    document.getElementById(statusId).textContent = `Error: ${e.message}`;
    document.getElementById(statusId).className   = 'status-msg status-err';
  }

  document.getElementById(btnId).disabled = false;
  document.getElementById(spinId).style.display = 'none';
}

// ── Preview ──────────────────────────────────────────────────────────────────

function openModal(title, bodyHTML, footerHTML='') {
  document.getElementById('modal-title').textContent  = title;
  document.getElementById('modal-body').innerHTML     = bodyHTML;
  document.getElementById('modal-footer').innerHTML   = footerHTML;
  document.getElementById('modal-overlay').classList.add('open');
}

function closeModal() {
  document.getElementById('modal-overlay').classList.remove('open');
  document.getElementById('modal-body').innerHTML = '';
}

function closeModalOutside(e) {
  if (e.target === document.getElementById('modal-overlay')) closeModal();
}

function previewPDF() {
  openModal(
    'Intelligence Report — PDF',
    `<iframe src="/preview/pdf/${pdfPath}" title="PDF Preview"></iframe>`,
    `<a class="btn btn-primary" href="/download/${pdfPath}" download>Download PDF</a>
     <button class="btn" onclick="closeModal()">Close</button>`
  );
}

async function previewPlaybook() {
  const res  = await fetch(`/preview/playbook/${playbookPath}`);
  const data = await res.json();
  const escaped = data.content
    .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  openModal(
    'Response Playbook — Markdown',
    `<pre>${escaped}</pre>`,
    `<a class="btn btn-primary" href="/download/${playbookPath}" download>Download Markdown</a>
     <button class="btn" onclick="closeModal()">Close</button>`
  );
}

// ── Init ─────────────────────────────────────────────────────────────────────

document.getElementById('footer-date').textContent = new Date().toISOString().slice(0,10);
pollPipeline();
</script>
</body>
</html>"""


@app.route("/")
def index():
    return render_template_string(HTML)


if __name__ == "__main__":
    from database import init_db
    init_db()
    print("[CTI] Dashboard berjalan di http://127.0.0.1:5000")
    app.run(debug=False, port=5000)