"""
CTI Platform - Main Entry Point
"""

import sys
import os
import argparse
import importlib.util
from datetime import datetime

BASE_DIR       = os.path.dirname(os.path.abspath(__file__))
COLLECTORS_DIR = os.path.join(BASE_DIR, "collectors")
PROCESSORS_DIR = os.path.join(BASE_DIR, "processors")
OUTPUTS_DIR    = os.path.join(BASE_DIR, "outputs")
REPORT_DIR     = os.path.join(OUTPUTS_DIR, "report")
PLAYBOOK_DIR   = os.path.join(OUTPUTS_DIR, "playbook")

for p in [BASE_DIR, COLLECTORS_DIR, PROCESSORS_DIR]:
    if p not in sys.path:
        sys.path.insert(0, p)


def banner():
    print()
    print("╔══════════════════════════════════════════════════════════╗")
    print("║       CTI VULNERABILITY INTELLIGENCE PLATFORM           ║")
    print("║              Powered by CISA KEV Feed                   ║")
    print("╚══════════════════════════════════════════════════════════╝")
    print(f"  Run time : {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
    print()


def load_module(name: str, filepath: str):
    """Load module dari path absolut — menghindari konflik nama antar folder"""
    spec   = importlib.util.spec_from_file_location(name, filepath)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_collect():
    import cisa_kev_collector
    return cisa_kev_collector.collect()


def run_process():
    import processor
    return processor.process()


def run_report():
    report_builder   = load_module("report_builder",   os.path.join(REPORT_DIR, "builder.py"))
    pdf_generator    = load_module("pdf_generator",    os.path.join(REPORT_DIR, "pdf_generator.py"))
    docx_generator   = load_module("docx_generator",   os.path.join(REPORT_DIR, "docx_generator.py"))

    data = report_builder.build_report_data()
    pdf_generator.generate(data)
    docx_generator.generate(data)


def run_playbook():
    playbook_builder   = load_module("playbook_builder",   os.path.join(PLAYBOOK_DIR, "builder.py"))
    playbook_generator = load_module("playbook_generator", os.path.join(PLAYBOOK_DIR, "generator.py"))

    data = playbook_builder.build_playbook_data()
    playbook_generator.generate(data)


def run_all():
    from database import init_db
    banner()
    init_db()
    print()

    collected = run_collect()
    print()
    if collected == 0:
        print("[MAIN] Collection gagal, pipeline dihentikan.")
        return

    run_process()
    print()

    run_report()
    print()

    run_playbook()
    print()

    print("╔══════════════════════════════════════════════════════════╗")
    print("║  Pipeline selesai.                                      ║")
    print("║  reports/   — PDF & DOCX report                        ║")
    print("║  playbooks/ — Markdown playbook per tier               ║")
    print("╚══════════════════════════════════════════════════════════╝")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CTI Platform")
    parser.add_argument("--collect",  action="store_true")
    parser.add_argument("--process",  action="store_true")
    parser.add_argument("--report",   action="store_true")
    parser.add_argument("--playbook", action="store_true")
    args = parser.parse_args()

    from database import init_db
    init_db()
    banner()

    if args.collect:
        run_collect()
    elif args.process:
        run_process()
    elif args.report:
        run_report()
    elif args.playbook:
        run_playbook()
    else:
        run_all()