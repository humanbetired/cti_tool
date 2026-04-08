
---
## CTI Vulnerability Intelligence Platform

A Python-based Cyber Threat Intelligence (CTI) platform designed for proactive vulnerability monitoring, analysis, and reporting.
This platform leverages the CISA Known Exploited Vulnerabilities (KEV) catalog as its primary data source and operates without requiring an API key.

---

## Project Overview

This project implements an end-to-end CTI pipeline, including data collection, processing, scoring, and output generation in the form of dashboards, reports, and response playbooks.

---

## Project Structure

```
cti_platform/
├── database.py
├── main.py
├── requirements.txt      
├── collectors/
│   ├── __init__.py
│   └── cisa_kev_collector.py
├── processors/
│   ├── __init__.py
│   └── processor.py
└── outputs/
    ├── dashboard.py          
    ├── static/              
    │   └── style.css          
    │   └── app.js             
    ├── templates/              
    │   └── index.html          
    ├── report/
    │   ├── __init__.py
    │   ├── builder.py
    │   ├── pdf_generator.py
    │   └── docx_generator.py
    └── playbook/
        ├── __init__.py
        ├── builder.py
        └── generator.py
```

---

## Getting Started

### 1. Environment Setup

```bash
python -m venv venv

# Windows
venv\Scripts\activate

# Linux/macOS
source venv/bin/activate

pip install -r requirements.txt
```

---

### 2. Run the Pipeline

```bash
# Run full pipeline (collect + process)
python main.py

# Run data collection only
python main.py --collect

# Run processing only (after data is collected)
python main.py --process
```

---

## Data Pipeline Architecture

```
CISA KEV Feed
     ↓
[Collector] → data/raw/cisa_kev_YYYYMMDD.json
     ↓
[Database]  → data/cti_intel.db (table: cisa_kev)
     ↓
[Processor] → Urgency Score + Priority Tier
     ↓
[Database]  → table: intel_scored
     ↓
[Outputs]   → Dashboard | Report | Playbook
```

---

## Scoring Methodology

The platform assigns an urgency score to each vulnerability to support prioritization and remediation planning.

**Urgency Score (maximum 100):**

* Ransomware indicator: +40
* Due date proximity: 0–40
* Recency factor: 0–20

**Priority Classification:**

* CRITICAL: score ≥ 70
* HIGH: score ≥ 40
* MEDIUM: score ≥ 20
* LOW: score < 20

---

## Features

* Automated ingestion of CISA KEV data
* Structured storage using SQLite
* Custom vulnerability scoring model
* Priority-based classification
* Modular pipeline design
* Output generation for dashboard, reports, and playbooks

---

## Roadmap

* Completed: Data collector for CISA KEV
* Completed: Processing engine with scoring and classification
* In progress: Web-based dashboard interface
* Planned: Automated report and playbook generation

---

## Author

Saya Sendiri

---

## Look at this

##  Dashboard & Intelligence

| AI Narrative | CVE Overview | CVE Table |
|--------------|-------------|-----------|
| ![](assets/AI_Narrative.png) | ![](assets/overview_cve.png) | ![](assets/cve_table.png) |

##  Alerts & Automation

| n8n Automation | Threat News |
|----------------|-------------|
| ![](assets/n8n_automation_alert.png) | ![](assets/threat_news.png) |

## Reporting & Playbook

| PDF Report | Playbook |
|------------|----------|
| ![](assets/pdf_report.png) | ![](assets/playbook.png) |

---
