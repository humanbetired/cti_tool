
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
<p align="center"> <img src="https://github.com/user-attachments/assets/edcab1ac-9cba-449d-a3ba-23c71d3e4c1e" alt="Dashboard Overview" width="90%" /> </p> <p align="center"> <img src="https://github.com/user-attachments/assets/686643a6-15b3-455a-bf72-8ae2f1e89c57" alt="CVE Table View" width="90%" /> </p> <p align="center"> <img src="https://github.com/user-attachments/assets/94630a41-2ac0-4e09-83b2-9a0b70478b1a" alt="Filter Interaction" width="90%" /> </p> <p align="center"> <img src="https://github.com/user-attachments/assets/bbda0f0b-5d53-4a1d-88db-8a46f3dcedbd" alt="Scoring Visualization" width="90%" /> </p> <p align="center"> <img src="https://github.com/user-attachments/assets/94e2ae01-9736-4d42-b067-3557fdcf1258" alt="Ransomware Indicator View" width="90%" /> </p> <p align="center"><img width="90%"alt="image" src="https://github.com/user-attachments/assets/8221ef49-c68c-4b21-b550-3305c60167ca" /> 
</p> <p align="center" ><img width="90%" alt="Screenshot 2026-04-04 141853" src="https://github.com/user-attachments/assets/a8648df6-69e7-4e57-8b9a-9b0b8b7600db" /> <p align="center"><img width="90%" alt="image" src="https://github.com/user-attachments/assets/0401a3f1-76c8-44af-be03-5db707360c09" />
</p>
</p>

---
