# CTI Vulnerability Intelligence Platform

Platform CTI berbasis Python untuk monitoring, analisis, dan pelaporan
vulnerability secara proaktif menggunakan data dari CISA KEV (Known Exploited
Vulnerabilities) — tanpa API key, langsung jalan.

---

## Struktur Proyek

```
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

## Quick Start

### 1. Setup environment
```bash
python -m venv venv

# Windows
venv\Scripts\activate

# Linux/macOS
source venv/bin/activate

pip install -r requirements.txt
```

### 2. Jalankan pipeline lengkap
```bash
# Collect + Process sekaligus
python main.py

# Collect saja
python main.py --collect

# Process saja (setelah ada data)
python main.py --process
```

---

## Alur Pipeline

```
CISA KEV Feed
     ↓
[Collector] → data/raw/cisa_kev_YYYYMMDD.json
     ↓
[Database]  → data/cti_intel.db (tabel: cisa_kev)
     ↓
[Processor] → Urgency Score + Priority Tier
     ↓
[Database]  → tabel: intel_scored
     ↓
[Outputs]   → Dashboard | Report | Playbook
```

---

## Scoring Formula

```
Urgency Score (max 100) =
  Ransomware flag  (+40)   # CVE dipakai ransomware
  Due date score   (0-40)  # Makin dekat deadline CISA, makin tinggi
  Recency score    (0-20)  # CVE baru masuk KEV = lebih aktif

Priority Tier:
  CRITICAL  : score >= 70
  HIGH      : score >= 40
  MEDIUM    : score >= 20
  LOW       : score < 20
```

---

## Roadmap

- [x] Phase 1: Collector (CISA KEV)
- [x] Phase 2: Processor (Scoring & Klasifikasi)
- [ ] Phase 3: Dashboard (Streamlit)
- [ ] Phase 4: Report & Playbook Generator

---

## Author

CTI Portfolio Project — Blue Team Analyst
