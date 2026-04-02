"""
Playbook Generator
Render playbook response per tier ke file Markdown
"""

import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


# ── Helpers ───────────────────────────────────────────────────────────────────

def fmt_due(days: int, due_date: str) -> str:
    if days < 0:
        return f"OVERDUE by {abs(days)} days (was: {due_date})"
    elif days == 0:
        return f"DUE TODAY ({due_date})"
    else:
        return f"{due_date} ({days} days remaining)"


def cve_list_md(cves: list, limit: int = 30) -> str:
    if not cves:
        return "_No CVEs in this tier._\n"

    lines = ["| CVE ID | Vendor | Product | Score | Due Date | Ransomware |",
             "|--------|--------|---------|-------|----------|------------|"]

    for r in cves[:limit]:
        ransom = "Yes" if r["known_ransomware"] == "Known" else "--"
        due    = fmt_due(r["days_until_due"], r.get("due_date", "--") or "--")
        lines.append(
            f"| `{r['cve_id']}` "
            f"| {r.get('vendor_project','--') or '--'} "
            f"| {(r.get('product','--') or '--')[:30]} "
            f"| {r['urgency_score']:.0f} "
            f"| {due} "
            f"| {ransom} |"
        )

    if len(cves) > limit:
        lines.append(f"\n_... and {len(cves) - limit} more CVEs in this tier._")

    return "\n".join(lines)


# ── Playbook sections ─────────────────────────────────────────────────────────

def section_critical(cves: list) -> str:
    return f"""
## CRITICAL — Immediate Response Required

**SLA**: Detection to action within **2 hours**. No exceptions.

### Trigger Conditions
- Urgency score >= 70
- CVE confirmed in CISA KEV catalog
- May be associated with ransomware campaigns

### Response Steps

**Step 1 — Validate (0–30 min)**
- [ ] Confirm affected systems in your environment (CMDB / asset inventory)
- [ ] Check if the vulnerable version is deployed in production
- [ ] Identify internet-facing exposure

**Step 2 — Contain (30–60 min)**
- [ ] Isolate affected systems from the network if actively exploited
- [ ] Apply WAF rules or network ACLs as compensating controls
- [ ] Disable vulnerable services or features if patch is unavailable
- [ ] Block associated IOCs at firewall/EDR level

**Step 3 — Patch (1–24 hours)**
- [ ] Obtain vendor patch or workaround from official advisory
- [ ] Test patch in staging environment (if time permits)
- [ ] Deploy patch to production with change approval
- [ ] Verify patch success — re-scan after deployment

**Step 4 — Verify & Document**
- [ ] Confirm vulnerability is remediated via vulnerability scanner
- [ ] Update ticket in your ITSM system
- [ ] Notify CISO and relevant stakeholders
- [ ] Document timeline, actions taken, and lessons learned

### Escalation
| Time Elapsed | Action |
|---|---|
| 0–2 hours | Assign to senior analyst, begin containment |
| 2–6 hours | Escalate to Security Manager if not contained |
| 6–24 hours | Escalate to CISO if patch not deployed |
| 24+ hours | Invoke incident response procedure |

### CVE List ({len(cves)} total)

{cve_list_md(cves)}
"""


def section_high(cves: list) -> str:
    return f"""
## HIGH — Priority Remediation

**SLA**: Patch or mitigate within **7 days**.

### Trigger Conditions
- Urgency score 40–69
- CVE in CISA KEV with moderate proximity to due date

### Response Steps

**Step 1 — Assess (Day 1)**
- [ ] Identify all affected systems in asset inventory
- [ ] Determine exploitability in your specific environment
- [ ] Check if CVE has public exploit code (Exploit-DB, GitHub)

**Step 2 — Plan (Day 1–2)**
- [ ] Create patching ticket in ITSM with HIGH priority
- [ ] Coordinate with system owners for maintenance window
- [ ] Identify compensating controls if patch cannot be applied immediately

**Step 3 — Remediate (Day 2–7)**
- [ ] Apply vendor patch or configuration workaround
- [ ] Validate fix with vulnerability scan
- [ ] Update ITSM ticket and close with documentation

**Step 4 — Monitor**
- [ ] Enable enhanced monitoring on affected systems for 2 weeks post-patch
- [ ] Alert on any exploitation attempts in SIEM

### CVE List ({len(cves)} total)

{cve_list_md(cves)}
"""


def section_medium(cves: list) -> str:
    return f"""
## MEDIUM — Scheduled Remediation

**SLA**: Patch within **30 days** or next patching cycle.

### Trigger Conditions
- Urgency score 20–39
- CVE in KEV with low urgency or older due date

### Response Steps

- [ ] Add to next scheduled patching cycle
- [ ] Review vendor advisory and confirm applicability
- [ ] Apply patch during next maintenance window
- [ ] Validate and close ticket

### Notes
- If a MEDIUM CVE is detected in an internet-facing system, escalate to HIGH.
- If exploited in the wild outside CISA KEV, re-evaluate priority immediately.

### CVE List ({len(cves)} total)

{cve_list_md(cves, limit=20)}
"""


def section_low(cves: list) -> str:
    return f"""
## LOW — Awareness & Monitoring

**SLA**: Review and address within **90 days**.

### Trigger Conditions
- Urgency score < 20
- Limited exploitation evidence or low exposure

### Response Steps

- [ ] Log and track in vulnerability management system
- [ ] Reassess if new exploitation evidence emerges
- [ ] Include in quarterly patch review

### CVE List ({len(cves)} total)

{cve_list_md(cves, limit=10)}
"""


def section_ransomware(cves: list) -> str:
    if not cves:
        return ""

    return f"""
---

## Ransomware-Linked CVEs — Special Attention

> These CVEs are confirmed to be used in active ransomware campaigns.
> Treat all of these as CRITICAL regardless of their tier score.

### Additional Response Steps (beyond tier playbook)
- [ ] Immediately check threat intel feeds for associated ransomware group TTPs
- [ ] Enable ransomware-specific detection rules in EDR and SIEM
- [ ] Verify offline backup integrity for affected systems
- [ ] Brief incident response team and ensure runbooks are ready
- [ ] Consider proactive threat hunting based on MITRE ATT&CK techniques

### Linked CVEs ({len(cves)} total)

{cve_list_md(cves)}
"""


# ── Main generate ─────────────────────────────────────────────────────────────

def generate(data: dict, output_dir: str = "playbooks") -> dict:
    """
    Generate playbook Markdown files per tier
    Return dict berisi path setiap file yang dibuat
    """
    os.makedirs(output_dir, exist_ok=True)
    generated_at = data["generated_at"]
    timestamp    = datetime.utcnow().strftime("%Y%m%d_%H%M")
    paths        = {}

    tiers = [
        ("critical", "CRITICAL", section_critical),
        ("high",     "HIGH",     section_high),
        ("medium",   "MEDIUM",   section_medium),
        ("low",      "LOW",      section_low),
    ]

    for key, label, fn in tiers:
        cves    = data.get(key, [])
        content = f"""# Vulnerability Response Playbook — {label}

**Generated**: {generated_at}
**Source**: CISA Known Exploited Vulnerabilities (KEV)
**Total CVEs in tier**: {len(cves)}

---
{fn(cves)}
"""
        # Ransomware section hanya untuk CRITICAL dan HIGH
        if key in ("critical", "high"):
            ransom_cves = [
                r for r in data.get("ransomware", [])
                if r.get("priority_tier") == label
            ]
            content += section_ransomware(ransom_cves)

        filename = f"{output_dir}/playbook_{key}_{timestamp}.md"
        with open(filename, "w", encoding="utf-8") as f:
            f.write(content)

        paths[key] = filename
        print(f"[PLAYBOOK] {label} playbook → {filename}")

    # Master playbook (semua tier digabung)
    master_content = f"""# CTI Vulnerability Intelligence — Master Playbook

**Generated**: {generated_at}
**Source**: CISA Known Exploited Vulnerabilities (KEV)

| Tier | Count | SLA |
|------|-------|-----|
| CRITICAL | {len(data['critical'])} | 2 hours |
| HIGH | {len(data['high'])} | 7 days |
| MEDIUM | {len(data['medium'])} | 30 days |
| LOW | {len(data['low'])} | 90 days |
| Ransomware-linked | {len(data['ransomware'])} | Treat as CRITICAL |

---
{section_critical(data['critical'])}
---
{section_high(data['high'])}
---
{section_medium(data['medium'])}
---
{section_low(data['low'])}
{section_ransomware(data['ransomware'])}
"""

    master_path = f"{output_dir}/playbook_master_{timestamp}.md"
    with open(master_path, "w", encoding="utf-8") as f:
        f.write(master_content)

    paths["master"] = master_path
    print(f"[PLAYBOOK] Master playbook → {master_path}")

    return paths