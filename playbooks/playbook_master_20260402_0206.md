# CTI Vulnerability Intelligence — Master Playbook

**Generated**: 2026-04-02 02:06 UTC
**Source**: CISA Known Exploited Vulnerabilities (KEV)

| Tier | Count | SLA |
|------|-------|-----|
| CRITICAL | 313 | 2 hours |
| HIGH | 1243 | 7 days |
| MEDIUM | 0 | 30 days |
| LOW | 0 | 90 days |
| Ransomware-linked | 313 | Treat as CRITICAL |

---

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

### CVE List (313 total)

| CVE ID | Vendor | Product | Score | Due Date | Ransomware |
|--------|--------|---------|-------|----------|------------|
| `CVE-2026-20131` | Cisco | Secure Firewall Management Cen | 97 | OVERDUE by 11 days (was: 2026-03-22) | Yes |
| `CVE-2026-1731` | BeyondTrust | Remote Support (RS) and Privil | 89 | OVERDUE by 45 days (was: 2026-02-16) | Yes |
| `CVE-2026-24423` | SmarterTools | SmarterMail | 88 | OVERDUE by 35 days (was: 2026-02-26) | Yes |
| `CVE-2026-23760` | SmarterTools | SmarterMail | 85 | OVERDUE by 45 days (was: 2026-02-16) | Yes |
| `CVE-2025-55182` | Meta | React Server Components | 80 | OVERDUE by 111 days (was: 2025-12-12) | Yes |
| `CVE-2025-61884` | Oracle | E-Business Suite | 80 | OVERDUE by 143 days (was: 2025-11-10) | Yes |
| `CVE-2025-61882` | Oracle | E-Business Suite | 80 | OVERDUE by 157 days (was: 2025-10-27) | Yes |
| `CVE-2025-10035` | Fortra | GoAnywhere MFT | 80 | OVERDUE by 164 days (was: 2025-10-20) | Yes |
| `CVE-2025-49704` | Microsoft | SharePoint | 80 | OVERDUE by 253 days (was: 2025-07-23) | Yes |
| `CVE-2025-49706` | Microsoft | SharePoint | 80 | OVERDUE by 253 days (was: 2025-07-23) | Yes |
| `CVE-2025-53770` | Microsoft | SharePoint | 80 | OVERDUE by 255 days (was: 2025-07-21) | Yes |
| `CVE-2025-5777` | Citrix | NetScaler ADC and Gateway | 80 | OVERDUE by 265 days (was: 2025-07-11) | Yes |
| `CVE-2019-6693` | Fortinet | FortiOS | 80 | OVERDUE by 260 days (was: 2025-07-16) | Yes |
| `CVE-2025-31324` | SAP | NetWeaver | 80 | OVERDUE by 317 days (was: 2025-05-20) | Yes |
| `CVE-2025-29824` | Microsoft | Windows | 80 | OVERDUE by 338 days (was: 2025-04-29) | Yes |
| `CVE-2025-31161` | CrushFTP | CrushFTP | 80 | OVERDUE by 339 days (was: 2025-04-28) | Yes |
| `CVE-2025-22457` | Ivanti | Connect Secure, Policy Secure, | 80 | OVERDUE by 356 days (was: 2025-04-11) | Yes |
| `CVE-2025-24472` | Fortinet | FortiOS and FortiProxy | 80 | OVERDUE by 359 days (was: 2025-04-08) | Yes |
| `CVE-2025-26633` | Microsoft | Windows | 80 | OVERDUE by 366 days (was: 2025-04-01) | Yes |
| `CVE-2025-22225` | VMware | ESXi | 80 | OVERDUE by 373 days (was: 2025-03-25) | Yes |
| `CVE-2018-8639` | Microsoft | Windows | 80 | OVERDUE by 374 days (was: 2025-03-24) | Yes |
| `CVE-2024-53704` | SonicWall | SonicOS | 80 | OVERDUE by 387 days (was: 2025-03-11) | Yes |
| `CVE-2024-57727` | SimpleHelp  | SimpleHelp | 80 | OVERDUE by 392 days (was: 2025-03-06) | Yes |
| `CVE-2025-23006` | SonicWall | SMA1000 Appliances | 80 | OVERDUE by 412 days (was: 2025-02-14) | Yes |
| `CVE-2024-55591` | Fortinet | FortiOS and FortiProxy | 80 | OVERDUE by 436 days (was: 2025-01-21) | Yes |
| `CVE-2023-48365` | Qlik | Sense | 80 | OVERDUE by 423 days (was: 2025-02-03) | Yes |
| `CVE-2025-0282` | Ivanti | Connect Secure, Policy Secure, | 80 | OVERDUE by 442 days (was: 2025-01-15) | Yes |
| `CVE-2024-55550` | Mitel | MiCollab | 80 | OVERDUE by 429 days (was: 2025-01-28) | Yes |
| `CVE-2024-41713` | Mitel | MiCollab | 80 | OVERDUE by 429 days (was: 2025-01-28) | Yes |
| `CVE-2024-55956` | Cleo | Multiple Products | 80 | OVERDUE by 450 days (was: 2025-01-07) | Yes |

_... and 283 more CVEs in this tier._

---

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

### CVE List (1243 total)

| CVE ID | Vendor | Product | Score | Due Date | Ransomware |
|--------|--------|---------|-------|----------|------------|
| `CVE-2026-3055` | Citrix | NetScaler | 59 | DUE TODAY (2026-04-02) | -- |
| `CVE-2025-53521` | F5 | BIG-IP | 59 | OVERDUE by 3 days (was: 2026-03-30) | -- |
| `CVE-2025-66376` | Synacor | Zimbra Collaboration Suite (ZC | 57 | OVERDUE by 1 days (was: 2026-04-01) | -- |
| `CVE-2026-20963` | Microsoft | SharePoint | 57 | OVERDUE by 12 days (was: 2026-03-21) | -- |
| `CVE-2025-47813` | Wing FTP Server | Wing FTP Server | 56 | OVERDUE by 3 days (was: 2026-03-30) | -- |
| `CVE-2025-32432` | Craft CMS | Craft CMS | 56 | 2026-04-03 (1 days remaining) | -- |
| `CVE-2025-54068` | Laravel | Livewire | 56 | 2026-04-03 (1 days remaining) | -- |
| `CVE-2025-43510` | Apple | Multiple Products | 56 | 2026-04-03 (1 days remaining) | -- |
| `CVE-2025-43520` | Apple | Multiple Products | 56 | 2026-04-03 (1 days remaining) | -- |
| `CVE-2025-31277` | Apple | Multiple Products | 56 | 2026-04-03 (1 days remaining) | -- |
| `CVE-2026-3910` | Google | Chromium V8 | 56 | OVERDUE by 6 days (was: 2026-03-27) | -- |
| `CVE-2026-3909` | Google | Skia | 56 | OVERDUE by 6 days (was: 2026-03-27) | -- |
| `CVE-2025-68613` | n8n | n8n | 55 | OVERDUE by 8 days (was: 2026-03-25) | -- |
| `CVE-2021-22054` | Omnissa | Workspace One UEM | 55 | OVERDUE by 10 days (was: 2026-03-23) | -- |
| `CVE-2025-26399` | SolarWinds | Web Help Desk | 55 | OVERDUE by 21 days (was: 2026-03-12) | -- |
| `CVE-2026-1603` | Ivanti |  Endpoint Manager (EPM) | 55 | OVERDUE by 10 days (was: 2026-03-23) | -- |
| `CVE-2017-7921` | Hikvision | Multiple Products | 54 | OVERDUE by 7 days (was: 2026-03-26) | -- |
| `CVE-2021-22681` | Rockwell | Multiple Products | 54 | OVERDUE by 7 days (was: 2026-03-26) | -- |
| `CVE-2023-43000` | Apple | Multiple Products | 54 | OVERDUE by 7 days (was: 2026-03-26) | -- |
| `CVE-2021-30952` | Apple | Multiple Products | 54 | OVERDUE by 7 days (was: 2026-03-26) | -- |
| `CVE-2023-41974` | Apple | iOS and iPadOS | 54 | OVERDUE by 7 days (was: 2026-03-26) | -- |
| `CVE-2026-22719` | Broadcom | VMware Aria Operations | 53 | OVERDUE by 9 days (was: 2026-03-24) | -- |
| `CVE-2026-21385` | Qualcomm | Multiple Chipsets | 53 | OVERDUE by 9 days (was: 2026-03-24) | -- |
| `CVE-2022-20775` | Cisco | SD-WAN | 52 | OVERDUE by 34 days (was: 2026-02-27) | -- |
| `CVE-2026-20127` | Cisco | Catalyst SD-WAN Controller and | 52 | OVERDUE by 34 days (was: 2026-02-27) | -- |
| `CVE-2026-25108` | Soliton Systems K.K | FileZen | 52 | OVERDUE by 16 days (was: 2026-03-17) | -- |
| `CVE-2025-49113` | Roundcube | Webmail | 51 | OVERDUE by 20 days (was: 2026-03-13) | -- |
| `CVE-2025-68461` | Roundcube | Webmail | 51 | OVERDUE by 20 days (was: 2026-03-13) | -- |
| `CVE-2021-22175` | GitLab | GitLab | 50 | OVERDUE by 22 days (was: 2026-03-11) | -- |
| `CVE-2026-22769` | Dell | RecoverPoint for Virtual Machi | 50 | OVERDUE by 40 days (was: 2026-02-21) | -- |

_... and 1213 more CVEs in this tier._

---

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

### CVE List (0 total)

_No CVEs in this tier._


---

## LOW — Awareness & Monitoring

**SLA**: Review and address within **90 days**.

### Trigger Conditions
- Urgency score < 20
- Limited exploitation evidence or low exposure

### Response Steps

- [ ] Log and track in vulnerability management system
- [ ] Reassess if new exploitation evidence emerges
- [ ] Include in quarterly patch review

### CVE List (0 total)

_No CVEs in this tier._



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

### Linked CVEs (313 total)

| CVE ID | Vendor | Product | Score | Due Date | Ransomware |
|--------|--------|---------|-------|----------|------------|
| `CVE-2026-20131` | Cisco | Secure Firewall Management Cen | 97 | OVERDUE by 11 days (was: 2026-03-22) | Yes |
| `CVE-2026-1731` | BeyondTrust | Remote Support (RS) and Privil | 89 | OVERDUE by 45 days (was: 2026-02-16) | Yes |
| `CVE-2026-24423` | SmarterTools | SmarterMail | 88 | OVERDUE by 35 days (was: 2026-02-26) | Yes |
| `CVE-2026-23760` | SmarterTools | SmarterMail | 85 | OVERDUE by 45 days (was: 2026-02-16) | Yes |
| `CVE-2025-55182` | Meta | React Server Components | 80 | OVERDUE by 111 days (was: 2025-12-12) | Yes |
| `CVE-2025-61884` | Oracle | E-Business Suite | 80 | OVERDUE by 143 days (was: 2025-11-10) | Yes |
| `CVE-2025-61882` | Oracle | E-Business Suite | 80 | OVERDUE by 157 days (was: 2025-10-27) | Yes |
| `CVE-2025-10035` | Fortra | GoAnywhere MFT | 80 | OVERDUE by 164 days (was: 2025-10-20) | Yes |
| `CVE-2025-49704` | Microsoft | SharePoint | 80 | OVERDUE by 253 days (was: 2025-07-23) | Yes |
| `CVE-2025-49706` | Microsoft | SharePoint | 80 | OVERDUE by 253 days (was: 2025-07-23) | Yes |
| `CVE-2025-53770` | Microsoft | SharePoint | 80 | OVERDUE by 255 days (was: 2025-07-21) | Yes |
| `CVE-2025-5777` | Citrix | NetScaler ADC and Gateway | 80 | OVERDUE by 265 days (was: 2025-07-11) | Yes |
| `CVE-2019-6693` | Fortinet | FortiOS | 80 | OVERDUE by 260 days (was: 2025-07-16) | Yes |
| `CVE-2025-31324` | SAP | NetWeaver | 80 | OVERDUE by 317 days (was: 2025-05-20) | Yes |
| `CVE-2025-29824` | Microsoft | Windows | 80 | OVERDUE by 338 days (was: 2025-04-29) | Yes |
| `CVE-2025-31161` | CrushFTP | CrushFTP | 80 | OVERDUE by 339 days (was: 2025-04-28) | Yes |
| `CVE-2025-22457` | Ivanti | Connect Secure, Policy Secure, | 80 | OVERDUE by 356 days (was: 2025-04-11) | Yes |
| `CVE-2025-24472` | Fortinet | FortiOS and FortiProxy | 80 | OVERDUE by 359 days (was: 2025-04-08) | Yes |
| `CVE-2025-26633` | Microsoft | Windows | 80 | OVERDUE by 366 days (was: 2025-04-01) | Yes |
| `CVE-2025-22225` | VMware | ESXi | 80 | OVERDUE by 373 days (was: 2025-03-25) | Yes |
| `CVE-2018-8639` | Microsoft | Windows | 80 | OVERDUE by 374 days (was: 2025-03-24) | Yes |
| `CVE-2024-53704` | SonicWall | SonicOS | 80 | OVERDUE by 387 days (was: 2025-03-11) | Yes |
| `CVE-2024-57727` | SimpleHelp  | SimpleHelp | 80 | OVERDUE by 392 days (was: 2025-03-06) | Yes |
| `CVE-2025-23006` | SonicWall | SMA1000 Appliances | 80 | OVERDUE by 412 days (was: 2025-02-14) | Yes |
| `CVE-2024-55591` | Fortinet | FortiOS and FortiProxy | 80 | OVERDUE by 436 days (was: 2025-01-21) | Yes |
| `CVE-2023-48365` | Qlik | Sense | 80 | OVERDUE by 423 days (was: 2025-02-03) | Yes |
| `CVE-2025-0282` | Ivanti | Connect Secure, Policy Secure, | 80 | OVERDUE by 442 days (was: 2025-01-15) | Yes |
| `CVE-2024-55550` | Mitel | MiCollab | 80 | OVERDUE by 429 days (was: 2025-01-28) | Yes |
| `CVE-2024-41713` | Mitel | MiCollab | 80 | OVERDUE by 429 days (was: 2025-01-28) | Yes |
| `CVE-2024-55956` | Cleo | Multiple Products | 80 | OVERDUE by 450 days (was: 2025-01-07) | Yes |

_... and 283 more CVEs in this tier._

