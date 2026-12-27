# Module 05 — Frameworks & Standards

## Why this matters

Frameworks are the shared language between security teams, management, auditors, and insurers. They stop you from inventing a taxonomy per incident and let you say "this is T1566.001" instead of a paragraph of description. This module teaches the four you will actually use and how they fit together.

## Objectives

By the end of this module you can:

- Map one real intrusion onto ATT&CK, the Kill Chain, and the Diamond Model, and explain what each adds.
- Choose between NIST CSF, NIST RMF, ISO 27001, and CIS Controls for a stated goal.
- Convert a framework control into a testable, evidenced check.
- Explain the difference between a framework, a standard, and a regulation.

## Key concepts

**MITRE ATT&CK.** A knowledge base of adversary *tactics* (the why — 14 of them, from Reconnaissance to Impact) and *techniques* (the how — e.g. T1566 Phishing, T1059 Command and Scripting Interpreter, T1003 OS Credential Dumping). Used for detection coverage mapping, threat modelling, and purple-team exercises. Techniques have sub-techniques and procedure examples from real campaigns.

**Cyber Kill Chain.** Lockheed Martin's seven linear phases (Recon → Weaponization → Delivery → Exploitation → Installation → C2 → Actions). Great for *narrative* and for identifying the earliest break point. Weakness: linear, and misses purely internal or cloud-native movement.

**Diamond Model.** Four vertices — *adversary*, *capability*, *infrastructure*, *victim* — with *social-political*, *technology*, and *socio-technical* axes. Used in threat intel to pivot: from one known vertex, infer the others. Complements ATT&CK: Diamond models the *event*, ATT&CK models the *behaviour*.

**NIST CSF.** Five functions: *Identify, Protect, Detect, Respond, Recover* (plus *Govern* in CSF 2.0). A voluntary, outcome-based framework for building a programme and talking to executives. Not prescriptive: it says *what* outcomes, not *which* product.

**NIST RMF.** Risk Management Framework: *Prepare, Categorize, Select, Implement, Assess, Authorize, Monitor*. The US federal process for authorising a system. Heavier than CSF; used when you must formally accept risk per system.

**ISO/IEC 27001.** A certifiable management-system standard (ISMS): risk assessment, controls (Annex A), documented policies, internal audit, management review. You get *certified* by an external auditor. It proves a functioning process, not technical strength.

**CIS Controls.** 18 prioritized, prescriptive safeguards (v1 Inventory, v4 Secure Configuration, v6 Access Control, v8 Audit Log Management…) with implementation groups (IG1/IG2/IG3) by organisational maturity. The most actionable of the four — start here for "what do I do on Monday".

**Frameworks vs standards vs regulation.** A *framework* is guidance (CSF, ATT&CK). A *standard* is a specified requirement, often certifiable (ISO 27001). A *regulation* is legally binding (GDPR, HIPAA, PCI DSS as a contractual standard, NIS2). Compliance with one does not imply the others.

## Lab — Map one incident across three frameworks (≈2 hours)

**Goal:** take a public incident write-up and express it in framework language.

1. Pick a public incident report with technical detail (a vendor's threat-intel blog on a recent campaign).
2. Build a table: each observed attacker action → Kill Chain phase → ATT&CK technique ID → Diamond vertex implicated.
3. Choose the three ATT&CK techniques you would prioritise for detection, and justify using *frequency in the wild* and *impact*.
4. For each, name a data source that would reveal it (process creation, network flow, authentication logs).
5. Pick one CIS Control (IG1) that would have reduced the impact, and write it as a testable check with a pass/fail condition.

## Worked example

A completed mapping for a phishing-to-ransomware intrusion:

| Observed action | Kill Chain | ATT&CK | Diamond vertex |
|---|---|---|---|
| Spearphish with macro document | Delivery | T1566.001 | Capability |
| `WINWORD.EXE` spawns `powershell.exe` | Exploitation | T1204.002 → T1059.001 | Capability |
| Scheduled task created for persistence | Installation | T1053.005 | Capability |
| Credential dumping from LSASS | (post) | T1003.001 | Capability |
| SMB to file server, admin shares | Actions | T1021.002 | Infrastructure |
| Data staged then encrypted | Impact | T1486 | Victim |

Prioritised detections:

```
1. T1059.001 (PowerShell) — highest frequency, high impact
   Source:  Windows Event ID 4688 / Sysmon 1 (process creation with parent)
   Rule:    parent = WINWORD.EXE|EXCEL.EXE and child = powershell.exe|wscript.exe
   Pass:    fires on the lab trigger, silent during 24h of normal browsing

2. T1003.001 (LSASS access) — high impact, low false-positive rate
   Source:  Sysmon 10 (process access) with target = lsass.exe
   Rule:    GrantedAccess contains 0x1010 or 0x1410, source not in AV/EDR allowlist

3. T1021.002 (SMB/admin shares) — lateral movement indicator
   Source:  Event 5140/5145 on the file server + netflow
   Rule:    one source host hitting 5+ distinct admin shares within 10 minutes
```

CIS Control check, written testably:

```
Control:  CIS v8 — 4.1 Establish and Maintain a Secure Configuration Process
Check:    Every Windows endpoint has macro execution from internet-origin
          documents blocked (policy registry value = 3).
Evidence: exported GPO report + a sample of 10 endpoints queried by script.
Pass:     10/10 endpoints report the value; GPO report dated within 90 days.
Fail:     any endpoint missing the value, or no evidence export.
```

That last block is the whole point of the module: a framework control that cannot be evidenced and pass/failed is a poster, not a control.

## Checkpoint

1. What does ATT&CK give you that the Kill Chain does not, and vice versa?
2. You are a 30-person company with no security team. Which framework do you start with, and which do you defer?
3. Rewrite "we have good access control" as a CIS-style testable check.

Artefact: the mapping table, three prioritised detections with data sources, and one testable control check.

## Common mistakes

- **Treating ATT&CK as a checklist.** Coverage is about *detection of behaviour*, not ticking techniques.
- **Starting with ISO 27001 as a small company.** You will generate paperwork and no security. CIS IG1 first.
- **Mapping to frameworks after the incident only.** Map during design, so gaps are found before an attacker finds them.
- **Confusing CSF functions with a maturity model.** CSF is outcomes, not levels.

## Next

- **Module 06 — Monitoring, Logs & Tooling** (turn mappings into detections)
- **Module 08 — Incident Response & Threat Intel** (Diamond Model in practice)
