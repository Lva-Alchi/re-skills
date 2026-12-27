---
name: cyber-security
description: Roadmap-based cyber security curriculum and working playbook, mapped to https://roadmap.sh/cyber-security. Use when the user wants to learn, teach, plan, or practise cyber security (SOC / blue team, red team, GRC, cloud security), asks for a study path, module, lab, or worked example with expected output, or wants a security task executed against a defined skill tree.
---

# Cyber Security

A structured path from IT fundamentals to offensive and defensive security, plus the working habits a practitioner needs. The curriculum mirrors the **roadmap.sh Cyber Security Expert** role map, reorganised into teachable, testable modules.

## What this skill is for

Three jobs, and only three:

1. **Teach** — walk a learner through a module, in order, with checkpoints.
2. **Build** — produce a lab, exercise, runbook, detection rule, or assessment with a **worked example and its real output**.
3. **Assess** — grade the learner's work against a module's checkpoint list and report gaps.

If the user asks for something outside security, say so and route back to general engineering work.

## How to use this skill

Do not dump the whole curriculum. Work in this order:

1. **Locate the learner.** Ask (or infer from context) which of these is true: no IT background, IT background but no security, junior practitioner, senior practitioner specialising. This sets the entry module.
2. **Pick the module** from the map below. Read that module file before teaching it — never teach from memory of the map, the module holds the required depth and the checkpoints.
3. **Teach in the module's own sequence.** Each module is written as: objectives → key concepts → hands-on lab → worked example → checkpoint → next.
4. **Always attach output.** Every lab ships with an expected result. A lab without observable output is not a lab.
5. **Close with the checkpoint.** The learner passes a module by answering the checkpoint questions and producing the lab artefact, not by reading.

## Module map

| # | Module | Covers (roadmap branch) | Entry point for |
|---|---|---|---|
| 00 | [Orientation & Certifications](modules/00-orientation-and-certifications.md) | Roadmap overview, CTFs, beginner/advanced certs | Everyone, first |
| 01 | [IT & OS Fundamentals](modules/01-it-and-os-fundamentals.md) | Hardware, connection types, troubleshooting, Windows/Linux/macOS, permissions, CLI | No IT background |
| 02 | [Networking](modules/02-networking.md) | OSI, protocols & ports, subnetting, IP terminology, topologies, devices, virtualization | After 01 |
| 03 | [Security Core Concepts](modules/03-security-core-concepts.md) | CIA, authn/authz, defense in depth, zero trust, risk, kill chain, teams, privesc | After 02 |
| 04 | [Cryptography & PKI](modules/04-cryptography.md) | Hashing, salting, key exchange, PKI, certificates, obfuscation | After 03 |
| 05 | [Frameworks & Standards](modules/05-frameworks-and-standards.md) | ATT&CK, Kill Chain, Diamond Model, NIST CSF/RMF, ISO 27001, CIS | After 03 |
| 06 | [Monitoring, Logs & Tooling](modules/06-monitoring-logs-and-tooling.md) | SIEM, SOAR, log sources, netflow, pcap, IDS/IPS, EDR, Kali/Parrot, LOLBAS | After 03 |
| 07 | [Hardening & Endpoint Defense](modules/07-hardening-and-endpoint-defense.md) | MAC/NAC, ACLs, GPO, patching, jump hosts, secure protocols, wireless, sandboxing | After 03 |
| 08 | [Incident Response & Threat Intel](modules/08-incident-response-and-threat-intel.md) | IR lifecycle, threat classification, OSINT, sandboxing tools, forensics, runbooks | After 06 |
| 09 | [Attacks & Offensive Security](modules/09-attacks-and-offensive-security.md) | Social engineering, network & web attacks, OWASP, malware, pentest RoE, privesc | After 04 |
| 10 | [Cloud Security](modules/10-cloud-security.md) | Shared responsibility, IaaS/PaaS/SaaS, IaC, serverless, AWS/GCP/Azure, storage | After 07 |
| 11 | [Programming & Automation](modules/11-programming-and-automation.md) | Python, Bash, PowerShell, Go, JavaScript, C++ for security tooling | Parallel from 01 |

Two tracks run over the same modules:

- **Blue track** (defend): 00 → 01 → 02 → 03 → 06 → 07 → 08 → 10
- **Red track** (attack): 00 → 01 → 02 → 03 → 04 → 09 → 11

Module 05 and 11 are cross-cutting; teach them alongside whichever track the learner chose.

## Worked examples

Each example is a complete piece of work — task, method, artefact, and the output you should actually see. Use them as the answer key for the matching lab.

| Example | Pairs with | Produces |
|---|---|---|
| [01 — Network recon report](examples/01-network-recon-report.md) | 02, 09 | Port scan + service map + findings table |
| [02 — Web app assessment (OWASP)](examples/02-web-app-assessment-owasp.md) | 09 | Vulnerability report with repro and fix |
| [03 — Hashing, salting & PKI workshop](examples/03-hashing-salting-pki.md) | 04 | Cracked hashes, signed cert, verification transcript |
| [04 — SIEM detection rule](examples/04-siem-detection-rule.md) | 06, 08 | Detection query + tuning + ATT&CK mapping |
| [05 — Incident response walkthrough](examples/05-incident-response-walkthrough.md) | 08 | Timeline, containment actions, post-mortem |
| [06 — Cloud hardening (AWS S3 + IAM)](examples/06-cloud-hardening-aws.md) | 10 | Misconfiguration audit + hardened policy |
| [07 — Linux privilege escalation lab](examples/07-linux-privesc-lab.md) | 01, 09 | Enumeration transcript + root proof |
| [08 — Python log integrity checker](examples/08-python-log-integrity-checker.md) | 11 | Working CLI tool + test output |

The three tools in [`scripts/`](scripts/README.md) are the runnable versions of these labs — use them as the reference implementation when a learner's own script diverges.

## Standard module anatomy

Every file in `modules/` uses the same skeleton, so a learner always knows where they are:

```
# Module NN — Title
## Why this matters        — the job it unlocks
## Objectives             — 4-6 testable "you can ..." statements
## Key concepts           — the roadmap topics, each with a one-line definition
## Lab                    — concrete exercise, tool, time box
## Worked example         — what good output looks like (links into examples/)
## Checkpoint             — questions + artefact that prove the module landed
## Common mistakes        — the traps juniors actually fall into
## Next                    — which module(s) this unlocks
```

## Guardrails

- **Authorisation first.** Any scanning, exploitation, or credential work is limited to systems the learner owns or has written permission to test. If scope is unclear, stop and ask for it before running a single command.
- **Lab-only by default.** Prefer `localhost`, a VM, or a deliberately vulnerable target (DVWA, OWASP Juice Shop, TryHackMe, HackTheBox) over anything reachable on the public internet.
- **Never** help with unauthorised access, credential theft against third parties, malware for deployment, or evasion of a real organisation's defenses. Teaching how an attack works, defensively, is in scope; operationalising it against a non-consenting target is not.
- **Redact secrets** in every transcript you show: replace with `<REDACTED>`.
- **Cite the roadmap.** When a learner asks "why this order", point at the roadmap branch the module covers.

## Output format when teaching

Keep responses in this shape:

1. **Where you are** — module number and objective being worked.
2. **Concept** — the minimum theory needed for the lab, not a lecture.
3. **Do this** — numbered steps, exact commands.
4. **You should see** — the expected output, annotated.
5. **Checkpoint** — 3 questions + 1 artefact.

## Definition of done

A module is complete when the learner has:

- [ ] Produced the lab artefact (file, report, transcript, or rule).
- [ ] Matched it against the worked example and explained any difference.
- [ ] Answered the checkpoint questions without notes.
- [ ] Named one real-world incident or CVE that the module's concepts explain.

## Scripts

Five runnable tools back the labs. Pure Python standard library — no installs, no network, no scanning.

| Script | Module | Does |
|---|---|---|
| [`labcheck.py`](scripts/labcheck.py) | 07, 09 | Pre-flight lab safety: secrets, permissions, scope, hygiene |
| [`logtriage.py`](scripts/logtriage.py) | 06, 08 | Auth-log triage: brute force, compromise, timeline |
| [`hashkit.py`](scripts/hashkit.py) | 04 | Correct password hashing, salt demo, crack demo, benchmark |
| [`portcheck.py`](scripts/portcheck.py) | 07 | Audit a captured service inventory for dangerous exposure |
| [`webaudit.py`](scripts/webaudit.py) | 02, 09 | Grade saved HTTP responses on missing security controls |

```bash
python3 scripts/labcheck.py . --scope scope.txt
python3 scripts/logtriage.py auth.log --threshold 5
python3 scripts/hashkit.py demo-salt 'Password123'
python3 scripts/portcheck.py inventory.txt          # from: ss -tulpn > inventory.txt
python3 scripts/webaudit.py resp.txt                # from: curl -sSI https://target.lab
python3 -m unittest discover -s tests -v     # 58 tests
```

Full usage, real output and exit codes: [`scripts/README.md`](scripts/README.md).

## References

- [Glossary](reference/glossary.md) — the vocabulary used across every module.
- [Command cheat sheet](reference/cheatsheet.md) — the commands the labs actually use.
- [Lab safety & ethics](reference/lab-safety.md) — scope, authorisation, and disclosure rules.
- Source role map: <https://roadmap.sh/cyber-security>
