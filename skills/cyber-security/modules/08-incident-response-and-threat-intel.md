# Module 08 — Incident Response & Threat Intel

## Why this matters

An incident is where all the other modules get tested at once, under time pressure and incomplete information. Response is a *process* discipline: the difference between a contained nuisance and a company-ending breach is usually whether someone had a runbook, preserved evidence, and the authority to pull the plug.

## Objectives

By the end of this module you can:

- Run the six-phase IR lifecycle and name the decision made at each phase.
- Build a timeline from heterogeneous log sources and defend its ordering.
- Classify a threat and choose a proportionate response.
- Enrich an IOC with OSINT and sandbox tooling without leaking it to the attacker.
- Write a post-mortem that produces changes rather than blame.

## Key concepts

**IR lifecycle.** *Preparation* → *Identification* → *Containment* → *Eradication* → *Recovery* → *Lessons Learned*. Each phase has an entry condition and an exit criterion. Skipping Containment to jump to Eradication is the most common way to lose the evidence you need.

**Preparation.** Runbooks, contact tree, authority to isolate, forensic tooling pre-staged, log retention verified, tabletop exercises run. Everything in this phase exists to make the other five faster.

**Identification.** Confirm something happened, scope it, and assign severity. Answer: what, where, when, how far, still active? Distinguish *event* (logged) → *alert* (rule fired) → *incident* (confirmed, needs response).

**Containment.** Stop the spread without destroying evidence. Short-term (isolate host, block IP, disable account) then long-term (segment, rebuild). Every containment action should be reversible or documented.

**Eradication.** Remove the foothold: malware, persistence, compromised credentials, attacker accounts. If you eradicate before you understand persistence, they come back.

**Recovery.** Restore service, verify integrity, monitor closely for re-entry. Restore from known-good, not from "the backup that was reachable from the compromised host".

**Lessons learned.** Blameless. Output is changes to controls, detections, runbooks, and architecture — with owners and dates.

**Threat classification.** *Known* (signature exists, playbook exists) · *Unknown* (no signature, behaviour-based hunting) · *Zero-day* (no patch exists; compensating controls only) · *APT* (persistent, resourced, targeted — assume long dwell time and multiple footholds).

**OSINT and intel tools.** VirusTotal (multi-engine file/URL reputation), Joe Sandbox / any.run (interactive detonation), urlscan.io (URL rendering and screenshot), urlvoid (domain reputation), WHOIS (registration history). **Operational security:** never submit a private IOC to a public service if it identifies your organisation — that tips off the attacker.

**Forensics.** Evidence order of volatility (memory → network state → disk → backups). Image before analysis, hash the image, keep chain of custody. `FTK Imager`/`dd` for disks, `memdump`/WinPmem for memory, `Autopsy` for analysis, `winhex` for raw structure work.

**Runbooks.** Scenario-specific, decision-point driven. A good runbook for "suspicious PowerShell" says: what to collect first, what to check, when to isolate, who to call, and how to record it.

## Lab — Respond to a simulated incident (≈3 hours)

**Goal:** run all six phases on a lab host and produce the artefacts.

1. **Preparation:** write a 10-line runbook for "unexpected outbound connection from a server".
2. **Identification:** on your lab Linux VM, simulate a suspicious process and detect it.
   ```bash
   # suspicious: a shell spawning from a web server user
   sudo -u www-data bash -c 'sleep 300' &
   ps -eo pid,ppid,user,cmd --sort=start_time | tail -5
   ```
3. **Containment:** isolate the host at the firewall without killing the process (preserve evidence).
   ```bash
   sudo ufw deny out to any port 443
   sudo ufw status | grep DENY
   ```
4. **Evidence:** capture volatile state *before* killing anything.
   ```bash
   ps -eo pid,ppid,user,lstart,cmd > /tmp/ir-ps.txt
   ss -tunap > /tmp/ir-net.txt
   sudo journalctl --since "-30 min" > /tmp/ir-journal.txt
   sha256sum /tmp/ir-*.txt
   ```
5. **Eradication:** kill the process, remove any persistence you added.
6. **Recovery + lessons:** restore normal firewall state, write the post-mortem.

## Worked example

See [Example 05 — Incident response walkthrough](../examples/05-incident-response-walkthrough.md) for the complete timeline, containment log, and post-mortem from this exact scenario.

Expected identification output:

```
$ ps -eo pid,ppid,user,cmd --sort=start_time | tail -3
  PID  PPID USER     CMD
 1841  1780 www-data bash -c sleep 300
 1842  1841 www-data sleep 300
```

The signal is not "bash exists" — it is **`www-data` owning an interactive shell whose parent is the web server**. That parent-child relationship is the detection, and it is exactly what a process-tree rule looks for.

Expected containment output:

```
$ sudo ufw deny out to any port 443
Rule added
$ sudo ufw status | grep DENY
Anywhere                   DENY OUT    Anywhere                  443
Anywhere (v6)              DENY OUT    Anywhere (v6)             443
```

Expected evidence capture:

```
$ sha256sum /tmp/ir-*.txt
9f2c1e6a...  /tmp/ir-ps.txt
41b7d0a3...  /tmp/ir-net.txt
c5e88f12...  /tmp/ir-journal.txt
```

Hashing the evidence at capture time is what makes it defensible later — if the hashes still match at review, nobody edited the timeline.

The post-mortem's core section:

```
Timeline (UTC)
  10:02  www-data shell spawned by nginx worker (T1059.004)
  10:02  outbound 443 attempt blocked by ufw deny rule
  10:06  analyst confirms unexpected process, incident declared (Sev 3)
  10:08  egress deny applied, evidence captured + hashed
  10:15  process killed, no persistence found in cron/systemd
  10:22  egress rule reverted, monitoring window opens (24h)

Root cause
  Upload endpoint allowed executable content to be written and the
  web user had shell access; no egress filtering existed by default.

Detection gap
  No rule on "web user spawns shell". Added: parent=nginx|apache2,
  child=bash|sh|python -> alert.

Actions (owner, date)
  1. Disable shell for www-data (nologin)                platform, 2026-01-19
  2. Default-deny egress on server segment               network, 2026-01-26
  3. Add process-tree detection rule + test              SOC, 2026-01-19
  4. Upload endpoint: content-type + extension allowlist platform, 2026-01-19
```

Note what the post-mortem does *not* contain: a person's name in a sentence about fault. It contains four dated actions with owners. That is the only output that changes the next incident.

## Checkpoint

1. Why must containment precede eradication, and what do you lose if you reverse them?
2. You have an APT indicator. Which three OSINT sources do you check first, and what must you never do?
3. What makes a post-mortem blameless *and* useful — what replaces "who caused this"?

Artefact: the runbook, the six-phase transcript, the hashed evidence files, and the post-mortem with dated actions.

## Common mistakes

- **Rebooting the host to "clean it".** Destroys memory evidence and often the only record of persistence.
- **Eradicating before scoping.** You remove one foothold and miss the other three.
- **Submitting private IOCs to public sandboxes.** Tips off the adversary and can expose your data.
- **Post-mortems without owners and dates.** Findings without assignments never get fixed.
- **Declaring recovery when service is up.** Recovery means verified integrity plus a monitoring window.

## Next

- **Module 10 — Cloud Security**
- **Module 09 — Attacks & Offensive Security** (understand what you are responding to)
