# Module 06 — Monitoring, Logs & Tooling

## Why this matters

Detection is the job most security roles actually pay for. An organisation with perfect hardening and no visibility learns about a breach from a journalist. This module is where you learn what to log, where it lands, and how to turn it into an alert that fires on the right thing.

## Objectives

By the end of this module you can:

- Name the core log sources on Windows and Linux and what each answers.
- Explain the SIEM pipeline: collection → parsing → normalisation → correlation → alerting.
- Write a detection query, tune it, and document its false-positive profile.
- Read netflow and a packet capture to answer "who talked to whom, and how much".
- Use the standard recon and analysis toolset competently and explain each tool's purpose.

## Key concepts

**SIEM.** Central platform that ingests logs, normalises fields, correlates rules, and alerts (Splunk, Elastic, Sentinel, Wazuh, Graylog). Its value is *correlation across sources* — a login failure is noise, a login failure followed by a new service creation is a story.

**SOAR.** Security Orchestration, Automation and Response: playbooks that enrich and act (look up a hash, isolate a host, open a ticket). Cuts mean-time-to-respond; bad playbooks automate bad decisions at scale.

**Log sources — Windows.** *Event Logs*: 4624 logon, 4625 failed logon, 4672 special privileges, 4688 process creation, 4720 account created, 4768/4769 Kerberos, 5140/5145 share access, 7045 service installed. *Sysmon* adds process creation with hashes and parents, network connections, and LSASS access — the highest-value endpoint telemetry on Windows. *PowerShell* 4103/4104 script block logging.

**Log sources — Linux.** `/var/log/auth.log` (or `secure`) for auth, `journald` for systemd services, `auditd` for syscalls and file access, `~/.bash_history` (unreliable — attackers clear it), web server access logs, and `last`/`lastlog` for logins. Centralise or lose them.

**Netflow.** Metadata about connections: source, destination, port, bytes, duration — no payload. Cheap, high-volume, ideal for beaconing detection (regular small connections to one destination) and exfiltration (large outbound asymmetry).

**Packet captures.** Full payload, expensive to store. Use targeted capture windows, not continuous full-packet retention. `tcpdump` to capture, Wireshark to dissect.

**Firewall logs.** Allow/deny decisions with rule IDs. Answer "did the control work?" and "what did the attacker try that we blocked?" — the second is often the earliest warning.

**IDS/IPS.** Signature and anomaly detection. Suricata/Zeek/Snort. Tune before enabling blocking mode.

**EDR.** Endpoint agent with behavioural detection, process trees, and response actions (isolate, kill, quarantine). The modern centre of gravity for endpoint detection.

**Hacking distros.** *Kali Linux* — broadest toolset, Debian-based, default for most labs. *Parrot OS* — lighter, privacy-oriented, similar toolset. Both are just tool collections; the skill is in the method, not the distro.

**LOLBAS / GTFOBins.** Living-off-the-land binaries: legitimate signed system tools abused for attacker purposes (`certutil -urlcache` to download, `rundll32` to execute, `bash`/`find`/`awk` for privesc on Linux). Detecting LOLBAS means detecting *unusual use of normal tools*, which requires baselining.

**Incident-response toolset.** `ping`, `tracert`, `nslookup`, `curl`, `hping`, `arp`, `cat`, `dd` (imaging), `head`, `grep`, `tail`, `ipconfig`, `dig`, `nmap`, `wireshark`, `winhex` (hex editing), `memdump` (memory acquisition), FTK Imager (disk imaging), Autopsy (forensic analysis). Learn what each preserves and what it destroys.

## Lab — Build a detection from raw logs (≈2.5 hours)

**Goal:** take raw auth logs, find the attack, write the rule, prove it fires.

1. Generate log data on your lab Linux VM: 20 successful SSH logins and one brute-force burst.
   ```bash
   for i in $(seq 1 20); do ssh -o BatchMode=yes lab@127.0.0.1 true 2>/dev/null; done
   for i in $(seq 1 15); do sshpass -p wrong ssh -o StrictHostKeyChecking=no lab@127.0.0.1 true 2>/dev/null; done
   ```
2. Inspect the raw evidence:
   ```bash
   sudo grep 'Failed password' /var/log/auth.log | tail -5
   sudo grep 'Accepted' /var/log/auth.log | tail -5
   ```
3. Write a detection: **more than 5 failed passwords from one source IP within 2 minutes**.
   ```bash
   sudo grep 'Failed password' /var/log/auth.log \
     | awk '{print $1, $2, $3, $(NF-3)}' | sort | uniq -c | sort -rn | head
   ```
4. Capture the network side of the same activity:
   ```bash
   sudo tcpdump -i lo -nn 'tcp port 22' -c 10
   ```
5. Tune: state your expected false-positive sources (a user with a stale key, a monitoring probe) and how you would exclude them.
6. Document: rule, data source, ATT&CK mapping (T1110 Brute Force), severity, and response action.

## Worked example

See [Example 04 — SIEM detection rule](../examples/04-siem-detection-rule.md) for the full production-style rule document with tuning history and test results.

Expected raw log evidence:

```
$ sudo grep 'Failed password' /var/log/auth.log | tail -3
Jan 12 11:04:22 web01 sshd[2411]: Failed password for lab from 127.0.0.1 port 51244 ssh2
Jan 12 11:04:22 web01 sshd[2412]: Failed password for lab from 127.0.0.1 port 51246 ssh2
Jan 12 11:04:23 web01 sshd[2413]: Failed password for lab from 127.0.0.1 port 51248 ssh2

$ sudo grep 'Accepted' /var/log/auth.log | tail -2
Jan 12 11:03:58 web01 sshd[2301]: Accepted publickey for lab from 127.0.0.1 port 51102 ssh2
Jan 12 11:04:31 web01 sshd[2450]: Accepted publickey for lab from 127.0.0.1 port 51290 ssh2
```

Expected aggregation output:

```
$ sudo grep 'Failed password' /var/log/auth.log | awk '{print $1, $2, $3, $(NF-3)}' | sort | uniq -c | sort -rn | head -3
     15 Jan 12 11:04 127.0.0.1
      2 Jan 12 10:58 192.168.56.30
```

15 failures clustered in one minute from one IP — that is the signal. The 2 spread across a session from another IP is background noise, and the rule must not fire on it. **That distinction is the tuning.**

Expected capture:

```
$ sudo tcpdump -i lo -nn 'tcp port 22' -c 4
11:04:22.118442 IP 127.0.0.1.51244 > 127.0.0.1.22: Flags [S], seq 1234567890, win 65495
11:04:22.118501 IP 127.0.0.1.22 > 127.0.0.1.51244: Flags [S.], seq 987654321, ack 1234567891
11:04:22.118522 IP 127.0.0.1.51244 > 127.0.0.1.22: Flags [.], ack 1
11:04:22.119003 IP 127.0.0.1.22 > 127.0.0.1.51244: Flags [P.], length 41
```

Repeated full handshakes in seconds, each followed by a short exchange, is the network fingerprint of automated credential attempts. A real interactive session has one handshake and long-lived packets.

The finished rule document:

```
Rule:      SSH brute force — 5+ failures / 2 min / source IP
Source:    /var/log/auth.log (sshd), field: src_ip, event: Failed password
Query:     count(Failed password) by src_ip > 5 within 2m
ATT&CK:    T1110.001 Password Guessing
Severity:  Medium (High if a subsequent Accepted from same IP)
FP risk:   stale keys on monitoring probes, users with old saved passwords
Exclusion: src_ip in allowlist AND user in svc_* ; require 5x baseline before alert
Response:  block src_ip at edge for 1h, notify owner, check for Accepted after failures
```

## Checkpoint

1. Which single Windows event ID tells you a process started, and why is Sysmon better than the default?
2. Why is netflow preferred over full packet capture for beaconing detection at scale?
3. Your rule fires 400 times a day. What are the three legitimate ways to fix it, in order of preference?

Artefact: the raw evidence, the aggregation output, the capture, and the completed rule document.

## Common mistakes

- **Collecting logs and never alerting.** A SIEM with no tuned rules is a very expensive log archive.
- **Alerting on single events.** One failed login is not an incident; a pattern is.
- **Ignoring log integrity.** Attackers clear logs first. Ship logs off-host immediately.
- **Enabling IPS blocking on day one.** Untuned blocking rules cause outages and get the security team overruled.
- **Trusting `bash_history`.** It is trivially edited and often disabled.

## Next

- **Module 07 — Hardening & Endpoint Defense** (reduce what you must detect)
- **Module 08 — Incident Response & Threat Intel** (what to do when the alert is real)
