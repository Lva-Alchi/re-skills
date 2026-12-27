# Example 05 — Incident Response Walkthrough

**Pairs with:** Module 08 (Incident Response & Threat Intel)
**Time:** ~2.5 hours · **Artefact:** timeline, containment log, post-mortem with dated actions

## Scenario

A monitoring alert fires: a web server on the lab segment has spawned an interactive shell owned by the web user, and is attempting outbound connections. You are the on-call analyst. Run the full lifecycle.

## Phase 1 — Preparation (before anything happens)

The runbook that should already exist:

```
RUNBOOK: Unexpected outbound connection / suspicious process on a server
1. Do NOT reboot. Do NOT kill the process yet.
2. Capture volatile state: ps tree, network sockets, last 30 min journal.
3. Hash the evidence files; record hashes in the incident ticket.
4. Declare severity: Sev3 (single host, no confirmed data loss) / Sev1 (data exfil or DC involved).
5. Contain at the network edge — block egress, keep the host up.
6. Notify: service owner, SOC lead. Escalate to IR lead if Sev1/Sev2.
7. Only then eradicate.
8. 24h monitoring window after recovery.
```

## Phase 2 — Identification

```bash
ps -eo pid,ppid,user,lstart,cmd --sort=start_time | tail -5
ss -tunap | grep -E 'ESTAB|SYN'
sudo journalctl --since "-30 min" --no-pager | tail -20
```

**Output:**

```
$ ps -eo pid,ppid,user,lstart,cmd --sort=start_time | tail -3
  PID  PPID USER     STARTED                 CMD
 1780  1102 www-data Mon Jan 12 09:58:11 2026 nginx: worker process
 1841  1780 www-data Mon Jan 12 10:02:44 2026 bash -c sleep 300
 1842  1841 www-data Mon Jan 12 10:02:44 2026 sleep 300

$ ss -tunap | grep ESTAB
tcp  ESTAB 0 0 10.0.0.20:41822 203.0.113.77:443 users:(("bash",pid=1841,fd=3))
```

**The finding, stated precisely:** `www-data` — a user that should never have a shell — owns a process whose parent is the nginx worker, and that process holds an established connection to an external IP. This is the process-tree relationship that makes it an incident rather than a curiosity.

**Severity: Sev3** — single host, no evidence yet of data access, but an active external channel.

## Phase 3 — Containment

Contain egress without destroying the process (the process is evidence):

```bash
sudo ufw deny out to 203.0.113.77
sudo ufw status | grep DENY
```

**Output:**

```
$ sudo ufw deny out to 203.0.113.77
Rule added
$ sudo ufw status | grep DENY
Anywhere                   DENY OUT    203.0.113.77
Anywhere (v6)              DENY OUT    203.0.113.77
```

**Containment log:**

```
10:08  egress deny applied to 203.0.113.77 (reversible, logged)
10:08  host NOT isolated fully — process left running to preserve state
10:09  service owner notified; no customer-facing impact confirmed
10:09  decision: do not reboot (memory evidence + persistence unknown)
```

The two decisions worth defending: **block the channel, keep the host up**, and **do not reboot**. Both trade a little risk for evidence you cannot recover later.

## Phase 4 — Evidence capture (before eradication)

```bash
ps -eo pid,ppid,user,lstart,cmd > /tmp/ir-ps.txt
ss -tunap > /tmp/ir-net.txt
sudo journalctl --since "-60 min" > /tmp/ir-journal.txt
sudo cp /var/log/nginx/access.log /tmp/ir-nginx-access.log
sha256sum /tmp/ir-* > /tmp/ir-hashes.txt
cat /tmp/ir-hashes.txt
```

**Output:**

```
$ cat /tmp/ir-hashes.txt
9f2c1e6a4b8d3f7a1c5e9b2d6f0a3c7e8b1d4f6a9c2e5b8d1f4a7c0e3b6d9f2a  /tmp/ir-ps.txt
41b7d0a3c6f9e2b5d8a1c4f7e0b3d6a9c2f5e8b1d4a7c0f3e6b9d2a5c8f1e4b7  /tmp/ir-net.txt
c5e88f12a4d7b0c3f6e9a2d5b8c1f4e7a0d3b6c9f2e5a8d1b4c7f0e3a6d9b2c5  /tmp/ir-journal.txt
7d1a4c7f0b3e6a9d2c5f8b1e4a7d0c3f6b9e2a5d8c1f4b7e0a3d6c9f2b5e8a1d  /tmp/ir-nginx-access.log
```

Hashing at capture time is what makes the timeline defensible: if the hashes still match at review, nobody edited the evidence.

## Phase 5 — Eradication

```bash
# confirm what the process was doing before killing it
sudo ls -l /proc/1841/cwd /proc/1841/exe
sudo cat /proc/1841/environ | tr '\0' '\n' | head -5

# persistence check BEFORE removal
sudo crontab -l -u www-data
sudo systemctl list-timers --all | head
sudo grep -r "www-data" /etc/cron* 2>/dev/null

# then remove
sudo kill -9 1842 1841
```

**Output:**

```
$ sudo ls -l /proc/1841/cwd /proc/1841/exe
lrwxrwxrwx 1 www-data www-data 0 Jan 12 10:12 /proc/1841/cwd -> /var/www/html/uploads
lrwxrwxrwx 1 www-data www-data 0 Jan 12 10:12 /proc/1841/exe -> /usr/bin/bash

$ sudo crontab -l -u www-data
no crontab for www-data
```

The working directory is `/var/www/html/uploads` — the upload endpoint is the entry point. That single line is the root cause, found before eradication rather than guessed after.

## Phase 6 — Recovery and lessons learned

```bash
sudo ufw delete deny out to 203.0.113.77
sudo systemctl restart nginx
sudo tail -f /var/log/nginx/access.log    # 24h monitoring window
```

## Timeline

```
10:02:44  www-data shell spawned by nginx worker (T1059.004)
10:02:51  outbound 443 to 203.0.113.77 established (T1071.001)
10:06:10  analyst confirms unexpected process; incident declared Sev3
10:08:00  egress deny applied; containment logged
10:09:00  evidence captured and hashed (4 files)
10:12:00  cwd identified as uploads dir; persistence checked (none found)
10:15:00  processes killed; upload directory quarantined
10:22:00  egress rule reverted; nginx restarted; 24h monitoring opens
```

## Post-mortem

```
Incident:  IR-2026-0112-01
Severity:  Sev3 — single host, no confirmed data loss
Duration:  20 minutes to containment, 20 minutes to recovery

Root cause
  The upload endpoint accepted executable content and the web user had a
  shell. Combined, an uploaded file became code execution as www-data.

What worked
  Process-tree anomaly was visible in ps; containment was reversible and logged.

What failed
  No egress filtering by default — the attacker's channel was open until we
  closed it manually. No detection rule on "web user spawns shell".

Actions (owner, date)
  1. Set www-data shell to /usr/sbin/nologin              platform, 2026-01-19
  2. Default-deny egress on the server segment            network,  2026-01-26
  3. Add detection: parent=nginx|apache2, child=bash|sh|python  SOC, 2026-01-19
  4. Upload endpoint: content-type + extension allowlist,
     store outside webroot                                platform, 2026-01-19
  5. Add log-integrity baseline to the server (Module 11) platform, 2026-02-02
```

## What this example demonstrates

- **Order matters.** Containment before eradication before recovery. Reversing any two loses evidence or lets the attacker return.
- **The process tree is the detection.** "bash exists" is noise; "bash parented by nginx, owned by www-data" is an incident.
- **`/proc/<pid>/cwd` is worth more than a guess.** One symlink read gave the root cause before eradication.
- **A post-mortem without owners and dates is a story.** Every action above has a name and a date, which is what makes it a change rather than a document.
- **Blameless and useful.** No sentence assigns fault; the four actions are the output.
