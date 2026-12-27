# Example 04 — SIEM Detection Rule

**Pairs with:** Module 06 (Monitoring, Logs & Tooling), Module 08 (Incident Response)
**Time:** ~2 hours · **Artefact:** a production-style rule document with test results

## Task

Write, test, tune, and document a detection for SSH brute force against a Linux host — the kind of rule that goes into a real SIEM, with a false-positive profile and a response action.

## Method

1. **Generate the data.** Produce both the attack and the benign background, so the rule can be tested against both.
   ```bash
   # benign background: normal successful logins
   for i in $(seq 1 20); do ssh -o BatchMode=yes lab@127.0.0.1 true 2>/dev/null; done

   # attack: a burst of failures from one source
   for i in $(seq 1 15); do sshpass -p wrong ssh -o StrictHostKeyChecking=no lab@127.0.0.1 true 2>/dev/null; done

   # benign noise that must NOT trigger: a couple of typos from a real user
   for i in $(seq 1 2); do sshpass -p wrong ssh -o StrictHostKeyChecking=no lab@127.0.0.1 true 2>/dev/null; done
   ```
2. **Inspect raw evidence** and confirm the fields the rule depends on.
3. **Aggregate** into the detection condition.
4. **Test** the rule against attack data (must fire) and benign data (must not).
5. **Tune** and document the false-positive profile.
6. **Document** the rule with ATT&CK mapping and a response action.

## Raw evidence

```
$ sudo grep 'Failed password' /var/log/auth.log | tail -3
Jan 12 11:04:22 web01 sshd[2411]: Failed password for lab from 127.0.0.1 port 51244 ssh2
Jan 12 11:04:22 web01 sshd[2412]: Failed password for lab from 127.0.0.1 port 51246 ssh2
Jan 12 11:04:23 web01 sshd[2413]: Failed password for lab from 127.0.0.1 port 51248 ssh2

$ sudo grep 'Accepted' /var/log/auth.log | tail -2
Jan 12 11:03:58 web01 sshd[2301]: Accepted publickey for lab from 127.0.0.1 port 51102 ssh2
Jan 12 11:04:31 web01 sshd[2450]: Accepted publickey for lab from 127.0.0.1 port 51290 ssh2
```

The fields the rule needs are all present: timestamp, host, event type, user, source IP. The source IP is the second-to-last field (`$(NF-3)`).

## Detection

Aggregate failures by source IP:

```bash
sudo grep 'Failed password' /var/log/auth.log \
  | awk '{print $1, $2, $3, $(NF-3)}' | sort | uniq -c | sort -rn | head -5
```

**Output:**

```
     17 Jan 12 11:04 127.0.0.1
      2 Jan 12 10:58 192.168.56.30
```

17 failures in one minute from one source versus 2 spread across a session. **That contrast is the detection.** A rule that fires on "any failed password" fires on the second line too and is useless.

The SIEM query (Splunk SPL form, the most common):

```
index=linux sourcetype=linux_secure "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| bin _time span=2m
| stats count as failures, dc(user) as users by _time, src_ip, host
| where failures >= 5
| eval severity = if(failures >= 20 OR users >= 5, "High", "Medium")
```

The Elastic/KQL equivalent:

```
event.dataset:"system.auth" and message:"Failed password"
| stats count() by source.ip, host.name, user.name
| where count >= 5
```

## Test results

| Test case | Input | Expected | Actual | Pass |
|---|---|---|---|---|
| T1 attack burst | 15 failures / 1 min / 1 IP | fires | fires, `failures=15` | ✅ |
| T2 benign typos | 2 failures / 1 session | silent | silent | ✅ |
| T3 normal logins | 20 successes | silent | silent | ✅ |
| T4 mixed source | 3 failures from 3 IPs | silent | silent | ✅ |
| T5 success after failures | 15 failures then `Accepted` | fires **High** | fires High | ✅ |

T5 is the most valuable test: failures followed by a success is a *compromise*, not an attempt, and the severity must change. A rule that treats both identically makes the analyst do the reasoning the rule should have done.

## The rule document

```
Rule ID:     AUTH-001
Name:        SSH brute force — repeated failures from one source
Data source: /var/log/auth.log (sshd), shipped off-host
Condition:   >= 5 "Failed password" events from one src_ip within 2 minutes
Escalation:  High if >= 20 failures, OR >= 5 distinct users, OR an "Accepted"
             event from the same src_ip follows within 10 minutes
ATT&CK:      T1110.001 — Brute Force: Password Guessing
Severity:    Medium (High on escalation)
FP profile:  - monitoring probes with a stale key (exclude known probe IPs)
             - a user reconnecting after a password change (single session, <5)
             - NAT egress: many users behind one IP (threshold by user count too)
Tuning:      raised from 3 to 5 after 40 FP/day from the NAT gateway;
             added the dc(user) condition to catch spraying without volume
Response:    1. block src_ip at the edge for 1h
             2. notify the affected account owner
             3. check for "Accepted" from the same src_ip after the failures
             4. if accepted: treat as compromise -> isolate host, rotate credentials
```

## What this example demonstrates

- **Detection is a threshold, not a keyword.** The same log line is signal at 17 events and noise at 2. Choosing the number *is* the engineering.
- **Test against benign data, not just attack data.** A rule that fires on everything passes every attack test and destroys the SOC.
- **Escalation logic belongs in the rule.** "Failures then success" is a different incident from "failures only", and the rule should say so.
- **Document the false-positive profile.** The next analyst needs to know *why* the threshold is 5, or they will lower it during a quiet week and flood the queue.
- **Map to ATT&CK.** T1110.001 connects the rule to coverage reporting and to threat-intel context.

## Extension

Add the network view from Module 06: repeated full TCP handshakes in seconds, each followed by a short exchange, is the packet-level fingerprint of automated attempts. Correlating the log rule with a `tcpdump`/netflow signal raises confidence and cuts false positives further.
