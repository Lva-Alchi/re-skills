# Module 07 — Hardening & Endpoint Defense

## Why this matters

Detection is expensive and probabilistic; hardening is cheap and deterministic. Every control in this module removes a class of attack outright. The goal is not a perfectly secure system — it is a system where the attacker's cheapest paths are gone, so they must use loud ones.

## Objectives

By the end of this module you can:

- Apply a hardening baseline to a Linux and a Windows host and evidence the result.
- Choose between MAC-based, NAC-based, port-based, and policy-based access control for a scenario.
- Explain secure vs insecure protocol pairs and migrate one legacy service.
- Configure host firewall, patching, and a jump host pattern.
- Explain wireless security evolution (WEP → WPA2 → WPA3) and the attacks each fixed.

## Key concepts

**Hardening concepts.** Remove what is not needed (services, accounts, packages), restrict what remains (least privilege, allowlisting), keep it current (patching), and verify continuously (configuration scanning, CIS Benchmarks).

**MAC-based control.** Media Access Control filtering: allow only known MAC addresses. Weak — MAC spoofing is trivial — but still useful as a speed bump on wired ports.

**NAC.** Network Access Control: devices must authenticate and meet a posture check before joining. Stronger than MAC filtering because it evaluates identity *and* state.

**Port blocking / port security.** Disable unused switch ports, limit MACs per port, and shut down on violation. Stops casual rogue devices and loop attacks.

**Group Policy.** Central Windows configuration enforcement: password policy, screen lock, macro blocking, firewall rules, software restriction. The main reason Windows enterprise hardening scales.

**ACLs.** Explicit permit/deny rules on files, shares, network devices, and cloud resources. Effective ACLs are *deny-by-default with named exceptions*.

**Sinkholes.** Redirect malicious or unwanted DNS/IP destinations to a controlled dead end. Turns an active C2 channel into a logged, harmless connection.

**Patching.** The single highest-ROI control. Prioritise by exploitability and exposure, not by CVSS alone. Track mean-time-to-patch as a metric, and separate emergency from routine cadence.

**Jump server / bastion.** The only path to management interfaces. Centralises logging, MFA, and session recording. Removes direct admin access from workstations.

**Endpoint security stack.** *Antivirus* (signature-based) · *antimalware* (broader signatures + heuristics) · *EDR* (behavioural, with response) · *DLP* (data loss prevention — blocks exfiltration of sensitive patterns) · *ACL* · *firewall / NGFW* (with application awareness) · *HIPS* (host intrusion prevention) · *NIDS* (network detection) · *NIPS* (network prevention) · *host firewall* · *sandboxing* (detonate suspicious files in isolation).

**Secure vs insecure protocols.** FTP → **SFTP/FTPS** (credentials in cleartext). Telnet → **SSH**. HTTP → **HTTPS**. SSL → **TLS 1.2+**. LDAP → **LDAPS**. SNMPv1/v2c → **SNMPv3**. NTLM → **Kerberos**. S/MIME and SRTP for mail and voice. IPsec for network-layer tunnels. DNSSEC for DNS integrity (authenticity, not confidentiality).

**Wireless.** *WEP* — broken RC4, crackable in minutes. *WPA* — TKIP, deprecated. *WPA2* — AES-CCMP, still sound with a strong passphrase (vulnerable to offline handshake cracking and, historically, KRACK). *WPA3* — SAE (dragonfly) handshake, forward secrecy, resistant to offline dictionary attack. *WPS* — PIN brute force; disable it. *EAP vs PEAP* — EAP is the framework, PEAP tunnels EAP inside TLS; both require server-certificate validation or they are vulnerable to evil-twin attacks.

**Isolation.** Separate by trust level: management network, user network, server network, guest, IoT. Isolation limits lateral movement more than any single endpoint control.

**Spoofing and segmentation.** Perimeter (internet edge) vs DMZ (public-facing services) vs internal segments. An attacker in the DMZ should not have a route to the domain controller.

## Lab — Harden a Linux host and evidence it (≈2 hours)

**Goal:** apply a baseline, then prove each control is active with a command.

1. Inventory what is actually listening and running:
   ```bash
   ss -tulpn
   systemctl list-units --type=service --state=running
   ```
2. Remove or disable one unnecessary service you found.
3. Configure the host firewall, default deny inbound:
   ```bash
   sudo ufw default deny incoming
   sudo ufw default allow outgoing
   sudo ufw allow 2222/tcp
   sudo ufw enable
   sudo ufw status verbose
   ```
4. Harden SSH: key-only, no root login, reduced auth attempts.
   ```bash
   sudo sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
   sudo sed -i 's/^#\?MaxAuthTries.*/MaxAuthTries 3/' /etc/ssh/sshd_config
   sudo sshd -t && sudo systemctl reload ssh
   ```
5. Apply pending security updates and record the count before/after:
   ```bash
   sudo apt-get update -qq && apt list --upgradable 2>/dev/null | wc -l
   sudo apt-get upgrade -y
   ```
6. Verify each control:
   ```bash
   sudo sshd -T | grep -E 'permitrootlogin|maxauthtries|passwordauthentication'
   sudo ufw status | head -3
   sudo apt list --upgradable 2>/dev/null | wc -l
   ```

## Worked example

Expected inventory output before hardening:

```
$ ss -tulpn
Netid State  Local Address:Port  Process
udp   UNCONN 0.0.0.0:68          dhclient
tcp   LISTEN 0.0.0.0:22          sshd
tcp   LISTEN 0.0.0.0:80          nginx
tcp   LISTEN 127.0.0.1:5432      postgres

$ systemctl list-units --type=service --state=running --no-pager | head -5
  UNIT               LOAD   ACTIVE SUB     DESCRIPTION
  cron.service       loaded active running Regular background program processing daemon
  nginx.service      loaded active running A high performance web server
  postgresql.service loaded active running PostgreSQL RDBMS
  ssh.service        loaded active running OpenBSD Secure Shell server
```

`postgres` on `127.0.0.1` is correctly scoped; `nginx` on `0.0.0.0:80` is intentional; if you found, say, a `telnetd` or a debug port on `0.0.0.0`, that is your removal candidate.

Expected firewall output:

```
$ sudo ufw status verbose
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
2222/tcp                   ALLOW IN    Anywhere
```

Expected SSH verification:

```
$ sudo sshd -T | grep -E 'permitrootlogin|maxauthtries|passwordauthentication'
permitrootlogin no
maxauthtries 3
passwordauthentication no
```

`sshd -T` prints the *effective* configuration — that is the difference between "I edited a file" and "the daemon is running this policy". Always verify the effective state, not the intended one.

Expected patching evidence:

```
$ sudo apt list --upgradable 2>/dev/null | wc -l
17
$ sudo apt-get upgrade -y >/dev/null && sudo apt list --upgradable 2>/dev/null | wc -l
0
```

The hardening record you hand to an auditor:

```
Host:      web01 (Ubuntu 22.04)
Baseline:  CIS Benchmark Level 1 (subset), applied 2026-01-12
Controls:
  - inbound default-deny, only 2222/tcp          evidence: ufw status verbose
  - SSH key-only, root login disabled            evidence: sshd -T
  - 17 pending updates -> 0                      evidence: apt list --upgradable
  - 1 unnecessary service disabled (telnetd)     evidence: systemctl status telnetd
Residual:  nginx 80/tcp exposed by design; WAF not deployed (accepted risk, review 2026-04-01)
```

The **residual risk** line is what separates a real hardening record from a checklist: you state what remains exposed and who accepted it.

## Checkpoint

1. MAC filtering versus NAC — why is one a speed bump and the other a control?
2. Name the secure replacement for FTP, Telnet, and SNMPv2c.
3. Why is WPA3 resistant to the offline handshake crack that breaks WPA2?

Artefact: the before/after transcripts and the hardening record with a residual-risk line.

## Common mistakes

- **Hardening without inventory.** You cannot remove what you have not listed.
- **Trusting config files over effective state.** Always verify with `sshd -T`, `ufw status`, or a scan.
- **Disabling WPS and calling wireless done.** Evil-twin and EAP certificate-validation gaps remain.
- **Patching everything at once during business hours.** Emergency cadence for exploited vulns, routine window for the rest.
- **Leaving admin interfaces reachable from user networks.** Put them behind the jump host.

## Next

- **Module 08 — Incident Response & Threat Intel**
- **Module 10 — Cloud Security** (the same discipline, different control plane)
