# Module 03 — Security Core Concepts

## Why this matters

Tools change every year; the concepts do not. This module is the reasoning layer: it gives you the vocabulary to explain *why* a control exists, *what* an attacker is trying to achieve, and *how much* a risk actually costs. Every later module is an application of something here.

## Objectives

By the end of this module you can:

- Apply the CIA triad to a concrete system and name the control that protects each leg.
- Distinguish authentication from authorization, and identify which one failed in a given incident.
- Explain defense in depth and zero trust, and describe where they disagree.
- Read a risk as likelihood × impact and justify a treatment decision.
- Walk an intrusion through the Cyber Kill Chain and place it on the ATT&CK matrix.
- Classify a threat as known/unknown/zero-day/APT and choose an appropriate response.

## Key concepts

**CIA triad.** *Confidentiality* — only authorised parties read it (encryption, ACLs). *Integrity* — it is what it should be (hashing, signing, file integrity monitoring). *Availability* — it is there when needed (redundancy, backups, DDoS protection). Every control serves at least one leg; every attack breaks at least one.

**Authentication vs authorization.** Authentication proves *who you are* (password, MFA, certificate). Authorization decides *what you may do* (roles, ACLs, policies). "Logged in as admin" is authentication; "can delete the database" is authorization. Most breaches are authorization failures wearing an authentication costume.

**MFA / 2FA.** Something you know + something you have (+ something you are). SMS OTP is weak (SIM swap, interception); TOTP and hardware keys (FIDO2/WebAuthn) are strong. MFA stops credential stuffing, not session-token theft.

**Defense in depth.** Layered controls so one failure is not fatal: perimeter → segmentation → host hardening → EDR → monitoring → response. Assumes each layer will eventually fail.

**Zero trust.** No implicit trust from network location: verify explicitly, use least privilege, assume breach. Where it disagrees with defense in depth: depth trusts *the inside* and hardens the perimeter; zero trust trusts nothing and authenticates every request, every time.

**Segmentation.** Perimeter vs DMZ vs internal segments. A DMZ holds internet-facing services so a compromise there does not reach the internal network. Segmentation is the control that turns "one breached host" into "one breached host".

**Risk.** Risk = likelihood × impact. *Treatment*: mitigate (add a control), transfer (insurance), avoid (stop the activity), accept (documented decision). A risk register records owner, treatment, and review date — not just a severity word.

**Compliance and auditors.** Compliance is *proving* you meet a standard (evidence, sampling, attestation). Auditors test the control design and its operating effectiveness. Compliance is a floor, not a security guarantee: a compliant organisation can still be breached.

**Backups and resiliency.** 3-2-1 rule (3 copies, 2 media, 1 offsite) plus **immutable/offline** copies, because ransomware specifically targets reachable backups. Test restores on a schedule; an untested backup is a hypothesis.

**Cyber Kill Chain.** Reconnaissance → Weaponization → Delivery → Exploitation → Installation → Command & Control → Actions on Objective. Use it to find the earliest point where a control could have broken the chain.

**Handshakes.** TCP three-way handshake (SYN, SYN-ACK, ACK), TLS handshake (ClientHello, ServerHello, certificate, key exchange, Finished). Reading a handshake in a capture is how you distinguish a scan from a real session.

**Blue / Red / Purple.** Red attacks (authorised), blue defends, purple is the collaboration that converts red findings into blue detections. Purple is a *process*, not a team.

**True/false positive/negative.** *True positive* — alert fired, real attack. *False positive* — alert fired, benign. *True negative* — no alert, benign. *False negative* — no alert, real attack. False negatives are the dangerous ones; false positives are the ones that burn out analysts.

**Privilege escalation.** *Vertical* — gain higher privilege (user → root). *Horizontal* — reach another user's data at the same level. Every penetration test ends with "can we escalate?" because escalation converts a foothold into a compromise.

**Hacking tools and exploit frameworks.** Recon (`nmap`, `amass`), exploitation (Metasploit, `sqlmap`, Burp Suite), post-exploitation (Cobalt Strike, `impacket`), credential access (`mimikatz`, `hashcat`). Knowing the tool tells you what the *traffic* looks like — that is the defensive value.

**Threat hunting.** Hypothesis-driven search through telemetry for activity no rule caught. "If an attacker used WMI for lateral movement, what would I see?" — then go look.

**Vulnerability management.** Inventory → scan → prioritize (CVSS + exploitability + exposure + business criticality) → remediate → verify. CVSS alone is a poor priority: a 9.8 on an isolated lab box outranks nothing.

**Reverse engineering.** Static (disassembly, strings, hashing) and dynamic (sandbox, debugger, API monitoring). Used for malware triage and for understanding a patch.

**Forensics basics.** Order of volatility (CPU/registers → memory → network → disk → backups). Preserve evidence: image before you touch, hash the image, keep a chain of custody.

**Runbooks.** A step-by-step procedure for a known scenario, written so a tired analyst at 03:00 does the right thing. Good runbooks have decision points and escalation paths, not just steps.

**Isolation & sandboxing.** Contain the blast radius: network-isolated analysis VMs, container sandboxes, browser sandboxes. Never analyse live malware on a host with a bridged adapter.

**Honeypots.** Decoy systems that should never see legitimate traffic; any interaction is high-signal. Cheap early warning, useful for attacker TTP collection.

**IDS vs IPS.** IDS detects and alerts (out of band). IPS sits inline and blocks — and can therefore break production traffic. NIDS sees the network, HIDS sees the host.

**Threat intel & OSINT.** *Strategic* (trends), *operational* (campaigns), *tactical* (TTPs), *technical* (IOCs). OSINT is public-source collection: WHOIS, DNS history, certificate transparency, job postings, social media.

## Lab — Write a risk register entry and a kill-chain map (≈90 minutes)

**Goal:** turn a vague worry into a defensible, documented decision.

1. Pick a real system you own (home server, lab VM, personal cloud account).
2. Write three risk entries with: asset, threat, vulnerability, likelihood (1–5), impact (1–5), score, treatment, owner, review date.
3. For the highest-scoring entry, map a plausible attack onto all seven Kill Chain phases.
4. For each phase, name one control you already have and one you are missing.
5. Convert the two missing controls into a dated action list.

## Worked example

A completed entry, in the format a real register uses:

```
Asset:        Home lab VM "web01" (nginx, SSH exposed on LAN)
Threat:       Credential brute force from a compromised LAN device
Vulnerability: Password authentication enabled on SSH, no rate limiting
Likelihood:   4   Impact: 4   Score: 16 (High)
Treatment:    Mitigate — disable password auth, key-only, fail2ban, move SSH to 2222
Owner:        me            Review: 2026-04-01
```

Kill-chain map for the same entry:

| Phase | Attacker action | Control I have | Control I am missing |
|---|---|---|---|
| Reconnaissance | `nmap -sV` finds 22/tcp OpenSSH | LAN-only exposure | Egress filtering, scan detection |
| Weaponization | Build a credential list | — | — |
| Delivery | SSH attempts over LAN | Strong password | Key-only auth |
| Exploitation | Successful login | — | fail2ban + alerting |
| Installation | Add SSH key to `authorized_keys` | — | File integrity monitoring on `~/.ssh` |
| C2 | Reverse tunnel out on 443 | — | Egress monitoring |
| Actions on objective | Pivot to other lab hosts | Host-only network | Segmentation between lab hosts |

The map's value is the right-hand column: it converts one risk into five concrete, testable actions.

Expected verification output after applying the mitigation:

```
$ ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no student@192.168.56.20
student@192.168.56.20: Permission denied (publickey).

$ sudo grep -E '^(PasswordAuthentication|Port)' /etc/ssh/sshd_config
Port 2222
PasswordAuthentication no
```

`Permission denied (publickey)` is the pass signal: password auth is genuinely off, not just commented out in a config file that was never reloaded.

## Checkpoint

1. An employee uses a valid session token stolen from a browser. Did authentication or authorization fail, and which control would have caught it?
2. Give one concrete case where defense in depth and zero trust recommend different architectures.
3. A CVSS 9.8 affects a host with no network path from the internet. How do you prioritize it against a CVSS 7.5 on your public VPN gateway?

Artefact: three risk register entries, one full kill-chain map, and the verification transcript.

## Common mistakes

- **Treating compliance as security.** A passed audit is not an absence of attackers.
- **Scoring risk by gut feel.** Likelihood and impact need a stated basis, or the register becomes fiction.
- **Confusing IDS with IPS.** One alerts, one blocks; deploying an IPS in blocking mode without tuning causes outages.
- **Chasing false positives only.** The alert you never saw is the incident you will read about later.
- **Skipping restore tests.** Backups that have never been restored are unverified assumptions.

## Next

- **Module 04 — Cryptography & PKI** (red track and anyone touching TLS)
- **Module 05 — Frameworks & Standards** (cross-cutting)
- **Module 06 — Monitoring, Logs & Tooling** (blue track)
