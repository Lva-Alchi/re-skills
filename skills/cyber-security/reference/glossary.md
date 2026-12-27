# Glossary

The vocabulary used across every module. Alphabetical; each entry is one or two lines and, where it matters, the module that teaches it in depth.

**ACL** — Access Control List. Explicit permit/deny rules on a resource. Effective ACLs are deny-by-default with named exceptions. *(07)*

**APT** — Advanced Persistent Threat. A resourced, targeted adversary with long dwell time and multiple footholds. *(03, 08)*

**ATT&CK** — MITRE's knowledge base of adversary tactics and techniques, used for detection coverage and threat modelling. *(05)*

**Authentication** — Proving *who you are*. Distinct from authorization. *(03)*

**Authorization** — Deciding *what you may do*. Most breaches are authorization failures wearing an authentication costume. *(03, 09)*

**Bastion / jump host** — The single controlled path to management interfaces, centralising MFA, logging, and session recording. *(07)*

**Beaconing** — Regular, small outbound connections from an implant to its C2. Visible in netflow as periodicity. *(06)*

**Blue team** — Defenders: detection, hardening, response. *(00)*

**Chain of custody** — Documented record of who handled evidence, when, and how. Makes findings defensible. *(08)*

**CIDR** — Classless Inter-Domain Routing. `a.b.c.d/n` = address plus prefix length. *(02)*

**CIS Controls** — 18 prioritized, prescriptive safeguards with implementation groups. The most actionable framework to start from. *(05)*

**CIA triad** — Confidentiality, Integrity, Availability. Every control serves at least one leg. *(03)*

**CVSS** — A severity scoring system. A poor sole prioritisation input: exposure and business criticality matter more. *(03)*

**Deauth attack** — Forged 802.11 deauthentication frames that force clients off a network, often as a precursor to an evil twin. *(09)*

**Defense in depth** — Layered controls so one failure is not fatal. Assumes each layer eventually fails. *(03)*

**Diamond Model** — Threat-intel model with four vertices (adversary, capability, infrastructure, victim) used to pivot. *(05)*

**DMZ** — Buffer network segment for internet-facing services, isolated from the internal network. *(02)*

**DNSSEC** — Cryptographic integrity for DNS answers. Provides authenticity, not confidentiality. *(07)*

**EDR** — Endpoint Detection and Response. Behavioural endpoint telemetry plus response actions (isolate, kill, quarantine). *(06)*

**Evil twin** — A lookalike access point that impersonates a legitimate SSID to intercept traffic. *(09)*

**False positive / negative** — Alert fired on benign activity / no alert on real activity. False negatives are the dangerous ones. *(03)*

**Forward secrecy** — Property of ephemeral key exchange: a stolen long-term key cannot decrypt past sessions. *(04)*

**GTFOBins** — Catalogue of Unix binaries that can be abused to escalate privilege or bypass restrictions when granted elevated rights. *(07, 09)*

**Hashing** — One-way fixed-length digest. For integrity and (with a KDF) password storage — never for encryption. *(04)*

**Honeypot** — A decoy that should never see legitimate traffic, so any interaction is high-signal. *(03)*

**IaaS / PaaS / SaaS** — Cloud service models differing in how much you still have to secure. *(10)*

**IDS / IPS** — Detect and alert / sit inline and block. IPS in blocking mode without tuning causes outages. *(03, 06)*

**Incident response lifecycle** — Preparation, Identification, Containment, Eradication, Recovery, Lessons Learned. *(08)*

**KDF** — Key Derivation Function (bcrypt, scrypt, Argon2id). Deliberately slow, memory-hard; the correct primitive for passwords. *(04)*

**Kill Chain** — Linear seven-phase attack model. Good for narrative and finding the earliest break point. *(03, 05)*

**Lateral movement** — Moving from one compromised host to another inside the network. *(03, 09)*

**LOLBAS** — Living Off the Land Binaries and Scripts: legitimate signed Windows tools abused by attackers. *(06)*

**MAC filtering** — Allowlisting by hardware address. A speed bump, defeated by spoofing. *(07)*

**MFA / 2FA** — Multiple independent authentication factors. Stops credential stuffing, not session-token theft. *(03)*

**MITM** — Man in the middle. Interception via ARP, DNS, or proxy manipulation. *(09)*

**NAC** — Network Access Control. Devices must authenticate and pass a posture check before joining. *(07)*

**NAT** — Network Address Translation. Rewrites addresses at a network boundary. *(02)*

**Netflow** — Connection metadata (5-tuple plus bytes and duration), no payload. Ideal for beaconing and exfiltration detection. *(06)*

**NIST CSF** — Voluntary outcome framework: Identify, Protect, Detect, Respond, Recover (+ Govern). *(05)*

**NIST RMF** — Formal risk management process for authorising systems. Heavier than CSF. *(05)*

**Non-repudiation** — A signature proves origin such that the signer cannot credibly deny it. *(04)*

**OSINT** — Intelligence from public sources: WHOIS, DNS history, certificate transparency, job postings. *(03, 08)*

**OWASP Top 10** — The ten most critical web application risk categories. A01 Broken Access Control is the most common. *(09)*

**Pass the Hash** — Authenticating with a captured NTLM hash without cracking it. *(09)*

**Patching** — The highest-ROI control. Prioritise by exploitability and exposure, not CVSS alone. *(07)*

**PCI DSS** — Contractual card-data security standard. A standard, not a regulation. *(05)*

**PKI** — Public Key Infrastructure: CAs, certificates, chains of trust, revocation. *(04)*

**Privilege escalation** — Vertical (user → root) or horizontal (another user's data at the same level). *(03, 09)*

**Purple team** — The collaboration that converts red findings into blue detections. A process, not a team. *(03)*

**Rainbow table** — Precomputed hash→password lookup. Defeated by per-record salting. *(04)*

**Red team** — Authorised adversaries simulating real attacks. *(00)*

**Risk** — Likelihood × impact, with a treatment (mitigate, transfer, avoid, accept), an owner, and a review date. *(03)*

**RoE** — Rules of Engagement. Written scope, timing, permitted techniques, and contacts. A test without RoE is an incident. *(09)*

**Runbook** — Step-by-step procedure for a known scenario, with decision points and escalation paths. *(03, 08)*

**Salting** — A unique random value per password, stored with the hash, defeating precomputation. *(04)*

**Sandboxing** — Detonating suspicious files in an isolated environment. Never on a host with a bridged adapter. *(03, 08)*

**Segmentation** — Splitting a network by trust level. The control that turns "one breached host" into "one breached host". *(02, 03)*

**SIEM** — Central log platform for correlation and alerting. Value is cross-source correlation. *(06)*

**SOAR** — Orchestration and automation for response playbooks. *(06)*

**SOC** — Security Operations Centre. Tiered analysts triaging alerts and escalating incidents. *(00)*

**Spraying** — One password against many accounts. Defeats per-account lockout; needs per-source rate limiting and MFA. *(09)*

**SUID** — Unix permission bit that runs a binary with the owner's privileges. A classic escalation surface. *(01, 07)*

**Sysmon** — Windows endpoint telemetry (process creation with hashes and parents, network, LSASS access). *(06)*

**Threat hunting** — Hypothesis-driven search through telemetry for activity no rule caught. *(03)*

**TLS** — Transport Layer Security. "SSL" in modern usage means TLS 1.2/1.3. *(04, 07)*

**True/false positive/negative** — The four outcomes of a detection. *(03)*

**TTP** — Tactics, Techniques, and Procedures. The behavioural fingerprint of an adversary. *(05)*

**VLAN hopping** — Crossing a layer-2 segment boundary via double tagging or switch spoofing. *(09)*

**Vulnerability management** — Inventory, scan, prioritise, remediate, verify. *(03)*

**WPA3** — Current wireless standard using SAE, resistant to offline handshake dictionary attacks. *(07)*

**Zero trust** — No implicit trust from network location: verify explicitly, least privilege, assume breach. *(03)*

**Zero-day** — A vulnerability with no available patch. Response is compensating controls only. *(03, 08)*
