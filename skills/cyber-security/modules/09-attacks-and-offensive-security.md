# Module 09 — Attacks & Offensive Security

## Why this matters

Defenders who do not understand attacks write rules for the attacks they imagine. This module covers how attacks actually work — the mechanics, the prerequisites, and the observable traces — so you can both test your own systems legitimately and recognise the activity in telemetry.

> **Scope.** Everything here is for systems you own or have **written authorisation** to test. Unauthorised access is a criminal offence in most jurisdictions, intent notwithstanding.

## Objectives

By the end of this module you can:

- Distinguish social engineering categories and the control that defeats each.
- Explain network-layer attacks (spoofing, evil twin, deauth, VLAN hopping, rogue AP) and their detection.
- Reproduce and then fix the OWASP Top 10 classes on a deliberately vulnerable app.
- Explain memory-safety bugs (buffer overflow, memory leak) at the mechanism level.
- Write rules of engagement for a penetration test and execute a scoped assessment.

## Key concepts

**Social engineering.** *Phishing* (email lure) · *Whishing* (voice) · *Smishing* (SMS) · *Whaling* (executive target) · *Spam vs spim* (email vs IM) · *Shoulder surfing* · *Dumpster diving* · *Tailgating* (physical follow-in) · *Impersonation* · *Watering hole* (compromising a site the target visits) · *Drive-by* (exploit on page load) · *Typo squatting* (lookalike domain). Control: verification out-of-band, MFA, and training that rewards reporting rather than punishing mistakes.

**Reconnaissance.** Passive (OSINT, certificate transparency, DNS history) and active (scanning, banner grabbing). Passive leaves no trace in the target's logs — which is why it is preferred.

**Password attacks.** *Brute force* — many passwords, one account (loud, lockout-prone). *Password spray* — one common password, many accounts (quiet, defeats per-account lockout). *Credential stuffing* — leaked pairs reused. Control: MFA, breached-password screening, lockout + anomaly detection.

**Network attacks.** *DoS vs DDoS* (one source vs many) · *MITM* (interception via ARP/DNS/proxy) · *Spoofing* (forged source) · *Evil twin* (lookalike AP) · *DNS poisoning* (forged records) · *Deauth attack* (802.11 deauthentication frames force clients off) · *VLAN hopping* (double tagging / switch spoofing to cross segments) · *Rogue access point* (unauthorised AP inside the perimeter).

**Web attacks.** *XSS* (injected script runs in another user's browser — steal session, act as user) · *SQL injection* (query structure manipulated — data theft, auth bypass) · *CSRF* (browser tricked into an authenticated request) · *Directory traversal* (`../../etc/passwd`) · *Replay attack* (valid captured message re-sent) · *Pass the Hash* (reuse an NTLM hash without cracking it) · *Buffer overflow* (write past a buffer, overwrite control data) · *Memory leak* (repeated allocation without release — availability issue, sometimes exploitable).

**OWASP Top 10 (2021).** A01 Broken Access Control · A02 Cryptographic Failures · A03 Injection · A04 Insecure Design · A05 Security Misconfiguration · A06 Vulnerable and Outdated Components · A07 Identification and Authentication Failures · A08 Software and Data Integrity Failures · A09 Security Logging and Monitoring Failures · A10 Server-Side Request Forgery. Broken access control is the most common and the most under-tested.

**Malware types.** Virus (needs a host), worm (self-propagating), trojan (disguised), ransomware (encrypts for extortion), rootkit (hides), spyware (collects), botnet client, loader/dropper, infostealer. Behaviour, not name, is what you detect.

**Penetration test rules of engagement.** Scope (in-scope IPs/domains, explicitly out-of-scope), timing window, allowed techniques (is social engineering in scope? is DoS excluded?), emergency contact, data handling, reporting format, and a written authorisation signature. A test without written RoE is an incident.

**Privilege escalation.** Enumeration first: `sudo -l`, SUID binaries, cron jobs, writable service files, capabilities, kernel version. Then match a finding to a known technique — GTFOBins for SUID/sudo abuse, LOLBAS for Windows.

## Lab — OWASP Juice Shop, three findings, three fixes (≈3 hours)

**Goal:** find, exploit, and remediate three vulnerability classes on a deliberately vulnerable app you run locally.

1. Run the target locally (never expose it publicly):
   ```bash
   docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
   ```
2. **A03 Injection** — log in with `' OR 1=1--` in the email field. Record the response.
3. **A01 Broken Access Control** — as a normal user, request another user's basket by changing the `BasketId` in `GET /rest/basket/2`. Record the response.
4. **A07 Auth failures** — attempt a password spray: one password against five known accounts, and note the lockout behaviour.
5. For each finding, write the fix at the right layer (parameterised query, server-side ownership check, rate limit + MFA).
6. Retest and record the pass/fail change.

## Worked example

See [Example 02 — Web app assessment (OWASP)](../examples/02-web-app-assessment-owasp.md) for the full report with severity, reproduction steps, and remediation.

Expected injection result:

```
POST /rest/user/login
{"email":"' OR 1=1--","password":"x"}

HTTP/1.1 200 OK
{"authentication":{"token":"eyJhbGciOiJIUzI1NiIs...","bid":1,"umail":"admin@juice-sh.op"}}
```

You authenticated as the first row in the users table without knowing any password. The fix is not "escape the quote" — it is a **parameterised query**, so the input can never change query structure:

```javascript
// vulnerable
db.query(`SELECT * FROM Users WHERE email = '${email}' AND password = '${hash}'`);

// fixed
db.query('SELECT * FROM Users WHERE email = ? AND password = ?', [email, hash]);
```

Expected broken access control result:

```
GET /rest/basket/2
Authorization: Bearer <token of user id 1>

HTTP/1.1 200 OK
{"status":"success","data":{"id":2,"UserId":2,"Products":[...]}}
```

User 1 read user 2's basket. The token was valid — this is an **authorization** failure, not an authentication one, and it is invisible to any control that only checks "are you logged in". The fix is a server-side ownership check on every object:

```javascript
if (basket.UserId !== req.user.id) return res.sendStatus(403);
```

Expected spray result:

```
5 attempts, 5 distinct accounts, 1 password  ->  0 lockouts, 0 alerts
```

That is the finding: per-account lockout is not a defence against spraying. The control is per-source rate limiting plus breached-password screening plus MFA.

The finding entry, in report form:

```
Finding:  Broken access control on /rest/basket/{id}
Severity: High (CVSS 8.1 — AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N)
Impact:   Any authenticated user reads any other user's basket contents
Repro:    1. log in as user A  2. GET /rest/basket/2 with A's token  3. observe 200 + data
Fix:      Enforce ownership server-side on every object read; add an
          authorization test per endpoint in CI.
Retest:   GET /rest/basket/2 as user A -> 403 Forbidden
```

## Checkpoint

1. Why does password spraying defeat account lockout, and what control actually stops it?
2. XSS and CSRF both abuse the browser — what is the essential difference in what the attacker gains?
3. Name four items that must appear in written rules of engagement before a single packet is sent.

Artefact: three findings in report form (severity, repro, fix, retest) plus the retest evidence.

## Common mistakes

- **Testing without written scope.** "I was only checking" is not a defence.
- **Reporting a finding without a repro.** Unreproducible findings get closed as noise.
- **Fixing the symptom.** Escaping one character instead of parameterising the query leaves the class open.
- **Confusing authentication with authorization.** Most "we have login, so we are secure" claims fail here.
- **Running vulnerable apps on a public interface.** Juice Shop on `0.0.0.0` is a real target within hours.

## Next

- **Module 11 — Programming & Automation** (build your own tooling)
- **Module 05 — Frameworks & Standards** (map findings to ATT&CK)
