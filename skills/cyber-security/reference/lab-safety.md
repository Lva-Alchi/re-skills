# Lab Safety & Ethics

Every lab in this skill involves tools that are illegal to point at systems you do not own. This file is the gate: read it before Module 00 and again before any module that runs a scanner, a cracker, or exploit code.

## The one rule

**Written authorisation, or don't run it.** "It's just a scan" is not a defence. Port scanning, credential testing, and exploitation against a host you do not own are criminal offences in most jurisdictions (Computer Misuse Act, CFAA, and equivalents), regardless of intent, and regardless of whether you found anything.

Authorisation means: a signed scope document naming the systems, the time window, the permitted techniques, and the person who can authorise it. For your own lab, the authorisation is that you own the hardware and the network.

## Scope checklist

Before the first command, answer all six in writing:

- [ ] **Which systems?** Explicit IPs, CIDRs, hostnames, and accounts. Everything not listed is out of scope.
- [ ] **When?** A start and end time. Out-of-hours testing on production needs its own approval.
- [ ] **Which techniques?** Is social engineering in scope? Is DoS explicitly excluded? Is data exfiltration simulated or forbidden?
- [ ] **Who do I call?** A named person reachable during the test, and an escalation path if something breaks.
- [ ] **What happens to data?** Where findings and any captured data are stored, who can read them, and when they are destroyed.
- [ ] **What is the deliverable?** Report format, severity scheme, and deadline.

If any answer is missing, you are not authorised yet. Stop.

## Safe-by-default lab setup

| Practice | Why |
|---|---|
| Host-only or internal network for attack VMs | A bridged Kali box is a real risk to your own devices and your ISP's network |
| Vulnerable targets bound to `127.0.0.1` | Juice Shop or DVWA on `0.0.0.0` is found and exploited within hours |
| Snapshots before each exercise | Roll back instead of rebuilding |
| Separate lab credentials, never reused | A leaked lab password must not open anything real |
| No real customer or personal data in the lab | Compliance exposure with none of the learning benefit |
| Malware analysis only in an isolated VM with no shared folders and no bridged adapter | Prevents escape and accidental spread |

## Verify isolation before you trust it

```bash
# inside the attack VM — the public IP must NOT reply
ping -c 1 1.1.1.1

# confirm the only route is the host-only network
ip route
```

100% packet loss on the public IP is the pass signal. If it replies, your VM is bridged — fix that before continuing.

## Handling secrets and evidence

- **Redact every secret** in transcripts, screenshots, and reports: write `<REDACTED>` in its place.
- **Never paste** real credentials, private keys, session tokens, or customer data into a chat, a public sandbox, or a ticketing system that is not approved for it.
- **Hash evidence at capture time** (`sha256sum`) and record the hashes, so the timeline is defensible later.
- **Never upload a private indicator** to a public reputation service. It tips off the adversary and can expose your organisation. Use a private instance or an internal sandbox.

## Disclosure

If you find a real vulnerability in a system you legitimately use (a vendor product, a public service, your employer's app):

1. **Stop testing.** Do not pivot, do not access data to "prove" impact beyond the minimum needed.
2. **Report privately** to the vendor's security contact or a coordinated-disclosure programme (a `security.txt` contact, a bug-bounty platform, CERT).
3. **Give a reasonable remediation window** — commonly 90 days — before public discussion.
4. **Do not publish** exploit details while the fix is pending.

Finding a bug does not authorise exploiting it further. The line is: enough to demonstrate the issue, no more.

## Hard limits — never help with these

- Unauthorised access to any system, network, or account.
- Credential theft, cracking, or use against third parties.
- Malware written or modified for deployment rather than analysis.
- Evading a real organisation's defences, or helping someone do so.
- Doxxing, harassment, or "investigating" a private individual.
- Anything that damages availability of a system you do not own.

Teaching how an attack works, so it can be detected and defended, is in scope. Operationalising it against a non-consenting target is not.

## If something goes wrong mid-lab

1. **Stop.** Do not run another command to "see what happened".
2. **Preserve state** — capture what is running and what was sent, before cleaning up.
3. **Contain** — block egress, isolate the host, revoke any credential you used.
4. **Report** — to the system owner and, if a real system was affected, to your escalation contact immediately. Fast disclosure is treated very differently from a cover-up.
5. **Write it down** — timeline, commands run, affected systems. This is the same discipline as Module 08.

## Reporting template

```
Engagement:   <name / ticket>
Authorised by: <name, role>   Date: <date>
Scope:        <IPs / CIDRs / hostnames / accounts>
Out of scope: <explicit list>
Window:       <start> to <end>
Techniques:   <permitted / excluded>
Findings:     <count by severity>
Data handling: <where stored, destruction date>
```

A test without this header is not a test — it is an incident waiting to be classified as one.
