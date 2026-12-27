# Module 00 — Orientation & Certifications

## Why this matters

Security is a wide field with narrow, well-paid specialisms. Before spending a year on the wrong branch, you need a map: what the roles are, what each one does all day, and which credential opens which door. This module turns "I want to get into cyber security" into a chosen track with a dated first milestone.

## Objectives

By the end of this module you can:

- Name the five common security roles and describe a typical working day for each.
- Place yourself on one of the two tracks (blue / red) and justify the choice.
- Map a certification to the role it serves, and reject a certification that serves none of your goals.
- Complete one beginner CTF room and write a short write-up of it.
- Set up an isolated lab environment you will reuse for every later module.

## Key concepts

**Roles.** *SOC analyst (Tier 1–3)* — triages alerts, escalates incidents. *Incident responder* — owns containment and recovery. *Penetration tester / red teamer* — authorised attack simulation. *GRC analyst* — policy, audit, risk register, compliance. *Security engineer* — builds the controls (hardening, IAM, detection pipelines). *Cloud security engineer* — the same, inside AWS/GCP/Azure.

**CTF platforms.** *TryHackMe* — guided, best first platform. *HackTheBox* — less hand-holding. *picoCTF* — beginner-friendly, competition style. *VulnHub* — downloadable VMs, offline practice. *pwn.college* — deep systems/binary exploitation, university-grade.

**Beginner certifications.** *CompTIA A+* (hardware/OS support), *CompTIA Network+* (networking), *CompTIA Linux+* (Linux), *CCNA* (Cisco networking, heavier), *CompTIA Security+* (the standard first security cert, vendor-neutral, HR-recognised).

**Advanced certifications.** *CEH* (broad offensive vocabulary, expensive, weak hands-on reputation), *CISSP* (management/GRC track, requires 5 years experience), *CISM* (security management), *GSEC* (GIAC fundamentals), *GPEN* (GIAC pentest), *GWAPT* (GIAC web app pentest), *OSCP* (the practical offensive benchmark — 24h exam), *CREST* (UK-origin practical, respected in regulated markets).

**Certification strategy.** One foundational cert (Security+ or equivalent) + one practical cert in your track (OSCP for red, GCIH/GCIA or a cloud cert for blue) beats five theory certs. Employers hiring juniors weigh *evidence of doing* — a home lab write-up, a CTF profile, a detection rule you wrote — above paper.

## Lab — Build the lab, then use it (≈2 hours)

**Goal:** an isolated environment plus one completed CTF room.

1. Install a hypervisor (VirtualBox or VMware Workstation Player) on your host.
2. Create an **isolated** host-only network. Verify the VMs cannot reach the internet through it:
   ```bash
   # inside the VM
   ip route
   ping -c 1 1.1.1.1   # must fail
   ```
3. Install two VMs: a Linux target (Ubuntu Server or Debian) and an attacker box (Kali Linux).
4. Register a free TryHackMe account and complete one **Easy** room in the "Intro to Cyber Security" path.
5. Write a 1-page write-up: what the room asked, the tools you used, what you learned, what confused you.

## Worked example

See the shape a good write-up takes in [Example 07 — Linux privilege escalation lab](../examples/07-linux-privesc-lab.md): it shows the target, the enumeration transcript, the finding, and the proof — exactly the structure your CTF write-up should follow at a smaller scale.

Expected output of step 2 (isolated network verified):

```
$ ip route
default via 10.0.2.2 dev eth0 proto dhcp src 10.0.2.15 metric 100
10.0.2.0/24 dev eth0 proto kernel scope link src 10.0.2.15

$ ping -c 1 1.1.1.1
PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.

--- 1.1.1.1 ping statistics ---
1 packets transmitted, 0 received, 100% packet loss, time 0ms
```

100% packet loss on the public IP is the **pass signal** for isolation. If it replies, your VM is bridged to the host network — fix that before running any later module.

## Checkpoint

Answer without notes:

1. Which role spends most of its day in a SIEM, and which spends most of it writing policy?
2. You have no IT background and 6 months. Which two certifications do you take, in order, and why not OSCP yet?
3. What is the difference between a CTF and a penetration test?

Artefact: the 1-page CTF write-up plus a screenshot of your isolated network `ip route` output.

## Common mistakes

- **Bridging the attack VM to the home network.** Later modules run scanners and exploit code; a bridged Kali box is a real risk to your own devices. Always host-only.
- **Collecting certifications instead of skills.** Three theory certs and no lab is a weaker CV than one cert and a public write-up.
- **Starting on HackTheBox.** HTB assumes enumeration fluency. TryHackMe first, then HTB.
- **Choosing red team because it sounds cooler.** Blue team has far more entry-level openings and is the faster first job.

## Next

- Both tracks → **Module 01 — IT & OS Fundamentals**
- Cross-cutting → **Module 11 — Programming & Automation** may start in parallel
