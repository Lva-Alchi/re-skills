# Example 01 — Network Recon Report

**Pairs with:** Module 02 (Networking), Module 09 (Offensive Security)
**Time:** ~90 minutes · **Artefact:** a one-page findings report with evidence

## Task

You have written authorisation to assess a small lab network you own: `192.168.56.0/24`. Produce a reconnaissance report that a defensive team could act on — not a raw scan dump.

## Method

1. **Passive first.** Establish the target range from your own configuration, not from scanning.
   ```bash
   ip -brief address
   ip route
   ```
2. **Host discovery.** ICMP/ARP sweep only — no service probes yet.
   ```bash
   sudo nmap -sn 192.168.56.0/24 -oG - | grep Up
   ```
3. **Service discovery.** Top ports with version detection, then a full-range confirmation on the hosts that answered.
   ```bash
   sudo nmap -sV -sC -p 21,22,23,25,53,80,139,443,445,3306,3389,5432,8080 192.168.56.20 -oN scan-top.txt
   sudo nmap -sV -p- --min-rate 1000 192.168.56.20 -oN scan-full.txt
   ```
4. **Corroborate with the host itself** (you own it) — compare what the network sees against what the OS believes.
   ```bash
   ss -tulpn
   ```
5. **Capture a sample of traffic** to confirm the protocol, not just the port.
   ```bash
   sudo tcpdump -i any -nn -c 20 'host 192.168.56.20 and tcp'
   ```
6. **Write the report** — findings table, severity, evidence, recommended action.

## Output

Discovery:

```
$ sudo nmap -sn 192.168.56.0/24 -oG - | grep Up
Host: 192.168.56.1 ()	Status: Up
Host: 192.168.56.10 ()	Status: Up
Host: 192.168.56.20 ()	Status: Up
Host: 192.168.56.30 ()	Status: Up
```

Service discovery (top ports):

```
$ sudo nmap -sV -sC -p 21,22,23,25,53,80,139,443,445,3306,3389,5432,8080 192.168.56.20 -oN scan-top.txt
Starting Nmap 7.94 ( https://nmap.org ) at 2026-01-12 10:41 UTC
Nmap scan report for 192.168.56.20
Host is up (0.00051s latency).

PORT     STATE    SERVICE     VERSION
21/tcp   open     ftp         vsftpd 3.0.3
22/tcp   open     ssh         OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)
23/tcp   open     telnet      Linux telnetd
80/tcp   open     http        nginx 1.18.0 (Ubuntu)
443/tcp  filtered https
3306/tcp open     mysql       MySQL 8.0.35
3389/tcp closed   ms-wbt-server
5432/tcp open     postgresql  PostgreSQL 14.9
8080/tcp open     http-proxy  Apache Tomcat 9.0.31

Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
```

Full-range scan adds one thing the top-ports scan missed:

```
$ sudo nmap -sV -p- --min-rate 1000 192.168.56.20 -oN scan-full.txt
PORT      STATE SERVICE     VERSION
...
6379/tcp  open  redis       Redis 6.0.16
...
```

Host-side corroboration:

```
$ ss -tulpn
Netid State  Local Address:Port   Process
tcp   LISTEN 0.0.0.0:21           vsftpd
tcp   LISTEN 0.0.0.0:22           sshd
tcp   LISTEN 0.0.0.0:23           telnetd
tcp   LISTEN 0.0.0.0:80           nginx
tcp   LISTEN 0.0.0.0:3306         mysqld
tcp   LISTEN 0.0.0.0:6379         redis-server
tcp   LISTEN 0.0.0.0:8080         java
tcp   LISTEN 127.0.0.1:5432       postgres
```

Protocol confirmation:

```
$ sudo tcpdump -i any -nn -c 3 'host 192.168.56.20 and tcp'
10:44:02.118442 IP 192.168.56.10.51244 > 192.168.56.20.23: Flags [S], seq 1234567890
10:44:02.118501 IP 192.168.56.20.23 > 192.168.56.10.51244: Flags [S.], ack 1234567891
10:44:02.119003 IP 192.168.56.20.23 > 192.168.56.10.51244: Flags [P.], length 21
```

## Findings

| # | Finding | Host:port | Severity | Evidence | Action |
|---|---|---|---|---|---|
| F1 | Telnet exposed — credentials in cleartext | .20:23 | **High** | `telnetd` listening on `0.0.0.0`; handshake captured | Disable telnetd, migrate to SSH |
| F2 | FTP exposed — cleartext auth | .20:21 | **High** | `vsftpd 3.0.3` on `0.0.0.0` | Replace with SFTP |
| F3 | Redis reachable off-loopback, no auth | .20:6379 | **Critical** | `redis-server` on `0.0.0.0`; not in top-port scan | Bind `127.0.0.1`, require auth |
| F4 | MySQL listening on all interfaces | .20:3306 | **Medium** | `mysqld` on `0.0.0.0` | Restrict to app subnet or loopback |
| F5 | Tomcat 9.0.31 — outdated | .20:8080 | **Medium** | Version banner; EOL branch | Upgrade, restrict manager app |
| F6 | HTTPS filtered, HTTP open | .20:443/80 | **Medium** | 443 filtered, 80 open | Terminate TLS, redirect 80→443 |
| F7 | PostgreSQL correctly scoped | .20:5432 | Info | `127.0.0.1:5432` only | None — this is the model to copy |

## What this report demonstrates

- **Full-range scanning matters.** F3 (Redis) was invisible to the top-1000-ports scan. The most severe finding came from the step people skip.
- **`filtered` ≠ `closed`.** 443 filtered means a control exists; 3389 closed means nothing is there. Only one of those is worth investigating.
- **Corroborate network view against host view.** `ss -tulpn` gave the same list *plus* the bind addresses, which is what turned "MySQL is open" into "MySQL is open to the world".
- **Severity is about consequence, not port number.** Redis with no auth on a reachable interface is remote code execution waiting to happen; PostgreSQL on loopback is nothing.

## Retest

After applying F1–F4:

```
$ sudo nmap -sV -p 21,23,3306,6379 192.168.56.20
PORT     STATE  SERVICE
21/tcp   closed ftp
23/tcp   closed telnet
3306/tcp closed mysql
6379/tcp closed redis
```

All four now `closed` from the network — the controls are effective, not merely configured.

## Checkpoint answers

1. ARP spoofing is L2 (Data Link); the target is the switch/segment and the victim's ARP cache.
2. `10.0.0.0/26` → network `10.0.0.0`, broadcast `10.0.0.63`, usable `10.0.0.1–10.0.0.62`, 62 hosts.
3. `443/tcp filtered` proves *something dropped the probe*. It does **not** prove no service exists — the service may be reachable from another source, or the filter may be protocol-specific.
