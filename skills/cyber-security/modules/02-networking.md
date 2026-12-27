# Module 02 — Networking

## Why this matters

You cannot defend or attack what you cannot map. Nearly every incident — lateral movement, C2 beaconing, exfiltration — is visible first as *network behaviour*. This module gives you the addressing, protocol, and topology vocabulary that every later module assumes.

## Objectives

By the end of this module you can:

- Walk the OSI model and place a given protocol, device, or attack at the right layer.
- Identify common ports and protocols from a scan or a packet capture.
- Subnet a network by hand: given `192.168.10.0/24`, produce usable ranges and a `hosts` count for any mask.
- Explain the difference between a router, switch, and VLAN, and why segmentation limits an attacker.
- Capture and read traffic with `tcpdump` and `nmap`, and interpret the output.

## Key concepts

**OSI model.** 7 Application (HTTP, DNS, SSH) · 6 Presentation (TLS, encoding) · 5 Session (RPC, NetBIOS) · 4 Transport (TCP, UDP, ports) · 3 Network (IP, ICMP, routing) · 2 Data Link (Ethernet, ARP, MAC, VLAN) · 1 Physical (cable, radio). Use it to locate a fault or an attack: ARP spoofing is L2, IP spoofing L3, port scanning L4, SQL injection L7.

**Common protocols and ports.** 20/21 FTP · 22 SSH · 23 Telnet · 25 SMTP · 53 DNS · 67/68 DHCP · 80 HTTP · 123 NTP · 135/139/445 RPC/SMB · 143/993 IMAP · 161 SNMP · 389/636 LDAP(S) · 443 HTTPS · 445 SMB · 1433 MSSQL · 3306 MySQL · 3389 RDP · 5432 PostgreSQL · 5900 VNC · 8080 HTTP-alt. Knowing the default port is how you read a scan at a glance.

**IP terminology.** *localhost* `127.0.0.1` · *loopback* the `127.0.0.0/8` range · *CIDR* `a.b.c.d/n` = address + prefix length · *subnet mask* the dotted form of the prefix · *default gateway* where off-subnet traffic goes. **Public** IPs are globally routable and allocated by registries; **private** IPs (`10/8`, `172.16/12`, `192.168/16`) are not, and are translated by NAT.

**Subnetting.** Hosts = 2^(32−n) − 2. `/24` → 254 hosts, `/25` → 126, `/26` → 62, `/27` → 30, `/28` → 14, `/30` → 2 (point-to-point links).

**Network devices.** *Router* — routes between networks (L3). *Switch* — forwards within a network by MAC (L2). *Firewall* — filters by policy. *VPN* — encrypted tunnel over an untrusted network. *VLAN* — logical L2 segmentation on shared hardware. *DMZ* — a buffer zone for internet-facing services. *ARP* — resolves IP to MAC inside a LAN. *NAT* — rewrites addresses at the boundary.

**Network scale.** *PAN* (personal, ~10 m) · *LAN* (building) · *WLAN* (wireless LAN) · *MAN* (city) · *WAN* (countries).

**Topologies.** *Star* — central switch, one failure domain per link, the default in modern LANs. *Ring* — each node connects to two neighbours; a single break can be survivable with redundancy. *Mesh* — every node interconnected; resilient, expensive. *Bus* — one shared backbone; a single break kills the segment.

**Virtualization.** *Hypervisor* type 1 (bare metal: ESXi, Proxmox, Hyper-V) vs type 2 (hosted: VirtualBox, VMware Workstation). *HostOS* runs the hypervisor; *GuestOS* runs inside a VM. Virtual switches are a real attack path: a VM on a bridged adapter is on your physical LAN.

**Troubleshooting tools.** `ping` (reachability, ICMP) · `tracert`/`traceroute` (path) · `nslookup`/`dig` (DNS resolution) · `ipconfig`/`ip a` (local config) · `netstat`/`ss` (listening sockets) · `route`/`ip route` (routing table) · `arp` (L2 neighbours) · `nmap` (port/service discovery) · `tcpdump`/Wireshark (packet capture) · `iptables` (host filtering).

**Protocol analyzers.** Wireshark for interactive analysis, `tcpdump` for capture on servers where no GUI exists. Filter syntax is a skill of its own: `tcp port 445 and host 10.0.0.5`.

## Lab — Map a network you own (≈2 hours)

**Goal:** produce a one-page network map of your own lab subnet, with evidence.

1. Identify your lab subnet and gateway:
   ```bash
   ip -brief address
   ip route
   ```
2. Subnet it by hand on paper: network address, broadcast, usable range, host count for your prefix.
3. Discover live hosts and open services **inside your own lab only**:
   ```bash
   sudo nmap -sn 192.168.56.0/24
   sudo nmap -sV -p 22,80,139,443,445,3389 192.168.56.10
   ```
4. Capture 30 seconds of traffic while you browse to a lab host:
   ```bash
   sudo tcpdump -i any -nn -c 20 'tcp port 80 or tcp port 443'
   ```
5. Resolve DNS and trace a path, and note where latency appears:
   ```bash
   dig +short example.com
   traceroute example.com
   ```
6. Draw the map: subnet, gateway, hosts, open ports, protocol per host.

## Worked example

See [Example 01 — Network recon report](../examples/01-network-recon-report.md) for the full report format this lab feeds into, including the findings table and severity language.

Expected output for step 1:

```
$ ip -brief address
lo               UNKNOWN        127.0.0.1/8 ::1/128
eth0             UP             192.168.56.10/24 fe80::a00:27ff:fe4e:66a1/64

$ ip route
default via 192.168.56.1 dev eth0 proto dhcp src 192.168.56.10 metric 100
192.168.56.0/24 dev eth0 proto kernel scope link src 192.168.56.10
```

Read it as: this host is `192.168.56.10/24`, so the network is `192.168.56.0`, broadcast `192.168.56.255`, usable `.1`–`.254` (254 hosts), gateway `.1`.

Expected output for step 3:

```
$ sudo nmap -sn 192.168.56.0/24
Starting Nmap 7.94 ( https://nmap.org ) at 2026-01-12 10:20 UTC
Nmap scan report for 192.168.56.1
Host is up (0.00042s latency).
Nmap scan report for 192.168.56.10
Host is up (0.000031s latency).
Nmap scan report for 192.168.56.20
Host is up (0.00051s latency).
Nmap done: 256 IP addresses (3 hosts up) scanned in 3.11 seconds
```

Expected output for step 3b:

```
$ sudo nmap -sV -p 22,80,139,443,445,3389 192.168.56.20
PORT    STATE  SERVICE     VERSION
22/tcp  open   ssh         OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)
80/tcp  open   http        nginx 1.18.0 (Ubuntu)
139/tcp closed netbios-ssn
445/tcp closed microsoft-ds
3389/tcp closed ms-wbt-server
443/tcp filtered https
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
```

Three states matter and they are not the same: **open** = a service answered · **closed** = the host answered, nothing listening · **filtered** = something dropped the probe (a firewall). Reporting a filtered port as "closed" is a real analytical error — filtered means *unknown*, and unknown is a finding.

## Checkpoint

1. Which OSI layer does ARP spoofing live at, and which device is the target?
2. `10.0.0.0/26` — give the network, broadcast, usable range, and host count.
3. A scan shows `443/tcp filtered`. What can you conclude, and what can you *not* conclude?

Artefact: the drawn network map plus the three transcripts above.

## Common mistakes

- **Scanning outside your lab.** Unauthorised scanning is a crime in most jurisdictions regardless of intent. Stay inside your own subnet.
- **Treating filtered as closed.** Filtered is evidence of a control; closed is evidence of absence.
- **Skipping subnetting because tools do it.** Incident timelines and firewall rules are read by hand, under time pressure.
- **Ignoring L2.** Most "the network is slow" incidents and many intrusions are ARP/VLAN-level, not IP-level.

## Next

- **Module 03 — Security Core Concepts** (both tracks)
