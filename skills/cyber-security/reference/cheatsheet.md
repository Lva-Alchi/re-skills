# Command Cheat Sheet

Only the commands the labs actually use. Replace every `<placeholder>` before running; read the **Risk** column before running anything against a host you do not own.

## Recon and networking

| Command | What it answers | Risk |
|---|---|---|
| `ip -brief address` / `ip route` | My addresses and routes | None |
| `ss -tulpn` | What is listening, and on which interface | None |
| `ping -c 4 <host>` | Is it reachable | Low |
| `traceroute <host>` / `tracert <host>` | Where latency appears on the path | Low |
| `dig +short <domain>` / `nslookup <domain>` | DNS resolution | Low |
| `arp -a` | Layer-2 neighbours | None |
| `sudo nmap -sn <cidr>` | Which hosts are up | **Scan — authorisation required** |
| `sudo nmap -sV -p 22,80,443 <host>` | Service versions on named ports | **Scan — authorisation required** |
| `sudo nmap -sV -p- --min-rate 1000 <host>` | Full port range | **Loud scan — lab only** |
| `sudo tcpdump -i any -nn -c 20 '<filter>'` | Raw packets matching a filter | Low (captures data — redact) |
| `curl -s -o /dev/null -w "%{http_code}\n" <url>` | HTTP status without body | Low |
| `whois <domain>` | Registration and ownership | Low |

## Files, permissions, integrity

| Command | What it answers |
|---|---|
| `ls -la <path>` | Permissions, owner, size, mtime |
| `chmod 600 <file>` / `chmod 1777 <dir>` | Set permissions / sticky bit |
| `chown user:group <file>` | Ownership |
| `getfacl` / `setfacl -m u:bob:r <file>` | Read / grant per-user ACL |
| `icacls <path>` (Windows) | DACL and inheritance |
| `sha256sum <file>` | Content digest |
| `find <dir> -type f -exec sha256sum {} +` | Digest a whole tree |
| `find / -perm -4000 -type f 2>/dev/null` | SUID binaries |
| `getcap -r / 2>/dev/null` | File capabilities |
| `stat <file>` | Metadata: size, mtime, inode, owner |

## Crypto and PKI

| Command | What it answers |
|---|---|
| `printf '<text>' \| sha256sum` | Digest of a string (no trailing newline) |
| `printf '<text>' \| md5sum` | md5 — **for demonstration only** |
| `openssl rand -hex 16` | A 128-bit random salt |
| `openssl req -x509 -newkey rsa:4096 -nodes -keyout ca.key -out ca.crt -days 3650` | Create a private CA |
| `openssl req -newkey rsa:2048 -nodes -keyout s.key -out s.csr -subj "/CN=<name>"` | Create a CSR |
| `openssl x509 -req -in s.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out s.crt -days 365 -sha256` | Sign the CSR |
| `openssl verify -CAfile ca.crt s.crt` | Verify the chain |
| `openssl x509 -in s.crt -noout -subject -issuer -dates` | Read certificate fields |
| `openssl s_client -connect <host>:443 -CAfile ca.crt` | Test a live TLS chain |
| `openssl s_server -accept 8443 -cert s.crt -key s.key -www` | Local TLS test server |

## Logs and detection

| Command | What it answers |
|---|---|
| `sudo grep 'Failed password' /var/log/auth.log \| tail` | Authentication failures |
| `grep 'Failed password' auth.log \| awk '{print $(NF-3)}' \| sort \| uniq -c \| sort -rn \| head` | Top source IPs by failure count |
| `sudo journalctl --since "-30 min"` | Recent system events |
| `sudo journalctl -u <service> -n 50` | One service's recent log |
| `sudo grep 'Accepted' /var/log/auth.log` | Successful logins |
| `last -n 20` / `lastlog` | Login history |
| `tail -f /var/log/nginx/access.log` | Live web requests |
| `sudo ausearch -m execve -ts recent` (auditd) | Recent process executions |
| `Get-WinEvent -LogName Security -MaxEvents 50` (PowerShell) | Windows Security log |
| `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625}` | Failed logons |

## Windows / PowerShell audit

| Command | What it answers |
|---|---|
| `Get-Process \| Sort-Object StartTime \| Select -Last 5` | Recently started processes |
| `Get-NetTCPConnection -State Established` | Active connections |
| `Get-LocalUser` / `Get-LocalGroupMember Administrators` | Local accounts and admins |
| `Get-ItemProperty 'HKLM:\...\Policies\System' -Name EnableLUA` | UAC state |
| `Invoke-Command -ComputerName <hosts> -ScriptBlock { ... }` | Run an audit across hosts |
| `Get-MpComputerStatus` | Defender status |
| `wevtutil qe Security /c:20 /f:text` | Security log without PowerShell |

## Incident response

| Command | What it preserves |
|---|---|
| `ps -eo pid,ppid,user,lstart,cmd` | Process tree with parents and start times |
| `ss -tunap` | Sockets with owning process |
| `ls -l /proc/<pid>/cwd /proc/<pid>/exe` | Where a process runs from and what it is |
| `cat /proc/<pid>/environ \| tr '\0' '\n'` | Process environment (may hold secrets — redact) |
| `sudo dd if=/dev/sda of=/evidence/disk.img bs=4M status=progress` | Disk image (hash it afterwards) |
| `sudo sha256sum /evidence/*` | Evidence integrity |
| `sudo ufw deny out to <ip>` | Contain egress reversibly |
| `sudo ufw delete deny out to <ip>` | Revert containment |

## Cloud (sandbox account only)

| Command | What it answers |
|---|---|
| `aws s3api get-public-access-block --bucket <b>` | Public-access block state |
| `aws s3api get-bucket-policy --bucket <b>` | Who is granted what |
| `aws s3api put-public-access-block --bucket <b> --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"` | Enable all four blocks |
| `aws iam list-policies --scope Local` | Customer-managed policies |
| `aws iam get-policy-version --policy-arn <arn> --version-id <v>` | The policy document |
| `aws cloudtrail describe-trails` | Which regions are audited |
| `aws sts get-caller-identity` | Which identity am I using |

## Bash pipeline idioms

```bash
# top talkers from a log field
awk '{print $5}' access.log | sort | uniq -c | sort -rn | head -10

# count by minute
awk '{print $1, $2, substr($3,1,5)}' auth.log | uniq -c

# find files changed in the last hour
find /etc -type f -mmin -60

# compare two config files
diff -u before.conf after.conf

# extract only failures and their source
grep -E 'Failed|Invalid' auth.log | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort -u
```

## Safety reminders

- **Authorisation before scanning.** `nmap`, `sqlmap`, `hashcat`, and exploit code against a host you do not own is a criminal offence in most jurisdictions.
- **`dd` and `memdump` overwrite if you point them at the wrong device.** Triple-check `if=` and `of=`.
- **Redact secrets** in every transcript: replace with `<REDACTED>`.
- **Never** run vulnerable targets (Juice Shop, DVWA) on a public interface.
