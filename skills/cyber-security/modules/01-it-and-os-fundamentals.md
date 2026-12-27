# Module 01 — IT & OS Fundamentals

## Why this matters

Every security finding is a deviation from how a system is *supposed* to work. You cannot spot the deviation without knowing the baseline: how the OS stores permissions, where logs live, what a normal process tree looks like. This module is the floor under everything else.

## Objectives

By the end of this module you can:

- Navigate Windows, Linux, and macOS from both GUI and CLI, and explain when each is appropriate.
- Read and modify file permissions on Linux (`rwx`, octal, ownership) and Windows (ACLs, inheritance).
- Perform CRUD on files and directories from the shell without a file manager.
- Diagnose a machine that boots but misbehaves, using a repeatable troubleshooting order.
- Explain what an OS-independent troubleshooting mindset is and apply it to an unfamiliar OS.

## Key concepts

**Hardware components.** CPU, RAM, storage (HDD/SSD/NVMe), motherboard, PSU, NIC. Security relevance: firmware/UEFI, secure boot, disk encryption, and physical access all live here.

**Connection types.** *NFC* (near-field, cm range, payment/access cards), *WiFi* (802.11, WPA2/WPA3), *Bluetooth* (piconet, pairing), *Infrared* (line-of-sight, legacy remotes). Each is an attack surface: NFC skimming, rogue APs, Bluetooth pairing abuse.

**Popular suites.** Microsoft 365 / Office, Google Workspace, iCloud. Security relevance: identity is now the perimeter — MFA, conditional access, and OAuth consent abuse matter more than the endpoint.

**Operating systems.** *Windows* — dominant enterprise endpoint, AD-integrated, registry + Event Log. *Linux* — servers, cloud, containers, `rwx` permissions, `syslog`/`journald`. *macOS* — BSD userland, Gatekeeper/SIP, growing enterprise share.

**Installation and configuration.** Partitioning, filesystem choice, bootloader, drivers, updates. Different versions differ in defaults: Windows Home vs Pro (BitLocker, GPO), Ubuntu LTS vs rolling, macOS major versions dropping legacy protocols.

**Permissions.** Linux: owner/group/other × read/write/execute, plus setuid/setgid/sticky. Windows: DACL entries, inheritance, and the difference between share permissions and NTFS permissions.

**Troubleshooting.** OS-independent order: *identify the symptom → establish what changed → isolate the layer (hardware / OS / app / network) → test one variable at a time → verify the fix → document*. This order is the same whether the machine runs Windows, Linux, or macOS.

## Lab — Permissions and CRUD from the CLI (≈90 minutes)

**Goal:** build a small directory tree, break its permissions deliberately, and repair it — the exact skill used later in privilege escalation.

Part A — Linux:

```bash
mkdir -p ~/lab01/{public,secret,shared}
echo "hello" > ~/lab01/public/note.txt
echo "top secret" > ~/lab01/secret/key.txt
chmod 600 ~/lab01/secret/key.txt
chmod 644 ~/lab01/public/note.txt
chmod 1777 ~/lab01/shared          # sticky bit, like /tmp
ls -la ~/lab01 ~/lab01/secret
```

Part B — Windows (PowerShell):

```powershell
New-Item -ItemType Directory -Path C:\lab01\secret -Force
"top secret" | Out-File C:\lab01\secret\key.txt
icacls C:\lab01\secret\key.txt
icacls C:\lab01\secret\key.txt /inheritance:r /grant:r "$env:USERNAME:(R)"
icacls C:\lab01\secret\key.txt
```

Part C — break and repair: as a *second, unprivileged* user, try to read `key.txt`. Record the error. Then grant read access correctly and try again.

## Worked example

Expected Linux output for Part A:

```
$ ls -la ~/lab01
total 20
drwxr-xr-x 5 student student 4096 Jan 12 10:02 .
drwxr-xr-x 8 student student 4096 Jan 12 10:02 ..
drwxr-xr-x 2 student student 4096 Jan 12 10:02 public
drwxr-xr-x 2 student student 4096 Jan 12 10:02 secret
drwxrwxrwt 2 student student 4096 Jan 12 10:02 shared

$ ls -la ~/lab01/secret
-rw------- 1 student student 13 Jan 12 10:02 key.txt
```

Read it as three characters per class: `-rw-------` = owner read+write, group nothing, others nothing. `drwxrwxrwt` = directory, everyone write, **t** = sticky (only the owner may delete their own files).

Expected failure and repair as user `bob`:

```
$ cat ~/lab01/secret/key.txt
cat: /home/student/lab01/secret/key.txt: Permission denied

$ sudo setfacl -m u:bob:r ~/lab01/secret/key.txt
$ sudo -u bob cat ~/lab01/secret/key.txt
top secret
```

The `Permission denied` is the **pass signal**: it proves the permission model is doing its job. Then `setfacl` grants least-privilege access to a single user instead of loosening the file to `644` — that choice is the whole lesson.

Windows expected output for Part B:

```
C:\lab01\secret\key.txt NT AUTHORITY\SYSTEM:(F)
                        BUILTIN\Administrators:(F)
                        DESKTOP\student:(F)

Successfully processed 1 files; Failed processing 0 files
```

After `/inheritance:r /grant:r`, only `DESKTOP\student:(R)` remains — inheritance removed, explicit read-only grant added.

## Checkpoint

1. What does `chmod 750` allow, class by class?
2. Why is `chmod 777` on a shared directory worse than `chmod 1777`?
3. A user can open a file but cannot save changes. Which permission class is missing, and where do you look first on Windows versus Linux?

Artefact: the `ls -la` and `icacls` transcripts, plus a paragraph explaining the difference between DACL inheritance and Linux group permissions.

## Common mistakes

- **Reaching for `chmod 777` to fix access.** It hides the real problem and creates a new one. Use ownership, groups, or ACLs.
- **Confusing share permissions with NTFS permissions on Windows.** The effective permission is the *most restrictive* of the two.
- **Troubleshooting by changing several things at once.** You lose the causal link. One variable per test.
- **Ignoring macOS.** It is a Unix; `rwx`, `launchd`, and SIP behave differently enough to trip up Linux-only habits.

## Next

- **Module 02 — Networking** (both tracks)
- **Module 11 — Programming & Automation** (parallel, from here)
