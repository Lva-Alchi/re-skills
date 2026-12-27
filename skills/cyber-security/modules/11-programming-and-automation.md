# Module 11 — Programming & Automation

## Why this matters

Security work is repetitive by nature: parse this log, enrich that IOC, check 400 hosts for one registry value, diff these two configs. The practitioner who automates it does in minutes what takes a team a week by hand — and, more importantly, does it *consistently*. This module builds the minimum programming skill to write tools you would actually trust in an incident.

## Objectives

By the end of this module you can:

- Choose the right language for a security task (Python, Bash, PowerShell, Go, JavaScript, C++).
- Write a Python tool that parses logs, detects a condition, and exits with a meaningful status code.
- Write a Bash one-liner pipeline for triage and explain each stage.
- Write a PowerShell script that audits a Windows setting across hosts.
- Handle secrets and untrusted input safely in your own tooling.

## Key concepts

**Python.** The default security language: `requests`, `scapy`, `paramiko`, `cryptography`, `yara-python`, plus every API SDK. Best for parsers, enrichment, tooling, and anything you will maintain.

**Bash.** The glue: pipelines over `grep`/`awk`/`sed`/`sort`/`uniq`/`cut`/`xargs`. Unbeatable for one-off triage on a live host where nothing else is installed. Fragile for anything with real logic — quote your variables, use `set -euo pipefail`.

**PowerShell.** The Windows automation and audit language. Object-based pipelines (`Get-*` → `Where-Object` → `Export-Csv`), remoting (`Invoke-Command`), and full access to WMI/CIM and the registry. The same language attackers use — hence script-block logging.

**Go.** Single static binary, fast, good concurrency. The language of modern security tooling (many scanners, agents, and CLIs are Go). Best when you must ship one file to many hosts.

**JavaScript.** Browser-side security: XSS mechanics, DOM sinks, extension and client-side auth logic. Also Node for tooling.

**C++.** Memory safety, exploit development, and understanding what a buffer overflow actually is. Not for daily tooling; essential for understanding the class.

**Secure tooling habits.** Never hardcode credentials (env vars or a secret manager). Treat all parsed input as hostile (validate, bound lengths, never `eval`). Log what you did, not the secret you saw. Exit non-zero on failure so automation can detect it. Idempotent by default.

## Lab — Build a log integrity checker (≈3 hours)

**Goal:** a CLI tool that hashes a directory of logs, stores a baseline, and detects tampering — the same idea as the roadmap's file-integrity project.

1. Write the tool (full code in the worked example).
2. Create a baseline:
   ```bash
   python3 logcheck.py baseline /var/log/lab
   ```
3. Verify an unmodified directory:
   ```bash
   python3 logcheck.py verify /var/log/lab; echo "exit=$?"
   ```
4. Tamper with one file and verify again:
   ```bash
   echo "forged entry" >> /var/log/lab/auth.log
   python3 logcheck.py verify /var/log/lab; echo "exit=$?"
   ```
5. Add a test for the tamper case and run it.
6. Extend it: add a `--json` output mode and a timestamp in the report.

## Worked example

See [Example 08 — Python log integrity checker](../examples/08-python-log-integrity-checker.md) for the complete script, the tests, and the full transcript.

The core of the tool, in the shape you should write it:

```python
#!/usr/bin/env python3
"""logcheck - baseline and verify file integrity with SHA-256."""
import argparse, hashlib, json, sys
from pathlib import Path

BASELINE = Path(".logcheck-baseline.json")

def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def scan(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): digest(p)
        for p in sorted(root.rglob("*")) if p.is_file()
    }

def cmd_baseline(args) -> int:
    BASELINE.write_text(json.dumps(scan(Path(args.path)), indent=2))
    print(f"baseline written: {BASELINE}")
    return 0

def cmd_verify(args) -> int:
    if not BASELINE.exists():
        print("no baseline; run 'baseline' first", file=sys.stderr)
        return 2
    old = json.loads(BASELINE.read_text())
    new = scan(Path(args.path))
    added   = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = sorted(k for k in set(old) & set(new) if old[k] != new[k])
    for label, items in (("CHANGED", changed), ("ADDED", added), ("REMOVED", removed)):
        for item in items:
            print(f"{label}: {item}")
    if not (added or removed or changed):
        print("OK: all files match baseline")
        return 0
    return 1

def main() -> int:
    ap = argparse.ArgumentParser(prog="logcheck")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("baseline"); b.add_argument("path"); b.set_defaults(func=cmd_baseline)
    v = sub.add_parser("verify");   v.add_argument("path"); v.set_defaults(func=cmd_verify)
    args = ap.parse_args()
    return args.func(args)

if __name__ == "__main__":
    sys.exit(main())
```

Expected output, baseline then clean verify:

```
$ python3 logcheck.py baseline /var/log/lab
baseline written: .logcheck-baseline.json

$ python3 logcheck.py verify /var/log/lab; echo "exit=$?"
OK: all files match baseline
exit=0
```

Expected output after tampering:

```
$ echo "forged entry" >> /var/log/lab/auth.log
$ python3 logcheck.py verify /var/log/lab; echo "exit=$?"
CHANGED: auth.log
exit=1
```

Two details are the real lesson, not the hashing:

- **Exit codes carry the verdict.** `0` clean, `1` tampering, `2` misuse. That is what lets a cron job or CI pipeline act on it. A tool that prints "tampered!" and exits `0` is unusable in automation.
- **The baseline file is itself an attack target.** An attacker who can rewrite `.logcheck-baseline.json` defeats the check. Store the baseline off-host or sign it — say so explicitly in your report, because that limitation is the finding.

The Bash equivalent for quick triage, and why each stage exists:

```bash
grep 'Failed password' /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head -10
#  1 grep  : select the event
#  2 awk   : extract the source IP field
#  3 sort  : group identical IPs adjacently
#  4 uniq -c: count occurrences per IP
#  5 sort -rn: rank by count, numeric, descending
#  6 head  : top 10 only
```

PowerShell audit across hosts:

```powershell
Invoke-Command -ComputerName (Get-Content .\hosts.txt) -ScriptBlock {
    $v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -EA SilentlyContinue
    [pscustomobject]@{ Host = $env:COMPUTERNAME; UAC = $v.EnableLUA }
} | Export-Csv .\uac-audit.csv -NoTypeInformation
```

Expected CSV:

```
"Host","UAC"
"WEB01",1
"FILE01",1
"LEGACY02",0
```

`LEGACY02` with `0` is the finding: UAC disabled on one host out of three, found in one command instead of three manual checks.

## Checkpoint

1. When is Bash the right choice, and when does it become the wrong one?
2. Why must a security tool exit non-zero on detection, and what breaks if it does not?
3. Your integrity baseline lives on the same host as the logs. What is the weakness, and how do you fix it?

Artefact: the working `logcheck.py`, the three transcripts (baseline, clean, tampered), and one test that asserts the tamper case fails.

## Common mistakes

- **Hardcoding credentials in scripts.** They end up in shell history, git, and process listings.
- **Parsing logs with `eval` or shell interpolation.** Log content is attacker-controlled; treat it as hostile.
- **Ignoring exit codes.** A checker that always exits `0` silently disables every automation built on it.
- **Writing a tool you cannot test.** If you cannot construct the failure case, you cannot trust the pass case.
- **Storing the baseline next to the evidence.** The attacker who edits logs can edit the baseline.

## Next

- **Module 05 — Frameworks & Standards** (map your detections to ATT&CK)
- **Module 08 — Incident Response & Threat Intel** (use the tooling in a real lifecycle)
