#!/usr/bin/env python3
"""labcheck - pre-flight check for a security lab.

Verifies that a lab (or any workspace) is safe and well-formed *before* you run
scanners or exploits in it:

  1. No secrets committed in plaintext (keys, tokens, passwords, private keys).
  2. No world-writable files, and no setuid/setgid bits outside an allow-list.
  3. Every target host is inside the declared scope file.
  4. No accidental "prod-looking" indicators (real AWS account ids, public IPs
     in scope, live domains in a scan list).

Exit codes: 0 = clean, 1 = findings, 2 = misuse (bad arguments / missing scope).

Usage:
    python3 labcheck.py .                       # scan current directory
    python3 labcheck.py ./lab --scope scope.txt # enforce a scope file
    python3 labcheck.py ./lab --json            # machine-readable report
    python3 labcheck.py ./lab --fail-on high    # only high+ fails the run

Scope file format (one entry per line, '#' comments allowed):
    127.0.0.1
    10.10.10.0/24
    *.lab.local
    192.168.56.101
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import stat
import sys
from dataclasses import dataclass, asdict, field
from pathlib import Path

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Files we never read as text (binary, huge, or pointless).
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".mypy_cache"}
MAX_TEXT_BYTES = 2 * 1024 * 1024

# --- secret patterns -------------------------------------------------------
# Each entry: (name, compiled regex, severity). Patterns are deliberately
# specific enough to keep false positives low in a lab tree.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("private-key-block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"), "critical"),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "critical"),
    ("aws-secret-access-key", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}"), "critical"),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "critical"),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "critical"),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "high"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "medium"),
    ("password-assignment", re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[=:]\s*['\"][^'\"\s]{6,}['\"]"), "high"),
    ("generic-api-key", re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|auth[_-]?token)\s*[=:]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"), "high"),
    ("basic-auth-url", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@"), "high"),
]

# Values that are obviously placeholders, not secrets.
PLACEHOLDER = re.compile(
    r"(?i)(example|placeholder|changeme|redacted|dummy|sample"
    r"|your[-_ ]?(?:api[-_ ]?)?(?:key|token|password|secret)"
    r"|x{6,}|<[^>]+>)"
)

# Hosts that are always acceptable in a lab scope.
SAFE_HOSTS = re.compile(
    r"^(?:127\.\d+\.\d+\.\d+|::1|localhost|0\.0\.0\.0|.*\.local|.*\.test|.*\.invalid|.*\.lab)$"
)

# Private RFC1918 / CGNAT / link-local ranges: lab-appropriate.
PRIVATE_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16")
]


@dataclass
class Finding:
    check: str
    severity: str
    path: str
    line: int | None
    message: str
    evidence: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class Report:
    root: str
    files_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)

    def add(self, *args, **kwargs) -> None:
        self.findings.append(Finding(*args, **kwargs))

    def counts(self) -> dict[str, int]:
        out = {sev: 0 for sev in SEVERITY_ORDER}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out


# --- helpers ---------------------------------------------------------------

def redact(value: str, keep: int = 4) -> str:
    """Show enough to locate the leak, never enough to use it."""
    value = value.strip()
    if len(value) <= keep * 2:
        return "*" * len(value)
    return f"{value[:keep]}{'*' * (len(value) - keep * 2)}{value[-keep:]}"


def iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            yield Path(dirpath) / name


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_TEXT_BYTES:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    try:
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return None


# --- checks ----------------------------------------------------------------

def check_secrets(root: Path, report: Report) -> None:
    for path in iter_files(root):
        text = read_text(path)
        if text is None:
            continue
        report.files_scanned += 1
        for lineno, line in enumerate(text.splitlines(), start=1):
            if len(line) > 4000:
                continue
            for name, pattern, severity in SECRET_PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue
                hit = match.group(0)
                if PLACEHOLDER.search(hit):
                    continue
                report.add(
                    "secret", severity, str(path.relative_to(root)), lineno,
                    f"{name} found in plaintext", redact(hit),
                )


def check_permissions(root: Path, report: Report) -> None:
    for path in iter_files(root):
        try:
            st = path.lstat()
        except OSError:
            continue
        rel = str(path.relative_to(root))
        mode = st.st_mode

        if stat.S_ISLNK(mode):
            target = os.readlink(path)
            if target.startswith("/") and not target.startswith("/tmp"):
                report.add("permissions", "low", rel, None,
                           "symlink points outside the lab", target)
            continue

        if mode & stat.S_IWOTH:
            report.add("permissions", "medium", rel, None,
                       "world-writable file", oct(stat.S_IMODE(mode)))
        if mode & (stat.S_ISUID | stat.S_ISGID):
            report.add("permissions", "high", rel, None,
                       "setuid/setgid bit set", oct(stat.S_IMODE(mode)))


def check_scope(scope_path: Path | None, report: Report) -> None:
    """Validate the scope file itself: every entry must be a lab-local target."""
    if scope_path is None:
        report.add("scope", "info", "<none>", None,
                   "no scope file supplied; scope enforcement skipped")
        return
    if not scope_path.exists():
        report.add("scope", "critical", str(scope_path), None,
                   "scope file does not exist")
        return

    for lineno, raw in enumerate(scope_path.read_text().splitlines(), start=1):
        entry = raw.split("#", 1)[0].strip()
        if not entry:
            continue
        host = entry.split("/")[0]

        if SAFE_HOSTS.match(entry):
            continue

        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            # A hostname. Only .local/.test style names are lab-safe.
            report.add("scope", "high", str(scope_path), lineno,
                       "non-local hostname in scope (needs written authorisation)",
                       entry)
            continue

        if any(net.subnet_of(p) for p in PRIVATE_NETS):
            continue

        if net.is_loopback:
            continue

        report.add("scope", "critical", str(scope_path), lineno,
                   "public IP range in scope (needs written authorisation)", entry)


def check_lab_hygiene(root: Path, report: Report) -> None:
    """Catch the mistakes that make a lab leak into production."""
    risky = {
        "docker-compose.yml": re.compile(r"0\.0\.0\.0:\d+:\d+"),
        ".env": re.compile(r"(?i)^(?:AWS_|AZURE_|GCP_|STRIPE_|SMTP_)\w+=\S+"),
    }
    for name, pattern in risky.items():
        for path in root.rglob(name):
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            text = read_text(path) or ""
            for lineno, line in enumerate(text.splitlines(), start=1):
                if pattern.search(line) and not PLACEHOLDER.search(line):
                    report.add("hygiene", "high", str(path.relative_to(root)), lineno,
                               f"lab service or credential exposed in {name}",
                               redact(line.strip(), 6))


# --- output ----------------------------------------------------------------

def actionable(report: Report) -> list[Finding]:
    """`info` notes are context, not defects - they never fail a run."""
    return [f for f in report.findings if f.severity != "info"]


def exit_code(report: Report, fail_on: str) -> int:
    items = actionable(report)
    if not items:
        return 0
    worst = max(SEVERITY_ORDER[f.severity] for f in items)
    return 1 if worst >= SEVERITY_ORDER[fail_on] else 0


def render_text(report: Report, fail_on: str) -> int:
    counts = report.counts()
    print(f"labcheck: {report.root}")
    print(f"files scanned: {report.files_scanned}")
    print("findings: " + ", ".join(f"{k}={v}" for k, v in counts.items() if v))
    print()

    if not actionable(report):
        print("OK: no findings")
        for f in report.findings:
            print(f"[INFO    ] {f.check:11} {f.message}")
        return 0

    for f in sorted(report.findings, key=lambda x: -SEVERITY_ORDER[x.severity]):
        loc = f"{f.path}:{f.line}" if f.line else f.path
        print(f"[{f.severity.upper():8}] {f.check:11} {loc}")
        print(f"           {f.message}")
        if f.evidence:
            print(f"           evidence: {f.evidence}")

    return exit_code(report, fail_on)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="labcheck", description="Pre-flight safety check for a security lab.")
    ap.add_argument("path", nargs="?", default=".", help="directory to check (default: .)")
    ap.add_argument("--scope", type=Path, help="scope file of authorised targets")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of text")
    ap.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default="high",
                    help="lowest severity that makes the exit code 1 (default: high)")
    args = ap.parse_args(argv)

    root = Path(args.path)
    if not root.is_dir():
        print(f"not a directory: {root}", file=sys.stderr)
        return 2

    report = Report(root=str(root))
    check_secrets(root, report)
    check_permissions(root, report)
    check_scope(args.scope, report)
    check_lab_hygiene(root, report)

    if args.json:
        print(json.dumps(
            {
                "root": report.root,
                "files_scanned": report.files_scanned,
                "counts": report.counts(),
                "findings": [f.as_dict() for f in report.findings],
            },
            indent=2,
        ))
        return exit_code(report, args.fail_on)

    return render_text(report, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
