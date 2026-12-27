#!/usr/bin/env python3
"""webaudit - audit saved HTTP responses for missing security controls.

You feed it responses you already captured (curl -i, a browser "Save as", or a
proxy export) and it grades the headers, cookies, CORS policy and TLS hints.

It never makes a request: no scanning, no probing, nothing leaves the box. Point
it at a file, not a host.

Usage:
    curl -sSI https://example.lab > resp.txt
    python3 webaudit.py resp.txt
    python3 webaudit.py resp.txt --json --fail-on high

Multiple responses in one file are separated by a blank line before `HTTP/`.

Exit codes: 0 = clean, 1 = findings, 2 = misuse.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

STATUS_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s+(.*))?$")
HEADER_RE = re.compile(r"^([A-Za-z0-9!#$%&'*+.^_`|~-]+):\s*(.*)$")

# Headers whose absence is a finding, with the severity and the reason.
REQUIRED_HEADERS: list[tuple[str, str, str]] = [
    ("strict-transport-security", "high",
     "no HSTS: the first request can be downgraded to plain HTTP"),
    ("content-security-policy", "high",
     "no CSP: any injected script runs with full page privileges"),
    ("x-content-type-options", "medium",
     "no nosniff: browsers may MIME-sniff a response into an active type"),
    ("x-frame-options", "medium",
     "no framing control: clickjacking is possible"),
    ("referrer-policy", "low",
     "no Referrer-Policy: URLs (and tokens in them) leak to third parties"),
    ("permissions-policy", "low",
     "no Permissions-Policy: powerful browser features stay enabled by default"),
]

# Old/unsafe header values that are worse than useless.
HEADER_VALUE_RULES: list[tuple[str, re.Pattern[str], str, str]] = [
    ("content-security-policy", re.compile(r"(?i)(unsafe-inline|unsafe-eval)"), "medium",
     "CSP allows unsafe-inline/unsafe-eval, which defeats the point"),
    ("content-security-policy", re.compile(r"(?i)(^|;)\s*\*\s*(;|$)"), "medium",
     "CSP uses a wildcard source, which allows any origin"),
    ("x-frame-options", re.compile(r"(?i)^\s*allow-from\b"), "medium",
     "X-Frame-Options: ALLOW-FROM is obsolete and ignored by modern browsers"),
    ("strict-transport-security", re.compile(r"(?i)max-age\s*=\s*(\d+)"), "info", ""),
    ("server", re.compile(r"(?i)\d+\.\d+"), "low",
     "Server header exposes a version number; suppress it"),
    ("x-powered-by", re.compile(r".+"), "low",
     "X-Powered-By advertises the stack; remove it"),
]

# Cookie attributes: (attribute, severity, reason when missing).
COOKIE_RULES: list[tuple[str, str, str]] = [
    ("secure", "high", "cookie can travel over plain HTTP"),
    ("httponly", "high", "cookie is readable from JavaScript (XSS steals it)"),
    ("samesite", "medium", "cookie is sent on cross-site requests (CSRF)"),
]

SAFE_SAMESITE = {"lax", "strict"}


@dataclass
class Response:
    status: int = 0
    reason: str = ""
    headers: dict[str, list[str]] = field(default_factory=dict)
    line: int = 0

    def get(self, name: str) -> str | None:
        values = self.headers.get(name.lower())
        return values[0] if values else None


@dataclass
class Finding:
    check: str
    severity: str
    message: str
    header: str = ""

    def as_dict(self) -> dict:
        return {
            "check": self.check,
            "severity": self.severity,
            "header": self.header,
            "message": self.message,
        }


@dataclass
class Report:
    responses: list[Response] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def add(self, check: str, severity: str, message: str, header: str = "") -> None:
        self.findings.append(Finding(check, severity, message, header))

    def counts(self) -> dict[str, int]:
        c = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            c[f.severity] += 1
        return c


# --- parsing ---------------------------------------------------------------


def parse(text: str) -> list[Response]:
    """Split a captured transcript into HTTP responses (keeps duplicates)."""
    responses: list[Response] = []
    current: Response | None = None

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip("\r")
        status = STATUS_RE.match(line.strip())
        if status:
            current = Response(int(status.group(1)), (status.group(2) or "").strip(), {}, lineno)
            responses.append(current)
            continue
        if current is None:
            continue
        header = HEADER_RE.match(line)
        if header:
            name, value = header.group(1).lower(), header.group(2).strip()
            current.headers.setdefault(name, []).append(value)
    return responses


# --- checks ----------------------------------------------------------------


def check_response(resp: Response, report: Report) -> None:
    where = f"HTTP {resp.status}"

    for name, severity, reason in REQUIRED_HEADERS:
        if resp.get(name) is None:
            report.add("missing-header", severity, f"{where}: {reason}", name)

    for name, pattern, severity, reason in HEADER_VALUE_RULES:
        value = resp.get(name)
        if value is None or not reason:
            continue
        if pattern.search(value):
            report.add("weak-header-value", severity, f"{where}: {reason}", name)

    # HSTS max-age below one year is a soft finding.
    hsts = resp.get("strict-transport-security")
    if hsts:
        m = re.search(r"(?i)max-age\s*=\s*(\d+)", hsts)
        if m and int(m.group(1)) < 31_536_000:
            report.add(
                "weak-header-value", "low",
                f"{where}: HSTS max-age is {m.group(1)}s, below the 1-year recommendation",
                "strict-transport-security",
            )
        if "includesubdomains" not in hsts.lower():
            report.add(
                "weak-header-value", "low",
                f"{where}: HSTS lacks includeSubDomains",
                "strict-transport-security",
            )

    # Cookies.
    for cookie in resp.headers.get("set-cookie", []):
        name = cookie.split("=", 1)[0].strip()
        attrs = {p.strip().lower() for p in cookie.split(";")[1:]}
        attr_names = {a.split("=", 1)[0].strip() for a in attrs}
        for attr, severity, reason in COOKIE_RULES:
            if attr not in attr_names:
                report.add("insecure-cookie", severity,
                           f"{where}: cookie '{name}' {reason}", "set-cookie")
        for a in attrs:
            if a.startswith("samesite="):
                val = a.split("=", 1)[1].strip()
                if val not in SAFE_SAMESITE:
                    report.add("insecure-cookie", "medium",
                               f"{where}: cookie '{name}' uses SameSite={val}", "set-cookie")

    # CORS.
    acao = resp.get("access-control-allow-origin")
    if acao is not None:
        if acao.strip() == "*":
            creds = (resp.get("access-control-allow-credentials") or "").lower() == "true"
            if creds:
                report.add("cors", "critical",
                           f"{where}: wildcard origin together with credentials",
                           "access-control-allow-origin")
            else:
                report.add("cors", "low",
                           f"{where}: wildcard CORS origin (fine only for public data)",
                           "access-control-allow-origin")
        elif acao.strip().lower() == "null":
            report.add("cors", "high",
                       f"{where}: ACAO 'null' is matchable from sandboxed iframes",
                       "access-control-allow-origin")

    # Cacheable responses that carry auth-ish content.
    cache = (resp.get("cache-control") or "").lower()
    if resp.status in (200, 201) and "no-store" not in cache and "private" not in cache:
        if resp.get("set-cookie") or resp.get("authorization"):
            report.add("cache", "medium",
                       f"{where}: response sets cookies but is cacheable",
                       "cache-control")

    if resp.status >= 500:
        report.add("error-status", "info", f"{where}: server error page in the capture", "")
    if resp.get("content-type") and "charset" not in (resp.get("content-type") or "").lower() \
            and "text/" in (resp.get("content-type") or "").lower():
        report.add("content-type", "low",
                   f"{where}: text response without an explicit charset", "content-type")


# --- output ----------------------------------------------------------------


def actionable(report: Report) -> list[Finding]:
    return [f for f in report.findings if f.severity != "info"]


def exit_code(report: Report, fail_on: str) -> int:
    worst = max((SEVERITY_ORDER[f.severity] for f in actionable(report)), default=-1)
    return 1 if worst >= SEVERITY_ORDER[fail_on] else 0


def grade(report: Report) -> str:
    counts = report.counts()
    if counts["critical"]:
        return "F"
    if counts["high"]:
        return "D"
    if counts["medium"]:
        return "C"
    if counts["low"]:
        return "B"
    return "A"


def render_text(report: Report, fail_on: str) -> int:
    counts = report.counts()
    print(f"webaudit: {len(report.responses)} response(s)")
    print("findings: " + (", ".join(f"{k}={v}" for k, v in counts.items() if v) or "none"))
    print()

    if not report.findings:
        print("OK: no findings")
        print(f"grade: {grade(report)}")
        return 0

    for f in sorted(report.findings, key=lambda x: -SEVERITY_ORDER[x.severity]):
        head = f" [{f.header}]" if f.header else ""
        print(f"[{f.severity.upper():8}] {f.check:18}{head}")
        print(f"           {f.message}")

    print()
    print(f"grade: {grade(report)}")
    return exit_code(report, fail_on)


def render_json(report: Report, fail_on: str) -> int:
    payload = {
        "responses": [
            {"status": r.status, "reason": r.reason, "line": r.line,
             "header_count": sum(len(v) for v in r.headers.values())}
            for r in report.responses
        ],
        "findings": [f.as_dict() for f in report.findings],
        "counts": report.counts(),
        "grade": grade(report),
    }
    print(json.dumps(payload, indent=2))
    return exit_code(report, fail_on)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="webaudit",
        description="Audit captured HTTP responses for missing security controls.",
    )
    parser.add_argument("capture", type=Path, help="file with saved HTTP response(s)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--fail-on", choices=list(SEVERITY_ORDER), default="medium",
        help="lowest severity that makes the run fail (default: medium)",
    )
    args = parser.parse_args(argv)

    if not args.capture.is_file():
        print(f"webaudit: not a file: {args.capture}", file=sys.stderr)
        return 2

    try:
        text = args.capture.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"webaudit: {exc}", file=sys.stderr)
        return 2

    responses = parse(text)
    if not responses:
        print(f"webaudit: no HTTP response found in {args.capture}", file=sys.stderr)
        return 2

    report = Report(responses=responses)
    for resp in responses:
        check_response(resp, report)

    return render_json(report, args.fail_on) if args.json else render_text(report, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
