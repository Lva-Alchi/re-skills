#!/usr/bin/env python3
"""portcheck - audit an exposed-service inventory against a hardening policy.

Reads a *captured* inventory (the output of `ss -tulpn`, or CSV) and flags
services that should not be reachable from outside the box.

It never scans, never opens a socket and never touches the network: you paste in
what `ss` already told you. That keeps the tool usable in a lab and harmless
against anything you do not own.

Usage:
    ss -tulpn > inventory.txt
    python3 portcheck.py inventory.txt
    python3 portcheck.py inventory.txt --json
    python3 portcheck.py inventory.txt --fail-on high

CSV format (--format csv), one service per line, '#' comments allowed:
    proto,port,bind,process
    tcp,22,0.0.0.0,sshd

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

# A bind address that only accepts local connections.
LOOPBACK = {"127.0.0.1", "::1", "localhost", "ip6-localhost"}

# Protocols that send credentials in the clear: critical on any interface.
CLEARTEXT_CREDENTIALS = {
    21: "ftp", 23: "telnet", 69: "tftp", 110: "pop3",
    143: "imap", 512: "rexec", 513: "rlogin", 514: "rsh",
}

# Plain HTTP: normal on loopback, a downgrade exposure on a network interface.
UNENCRYPTED_WEB = {80: "http", 8080: "http-alt"}

# Data stores that assume a trusted network and ship with weak/no auth.
DATABASES = {
    1433: "mssql", 3306: "mysql", 5432: "postgres", 5984: "couchdb",
    6379: "redis", 9042: "cassandra", 9200: "elasticsearch",
    11211: "memcached", 27017: "mongodb",
}

# Management/orchestration endpoints that hand over the host when exposed.
DANGEROUS = {
    111: "rpcbind", 139: "netbios", 445: "smb", 2049: "nfs",
    2375: "docker-api (plaintext)", 2376: "docker-api",
    6443: "kubernetes-api", 10250: "kubelet-api",
}

PROCESS_RE = re.compile(r'\(\("([^"]+)"')


@dataclass
class Service:
    proto: str
    port: int
    bind: str
    process: str = ""
    state: str = "LISTEN"
    line: int = 0

    @property
    def exposed(self) -> bool:
        """True when the socket is reachable from something other than this host."""
        b = self.bind.strip().strip("[]")
        if not b:
            return True
        if b in LOOPBACK or b.startswith("127."):
            return False
        return True

    @property
    def label(self) -> str:
        return f"{self.proto}/{self.port} on {self.bind}"


@dataclass
class Finding:
    check: str
    severity: str
    message: str
    service: Service | None = None

    def as_dict(self) -> dict:
        return {
            "check": self.check,
            "severity": self.severity,
            "message": self.message,
            "proto": self.service.proto if self.service else None,
            "port": self.service.port if self.service else None,
            "bind": self.service.bind if self.service else None,
            "process": self.service.process if self.service else None,
        }


@dataclass
class Report:
    services: list[Service] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def add(self, check: str, severity: str, message: str, service: Service | None = None) -> None:
        self.findings.append(Finding(check, severity, message, service))

    def counts(self) -> dict[str, int]:
        c = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            c[f.severity] += 1
        return c


# --- parsing ---------------------------------------------------------------


def parse_ss(text: str) -> list[Service]:
    """Parse `ss -tulpn` output. Tolerates a missing Process column and headers."""
    out: list[Service] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(("Netid", "State", "#")):
            continue
        tokens = line.split()
        if len(tokens) < 5:
            continue
        proto, state = tokens[0].lower(), tokens[1].upper()
        if proto not in {"tcp", "udp", "raw", "sctp"}:
            continue
        local = tokens[4]
        if ":" not in local:
            continue
        bind, _, port_s = local.rpartition(":")
        try:
            port = int(port_s)
        except ValueError:
            continue
        process = ""
        if len(tokens) > 6:
            m = PROCESS_RE.search(tokens[6])
            if m:
                process = m.group(1)
        out.append(Service(proto, port, bind, process, state, lineno))
    return out


def parse_csv(text: str) -> list[Service]:
    """Parse `proto,port,bind[,process]` lines."""
    out: list[Service] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        if parts[0].lower() == "proto":  # header row
            continue
        if len(parts) < 3:
            raise ValueError(f"line {lineno}: expected proto,port,bind[,process]")
        try:
            port = int(parts[1])
        except ValueError as exc:
            raise ValueError(f"line {lineno}: port is not a number: {parts[1]!r}") from exc
        process = parts[3] if len(parts) > 3 else ""
        out.append(Service(parts[0].lower(), port, parts[2], process, "LISTEN", lineno))
    return out


def load_inventory(path: Path, fmt: str) -> list[Service]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return parse_csv(text) if fmt == "csv" else parse_ss(text)


# --- checks ----------------------------------------------------------------


def check_services(report: Report) -> None:
    seen: dict[tuple[str, int, str], Service] = {}

    for svc in report.services:
        key = (svc.proto, svc.port, svc.bind.strip("[]"))
        if key in seen:
            report.add(
                "duplicate-bind", "low",
                f"{svc.label} is declared twice (lines {seen[key].line} and {svc.line})",
                svc,
            )
        else:
            seen[key] = svc

        if svc.port in CLEARTEXT_CREDENTIALS:
            report.add(
                "cleartext-credentials", "high",
                f"{CLEARTEXT_CREDENTIALS[svc.port]} sends credentials unencrypted "
                f"({'reachable off-host' if svc.exposed else 'loopback only'})",
                svc,
            )

        if svc.port in DATABASES and svc.exposed:
            report.add(
                "database-exposed", "critical",
                f"{DATABASES[svc.port]} is reachable off-host; data stores assume a "
                f"trusted network and often ship without auth",
                svc,
            )

        if svc.port in DANGEROUS and svc.exposed:
            report.add(
                "dangerous-service", "high",
                f"{DANGEROUS[svc.port]} exposed off-host",
                svc,
            )

        if svc.port in UNENCRYPTED_WEB and svc.exposed:
            report.add(
                "unencrypted-web", "medium",
                f"{UNENCRYPTED_WEB[svc.port]} served without TLS on a network interface",
                svc,
            )

        if svc.exposed and svc.port not in (
            set(CLEARTEXT_CREDENTIALS) | set(DATABASES) | set(DANGEROUS)
            | set(UNENCRYPTED_WEB)
        ):
            report.add(
                "bound-all-interfaces", "medium",
                f"listening on {svc.bind} instead of loopback; confirm this is intended",
                svc,
            )

        if not svc.process:
            report.add(
                "unknown-owner", "info",
                "no process owner in the inventory; re-run with sudo to attribute it",
                svc,
            )


# --- output ----------------------------------------------------------------


def actionable(report: Report) -> list[Finding]:
    """Findings that describe a real problem (info is context, not a failure)."""
    return [f for f in report.findings if f.severity != "info"]


def exit_code(report: Report, fail_on: str) -> int:
    worst = max((SEVERITY_ORDER[f.severity] for f in actionable(report)), default=-1)
    return 1 if worst >= SEVERITY_ORDER[fail_on] else 0


def render_text(report: Report, fail_on: str) -> int:
    counts = report.counts()
    print(f"portcheck: {len(report.services)} services")
    print("findings: " + (", ".join(f"{k}={v}" for k, v in counts.items() if v) or "none"))
    print()

    if not report.findings:
        print("OK: no findings")
        return 0

    for f in sorted(report.findings, key=lambda x: -SEVERITY_ORDER[x.severity]):
        where = f.service.label if f.service else "-"
        print(f"[{f.severity.upper():8}] {f.check:22} {where}")
        print(f"           {f.message}")

    exposed = [s for s in report.services if s.exposed]
    print()
    print(f"exposed off-host: {len(exposed)}/{len(report.services)}")
    return exit_code(report, fail_on)


def render_json(report: Report, fail_on: str) -> int:
    payload = {
        "services": [
            {
                "proto": s.proto, "port": s.port, "bind": s.bind,
                "process": s.process, "state": s.state, "exposed": s.exposed,
            }
            for s in report.services
        ],
        "findings": [f.as_dict() for f in report.findings],
        "counts": report.counts(),
        "exposed_count": sum(1 for s in report.services if s.exposed),
    }
    print(json.dumps(payload, indent=2))
    return exit_code(report, fail_on)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="portcheck",
        description="Audit a captured service inventory (ss output or CSV).",
    )
    parser.add_argument("inventory", type=Path, help="file holding the inventory")
    parser.add_argument("--format", choices=["ss", "csv"], default="ss")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--fail-on", choices=list(SEVERITY_ORDER), default="medium",
        help="lowest severity that makes the run fail (default: medium)",
    )
    args = parser.parse_args(argv)

    if not args.inventory.is_file():
        print(f"portcheck: not a file: {args.inventory}", file=sys.stderr)
        return 2

    try:
        services = load_inventory(args.inventory, args.format)
    except (ValueError, OSError) as exc:
        print(f"portcheck: {exc}", file=sys.stderr)
        return 2

    if not services:
        print(f"portcheck: no services parsed from {args.inventory}", file=sys.stderr)
        return 2

    report = Report(services=services)
    check_services(report)
    return render_json(report, args.fail_on) if args.json else render_text(report, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
