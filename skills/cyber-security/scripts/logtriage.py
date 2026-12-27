#!/usr/bin/env python3
"""logtriage - triage an authentication log for signs of compromise.

Reads sshd-style auth logs (or any log with similar lines) and answers the
questions a SOC analyst asks first:

  1. Who is failing to log in, and how hard?      -> brute-force candidates
  2. Did anyone succeed from a failing source?    -> likely compromise
  3. Which accounts were targeted?                -> scope of the attempt
  4. When did it start and peak?                  -> timeline for the report

Exit codes: 0 = nothing suspicious, 1 = findings above threshold, 2 = misuse.

Usage:
    python3 logtriage.py /var/log/auth.log
    python3 logtriage.py auth.log --threshold 5 --window 10
    python3 logtriage.py auth.log --json > triage.json
    python3 logtriage.py auth.log --format iptables   # block-list output

Supported line shapes (the common sshd ones):
    Jan  1 00:00:01 host sshd[123]: Failed password for root from 1.2.3.4 port 22 ssh2
    Jan  1 00:00:02 host sshd[124]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2
    Jan  1 00:00:03 host sshd[125]: Accepted password for alice from 5.6.7.8 port 22 ssh2
    Jan  1 00:00:04 host sshd[126]: Invalid user test from 1.2.3.4 port 22
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from pathlib import Path

# --- parsing ---------------------------------------------------------------

RE_FAILED = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
RE_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
RE_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
RE_DISCONNECT = re.compile(r"Disconnected from (?:invalid user )?(?P<user>\S+)? ?(?P<ip>\S+)?")
RE_TIMESTAMP = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


@dataclass
class Event:
    kind: str          # failed | accepted | invalid
    user: str
    ip: str
    port: int | None
    ts: datetime | None
    line_no: int


@dataclass
class Triage:
    path: str
    total_lines: int = 0
    parsed: int = 0
    failed: list[Event] = field(default_factory=list)
    accepted: list[Event] = field(default_factory=list)
    invalid: list[Event] = field(default_factory=list)

    # --- derived views -----------------------------------------------------
    def fails_by_ip(self) -> Counter:
        return Counter(e.ip for e in self.failed)

    def fails_by_user(self) -> Counter:
        return Counter(e.user for e in self.failed)

    def brute_force_ips(self, threshold: int, window: int = 0) -> list[tuple[str, int]]:
        """IPs at or above `threshold` failures.

        `window` > 0 narrows the count to the busiest N-minute burst: the clock
        starts at the peak minute and only failures inside that span are counted.
        A slow trickle spread over hours is not the same threat as a burst, and
        the SOC report needs to say which one it is.
        """
        if window <= 0:
            return [(ip, n) for ip, n in self.fails_by_ip().most_common() if n >= threshold]

        stamps = [e.ts for e in self.failed if e.ts is not None]
        if not stamps:
            return [(ip, n) for ip, n in self.fails_by_ip().most_common() if n >= threshold]

        per_minute = Counter(ts.replace(second=0) for ts in stamps)
        peak = per_minute.most_common(1)[0][0]
        start = peak - timedelta(minutes=window)
        end = peak + timedelta(minutes=1)   # inclusive of the whole peak minute

        in_window = Counter(
            e.ip for e in self.failed
            if e.ts is not None and start <= e.ts < end
        )
        return [(ip, n) for ip, n in in_window.most_common() if n >= threshold]

    def successful_after_failure(self) -> list[dict]:
        """A success that followed failures from the same IP is the strongest signal.

        Order matters. A normal user who mistypes a password once and then gets in
        is noise; an IP that fails 200 times and then succeeds is a compromise.
        Only failures at or before the success timestamp are counted.
        """
        out = []
        for e in self.accepted:
            if e.ts is None:
                continue
            prior = [
                f for f in self.failed
                if f.ip == e.ip and f.ts is not None and f.ts <= e.ts
            ]
            if not prior:
                continue
            out.append({
                "ip": e.ip,
                "user": e.user,
                "timestamp": e.ts.isoformat(),
                "prior_failures": len(prior),
                "first_failure": min(f.ts for f in prior).isoformat(),
            })
        return out

    def timeline(self) -> dict:
        if not self.failed:
            return {}
        stamps = [e.ts for e in self.failed if e.ts]
        if not stamps:
            return {}
        per_minute = Counter(ts.strftime("%H:%M") for ts in stamps)
        peak_minute, peak_count = per_minute.most_common(1)[0]
        return {
            "first_failure": min(stamps).isoformat(),
            "last_failure": max(stamps).isoformat(),
            "peak_minute": peak_minute,
            "peak_failures_in_minute": peak_count,
        }

    def distinct_source_ips(self) -> int:
        return len(self.fails_by_ip())


def parse_timestamp(line: str, year: int) -> datetime | None:
    m = RE_TIMESTAMP.match(line)
    if not m:
        return None
    try:
        parts = m.group("ts").split()
        month = MONTHS[parts[0]]
        day = int(parts[1])
        hh, mm, ss = (int(x) for x in parts[2].split(":"))
        return datetime(year, month, day, hh, mm, ss)
    except (KeyError, ValueError, IndexError):
        return None


def parse(path: Path, year: int) -> Triage:
    result = Triage(path=str(path))
    with path.open("r", errors="replace") as fh:
        for lineno, line in enumerate(fh, start=1):
            result.total_lines += 1
            ts = parse_timestamp(line, year)

            if m := RE_FAILED.search(line):
                result.failed.append(Event("failed", m["user"], m["ip"], int(m["port"]), ts, lineno))
                result.parsed += 1
            elif m := RE_ACCEPTED.search(line):
                result.accepted.append(Event("accepted", m["user"], m["ip"], int(m["port"]), ts, lineno))
                result.parsed += 1
            elif m := RE_INVALID.search(line):
                result.invalid.append(Event("invalid", m["user"], m["ip"], None, ts, lineno))
                result.parsed += 1
    return result


# --- output ----------------------------------------------------------------

def build_report(t: Triage, threshold: int, window: int = 0) -> dict:
    brute = t.brute_force_ips(threshold, window)
    compromised = t.successful_after_failure()
    return {
        "log": t.path,
        "lines": t.total_lines,
        "parsed_events": t.parsed,
        "failed_logins": len(t.failed),
        "accepted_logins": len(t.accepted),
        "invalid_users": len(t.invalid),
        "distinct_attacking_ips": t.distinct_source_ips(),
        "brute_force_candidates": [{"ip": ip, "failures": n} for ip, n in brute],
        "top_targeted_users": [{"user": u, "failures": n} for u, n in t.fails_by_user().most_common(5)],
        "success_after_failure": compromised,
        "timeline": t.timeline(),
        "verdict": "COMPROMISE SUSPECTED" if compromised
                   else "BRUTE FORCE" if brute
                   else "CLEAN",
    }


def render_text(report: dict) -> None:
    print(f"logtriage: {report['log']}")
    print(f"lines={report['lines']} parsed={report['parsed_events']} "
          f"failed={report['failed_logins']} accepted={report['accepted_logins']} "
          f"invalid_users={report['invalid_users']}")
    print()

    tl = report["timeline"]
    if tl:
        print("Timeline")
        print(f"  first failure : {tl['first_failure']}")
        print(f"  last failure  : {tl['last_failure']}")
        print(f"  peak          : {tl['peak_failures_in_minute']} failures at {tl['peak_minute']}")
        print()

    if report["brute_force_candidates"]:
        print("Brute-force candidates")
        for row in report["brute_force_candidates"]:
            print(f"  {row['ip']:<18} {row['failures']:>4} failures")
        print()

    if report["top_targeted_users"]:
        print("Top targeted accounts")
        for row in report["top_targeted_users"]:
            print(f"  {row['user']:<18} {row['failures']:>4} failures")
        print()

    if report["success_after_failure"]:
        print("!! SUCCESS AFTER FAILURE - treat as compromise until disproven")
        for row in report["success_after_failure"]:
            print(f"  {row['timestamp']}  {row['user']} from {row['ip']} "
                  f"(after {row['prior_failures']} failures)")
        print()

    print(f"VERDICT: {report['verdict']}")


def render_iptables(report: dict) -> None:
    """Emit ready-to-review block rules. Never auto-applied - a human runs them."""
    for row in report["brute_force_candidates"]:
        print(f"iptables -A INPUT -s {row['ip']} -j DROP   # {row['failures']} failed logins")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="logtriage", description="Triage an auth log for compromise signals.")
    ap.add_argument("logfile", type=Path, help="path to auth.log / secure")
    ap.add_argument("--threshold", type=int, default=10,
                    help="failures from one IP before it counts as brute force (default: 10)")
    ap.add_argument("--window", type=int, default=0, metavar="MINUTES",
                    help="only count failures within MINUTES before the peak minute "
                         "(0 = no filtering, default: 0)")
    ap.add_argument("--year", type=int, default=datetime.now().year,
                    help="year for syslog timestamps (they omit it)")
    ap.add_argument("--json", action="store_true", help="machine-readable report")
    ap.add_argument("--format", choices=["text", "iptables"], default="text",
                    help="text report or iptables block rules")
    args = ap.parse_args(argv)

    if not args.logfile.exists():
        print(f"no such file: {args.logfile}", file=sys.stderr)
        return 2
    if args.threshold < 1:
        print("--threshold must be >= 1", file=sys.stderr)
        return 2
    if args.window < 0:
        print("--window must be >= 0", file=sys.stderr)
        return 2

    triage = parse(args.logfile, args.year)
    report = build_report(triage, args.threshold, args.window)

    if args.json:
        print(json.dumps(report, indent=2))
    elif args.format == "iptables":
        render_iptables(report)
    else:
        render_text(report)

    return 1 if report["verdict"] != "CLEAN" else 0


if __name__ == "__main__":
    sys.exit(main())
