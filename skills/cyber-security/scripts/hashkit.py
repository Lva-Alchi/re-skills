#!/usr/bin/env python3
"""hashkit - hash, salt, verify and crack-demo passwords correctly.

The point of this tool is to make the *cost* of a password hash visible, and to
show the two mistakes that break password storage:

  1. A fast hash (md5/sha1/sha256) used for passwords - billions of guesses/sec.
  2. No per-user salt - identical passwords produce identical digests.

It implements the correct answer (PBKDF2-HMAC-SHA256 with a random salt and an
iteration count stored alongside the digest) and a deliberately naive one, so a
lab can compare them side by side.

Exit codes: 0 = success/match, 1 = no match / verification failed, 2 = misuse.

Usage:
    # correct: salted, iterated, self-describing record
    python3 hashkit.py hash 'Password123'
    python3 hashkit.py hash 'Password123' --iterations 600000
    python3 hashkit.py verify 'Password123' 'pbkdf2_sha256$600000$<salt>$<hash>'

    # demonstrate why salt matters: same password, two records, different digests
    python3 hashkit.py demo-salt 'Password123'

    # demonstrate why speed matters: crack a weak hash from a wordlist
    python3 hashkit.py crack --wordlist words.txt --hash <md5-or-sha256-hex>

    # benchmark: guesses per second for each algorithm
    python3 hashkit.py bench --seconds 1

Record format (Django-compatible shape):
    pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import os
import secrets
import sys
import time
from pathlib import Path

ALGORITHM = "pbkdf2_sha256"
DEFAULT_ITERATIONS = 600_000          # OWASP 2023 guidance for PBKDF2-HMAC-SHA256
MIN_ITERATIONS = 100_000              # below this we warn, we do not refuse
SALT_BYTES = 16

# Weak hashes, for the crack demo only.
WEAK = {
    32: "md5",
    40: "sha1",
    64: "sha256",
}


# --- core ------------------------------------------------------------------

def make_salt(nbytes: int = SALT_BYTES) -> bytes:
    """Cryptographically random salt. Never random.random(), never a counter."""
    return secrets.token_bytes(nbytes)


def hash_password(password: str, iterations: int = DEFAULT_ITERATIONS,
                  salt: bytes | None = None) -> str:
    """Return a self-describing record: algorithm$iterations$salt$hash."""
    salt = salt if salt is not None else make_salt()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "$".join([
        ALGORITHM,
        str(iterations),
        base64.b64encode(salt).decode(),
        base64.b64encode(dk).decode(),
    ])


def parse_record(record: str) -> tuple[int, bytes, bytes]:
    parts = record.split("$")
    if len(parts) != 4 or parts[0] != ALGORITHM:
        raise ValueError(f"unsupported record format (expected {ALGORITHM}$iter$salt$hash)")
    iterations = int(parts[1])
    salt = base64.b64decode(parts[2])
    expected = base64.b64decode(parts[3])
    return iterations, salt, expected


def verify_password(password: str, record: str) -> bool:
    """Constant-time comparison. A plain == leaks timing information."""
    iterations, salt, expected = parse_record(record)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(dk, expected)


def weak_digest(password: str, algo: str) -> str:
    return hashlib.new(algo, password.encode("utf-8")).hexdigest()


def detect_weak_algo(hexdigest: str) -> str | None:
    return WEAK.get(len(hexdigest.strip()))


def needs_rehash(record: str, target: int = DEFAULT_ITERATIONS) -> bool:
    """Iteration counts age. This is the check that keeps a store current."""
    try:
        iterations, _, _ = parse_record(record)
    except (ValueError, IndexError):
        return True
    return iterations < target


# --- commands --------------------------------------------------------------

def cmd_hash(args: argparse.Namespace) -> int:
    if args.iterations < 1:
        print("--iterations must be >= 1", file=sys.stderr)
        return 2
    if args.iterations < MIN_ITERATIONS:
        print(f"warning: {args.iterations} iterations is below current guidance "
              f"({MIN_ITERATIONS}+)", file=sys.stderr)

    start = time.perf_counter()
    record = hash_password(args.password, args.iterations)
    elapsed = time.perf_counter() - start

    print(record)
    print(f"# algorithm={ALGORITHM} iterations={args.iterations} "
          f"time={elapsed * 1000:.1f}ms", file=sys.stderr)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        ok = verify_password(args.password, args.record)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print("MATCH" if ok else "NO MATCH")
    if ok and needs_rehash(args.record, args.iterations):
        print(f"note: record uses fewer than {args.iterations} iterations - rehash on next login",
              file=sys.stderr)
    return 0 if ok else 1


def cmd_demo_salt(args: argparse.Namespace) -> int:
    """Same password twice. Without salt the digests are identical."""
    print("Without salt (the bug):")
    a = weak_digest(args.password, "sha256")
    b = weak_digest(args.password, "sha256")
    print(f"  record 1: {a}")
    print(f"  record 2: {b}")
    print(f"  identical: {a == b}   <- an attacker sees two users with one password\n")

    print("With a per-user salt (the fix):")
    r1 = hash_password(args.password, args.iterations)
    r2 = hash_password(args.password, args.iterations)
    print(f"  record 1: {r1}")
    print(f"  record 2: {r2}")
    print(f"  identical: {r1 == r2}   <- same password, unrelated digests\n")

    print(f"Each guess now costs the attacker {args.iterations} PBKDF2 rounds.")
    return 0


def cmd_crack(args: argparse.Namespace) -> int:
    """Dictionary attack against a WEAK hash, to show how fast that is."""
    target = args.hash.strip().lower()
    algo = detect_weak_algo(target)
    if algo is None:
        print(f"error: {len(target)}-char hash is not a recognised weak digest "
              f"(md5/sha1/sha256). PBKDF2 records are not crackable this way.",
              file=sys.stderr)
        return 2
    if not args.wordlist.exists():
        print(f"no such wordlist: {args.wordlist}", file=sys.stderr)
        return 2

    start = time.perf_counter()
    tried = 0
    with args.wordlist.open("r", errors="replace") as fh:
        for line in fh:
            candidate = line.rstrip("\n")
            if not candidate:
                continue
            tried += 1
            if weak_digest(candidate, algo) == target:
                elapsed = time.perf_counter() - start
                rate = tried / elapsed if elapsed else 0
                print(f"CRACKED: {candidate}")
                print(f"# algo={algo} tried={tried} time={elapsed * 1000:.1f}ms "
                      f"rate={rate:,.0f} guesses/sec")
                return 0

    elapsed = time.perf_counter() - start
    rate = tried / elapsed if elapsed else 0
    print(f"NOT FOUND in {tried} candidates ({rate:,.0f} guesses/sec)")
    return 1


def cmd_bench(args: argparse.Namespace) -> int:
    """Guesses per second: the number that decides whether a breach matters."""
    password = "Password123"
    rounds = args.seconds
    print(f"{'algorithm':<16}{'guesses/sec':>16}{'time per guess':>18}")
    print("-" * 50)

    for algo in ("md5", "sha1", "sha256"):
        start = time.perf_counter()
        n = 0
        while time.perf_counter() - start < rounds:
            weak_digest(password, algo)
            n += 1
        elapsed = time.perf_counter() - start
        rate = n / elapsed
        print(f"{algo:<16}{rate:>16,.0f}{elapsed / n * 1e6:>15,.2f} us")

    for iterations in (100_000, 600_000):
        salt = make_salt()
        start = time.perf_counter()
        n = 0
        while time.perf_counter() - start < rounds:
            hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
            n += 1
        elapsed = time.perf_counter() - start
        rate = n / elapsed
        label = f"pbkdf2 x{iterations // 1000}k"
        print(f"{label:<16}{rate:>16,.0f}{elapsed / n * 1e6:>15,.2f} us")

    print("\nThe gap between the top and bottom rows is the entire argument for a KDF.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hashkit", description="Correct (and deliberately incorrect) password hashing.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    h = sub.add_parser("hash", help="produce a salted PBKDF2 record")
    h.add_argument("password")
    h.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)
    h.set_defaults(func=cmd_hash)

    v = sub.add_parser("verify", help="verify a password against a record")
    v.add_argument("password")
    v.add_argument("record")
    v.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS,
                   help="iteration count considered current, for the rehash warning")
    v.set_defaults(func=cmd_verify)

    d = sub.add_parser("demo-salt", help="show why per-user salt is required")
    d.add_argument("password")
    d.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)
    d.set_defaults(func=cmd_demo_salt)

    c = sub.add_parser("crack", help="dictionary attack a weak hash (lab only)")
    c.add_argument("--hash", required=True)
    c.add_argument("--wordlist", type=Path, required=True)
    c.set_defaults(func=cmd_crack)

    b = sub.add_parser("bench", help="measure guesses per second per algorithm")
    b.add_argument("--seconds", type=float, default=1.0, help="time budget per algorithm")
    b.set_defaults(func=cmd_bench)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
