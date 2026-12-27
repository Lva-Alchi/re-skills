#!/usr/bin/env python3
"""Tests for logtriage.py and hashkit.py.

Run with: python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TRIAGE = HERE.parent / "scripts" / "logtriage.py"
HASHKIT = HERE.parent / "scripts" / "hashkit.py"

# A realistic sshd log: brute force from one IP, a success from another IP
# that had also been failing (the compromise signal), plus noise.
AUTH_LOG = """\
Jan  1 00:00:01 lab sshd[100]: Failed password for root from 203.0.113.9 port 40001 ssh2
Jan  1 00:00:02 lab sshd[101]: Failed password for invalid user admin from 203.0.113.9 port 40002 ssh2
Jan  1 00:00:03 lab sshd[102]: Failed password for root from 203.0.113.9 port 40003 ssh2
Jan  1 00:00:04 lab sshd[103]: Invalid user test from 203.0.113.9 port 40004
Jan  1 00:00:05 lab sshd[104]: Failed password for root from 203.0.113.9 port 40005 ssh2
Jan  1 00:00:06 lab sshd[105]: Failed password for root from 203.0.113.9 port 40006 ssh2
Jan  1 00:00:07 lab sshd[106]: Failed password for root from 203.0.113.9 port 40007 ssh2
Jan  1 00:00:08 lab sshd[107]: Failed password for root from 203.0.113.9 port 40008 ssh2
Jan  1 00:00:09 lab sshd[108]: Failed password for root from 203.0.113.9 port 40009 ssh2
Jan  1 00:00:10 lab sshd[109]: Failed password for root from 203.0.113.9 port 40010 ssh2
Jan  1 00:00:11 lab sshd[110]: Failed password for root from 203.0.113.9 port 40011 ssh2
Jan  1 00:00:12 lab sshd[111]: Failed password for alice from 198.51.100.7 port 50001 ssh2
Jan  1 00:00:13 lab sshd[112]: Failed password for alice from 198.51.100.7 port 50002 ssh2
Jan  1 00:00:14 lab sshd[113]: Accepted password for alice from 198.51.100.7 port 50003 ssh2
Jan  1 00:00:15 lab sshd[114]: Accepted password for bob from 10.0.0.5 port 50004 ssh2
"""

CLEAN_LOG = """\
Jan  1 00:00:01 lab sshd[100]: Accepted password for bob from 10.0.0.5 port 40001 ssh2
Jan  1 00:00:02 lab sshd[101]: Accepted password for carol from 10.0.0.6 port 40002 ssh2
Jan  1 00:00:03 lab sshd[102]: Failed password for bob from 10.0.0.5 port 40003 ssh2
"""


def run(script: Path, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(script), *args],
                          capture_output=True, text=True, cwd=cwd)


class TriageTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self.auth = self.dir / "auth.log"
        self.auth.write_text(AUTH_LOG)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_detects_brute_force_and_compromise(self) -> None:
        r = run(TRIAGE, str(self.auth), "--threshold", "5")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("203.0.113.9", r.stdout)
        self.assertIn("COMPROMISE SUSPECTED", r.stdout)
        # alice succeeded from an IP that had been failing
        self.assertIn("alice", r.stdout)

    def test_threshold_above_volume_is_clean(self) -> None:
        r = run(TRIAGE, str(self.auth), "--threshold", "100")
        # still a compromise signal, because alice succeeded after failing
        self.assertEqual(r.returncode, 1)
        self.assertIn("COMPROMISE SUSPECTED", r.stdout)

    def test_clean_log_exits_zero(self) -> None:
        clean = self.dir / "clean.log"
        clean.write_text(CLEAN_LOG)
        r = run(TRIAGE, str(clean), "--threshold", "10")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("CLEAN", r.stdout)

    def test_failure_after_success_is_not_a_compromise(self) -> None:
        """A typo after a normal login must not raise the alarm."""
        log = self.dir / "typo.log"
        log.write_text(
            "Jan  1 00:00:01 lab sshd[1]: Accepted password for bob from 10.0.0.5 port 1 ssh2\n"
            "Jan  1 00:00:05 lab sshd[2]: Failed password for bob from 10.0.0.5 port 2 ssh2\n"
        )
        r = run(TRIAGE, str(log), "--threshold", "10")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("CLEAN", r.stdout)

    def test_json_report_shape(self) -> None:
        r = run(TRIAGE, str(self.auth), "--threshold", "5", "--json")
        payload = json.loads(r.stdout)
        self.assertEqual(payload["verdict"], "COMPROMISE SUSPECTED")
        self.assertEqual(payload["brute_force_candidates"][0]["ip"], "203.0.113.9")
        self.assertEqual(payload["brute_force_candidates"][0]["failures"], 10)
        self.assertEqual(payload["success_after_failure"][0]["user"], "alice")
        self.assertIn("peak_minute", payload["timeline"])

    def test_iptables_output(self) -> None:
        r = run(TRIAGE, str(self.auth), "--threshold", "5", "--format", "iptables")
        self.assertIn("iptables -A INPUT -s 203.0.113.9 -j DROP", r.stdout)

    def test_window_restricts_analysis_to_the_burst(self) -> None:
        """Regression: --window was declared and documented but never used.

        Two dense bursts an hour apart: 6 failures in one minute, then 12 in
        another. With --window 1 only the peak burst may be counted, so only the
        heavier IP is reported as a brute-force candidate.
        """
        log = self.dir / "two_bursts.log"
        lines = []
        for i in range(6):
            lines.append(f"Jan  1 00:00:0{i} lab sshd[{i}]: Failed password for root "
                         f"from 203.0.113.9 port 4000{i} ssh2")
        for i in range(9):
            lines.append(f"Jan  1 01:00:0{i} lab sshd[{i+10}]: Failed password for admin "
                         f"from 198.51.100.7 port 5000{i} ssh2")
        for i in range(3):
            lines.append(f"Jan  1 01:00:1{i} lab sshd[{i+20}]: Failed password for admin "
                         f"from 198.51.100.7 port 5100{i} ssh2")
        log.write_text("\n".join(lines) + "\n")

        wide = run(TRIAGE, str(log), "--threshold", "5", "--json")
        self.assertEqual(len(json.loads(wide.stdout)["brute_force_candidates"]), 2)

        narrow = run(TRIAGE, str(log), "--threshold", "5", "--window", "1", "--json")
        candidates = json.loads(narrow.stdout)["brute_force_candidates"]
        self.assertEqual(len(candidates), 1, candidates)
        self.assertEqual(candidates[0]["ip"], "198.51.100.7")
        self.assertEqual(candidates[0]["failures"], 12)

    def test_window_zero_means_no_filtering(self) -> None:
        plain = run(TRIAGE, str(self.auth), "--threshold", "5", "--json")
        zero = run(TRIAGE, str(self.auth), "--threshold", "5", "--window", "0", "--json")
        self.assertEqual(json.loads(plain.stdout)["brute_force_candidates"],
                         json.loads(zero.stdout)["brute_force_candidates"])

    def test_negative_window_is_misuse(self) -> None:
        r = run(TRIAGE, str(self.auth), "--window", "-1")
        self.assertEqual(r.returncode, 2)

    def test_missing_file_is_misuse(self) -> None:
        r = run(TRIAGE, str(self.dir / "nope.log"))
        self.assertEqual(r.returncode, 2)


class HashkitTest(unittest.TestCase):
    def test_hash_then_verify_roundtrip(self) -> None:
        r = run(HASHKIT, "hash", "Password123", "--iterations", "100000")
        record = r.stdout.strip().splitlines()[0]
        self.assertTrue(record.startswith("pbkdf2_sha256$100000$"))

        ok = run(HASHKIT, "verify", "Password123", record)
        self.assertEqual(ok.returncode, 0)
        self.assertIn("MATCH", ok.stdout)

        bad = run(HASHKIT, "verify", "wrongpassword", record)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("NO MATCH", bad.stdout)

    def test_same_password_different_salt(self) -> None:
        a = run(HASHKIT, "hash", "Password123", "--iterations", "100000").stdout.strip()
        b = run(HASHKIT, "hash", "Password123", "--iterations", "100000").stdout.strip()
        self.assertNotEqual(a, b)
        # both must still verify
        self.assertEqual(run(HASHKIT, "verify", "Password123", a).returncode, 0)
        self.assertEqual(run(HASHKIT, "verify", "Password123", b).returncode, 0)

    def test_demo_salt_shows_the_contrast(self) -> None:
        r = run(HASHKIT, "demo-salt", "Password123", "--iterations", "100000")
        self.assertEqual(r.returncode, 0)
        self.assertIn("identical: True", r.stdout)     # unsalted
        self.assertIn("identical: False", r.stdout)    # salted

    def test_crack_finds_wordlist_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "words.txt"
            wl.write_text("letmein\nhunter2\nPassword123\n")
            target = run(HASHKIT, "hash", "x", "--iterations", "100000")  # warm-up, unused
            self.assertEqual(target.returncode, 0)

            import hashlib
            digest = hashlib.sha256(b"Password123").hexdigest()
            r = run(HASHKIT, "crack", "--hash", digest, "--wordlist", str(wl))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("CRACKED: Password123", r.stdout)

    def test_crack_refuses_pbkdf2_records(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "words.txt"
            wl.write_text("Password123\n")
            record = run(HASHKIT, "hash", "Password123", "--iterations", "100000").stdout.strip()
            r = run(HASHKIT, "crack", "--hash", record, "--wordlist", str(wl))
            self.assertEqual(r.returncode, 2)
            self.assertIn("not a recognised weak digest", r.stderr)

    def test_bad_record_format_is_misuse(self) -> None:
        r = run(HASHKIT, "verify", "x", "garbage")
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
