"""Tests for portcheck.py and webaudit.py.

Both tools are pure auditors: they read a captured artefact and never touch the
network. Every test therefore runs against a temp file, which also keeps the
suite safe to run anywhere.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
PORTCHECK = SCRIPTS / "portcheck.py"
WEBAUDIT = SCRIPTS / "webaudit.py"


def run(script: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
    )


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, name: str, content: str) -> Path:
        path = self.dir / name
        path.write_text(content)
        return path


# --- portcheck -------------------------------------------------------------


class PortcheckTest(Base):
    def test_loopback_only_inventory_is_clean(self) -> None:
        inv = self.write("inv.csv", "tcp,22,127.0.0.1,sshd\n")
        r = run(PORTCHECK, str(inv), "--format", "csv")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OK: no findings", r.stdout)

    def test_exposed_database_is_critical(self) -> None:
        inv = self.write("inv.csv", "tcp,6379,0.0.0.0,redis-server\n")
        r = run(PORTCHECK, str(inv), "--format", "csv")
        self.assertEqual(r.returncode, 1)
        self.assertIn("database-exposed", r.stdout)
        self.assertIn("CRITICAL", r.stdout)

    def test_database_on_loopback_is_not_flagged(self) -> None:
        inv = self.write("inv.csv", "tcp,6379,127.0.0.1,redis-server\n")
        r = run(PORTCHECK, str(inv), "--format", "csv")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("database-exposed", r.stdout)

    def test_telnet_is_cleartext_credentials(self) -> None:
        inv = self.write("inv.csv", "tcp,23,0.0.0.0,telnetd\n")
        r = run(PORTCHECK, str(inv), "--format", "csv")
        self.assertIn("cleartext-credentials", r.stdout)
        self.assertEqual(r.returncode, 1)

    def test_docker_api_exposed_is_high(self) -> None:
        inv = self.write("inv.csv", "tcp,2375,0.0.0.0,dockerd\n")
        r = run(PORTCHECK, str(inv), "--format", "csv")
        self.assertIn("dangerous-service", r.stdout)
        self.assertIn("docker-api", r.stdout)

    def test_http_on_network_interface_is_medium(self) -> None:
        inv = self.write("inv.csv", "tcp,80,0.0.0.0,nginx\n")
        r = run(PORTCHECK, str(inv), "--format", "csv")
        self.assertIn("unencrypted-web", r.stdout)

    def test_unknown_owner_is_info_and_does_not_fail(self) -> None:
        inv = self.write("inv.csv", "tcp,9999,127.0.0.1,\n")
        r = run(PORTCHECK, str(inv), "--format", "csv")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("unknown-owner", r.stdout)

    def test_duplicate_bind_is_low(self) -> None:
        inv = self.write("inv.csv", "tcp,22,127.0.0.1,sshd\ntcp,22,127.0.0.1,sshd\n")
        r = run(PORTCHECK, str(inv), "--format", "csv")
        self.assertIn("duplicate-bind", r.stdout)

    def test_ss_output_is_parsed_with_process(self) -> None:
        ss = self.write(
            "ss.txt",
            "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            'tcp   LISTEN 0      128    0.0.0.0:6379       0.0.0.0:*    users:(("redis-server",pid=42,fd=6))\n',
        )
        r = run(PORTCHECK, str(ss))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("database-exposed", r.stdout)
        self.assertIn("6379", r.stdout)

    def test_ss_udp_without_process_column(self) -> None:
        ss = self.write(
            "ss.txt",
            "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
            "udp   UNCONN 0      0      127.0.0.53:53      0.0.0.0:*\n",
        )
        r = run(PORTCHECK, str(ss))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("unknown-owner", r.stdout)

    def test_json_output_is_parseable(self) -> None:
        inv = self.write("inv.csv", "tcp,6379,0.0.0.0,redis\n")
        r = run(PORTCHECK, str(inv), "--format", "csv", "--json")
        payload = json.loads(r.stdout)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(payload["exposed_count"], 1)
        self.assertEqual(payload["counts"]["critical"], 1)
        self.assertEqual(payload["services"][0]["port"], 6379)

    def test_fail_on_threshold_above_worst_passes(self) -> None:
        inv = self.write("inv.csv", "tcp,80,0.0.0.0,nginx\n")
        r = run(PORTCHECK, str(inv), "--format", "csv", "--fail-on", "critical")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("unencrypted-web", r.stdout)

    def test_missing_file_is_misuse(self) -> None:
        r = run(PORTCHECK, str(self.dir / "nope.txt"))
        self.assertEqual(r.returncode, 2)

    def test_empty_inventory_is_misuse(self) -> None:
        inv = self.write("inv.txt", "\n\n")
        r = run(PORTCHECK, str(inv))
        self.assertEqual(r.returncode, 2)

    def test_bad_csv_port_is_misuse(self) -> None:
        inv = self.write("inv.csv", "tcp,notaport,0.0.0.0\n")
        r = run(PORTCHECK, str(inv), "--format", "csv")
        self.assertEqual(r.returncode, 2)


# --- webaudit --------------------------------------------------------------

HARDENED = """\
HTTP/1.1 200 OK
Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'self'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Permissions-Policy: geolocation=()
Content-Type: text/html; charset=utf-8
Cache-Control: no-store
Set-Cookie: sid=abc; Secure; HttpOnly; SameSite=Lax
"""


class WebauditTest(Base):
    def test_hardened_response_grades_a(self) -> None:
        cap = self.write("resp.txt", HARDENED)
        r = run(WEBAUDIT, str(cap))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OK: no findings", r.stdout)
        self.assertIn("grade: A", r.stdout)

    def test_missing_csp_is_high(self) -> None:
        cap = self.write("resp.txt", HARDENED.replace(
            "Content-Security-Policy: default-src 'self'\n", ""))
        r = run(WEBAUDIT, str(cap))
        self.assertEqual(r.returncode, 1)
        self.assertIn("missing-header", r.stdout)
        self.assertIn("content-security-policy", r.stdout)
        self.assertIn("grade: D", r.stdout)

    def test_wildcard_cors_with_credentials_is_critical(self) -> None:
        cap = self.write("resp.txt", HARDENED
                         + "Access-Control-Allow-Origin: *\n"
                         + "Access-Control-Allow-Credentials: true\n")
        r = run(WEBAUDIT, str(cap))
        self.assertIn("cors", r.stdout)
        self.assertIn("CRITICAL", r.stdout)
        self.assertIn("grade: F", r.stdout)

    def test_cookie_without_attributes_is_flagged(self) -> None:
        cap = self.write("resp.txt", HARDENED.replace(
            "Set-Cookie: sid=abc; Secure; HttpOnly; SameSite=Lax",
            "Set-Cookie: sid=abc"))
        r = run(WEBAUDIT, str(cap))
        self.assertIn("insecure-cookie", r.stdout)
        self.assertEqual(r.stdout.count("insecure-cookie"), 3)

    def test_weak_csp_unsafe_inline_is_medium(self) -> None:
        cap = self.write("resp.txt", HARDENED.replace(
            "Content-Security-Policy: default-src 'self'",
            "Content-Security-Policy: default-src 'self' 'unsafe-inline'"))
        r = run(WEBAUDIT, str(cap))
        self.assertIn("weak-header-value", r.stdout)
        self.assertIn("unsafe-inline", r.stdout)

    def test_short_hsts_max_age_is_low(self) -> None:
        cap = self.write("resp.txt", HARDENED.replace(
            "max-age=31536000; includeSubDomains", "max-age=300"))
        r = run(WEBAUDIT, str(cap))
        self.assertIn("below the 1-year recommendation", r.stdout)
        self.assertIn("includeSubDomains", r.stdout)

    def test_server_version_leak_is_low(self) -> None:
        cap = self.write("resp.txt", HARDENED + "Server: nginx/1.18.0\n")
        r = run(WEBAUDIT, str(cap))
        self.assertIn("version number", r.stdout)
        self.assertEqual(r.returncode, 0, "low alone must not fail the default run")

    def test_multiple_responses_in_one_capture(self) -> None:
        cap = self.write("resp.txt", HARDENED + "\n" + HARDENED.replace(
            "Content-Security-Policy: default-src 'self'\n", ""))
        r = run(WEBAUDIT, str(cap), "--json")
        payload = json.loads(r.stdout)
        self.assertEqual(len(payload["responses"]), 2)
        self.assertEqual(payload["counts"]["high"], 1)

    def test_json_output_shape(self) -> None:
        cap = self.write("resp.txt", HARDENED)
        r = run(WEBAUDIT, str(cap), "--json")
        payload = json.loads(r.stdout)
        self.assertEqual(payload["grade"], "A")
        self.assertEqual(payload["responses"][0]["status"], 200)

    def test_no_http_response_is_misuse(self) -> None:
        cap = self.write("resp.txt", "just some text\n")
        r = run(WEBAUDIT, str(cap))
        self.assertEqual(r.returncode, 2)

    def test_missing_file_is_misuse(self) -> None:
        r = run(WEBAUDIT, str(self.dir / "nope.txt"))
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
