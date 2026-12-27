#!/usr/bin/env python3
"""Tests for labcheck.py - run with: python3 -m unittest discover -s tests -v

Each test builds a throwaway directory, so nothing here touches the real repo.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parent.parent / "scripts" / "labcheck.py"


def run(*args: str, cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(TOOL), *args],
        cwd=cwd, capture_output=True, text=True,
    )


class LabcheckTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # --- happy path --------------------------------------------------------
    def test_clean_tree_exits_zero(self) -> None:
        (self.root / "notes.md").write_text("# lab notes\nNothing secret here.\n")
        r = run(".", cwd=self.root)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("OK: no findings", r.stdout)

    def test_placeholders_are_not_reported(self) -> None:
        (self.root / "config.py").write_text(
            'API_KEY = "your-api-key-here"\n'
            'password = "changeme"\n'
        )
        r = run(".", cwd=self.root)
        self.assertEqual(r.returncode, 0, r.stdout)

    # --- secret detection --------------------------------------------------
    def test_aws_key_is_detected_and_redacted(self) -> None:
        secret = "AKIA" + "ABCDEFGHIJKLMNOP"
        (self.root / "leak.txt").write_text(f"aws_key = {secret}\n")
        r = run(".", cwd=self.root)
        self.assertEqual(r.returncode, 1)
        self.assertIn("aws-access-key-id", r.stdout)
        self.assertIn("critical", r.stdout)
        # The full secret must never be echoed back.
        self.assertNotIn(secret, r.stdout)

    def test_private_key_block_is_critical(self) -> None:
        (self.root / "id_rsa").write_text(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
        )
        r = run(".", cwd=self.root)
        self.assertEqual(r.returncode, 1)
        self.assertIn("private-key-block", r.stdout)

    def test_basic_auth_url_is_detected(self) -> None:
        (self.root / "run.sh").write_text("git clone https://bob:hunter2pass@git.lab/x.git\n")
        r = run(".", cwd=self.root)
        self.assertEqual(r.returncode, 1)
        self.assertIn("basic-auth-url", r.stdout)
        self.assertNotIn("hunter2pass", r.stdout)

    # --- permissions -------------------------------------------------------
    def test_world_writable_is_medium(self) -> None:
        target = self.root / "open.txt"
        target.write_text("x\n")
        os.chmod(target, 0o666)
        # medium severity only fails the run when the threshold is medium or lower
        r = run(".", "--fail-on", "medium", cwd=self.root)
        self.assertEqual(r.returncode, 1)
        self.assertIn("world-writable", r.stdout)

    def test_setuid_is_high(self) -> None:
        target = self.root / "helper"
        target.write_text("#!/bin/sh\n")
        os.chmod(target, 0o4755)
        r = run(".", cwd=self.root)
        self.assertEqual(r.returncode, 1)
        self.assertIn("setuid/setgid", r.stdout)

    # --- scope -------------------------------------------------------------
    def test_private_scope_passes(self) -> None:
        (self.root / "scope.txt").write_text(
            "# authorised targets\n127.0.0.1\n10.10.10.0/24\n*.lab.local\n"
        )
        r = run(".", "--scope", "scope.txt", cwd=self.root)
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_public_scope_is_critical(self) -> None:
        (self.root / "scope.txt").write_text("8.8.8.8\n")
        r = run(".", "--scope", "scope.txt", cwd=self.root)
        self.assertEqual(r.returncode, 1)
        self.assertIn("public IP range in scope", r.stdout)

    def test_missing_scope_file_is_critical(self) -> None:
        r = run(".", "--scope", "nope.txt", cwd=self.root)
        self.assertEqual(r.returncode, 1)
        self.assertIn("scope file does not exist", r.stdout)

    # --- hygiene -----------------------------------------------------------
    def test_docker_port_bound_to_all_interfaces(self) -> None:
        (self.root / "docker-compose.yml").write_text(
            "services:\n  dvwa:\n    ports:\n      - 0.0.0.0:8080:80\n"
        )
        r = run(".", cwd=self.root)
        self.assertEqual(r.returncode, 1)
        self.assertIn("lab service or credential exposed", r.stdout)

    # --- interface ---------------------------------------------------------
    def test_json_output_is_parseable(self) -> None:
        (self.root / "leak.txt").write_text("AKIA" + "ABCDEFGHIJKLMNOP" + "\n")
        r = run(".", "--json", cwd=self.root)
        payload = json.loads(r.stdout)
        self.assertEqual(payload["counts"]["critical"], 1)
        self.assertEqual(payload["findings"][0]["check"], "secret")

    def test_fail_on_threshold_raises_exit_code(self) -> None:
        # world-writable = medium; --fail-on high must NOT fail the run.
        target = self.root / "open.txt"
        target.write_text("x\n")
        os.chmod(target, 0o666)
        r = run(".", "--fail-on", "high", cwd=self.root)
        self.assertEqual(r.returncode, 0, r.stdout)
        r2 = run(".", "--fail-on", "medium", cwd=self.root)
        self.assertEqual(r2.returncode, 1)

    def test_json_and_text_agree_on_exit_code(self) -> None:
        """Regression: JSON mode counted `info` notes, text mode did not.

        The same tree and the same --fail-on must produce the same exit code
        whichever output format is selected.
        """
        (self.root / "notes.md").write_text("# lab notes\nNothing secret here.\n")
        text = run(".", "--fail-on", "info", cwd=self.root)
        js = run(".", "--fail-on", "info", "--json", cwd=self.root)
        self.assertEqual(text.returncode, 0, text.stdout)
        self.assertEqual(
            js.returncode, text.returncode,
            f"json exit {js.returncode} != text exit {text.returncode}",
        )

    def test_json_exit_code_still_fails_on_real_finding(self) -> None:
        # The fix must not make JSON mode permissive.
        (self.root / "leak.txt").write_text("AKIA" + "ABCDEFGHIJKLMNOP" + "\n")
        r = run(".", "--json", "--fail-on", "high", cwd=self.root)
        self.assertEqual(r.returncode, 1)

    def test_not_a_directory_is_misuse(self) -> None:
        r = run("does-not-exist", cwd=self.root)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
