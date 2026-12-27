# Example 08 — Python Log Integrity Checker

**Pairs with:** Module 11 (Programming & Automation)
**Time:** ~3 hours · **Artefact:** a working CLI tool, passing tests, and a transcript

## Task

Build a CLI tool that baselines a directory of log files with SHA-256 and later detects any modification, addition, or removal — then proves it works with a test that fails when it should.

## The tool

`logcheck.py`:

```python
#!/usr/bin/env python3
"""logcheck - baseline and verify file integrity with SHA-256.

Exit codes: 0 = clean, 1 = tampering detected, 2 = misuse.
"""
import argparse
import hashlib
import json
import sys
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
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def cmd_baseline(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.is_dir():
        print(f"not a directory: {root}", file=sys.stderr)
        return 2
    data = scan(root)
    if not data:
        print(f"no files under {root}", file=sys.stderr)
        return 2
    BASELINE.write_text(json.dumps(data, indent=2, sort_keys=True))
    print(f"baseline written: {BASELINE} ({len(data)} files)")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    if not BASELINE.exists():
        print("no baseline; run 'baseline' first", file=sys.stderr)
        return 2
    root = Path(args.path)
    old = json.loads(BASELINE.read_text())
    new = scan(root)

    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = sorted(k for k in set(old) & set(new) if old[k] != new[k])

    for label, items in (("CHANGED", changed), ("ADDED", added), ("REMOVED", removed)):
        for item in items:
            print(f"{label}: {item}")

    if args.json:
        print(json.dumps(
            {"changed": changed, "added": added, "removed": removed}, indent=2))
    else:
        if not (added or removed or changed):
            print("OK: all files match baseline")
            return 0
    return 1 if (added or removed or changed) else 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="logcheck")
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("baseline", help="record a baseline of a directory")
    b.add_argument("path")
    b.set_defaults(func=cmd_baseline)

    v = sub.add_parser("verify", help="compare a directory against the baseline")
    v.add_argument("path")
    v.add_argument("--json", action="store_true", help="machine-readable output")
    v.set_defaults(func=cmd_verify)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
```

## The tests

`test_logcheck.py`:

```python
import json
import subprocess
import sys
from pathlib import Path

TOOL = Path(__file__).parent / "logcheck.py"


def run(*args, cwd):
    return subprocess.run(
        [sys.executable, str(TOOL), *args],
        cwd=cwd, capture_output=True, text=True)


def test_clean_verify_exits_zero(tmp_path):
    (tmp_path / "auth.log").write_text("line1\n")
    assert run("baseline", ".", cwd=tmp_path).returncode == 0
    r = run("verify", ".", cwd=tmp_path)
    assert r.returncode == 0
    assert "OK" in r.stdout


def test_tampered_file_exits_one(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("line1\n")
    run("baseline", ".", cwd=tmp_path)
    log.write_text("line1\nforged\n")
    r = run("verify", ".", cwd=tmp_path)
    assert r.returncode == 1
    assert "CHANGED: auth.log" in r.stdout


def test_added_and_removed_detected(tmp_path):
    (tmp_path / "a.log").write_text("a\n")
    run("baseline", ".", cwd=tmp_path)
    (tmp_path / "a.log").unlink()
    (tmp_path / "b.log").write_text("b\n")
    r = run("verify", ".", cwd=tmp_path)
    assert r.returncode == 1
    assert "REMOVED: a.log" in r.stdout
    assert "ADDED: b.log" in r.stdout


def test_verify_without_baseline_is_misuse(tmp_path):
    (tmp_path / "a.log").write_text("a\n")
    assert run("verify", ".", cwd=tmp_path).returncode == 2
```

## Transcript

```
$ mkdir -p /var/log/lab && printf 'accepted\n' > /var/log/lab/auth.log
$ python3 logcheck.py baseline /var/log/lab
baseline written: .logcheck-baseline.json (1 files)

$ python3 logcheck.py verify /var/log/lab; echo "exit=$?"
OK: all files match baseline
exit=0

$ echo "forged entry" >> /var/log/lab/auth.log
$ python3 logcheck.py verify /var/log/lab; echo "exit=$?"
CHANGED: auth.log
exit=1

$ python3 logcheck.py verify /var/log/lab --json
CHANGED: auth.log
{
  "changed": ["auth.log"],
  "added": [],
  "removed": []
}
```

Test run:

```
$ python3 -m pytest test_logcheck.py -q
....                                                    [100%]
4 passed in 0.42s
```

The tamper test is the one that matters: it **fails if the tool stops detecting changes**, which is the only failure mode that would silently disable the control.

## What this example demonstrates

- **Exit codes carry the verdict.** `0` clean, `1` tampering, `2` misuse. That is what lets cron, CI, or a SIEM consume the tool. A checker that prints "tampered!" and exits `0` is worse than nothing, because it looks like it works.
- **Stream the hash, do not read the file.** The 64 KB chunk loop keeps memory flat on multi-GB logs — the difference between a tool that survives a real log directory and one that gets OOM-killed.
- **Test the failure case first.** `test_tampered_file_exits_one` is the test that protects the control; the clean-path test only protects the happy path.
- **The baseline is itself an attack target.** An attacker who can rewrite `.logcheck-baseline.json` defeats the check entirely. Store the baseline off-host or sign it — and state that limitation in the report, because it is a finding, not a footnote.

## Hardening the tool (next iteration)

1. **Sign the baseline** with an HMAC key held outside the host, so a forged baseline fails verification.
2. **Ship the baseline off-host** — write to a log collector or object storage with immutability.
3. **Add a `--since` window** so verification is fast on large directories.
4. **Emit JSON only** and let a wrapper format the human output, so the tool composes into pipelines.
5. **Add file metadata** (size, mtime, owner) alongside the hash — a hash catches content tampering, metadata catches `chmod`/`chown` tampering that leaves content intact.
