# Project notes

## cyber-security skill (`.polydev/skills/cyber-security/`)

- **Run its tests:** `cd .polydev/skills/cyber-security && python3 -m unittest discover -s tests -v` (58 tests, ~70s). Uses stdlib `unittest` only — no pytest, no dependencies.
- **Scripts are stdlib-only by design.** The sandbox has no `openssl`, `sha256sum`, `nmap`, `ss`, or readable `/proc/net/tcp`, so every tool in `scripts/` uses pure Python (`hashlib`, `ipaddress`, `secrets`, `re`). Do not add external-binary dependencies.
- **`portcheck` and `webaudit` are artefact auditors, not scanners.** They read a captured `ss -tulpn` inventory / saved HTTP response; neither opens a socket. Do not "improve" them into live probes.
- **`logtriage` compromise detection is order-aware:** a success is only flagged if failures from the same IP occurred at or before it. `test_failure_after_success_is_not_a_compromise` guards this — keep it passing.
- **Real output only.** Every transcript in `scripts/README.md` and `examples/` must be copied from an actual run; verify with a scratch dir in `/tmp` before editing docs.
- **Ethics boundary is load-bearing:** scripts never scan, never touch the network, and `logtriage --format iptables` prints rules without applying them. Keep it that way.
