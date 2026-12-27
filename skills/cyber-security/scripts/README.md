# Scripts

Five working tools that back the labs in this skill. Pure Python 3 standard library — no `pip install`, no external binaries, no network calls. They run anywhere Python 3.10+ runs.

Every script is **read-only or local-only**: nothing here scans a host, sends traffic, or writes outside the paths you name.

| Script | Module | What it does |
|---|---|---|
| [`labcheck.py`](labcheck.py) | 07, 09 | Pre-flight safety check before running a lab: secrets, permissions, scope, hygiene |
| [`logtriage.py`](logtriage.py) | 06, 08 | Triage an auth log for brute force and compromise |
| [`hashkit.py`](hashkit.py) | 04 | Hash/salt/verify passwords correctly, and show why the wrong way fails |
| [`portcheck.py`](portcheck.py) | 07 | Audit a captured service inventory for dangerous exposure |
| [`webaudit.py`](webaudit.py) | 02, 09 | Grade saved HTTP responses on missing security controls |

Tests live in [`../tests/`](../tests/). Run them all:

```bash
cd .polydev/skills/cyber-security
python3 -m unittest discover -s tests -v
```

Expected: `Ran 58 tests ... OK`.

**`--fail-on` defaults differ on purpose.** Each tool fails the run at the severity that matters for its job:

| Script | Default `--fail-on` | Why |
|---|---|---|
| `labcheck.py` | `high` | A safety gate. Medium noise (world-writable scratch files) must not block a lab from starting. |
| `portcheck.py` | `medium` | An exposure audit. A service bound to `0.0.0.0` is the finding, so medium has to fail. |
| `webaudit.py` | `medium` | A header audit. Missing `X-Frame-Options`/`nosniff` is a real defect, not a nitpick. |

Override with `--fail-on low|medium|high|critical` when a stricter or looser gate is wanted.

---

## labcheck.py — is this lab safe to run in?

```bash
python3 scripts/labcheck.py .
python3 scripts/labcheck.py ./lab --scope scope.txt
python3 scripts/labcheck.py ./lab --json --fail-on medium
```

**Checks performed**

| Check | Severity | Catches |
|---|---|---|
| `secret` | critical / high | Private keys, AWS keys, GitHub/Slack tokens, JWTs, basic-auth URLs, hardcoded passwords |
| `permissions` | high / medium / low | setuid/setgid bits, world-writable files, symlinks escaping the lab |
| `scope` | critical / high | Public IP ranges or real hostnames in a scope file |
| `hygiene` | high | `docker-compose` ports bound to `0.0.0.0`, live credentials in `.env` |

**Exit codes:** `0` clean · `1` findings at or above `--fail-on` · `2` misuse.

Secrets are **redacted** in output — the tool shows enough to locate the leak, never enough to use it.

**Real run** — a lab with a leaked key and a bad scope:

```
$ python3 scripts/labcheck.py /tmp/demo2 --scope /tmp/demo2/scope.txt
labcheck: /tmp/demo2
files scanned: 3
findings: high=1, critical=1

[CRITICAL] secret      config/aws.env:1
           aws-access-key-id found in plaintext
           evidence: AKIA************MNOP
[HIGH    ] scope       /tmp/demo2/scope.txt:4
           non-local hostname in scope (needs written authorisation)
           evidence: target.example.com
```

Exit code `1`: a critical finding was present. Note the key is redacted to `AKIA************MNOP` — enough to find the file, not enough to use the credential.

**Scope file format**

```
# authorised targets only
127.0.0.1
10.10.10.0/24
*.lab.local
```

Anything outside RFC1918 / loopback / `.lab` / `.test` is rejected — that is the point of the tool.

---

## logtriage.py — who is attacking, and did they get in?

```bash
python3 scripts/logtriage.py /var/log/auth.log
python3 scripts/logtriage.py auth.log --threshold 5 --json
python3 scripts/logtriage.py auth.log --format iptables
```

**What it answers**

1. Which IPs are failing, and how hard → brute-force candidates
2. Did a success follow those failures → **compromise suspected**
3. Which accounts were targeted → scope of the attempt
4. When did it start, when did it peak → report timeline

**Order matters.** A success is only flagged when failures from the *same IP* happened **at or before** it. A user who logs in and then mistypes a password is noise, not an incident.

**Exit codes:** `0` clean · `1` brute force or compromise · `2` misuse.

**Burst vs trickle.** `--window MINUTES` narrows the brute-force count to the busiest burst: the window starts `MINUTES` before the peak minute and includes that whole minute. A slow trickle spread over hours is a different threat from a burst, and the report should say which one it is. `--window 0` (the default) counts every failure in the file.

```
$ python3 scripts/logtriage.py auth.log --threshold 5 --window 1
```

Use it when a log spans days: without a window, an IP that failed twice a day for a month reaches the threshold and looks like an attack.

**Real run:**

```
$ python3 scripts/logtriage.py /tmp/demo/auth.log --threshold 5
logtriage: /tmp/demo/auth.log
lines=7 parsed=7 failed=6 accepted=1 invalid_users=0

Timeline
  first failure : 2026-01-01T00:00:01
  last failure  : 2026-01-01T00:00:06
  peak          : 6 failures at 00:00

Brute-force candidates
  203.0.113.9           6 failures

Top targeted accounts
  root                  6 failures

!! SUCCESS AFTER FAILURE - treat as compromise until disproven
  2026-01-01T00:00:07  root from 203.0.113.9 (after 6 failures)

VERDICT: COMPROMISE SUSPECTED
```

**Block-list output** (review before applying — never auto-applied):

```
$ python3 scripts/logtriage.py /tmp/demo/auth.log --threshold 5 --format iptables
iptables -A INPUT -s 203.0.113.9 -j DROP   # 6 failed logins
```

**Supported line shapes:** standard `sshd` `Failed password` / `Accepted password` / `Invalid user` lines. Other formats need a regex added to `RE_FAILED` / `RE_ACCEPTED`.

---

## hashkit.py — the cost of a password hash, made visible

```bash
python3 scripts/hashkit.py hash 'Password123'
python3 scripts/hashkit.py verify 'Password123' 'pbkdf2_sha256$600000$...'
python3 scripts/hashkit.py demo-salt 'Password123' --iterations 100000
python3 scripts/hashkit.py crack --hash <md5|sha1|sha256> --wordlist words.txt
python3 scripts/hashkit.py bench --seconds 1
```

**Record format** (Django-compatible shape, so the lesson transfers to real code):

```
pbkdf2_sha256$<iterations>$<salt_base64>$<hash_base64>
```

The record is self-describing: iteration count and salt travel with the digest, so verification never needs a side table.

**Real run — why salt is not optional:**

```
$ python3 scripts/hashkit.py demo-salt 'Password123' --iterations 100000
Without salt (the bug):
  record 1: 008c70392e3abfbd0fa47bbc2ed96aa99bd49e159727fcba0f2e6abeb3a9d601
  record 2: 008c70392e3abfbd0fa47bbc2ed96aa99bd49e159727fcba0f2e6abeb3a9d601
  identical: True   <- an attacker sees two users with one password

With a per-user salt (the fix):
  record 1: pbkdf2_sha256$100000$wLf4utg25VxX9Ta5nfdfOg==$QUBDt5bxiH3VpzVau92xxLEtXYO8MvTuAqcQdvYGjkA=
  record 2: pbkdf2_sha256$100000$JxO100PW3E3vioFpXytO/g==$iwaRazuzE8pTZUThaA9YRotWlhrX8dMR41GjXWLP2eA=
  identical: False   <- same password, unrelated digests

Each guess now costs the attacker 100000 PBKDF2 rounds.
```

**Real run — why the algorithm choice matters:**

```
$ python3 scripts/hashkit.py bench --seconds 0.3
algorithm            guesses/sec    time per guess
--------------------------------------------------
md5                       89,239          11.21 us
sha1                     101,520           9.85 us
sha256                    98,823          10.12 us
pbkdf2 x100k                   9     116,032.90 us
pbkdf2 x600k                   1     694,580.46 us

The gap between the top and bottom rows is the entire argument for a KDF.
```

*(Absolute numbers depend on the machine; the ratio does not. On a GPU, md5 is ~10⁴× faster still.)*

**Exit codes:** `0` success/match · `1` no match / not found · `2` misuse.

**Safety:** `crack` refuses anything that is not a 32/40/64-char weak digest, so it cannot be pointed at a PBKDF2 store. It is a demonstration of cost, not a cracking service.

---

## portcheck.py — what is this box exposing?

```bash
ss -tulpn > inventory.txt
python3 scripts/portcheck.py inventory.txt
python3 scripts/portcheck.py inventory.txt --json --fail-on high
python3 scripts/portcheck.py inventory.csv --format csv
```

It reads an inventory you already captured. It does **not** scan — there is no socket in the code.

**Checks performed**

| Check | Severity | Catches |
|---|---|---|
| `database-exposed` | critical | redis, mysql, postgres, mongo, elasticsearch, memcached reachable off-host |
| `cleartext-credentials` | high | ftp, telnet, pop3, imap, tftp, rlogin |
| `dangerous-service` | high | docker-api (2375/2376), kubelet (10250), smb, nfs, rpcbind |
| `unencrypted-web` | medium | http on a network interface |
| `bound-all-interfaces` | medium | anything listening on `0.0.0.0`/`::` that is not in the lists above |
| `duplicate-bind` | low | the same socket declared twice |
| `unknown-owner` | info | no process column (re-run `ss` with `sudo`) |

**Exit codes:** `0` clean · `1` findings at or above `--fail-on` · `2` misuse.

**Real run:**

```
$ python3 scripts/portcheck.py /tmp/demo3/inv.csv --format csv
portcheck: 4 services
findings: medium=2, critical=1

[CRITICAL] database-exposed       tcp/6379 on 0.0.0.0
           redis is reachable off-host; data stores assume a trusted network and often ship without auth
[MEDIUM  ] bound-all-interfaces   tcp/22 on 0.0.0.0
           listening on 0.0.0.0 instead of loopback; confirm this is intended
[MEDIUM  ] unencrypted-web        tcp/80 on 0.0.0.0
           http served without TLS on a network interface

exposed off-host: 3/4
```

The fourth service (`tcp/22` on `127.0.0.1`) produced nothing — loopback binds are not exposure.

---

## webaudit.py — which security controls are missing?

```bash
curl -sSI https://target.lab > resp.txt
python3 scripts/webaudit.py resp.txt
python3 scripts/webaudit.py resp.txt --json --fail-on high
```

It grades a response you already saved. It makes no request.

**Checks performed**

| Check | Severity | Catches |
|---|---|---|
| `cors` | critical → low | wildcard origin **with** credentials; `ACAO: null`; plain wildcard |
| `missing-header` | high → low | no HSTS, CSP, nosniff, X-Frame-Options, Referrer-Policy, Permissions-Policy |
| `insecure-cookie` | high → medium | cookie without `Secure`, `HttpOnly`, or a safe `SameSite` |
| `weak-header-value` | medium → low | CSP `unsafe-inline`/wildcard, `ALLOW-FROM`, HSTS max-age under a year, version in `Server` |
| `cache` | medium | a response that sets cookies but is cacheable |
| `content-type` | low | text response with no explicit charset |

**Grade:** `A` clean · `B` low only · `C` medium · `D` high · `F` critical.

**Exit codes:** `0` clean at `--fail-on` · `1` findings · `2` misuse.

**Real run** — a response with no security headers at all:

```
$ python3 scripts/webaudit.py /tmp/demo3/resp.txt
webaudit: 1 response(s)
findings: low=4, medium=4, high=4, critical=1

[CRITICAL] cors               [access-control-allow-origin]
           HTTP 200: wildcard origin together with credentials
[HIGH    ] missing-header     [strict-transport-security]
           HTTP 200: no HSTS: the first request can be downgraded to plain HTTP
[HIGH    ] missing-header     [content-security-policy]
           HTTP 200: no CSP: any injected script runs with full page privileges
[HIGH    ] insecure-cookie    [set-cookie]
           HTTP 200: cookie 'sid' cookie can travel over plain HTTP
[HIGH    ] insecure-cookie    [set-cookie]
           HTTP 200: cookie 'sid' cookie is readable from JavaScript (XSS steals it)
[MEDIUM  ] missing-header     [x-content-type-options]
           HTTP 200: no nosniff: browsers may MIME-sniff a response into an active type
[MEDIUM  ] missing-header     [x-frame-options]
           HTTP 200: no framing control: clickjacking is possible
[MEDIUM  ] insecure-cookie    [set-cookie]
           HTTP 200: cookie 'sid' cookie is sent on cross-site requests (CSRF)
[MEDIUM  ] cache              [cache-control]
           HTTP 200: response sets cookies but is cacheable
[LOW     ] missing-header     [referrer-policy]
           HTTP 200: no Referrer-Policy: URLs (and tokens in them) leak to third parties
[LOW     ] missing-header     [permissions-policy]
           HTTP 200: no Permissions-Policy: powerful browser features stay enabled by default
[LOW     ] weak-header-value  [server]
           HTTP 200: Server header exposes a version number; suppress it
[LOW     ] content-type       [content-type]
           HTTP 200: text response without an explicit charset

grade: F
```

Multiple responses in one capture (blank line before each `HTTP/`) are all audited — useful when comparing a before/after fix.

---

## What these scripts deliberately do *not* do

- No network access, no scanning, no exploitation.
- No credential dumping, no key extraction.
- No writes outside the path you pass.
- `logtriage` prints `iptables` rules but never applies them — a human decides.

That boundary is the same one in [`../reference/lab-safety.md`](../reference/lab-safety.md).

## Extending them

Each script is one file with a `main(argv)` entry point and a `cmd_*` function per subcommand, so adding a command means adding one function and one parser block. Add the matching test in `../tests/` and run the suite before trusting the change.
