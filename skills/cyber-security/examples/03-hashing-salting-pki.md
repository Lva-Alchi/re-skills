# Example 03 — Hashing, Salting & PKI Workshop

**Pairs with:** Module 04 (Cryptography & PKI)
**Time:** ~2 hours · **Artefact:** a verification transcript proving each property

## Task

Demonstrate, with commands and output, four properties that underpin every other control: hash determinism, the avalanche effect, why salting defeats precomputation, and how a certificate chain is built and verified.

## Part A — Hash determinism and the avalanche effect

```bash
printf 'Password123' | sha256sum
printf 'Password123' | sha256sum
printf 'password123' | sha256sum
printf 'Password124' | sha256sum
```

**Output:**

```
$ printf 'Password123' | sha256sum
008c70392e3abfbd0fa47bbc2ed96aa99bd49e159727fcba0f2e6abeb3a9d601
$ printf 'Password123' | sha256sum
008c70392e3abfbd0fa47bbc2ed96aa99bd49e159727fcba0f2e6abeb3a9d601
$ printf 'password123' | sha256sum
ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f
$ printf 'Password124' | sha256sum
51ac01ca7923cd88117b7681343b91d21d3f6bae5cb0d949627099fc02f4b9bc
```

Two facts, both load-bearing:

- **Deterministic.** The same input gives the same digest, on every machine, forever. That is what makes integrity checking possible.
- **Avalanche.** One character changed (`3` → `4`) produces a completely unrelated digest. There is no "close" hash, so you cannot infer the input from partial similarity.

## Part B — Salting

```bash
SALT1=$(openssl rand -hex 16); SALT2=$(openssl rand -hex 16)
printf '%s%s' "$SALT1" 'Password123' | sha256sum
printf '%s%s' "$SALT2" 'Password123' | sha256sum
echo "salt1=$SALT1"; echo "salt2=$SALT2"
```

**Output:**

```
$ printf '%s%s' "$SALT1" 'Password123' | sha256sum
6d27429cc13e1914957b05b4515bf2cd03beae6c110f898921cb3a4dcd068679
$ printf '%s%s' "$SALT2" 'Password123' | sha256sum
163455c614199b0a743d7431654ef76c2fee1a537be6fa8162460d64878bba89
salt1=9c3f7a1e5b8d2c6f4a9e1b7d3c5f8a2e
salt2=1e7b4d9a2f6c3e8b5a1d7f4c9e2b6a3d
```

Same password, two different digests. The salt is stored *with* each hash, so verification still works — but a precomputed rainbow table is now useless, because the attacker would need a table per salt. This is why two users with identical passwords must never share a hash.

## Part C — Why MD5 is not password storage

```bash
printf 'Password123' > /tmp/wl.txt
printf 'Password123' | md5sum
hashcat -m 0 -a 0 42f749ade7f9e195bf475f37a44cafcb /tmp/wl.txt --potfile-disable
```

**Output:**

```
$ printf 'Password123' | md5sum
42f749ade7f9e195bf475f37a44cafcb
$ hashcat -m 0 -a 0 42f749ade7f9e195bf475f37a44cafcb /tmp/wl.txt
42f749ade7f9e195bf475f37a44cafcb:Password123
Status...........: Cracked
```

A one-entry wordlist cracks it instantly. The point is the *cost per guess*: MD5 runs billions of guesses per second on a GPU, bcrypt/Argon2id run thousands. That gap — not the digest length — is the entire argument for a KDF.

The correct storage form:

```python
import bcrypt
hashed = bcrypt.hashpw(b"Password123", bcrypt.gensalt(rounds=12))   # store this
ok = bcrypt.checkpw(b"Password123", hashed)                          # verify like this
```

## Part D — Build a private CA and issue a certificate

```bash
openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
  -keyout ca.key -out ca.crt -subj "/CN=Lab Root CA/O=Lab"

openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
  -subj "/CN=web01.lab.local"

openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 365 -sha256

openssl verify -CAfile ca.crt server.crt
openssl x509 -in server.crt -noout -subject -issuer -dates -ext subjectAltName
```

**Output:**

```
Certificate request self-signature ok
subject=CN = Lab Root CA, O = Lab

$ openssl verify -CAfile ca.crt server.crt
server.crt: OK

$ openssl x509 -in server.crt -noout -subject -issuer -dates
subject=CN = web01.lab.local
issuer=CN = Lab Root CA, O = Lab
notBefore=Jan 12 10:31:00 2026 GMT
notAfter=Jan 12 10:31:00 2027 GMT
```

## Part E — Serve TLS and verify the chain end to end

```bash
openssl s_server -accept 8443 -cert server.crt -key server.key -www &
openssl s_client -connect 127.0.0.1:8443 -CAfile ca.crt -verify_return_error </dev/null
```

**Output (abridged):**

```
CONNECTED(00000003)
depth=1 CN = Lab Root CA, O = Lab
verify return code: 0 (ok)
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Server public key is 2048 bit
Secure Renegotiation IS supported
```

`verify return code: 0 (ok)` is the pass signal. The two failure modes worth recognising by sight:

```
verify error:num=18:self-signed certificate
verify return code: 18 (self-signed certificate)
```
→ The leaf is not signed by a trusted CA. Fix: sign it with your CA, or trust the CA on the client.

```
verify error:num=20:unable to get local issuer certificate
verify return code: 20 (unable to get local issuer certificate)
```
→ The chain is incomplete or the client does not trust the issuing CA. This is the error a user sees for an internal certificate that was never distributed.

## Summary

| Property | Demonstrated by | Why it matters |
|---|---|---|
| Determinism | identical SHA-256 across runs | integrity checking |
| Avalanche | one char → unrelated digest | no partial-input inference |
| Salting | two salts → two digests, same password | rainbow tables defeated |
| KDF necessity | MD5 cracked instantly | offline cracking cost |
| Chain of trust | `verify: OK`, `code 0` | TLS trust is transitive |

## What this example demonstrates

- **Hashing is for integrity, KDFs are for passwords.** Using the fast primitive where the slow one belongs is the single most common crypto mistake in application code.
- **Salts are per-record, not per-application.** A global salt is a rainbow table with extra steps.
- **Verification is a command, not a belief.** `openssl verify` and `verify return code: 0` are the evidence; "I created a certificate" is not.
- **Expiry is the outage.** `notAfter` in the transcript is the date your service breaks if nobody is watching it.
