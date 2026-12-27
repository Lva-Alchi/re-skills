# Module 04 — Cryptography & PKI

## Why this matters

Cryptography is the one control that still works after the perimeter has fallen. It is also the control most often *implemented wrongly* — a home-rolled scheme, a reused salt, an expired certificate, a `--insecure` flag left in a script. This module gives you the working literacy to use it correctly and to recognise misuse in code review.

## Objectives

By the end of this module you can:

- Choose between hashing, symmetric encryption, and asymmetric encryption for a stated requirement.
- Explain why salting defeats rainbow tables and demonstrate it.
- Describe key exchange and why it exists (the problem it solves).
- Build a private CA, issue a certificate, and verify a TLS chain.
- Identify obfuscation and explain why it is not encryption.

## Key concepts

**Hashing.** A one-way, fixed-length digest: SHA-256, SHA-3, BLAKE3. Same input → same output, always; different input → unrelated output (avalanche effect); cannot be reversed. Used for integrity and password storage. **MD5 and SHA-1 are broken** for security purposes — collision attacks are practical.

**Salting.** A unique random value per password, stored alongside the hash, fed into the hash function. Defeats precomputed rainbow tables and stops two users with the same password from having the same hash. *Peppering* adds a secret application-wide value on top.

**Password hashing functions.** Not SHA-256 — use a deliberately slow, memory-hard KDF: **bcrypt**, **scrypt**, **Argon2id**. Their cost factor is the point: they make offline cracking expensive.

**Symmetric encryption.** One shared key: AES-256-GCM (authenticated — gives confidentiality *and* integrity), ChaCha20-Poly1305. Fast, used for bulk data. Problem: key distribution.

**Asymmetric encryption.** Public/private keypair: RSA, ECC (P-256, Ed25519). Encrypt with the public key, decrypt with the private; sign with the private, verify with the public. Solves key distribution and enables signatures. Slow — used to exchange a symmetric key, not to encrypt bulk data.

**Key exchange.** Diffie-Hellman (and ECDHE) lets two parties derive a shared secret over a public channel without ever transmitting it. **Ephemeral** DH (the E in ECDHE) gives *forward secrecy*: a stolen long-term key cannot decrypt past sessions.

**PKI.** Public Key Infrastructure: a **CA** signs certificates binding a public key to an identity. Chain: root CA → intermediate CA → leaf certificate. A certificate carries subject, public key, validity dates, and extensions (SANs, key usage). Revocation via CRL or OCSP. **Private vs public keys** — the private key never leaves its owner; anything signed with it is attributable to it.

**TLS vs SSL.** SSL is deprecated and broken (POODLE, etc.); "SSL" in modern conversation means TLS 1.2/1.3. TLS 1.3 removed legacy ciphers and mandates forward secrecy.

**Obfuscation.** Making code or data hard to *read*: minification, base64, string encryption, packing. It is reversible by design and is not a security control. Malware uses it to slow analysis; defenders deobfuscate.

## Lab — Hash, salt, crack, then build a CA (≈2 hours)

**Goal:** see hashing and PKI from both sides.

Part A — hashing and salting:

```bash
printf 'Password123' | sha256sum
printf 'Password123' | sha256sum          # identical -> identical
printf 'password123' | sha256sum          # one bit different -> unrelated digest

# salting
SALT=$(openssl rand -hex 16)
printf '%s%s' "$SALT" 'Password123' | sha256sum
echo "salt=$SALT"
```

Part B — crack a weak hash to prove why KDFs matter:

```bash
printf 'Password123' > /tmp/wordlist.txt
printf 'Password123' | md5sum                                   # fast, unsalted
hashcat -m 0 -a 0 <md5-from-above> /tmp/wordlist.txt --potfile-disable
```

Part C — private CA and TLS:

```bash
# CA
openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
  -keyout ca.key -out ca.crt -subj "/CN=Lab Root CA/O=Lab"

# leaf
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
  -subj "/CN=web01.lab.local"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 365 -sha256

openssl verify -CAfile ca.crt server.crt
openssl x509 -in server.crt -noout -subject -issuer -dates
```

Part D — serve TLS and verify the chain:

```bash
openssl s_server -accept 8443 -cert server.crt -key server.key -www &
openssl s_client -connect 127.0.0.1:8443 -CAfile ca.crt -verify_return_error </dev/null
```

## Worked example

See [Example 03 — Hashing, salting & PKI workshop](../examples/03-hashing-salting-pki.md) for the complete transcript, including the crack and the chain verification.

Expected output for Part A:

```
$ printf 'Password123' | sha256sum
008c70392e3abfbd0fa47bbc2ed96aa99bd49e159727fcba0f2e6abeb3a9d601
$ printf 'password123' | sha256sum
ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f
```

Two strings differing by one character produce completely unrelated digests — that is the avalanche property. And the first digest is *identical* every time, everywhere: that predictability is exactly why unsalted hashes are crackable.

Expected output for Part B:

```
$ printf 'Password123' | md5sum
42f749ade7f9e195bf475f37a44cafcb
$ hashcat -m 0 -a 0 42f749ade7f9e195bf475f37a44cafcb /tmp/wordlist.txt
42f749ade7f9e195bf475f37a44cafcb:Password123
Status...........: Cracked
```

A one-word list cracks it instantly. MD5 runs billions of guesses per second on a GPU; **bcrypt/Argon2id** run thousands — that gap is the entire argument for KDFs.

Expected output for Part C:

```
$ openssl verify -CAfile ca.crt server.crt
server.crt: OK

$ openssl x509 -in server.crt -noout -subject -issuer -dates
subject=CN = web01.lab.local
issuer=CN = Lab Root CA, O = Lab
notBefore=Jan 12 10:31:00 2026 GMT
notAfter=Jan 12 10:31:00 2027 GMT
```

Expected output for Part D (abridged):

```
$ openssl s_client -connect 127.0.0.1:8443 -CAfile ca.crt -verify_return_error
CONNECTED(00000003)
depth=1 CN = Lab Root CA, O = Lab
verify return code: 0 (ok)
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Server public key is 2048 bit
```

`verify return code: 0 (ok)` is the pass signal. If you see `unable to get local issuer certificate`, the client does not trust your CA — which is precisely the error a user sees for an internal certificate that was never distributed.

## Checkpoint

1. You need to store user passwords. Which primitive, and why not SHA-256?
2. What does forward secrecy protect, and which key exchange property provides it?
3. A vendor sends you a base64-encoded configuration and calls it "encrypted". What do you ask them?

Artefact: the four transcripts, plus a paragraph explaining why the salted hash of the same password differs between two users.

## Common mistakes

- **Using SHA-256 for passwords.** Fast is the opposite of what password storage needs.
- **Reusing one salt for every user.** That is a global salt — rainbow tables come back.
- **Confusing signing with encryption.** Signing proves origin and integrity; it does not hide content.
- **Ignoring certificate expiry.** Expiry is the single most common cause of self-inflicted outages.
- **Trusting obfuscation.** Base64 is encoding. It hides nothing from anyone who cares.

## Next

- **Module 09 — Attacks & Offensive Security** (red track)
- **Module 07 — Hardening & Endpoint Defense** (TLS and protocol hygiene)
