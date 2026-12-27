# Example 02 — Web App Assessment (OWASP Top 10)

**Pairs with:** Module 09 (Attacks & Offensive Security)
**Target:** OWASP Juice Shop, running locally · **Time:** ~3 hours
**Artefact:** a vulnerability report with reproduction steps, severity, fix, and retest evidence

> Scope: `http://127.0.0.1:3000` only, a deliberately vulnerable app you run yourself. Never point these techniques at a system you do not own or have written authorisation to test.

## Task

Assess a locally hosted OWASP Juice Shop and report three findings across different OWASP categories, each with a reproduction, a root cause, a code-level fix, and a retest proving the fix.

## Method

1. **Stand up the target**, bound to loopback only.
   ```bash
   docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
   ```
2. **Map the surface** — endpoints and auth behaviour.
   ```bash
   curl -s http://127.0.0.1:3000/rest/products/search?q= | head -c 400
   ```
3. **Test injection** on the login endpoint.
4. **Test access control** by requesting another user's object with a valid token.
5. **Test authentication** with a low-volume password spray and observe lockout behaviour.
6. **Write each finding** in the standard form and retest after applying a fix in a local fork.

## Finding 1 — SQL injection in login (A03 Injection)

**Reproduction:**

```
POST /rest/user/login HTTP/1.1
Host: 127.0.0.1:3000
Content-Type: application/json

{"email":"' OR 1=1--","password":"x"}
```

**Response:**

```
HTTP/1.1 200 OK
Content-Type: application/json

{"authentication":{"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...","bid":1,"umail":"admin@juice-sh.op"}}
```

**Impact:** authentication bypass — the attacker becomes the first row in the users table (an administrator) without any credential.

**Root cause:** string-concatenated SQL.

```javascript
// vulnerable
db.query(`SELECT * FROM Users WHERE email = '${email}' AND password = '${hash}'`);
```

**Fix:** parameterised query — the input can never alter query structure.

```javascript
// fixed
db.query('SELECT * FROM Users WHERE email = ? AND password = ?', [email, hash]);
```

**Severity:** Critical — CVSS 9.8 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

**Retest:**

```
{"email":"' OR 1=1--","password":"x"}  ->  HTTP/1.1 401 Unauthorized
normal login with valid credentials    ->  HTTP/1.1 200 OK
```

## Finding 2 — Broken object-level authorization (A01)

**Reproduction:** authenticate as user id 1, then request user id 2's basket.

```
GET /rest/basket/2 HTTP/1.1
Authorization: Bearer <token for user id 1>

HTTP/1.1 200 OK
{"status":"success","data":{"id":2,"UserId":2,"Products":[{"id":9,"name":"Wurst Salat"}]}}
```

**Impact:** any authenticated user reads every other user's basket. In a real app the same pattern exposes invoices, documents, and PII.

**Root cause:** the endpoint checks *authentication* (valid token) and never checks *authorization* (does this object belong to this principal).

```javascript
// vulnerable
const basket = await BasketModel.findByPk(req.params.id);
res.json({ status: 'success', data: basket });
```

**Fix:** enforce ownership server-side on every object read.

```javascript
// fixed
const basket = await BasketModel.findByPk(req.params.id);
if (!basket) return res.sendStatus(404);
if (basket.UserId !== req.user.id) return res.sendStatus(403);
res.json({ status: 'success', data: basket });
```

**Severity:** High — CVSS 8.1 `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`

**Retest:**

```
GET /rest/basket/2 as user 1  ->  HTTP/1.1 403 Forbidden
GET /rest/basket/1 as user 1  ->  HTTP/1.1 200 OK
```

The 403 *and* the unchanged 200 together prove the fix is a real authorization check, not a blanket denial that would break the app.

## Finding 3 — Password spray defeats account lockout (A07)

**Reproduction:** one common password against five known accounts.

```
POST /rest/user/login  x5   (emails: admin@, jim@, bender@, demo@, user@ — password: "12345")
```

**Observed:**

```
5 attempts, 5 distinct accounts, 1 password  ->  0 lockouts, 0 alerts
```

**Impact:** spraying stays under per-account lockout thresholds, so the control that looks present does nothing against this attack pattern.

**Root cause:** lockout is counted per account only; there is no per-source rate limit, no breached-password screening, and no MFA option.

**Fix (layered — no single control is enough):**

```javascript
// per-source rate limit
const limiter = rateLimit({ windowMs: 60_000, max: 5, keyGenerator: req => req.ip });
app.use('/rest/user/login', limiter);

// breached-password screening at registration (k-anonymity API)
if (await isPwned(password)) return res.status(400).json({ error: 'Choose a stronger password' });
```

Plus: MFA on privileged accounts, and an alert on "N failures across M distinct accounts from one source within 10 minutes".

**Severity:** Medium — CVSS 5.3 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`

**Retest:**

```
6th attempt from same source within 60s  ->  HTTP/1.1 429 Too Many Requests
registration with "password123"          ->  HTTP/1.1 400 "Choose a stronger password"
```

## Summary table

| # | Finding | OWASP | Severity | CVSS | Status |
|---|---|---|---|---|---|
| F1 | SQL injection in login | A03 Injection | Critical | 9.8 | Fixed, retested |
| F2 | Broken object-level authorization | A01 Broken Access Control | High | 8.1 | Fixed, retested |
| F3 | Password spray defeats lockout | A07 Auth Failures | Medium | 5.3 | Mitigated, retested |

## What this report demonstrates

- **Authentication ≠ authorization.** F2 passed every "are you logged in" check and still leaked another user's data. This is the most common real-world web finding and the one most often missed.
- **A control can exist and still not work.** F3's lockout was configured; it just did not cover the attack pattern. Testing the *pattern*, not the *setting*, is the job.
- **Retest evidence is mandatory.** Every finding above ends with a status code that changed. A finding without a retest is an opinion.
- **Fix the class, not the instance.** Escaping the quote in F1 would have stopped that payload; parameterising the query stops the category.

## Reporting note

For a real engagement, add: scope and dates, testing window, tools used, out-of-scope items, and a risk rating rationale per finding. The three findings above are the *content*; the report is the container.
