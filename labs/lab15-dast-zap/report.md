# DAST Scan Report: Northwind Store Web App

| | |
|---|---|
| **Engagement** | Lab 15 — Dynamic Application Security Testing (DAST) |
| **Target** | Northwind Store web app (`http://target`) |
| **Method** | Black-box dynamic scanning — Nikto (passive), Wapiti (active), manual `curl` testing |
| **Access** | None — external, no source code |
| **Tester** | Mahmod Aldahol |
| **Date** | 2026-12-01 |
| **Overall risk** | **High** — a reflected XSS and a SQL injection, plus missing baseline hardening |

> Lab exercise. DAST = testing the *running* app from the outside, the opposite of the SAST I did in Lab 11.
> Everything here was found with no source access.

## 1. Executive summary
I scanned the Northwind Store app as an outside attacker would — no code, just the running site. The app has
two serious bugs: a **reflected XSS** and a **SQL injection**, both through the same `q` search parameter. On
top of that it's missing basic hardening: it leaks its version in the `Server` banner, sets a session cookie
without `HttpOnly`, and sends none of the standard security headers. The XSS plus the `HttpOnly`-less cookie is
a real chain — script injected via XSS can read and steal the session. The fixes are all standard (§4).
One lesson stood out: the automated scanner found the XSS but **missed the SQLi** — I only caught it by testing
by hand, which is why you don't rely on a scanner alone.

## 2. Findings at a glance
| # | Finding | Tool | Severity |
|---|---------|------|----------|
| F-1 | Reflected Cross-Site Scripting (`/search?q=`) | Wapiti | **High** |
| F-2 | SQL injection (`/search?q=`) | manual (scanner missed it) | **High** |
| F-3 | Session cookie without `HttpOnly`/`Secure`/`SameSite` | Nikto | Medium |
| F-4 | Missing security headers (CSP, X-Content-Type-Options, HSTS, …) | Nikto | Medium |
| F-5 | Version/software disclosure in `Server` banner | Nikto | Low |

## 3. Detailed findings

### F-1 — Reflected XSS · High
**Description.** The `/search` page reflects the `q` parameter into the HTML response **unescaped**, so
attacker-supplied script executes in the victim's browser.
**PoC:** Wapiti confirmed it automatically — *"Reflected Cross Site Scripting in http://target/search via
injection in the parameter q"*. Manual: `/search?q=<script>alert(1)</script>` runs in the browser.
**Impact.** Session theft (made worse by F-3), actions as the victim, credential phishing via a crafted link.
**Remediation.** Context-aware output encoding (HTML-escape reflected values); add a **Content-Security-Policy**
(F-4) as defense in depth.

### F-2 — SQL injection · High
**Description.** The search builds SQL by concatenating `q` into the query, so input breaks out of the statement.
**PoC:** `curl "http://target/search?q='"` returns `SQL error: unrecognized token: "'"` — a database error
proves injection. **Note:** the automated scanner did **not** flag this (its signatures didn't match the SQLite
errors); I found it by manual testing.
**Impact.** Database read/extraction (UNION-based), potential auth bypass — depends on the backend.
**Remediation.** **Parameterised queries** / prepared statements; never concatenate input into SQL;
least-privilege DB user; don't return raw SQL errors to the client.

### F-3 — Insecure session cookie · Medium
**Description.** `Set-Cookie: session=...; Path=/` — no `HttpOnly`, `Secure`, or `SameSite`.
**PoC (Nikto):** *"Cookie session created without the httponly flag."*
**Impact.** Without `HttpOnly`, JavaScript (via the XSS in F-1) can read the cookie → **session hijack**.
Without `Secure` it can leak over HTTP; without `SameSite` it's exposed to CSRF.
**Remediation.** `Set-Cookie: session=...; HttpOnly; Secure; SameSite=Lax`.

### F-4 — Missing security headers · Medium
**Description.** The app sends no `Content-Security-Policy`, `X-Content-Type-Options`,
`Strict-Transport-Security`, `Referrer-Policy`, or `Permissions-Policy`.
**PoC (Nikto):** multiple *"Suggested security header missing"* lines.
**Impact.** No CSP = nothing limits the XSS; no `X-Content-Type-Options` = MIME-sniffing; no HSTS = downgrade
to HTTP.
**Remediation.** Set these at the app or reverse-proxy layer; CSP first (it blunts F-1).

### F-5 — Version disclosure · Low
**Description.** `Server: NorthwindStore/1.0 Python/vuln Python/3.11.2` leaks the app and Python versions;
Nikto also flagged the Python version as outdated.
**Impact.** Gives an attacker a CVE roadmap for the exact stack.
**Remediation.** Suppress or genericize the `Server` banner; keep the runtime patched.

## 4. Remediation summary (priority order)
| Priority | Action | Finding |
|----------|--------|---------|
| 1 | Output-encode reflected input + add CSP | F-1, F-4 |
| 2 | Parameterise all SQL; hide DB errors | F-2 |
| 3 | `HttpOnly`/`Secure`/`SameSite` on cookies | F-3 |
| 4 | Full security-header set; suppress banner; patch runtime | F-4, F-5 |
| — | **Pipeline:** run DAST (ZAP/Nikto/Wapiti) against staging post-deploy; pair with SAST on every commit | all |

## 5. Lessons learned
- **DAST finds what's real at runtime.** Headers, cookies, and a *confirmed* reflected XSS — all with no source
  access, exactly what an attacker sees.
- **No single tool is complete.** Wapiti caught the XSS but missed the SQL injection; manual testing caught it.
  You layer DAST + SAST (Lab 11) + manual review, because each misses things the others catch.
- **Bugs chain.** XSS + a cookie without `HttpOnly` + no CSP isn't three small issues — together they're a
  session-hijack path. Report the chain, not just the parts.

> **YOUR NOTES:** where would you put a DAST scan in a CI/CD pipeline, and how is that different from where
> SAST runs? (Good interview answer — ties this to Lab 11.)
