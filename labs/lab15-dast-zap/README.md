# Lab 15: DAST — Dynamic Scanning of a Running Web App

**Roadmap:** Phase 6 (AppSec — DAST / OWASP ZAP) · **Time:** 2–4 hours · **Points:** 14

## Scenario
In Lab 11 you did **SAST** — reading source code to find bugs. This is the other half: **DAST (Dynamic
Application Security Testing)** — attacking a **running** app from the outside, like a real attacker (or a
CI/CD security gate) would, with no source access. You'll scan a live, vulnerable web app and interpret what
the scanners find.

> The industry-standard DAST tool is **OWASP ZAP**. This lab uses two lighter scanners that teach the same
> skill and run instantly — **Nikto** (server/header/misconfig scanner) and **Wapiti** (active vuln scanner
> that finds SQLi/XSS) — plus manual testing with `curl`. The read-first covers ZAP so you know it too.

## Start the lab
```powershell
cd "C:\Users\S I N O\Downloads\ciber security labs\labs\lab15-dast-zap"
docker compose up -d --build
docker exec -it lab15-scanner bash
```
The vulnerable app is at **`http://target`** (only reachable from the scanner box). You have `nikto`, `wapiti`,
`curl`, and `jq`.

## Read first (about 45 min)
1. DAST vs SAST — what dynamic scanning is and when to use it: https://owasp.org/www-community/Vulnerability_Scanning_Tools
2. OWASP ZAP (the industry-standard DAST tool) — getting started: https://www.zaproxy.org/getting-started/
3. Nikto web scanner: https://github.com/sullo/nikto
4. Wapiti web vulnerability scanner: https://wapiti-scanner.github.io/

## Scanner cheat sheet
```bash
# Nikto — server banner, missing security headers, cookie flags, outdated software
nikto -h http://target

# Wapiti — active scan that actually tests parameters for SQLi / XSS
wapiti -u http://target/ -m sql,xss --flush-session -f txt -o /tmp/report.txt ; cat /tmp/report.txt

# Manual dynamic testing with curl (inspect responses the way a scanner does)
curl -s -D - http://target/ -o /dev/null          # response headers (banner, cookie, missing headers)
curl -s "http://target/search?q='"                # inject a quote -> watch for a database error
```

---

## Tasks (14 pts)
Run the scans, read the output, and submit each answer.

| # | Task | Tool | Pts |
|---|------|------|-----|
| 1 | **Version disclosure.** The `Server` banner leaks the web app's version. What is it? | Nikto / `curl -D -` | 2 |
| 2 | **Insecure cookie.** The session cookie is set without a key security flag. Which flag is missing? | Nikto / `curl` | 2 |
| 3 | **Missing security header.** Name **one** security header the scan reports as not set. | Nikto | 2 |
| 4 | **Active vulnerability.** Run Wapiti. What **vulnerability class** does it confirm in the app? | Wapiti | 3 |
| 5 | **Injection point.** Both that vuln *and* a SQL injection go through the **same parameter**. Inject a `'` into it and you'll see a database error. Which parameter is it? | Wapiti + `curl` | 3 |
| 6 | **Knowledge.** What does **DAST** stand for? | — | 2 |

### Hints
<details><summary>Task 2</summary>Nikto says "Cookie session created without the <strong>httponly</strong> flag." Without HttpOnly, JavaScript (e.g. via the XSS in Task 4) can read the cookie and steal the session.</details>
<details><summary>Task 4/5</summary>Wapiti reports "Reflected Cross Site Scripting ... via injection in the parameter <code>q</code>." Then <code>curl -s "http://target/search?q='"</code> returns a SQL error — same parameter, second bug.</details>

**Bonus (not graded):** this whole lab maps to Lab 06 (you *found* these bugs by reading code there; here a
scanner finds them dynamically). Note which findings DAST catches that SAST misses, and vice versa — that's the
"why you need both" argument.

---

## Submitting
In chat: `lab 15 task 1: 1.0`, `lab 15 task 4: XSS`, `lab 15 task 6: dynamic application security testing`, etc.

## Write it up
In `lab15-dast-zap/report.md`, write a **DAST scan report**: the findings (version disclosure, missing headers,
insecure cookie, reflected XSS, SQL injection), their risk, and the fixes — set security headers
(CSP, X-Content-Type-Options, HSTS), `HttpOnly`/`Secure`/`SameSite` cookies, suppress the version banner,
output-encode reflected input, and use parameterized queries. Note where you'd put a DAST scan in a CI/CD
pipeline (post-deploy, against a staging URL) vs. SAST (on every commit).

## Reset
```powershell
docker compose down; docker compose up -d --build
```
