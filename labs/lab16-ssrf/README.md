# Lab 16: SSRF — Server-Side Request Forgery (bonus)

**Roadmap:** Phase 3 web / Phase 6 secure code review · **Time:** 2–4 hours · **Points:** 14

> **Bonus lab** (beyond the 24-month plan). SSRF is OWASP **A10:2021** and the single most important web
> vulnerability for *cloud* attacks — it's how attackers reach internal services and steal cloud credentials.
> It wasn't covered in the earlier web lab, so this fills that gap.

## Scenario
Northwind runs a **"Link Preview"** feature — paste a URL and the server fetches it for you. The problem: the
server will fetch **any** URL you give it, including ones that point *back into Northwind's own
infrastructure*. You'll abuse that to reach an internal metadata service, steal cloud IAM credentials, read
local files, and pivot to an internal admin API — all through one innocent-looking input.

## Start the lab
```powershell
cd "C:\Users\S I N O\Downloads\ciber security labs\labs\lab16-ssrf"
docker compose up -d --build
```
The app is at **http://localhost:8090**. Attack it from your browser or `curl`. The interesting endpoint is:
```
http://localhost:8090/preview?url=<the URL the server will fetch>
```

## Read first (about 45 min)
1. What SSRF is (and the cloud-metadata angle): https://portswigger.net/web-security/ssrf
2. SSRF to cloud metadata (169.254.169.254 → IAM creds): https://hackingthe.cloud/aws/exploitation/ec2-metadata-ssrf/
3. OWASP A10:2021 – Server-Side Request Forgery: https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/
4. SSRF filter-bypass cheatsheet (alternate IP encodings — `127.1`, decimal, IPv6): https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Server%20Side%20Request%20Forgery/README.md

## How it works
The `/preview?url=` endpoint fetches whatever URL you pass, server-side. That means *the server* makes the
request — from **inside** the network — so you can reach things you never could directly:
```bash
# the server fetches this for you, from its own network position
curl "http://localhost:8090/preview?url=http://metadata/"
```

---

## Tasks (14 pts)
Flags look like `FLAG{ssrf_..._...}`. Make the server fetch each target and read the flag from the response.

| # | Task | SSRF technique | Pts |
|---|------|----------------|-----|
| 1 | **Reach the internal network.** An internal service is reachable as `http://metadata` (not from your machine, but from the *server*). Fetch it. | basic SSRF | 2 |
| 2 | **Steal cloud credentials.** That's a mock **cloud metadata** service. Browse to the IAM credentials path and grab the secret. | SSRF → IMDS | 3 |
| 3 | **Read a local file.** The fetch supports the `file://` scheme. Read `/srv/secret.txt` off the server. | file:// SSRF | 3 |
| 4 | **Pivot to localhost.** There's an internal admin API on the server's **localhost:9000** — but the app blocks `127.0.0.1`/`localhost`. **Bypass the filter** to reach it. | SSRF filter bypass | 4 |
| 5 | **Which request parameter is vulnerable?** | — | 1 |
| 6 | **Knowledge.** What is the OWASP Top 10 **2021** category ID for SSRF? | — | 1 |

### Hints
<details><summary>Task 2</summary>Real AWS metadata lives under <code>/latest/meta-data/iam/security-credentials/&lt;role&gt;</code>. List the role first: <code>?url=http://metadata/latest/meta-data/iam/security-credentials/</code>, then fetch that role's creds. The flag is the <code>SecretAccessKey</code>.</details>
<details><summary>Task 3</summary><code>?url=file:///srv/secret.txt</code> — the <code>file://</code> scheme makes the server read its own disk.</details>
<details><summary>Task 4</summary>The blocklist only matches the literal strings <code>127.0.0.1</code> and <code>localhost</code>. These all still resolve to localhost and dodge it: <code>http://127.1:9000/</code>, <code>http://0.0.0.0:9000/</code>, <code>http://2130706433:9000/</code> (decimal), <code>http://[::1]:9000/</code>. Blocklists are the wrong way to stop SSRF.</details>

---

## Submitting
In chat: `lab 16 task 1: FLAG{ssrf_internal_...}`, `lab 16 task 5: url`, `lab 16 task 6: A10`, etc.

## Write it up
In `lab16-ssrf/report.md`, write an **SSRF assessment**: the vulnerable feature, each thing you reached
(internal service, cloud IAM creds, local file, localhost admin), the impact (SSRF → cloud account takeover is
a real-world breach pattern), and the fix — **allowlist** destinations (never a blocklist), disable unused URL
schemes (`file://`, `gopher://`), block link-local/metadata IPs, require IMDSv2, and isolate egress. Map it to
OWASP **A10:2021**.

## Reset (new flags)
```powershell
docker compose down; docker compose up -d --build
```
