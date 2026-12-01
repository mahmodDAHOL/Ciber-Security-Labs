# Cybersecurity Hands-On Lab Portfolio

**15 self-built, Dockerized security labs** spanning the full offensive **and** defensive spectrum —
network recon, Linux attack & hardening, web (OWASP Top 10), Active Directory, cloud (AWS), Kubernetes,
container escape, DevSecOps (SAST + DAST), and digital forensics. Each lab is a real, runnable environment I
designed, exploited, and then documented in a professional report.

> Built by **Mahmod Aldahol** — BS in IT, hands-on background in Python, Linux, Docker, and ERPNext,
> transitioning into security. Everything here is my own work: the vulnerable environments, the exploitation,
> the detections, the automated grader, and the reports.

---

## What this demonstrates

| Domain | Skills | Labs |
|--------|--------|------|
| **Network & recon** | nmap, service enumeration, cleartext-protocol sniffing (tcpdump) | 01 |
| **Linux** | SSH attacks, SUID/sudo/cron/capabilities privesc, then hardening | 02, 07 |
| **Cryptography / PKI** | hash cracking (John), TLS inspection, building a CA, mutual TLS | 03 |
| **Blue team / SOC** | built a mini-SIEM, detection-as-code, ATT&CK triage, threat hunting | 04, 05 |
| **Web & API** | SQLi, IDOR/BOLA, command injection, path traversal, XSS; OWASP API Top 10 | 06, 08 |
| **Active Directory** | unauth enumeration, password spraying, SMB/LDAP looting, Kerberos recon | 09 |
| **Cloud (AWS)** | S3 misconfig, Secrets Manager / SSM, enumeration with leaked keys | 13 |
| **Containers & Kubernetes** | Docker socket / privileged escape; K8s RBAC abuse + pod-to-node escape | 10, 14 |
| **DevSecOps** | SAST (Bandit), secret scanning (gitleaks), dependency CVEs (pip-audit); **DAST** (Nikto/Wapiti) | 11, 15 |
| **DFIR / forensics** | host timeline, static malware analysis, IOCs, persistence hunting | 12 |
| **Reporting** | 15 professional pentest / incident reports mapped to OWASP & MITRE ATT&CK | all |

Frameworks used throughout: **OWASP Top 10**, **OWASP API Security Top 10**, **MITRE ATT&CK**, **CWE**,
CIS Benchmarks, PICERL incident response.

---

## The labs

| # | Lab | Focus | Key tools |
|---|-----|-------|-----------|
| 01 | Network Recon & Cleartext Protocols | recon, sniffing creds | nmap, tcpdump, ftp |
| 02 | Linux: Break In, Then Harden | SSH brute force, sudo privesc, hardening | hydra, sshd, sudoers |
| 03 | Cryptography, Hashing & TLS/PKI | cracking, certificates, mutual TLS | John, openssl |
| 04 | Build a SOC (SIEM) | log pipeline, detection-as-code, triage | Python, YAML rules, ATT&CK |
| 05 | Threat Hunt | reconstruct a multi-stage intrusion from logs | awk, grep, jq |
| 06 | Web App Hacking (OWASP Top 10) | SQLi, IDOR, cmd injection, path traversal | curl, sqlmap, Burp |
| 07 | Linux Privilege Escalation | SUID, sudo (GTFOBins), cron, capabilities | linPEAS techniques |
| 08 | ERPNext / Frappe Pentest | default creds, guest API, SQLi, BOLA | REST API, SQLi |
| 09 | Active Directory | enumeration, password spraying, SMB/LDAP | kerbrute, ldapsearch, smbclient |
| 10 | Container Escape | docker.sock + privileged escape to host | docker CLI, capsh |
| 11 | DevSecOps Code Review | SAST, secret scanning, dependency CVEs | Bandit, gitleaks, pip-audit |
| 12 | Digital Forensics (DFIR) | timeline, static malware analysis, IOCs | strings, sha256sum, find |
| 13 | Cloud Security (AWS) | S3 misconfig, Secrets Manager, SSM | aws CLI, LocalStack |
| 14 | Kubernetes Security | RBAC abuse, secret theft, pod-to-node escape | kubectl, k3s |
| 15 | DAST (Dynamic Scanning) | scan a running app: headers, cookie, XSS, SQLi | Nikto, Wapiti |

Each lab has its own `README.md` (scenario, tasks, resources) and a `report.md` (my findings write-up).
Full index: [`labs/README.md`](labs/README.md).

---

## How the platform works (I built this too)

This isn't a set of walkthroughs I followed — it's a platform I engineered:

- **Isolated Docker Compose environments** — every lab is multi-container on its own network (vulnerable
  targets + an attack box), reproducible with `docker compose up`.
- **Automated grader** — [`labs/check.py`](labs/check.py) verifies answers *against the live containers*
  (reads flags, replays attacks, computes hashes, checks running config) and records scored progress.
- **Interactive progress tracker** — [`cybersecurity-roadmap.html`](cybersecurity-roadmap.html), a 24-month
  study plan that auto-syncs completion, skills, and interview readiness from the grader's output.

Tech: **Docker / Docker Compose, Python, Bash, Linux, Samba AD, LocalStack (AWS), k3s (Kubernetes),
Flask/SQLite, HTML/JS.**

---

## Reports & interview prep

- Professional write-ups per lab (severity, PoC, impact, remediation, OWASP/ATT&CK mapping) — see each
  lab's `report.md`.
- Interview question bank with worked answers: [`labs/INTERVIEW-PREP.md`](labs/INTERVIEW-PREP.md).

## Contact
Mahmod Aldahol · mahmodaldahol010@gmail.com
