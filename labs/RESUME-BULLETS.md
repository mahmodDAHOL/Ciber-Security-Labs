# Resume bullets — from the lab portfolio

Copy the bullets that fit the role you're applying to. Keep only what's true for you, trim to 4–6 bullets per
entry, and swap in real numbers/links. Lead with the role you want (SOC, Pentest, or Cloud) and emphasize that
section. Everything here maps to work in this repo, so you can defend every bullet in an interview.

---

## Projects — headline entry (put this on every version of the resume)

**Cybersecurity Hands-On Lab Portfolio** — *self-directed · 2026* · [github.com/mahmodDAHOL/Ciber-Security-Labs]
- Designed, built, and solved **15 containerized security labs** (Docker Compose) spanning offensive and
  defensive security: network recon, Linux/AD/cloud/container/Kubernetes attacks, web (SAST + DAST), SIEM
  detection, threat hunting, and DFIR — **202/202** self-graded points.
- Engineered an **automated Python grading engine** that validates answers against live containers (reads flags,
  replays attacks, computes hashes, checks running config) and an interactive progress tracker.
- Authored **15 professional security reports** (finding, severity, proof-of-concept, impact, remediation)
  mapped to **OWASP Top 10, OWASP API Top 10, MITRE ATT&CK, and CWE**.

---

## Offensive / Penetration Testing

- Exploited the **OWASP Top 10** against custom vulnerable web apps — SQL injection (auth bypass + UNION data
  exfiltration), **IDOR / Broken Access Control**, OS command injection, path traversal, and reflected XSS —
  and documented each with remediation (parameterized queries, object-level authz, safe file handling).
- Assessed a real **ERPNext/Frappe** deployment for **OWASP API Security Top 10** issues: default admin
  credentials, unauthenticated API endpoints, SQL injection, and **BOLA (API1)**.
- Performed **Active Directory** attacks against a domain controller: unauthenticated user enumeration
  (kerbrute), **password spraying**, SMB share looting, and LDAP-based attack-path recon with
  ldapsearch/smbclient.
- Executed **Linux privilege escalation** (SUID, sudo/GTFOBins, cron, capabilities), **container escape** to
  the host (Docker socket + privileged container), and a **Kubernetes RBAC abuse → pod-to-node escape**
  (hostPath) — full cluster-node compromise.
- Conducted **AWS cloud enumeration** from leaked credentials — discovered a public S3 bucket, exfiltrated a
  database backup, and pulled secrets from Secrets Manager and SSM Parameter Store (aws CLI).

## Defensive / SOC / Blue Team

- Built a **mini-SIEM in Python** that ingests auth logs, applies **detection-as-code** (YAML threshold
  rules), and raises alerts — including a brute-force detector (ATT&CK **T1110**) and sudo/privesc detection.
- Performed **threat hunting / intrusion reconstruction**, building a timeline and kill chain from noisy logs
  (recon → web shell → credential access → persistence → exfiltration) and producing IOCs.
- Ran a **DFIR investigation** on a compromised Linux host: log-based timeline, locating dropped malware,
  **static malware analysis** (strings, hashing, decoding), IOC generation, and persistence hunting
  (uid-0 backdoor accounts, malicious cron).
- Hardened a Linux server (SSH key-only auth, disabled root login, `MaxAuthTries`, least-privilege sudo,
  file-permission fixes) and verified the fixes live.

## Cloud / DevSecOps

- Integrated a **DevSecOps scanning pipeline** on a vulnerable Python codebase: **SAST** (Bandit), **secret
  scanning across git history** (gitleaks), and **dependency CVE scanning / SCA** (pip-audit); performed
  manual secure code review (insecure deserialization, command injection).
- Assessed **AWS** security (S3 public-access misconfig, Secrets Manager, SSM) and **Kubernetes** security
  (over-permissioned RBAC, secrets in ConfigMaps/env, missing Pod Security) and mapped findings to least
  privilege and the shared responsibility model.
- Recommended container/K8s hardening: CIS Docker Benchmark, drop `--privileged`, least-capability,
  **Pod Security Standards / admission control** to block hostPath + privileged pods.

---

## Skills line (ATS keywords)

**Offensive:** penetration testing, OWASP Top 10, SQL injection, XSS, IDOR/BOLA, command injection, privilege
escalation, Active Directory, Kerberos, password spraying, container escape, Kubernetes, cloud enumeration ·
**Defensive:** SIEM, detection engineering, threat hunting, incident response, DFIR, malware analysis, MITRE
ATT&CK, log analysis · **Cloud/DevSecOps:** AWS (S3, IAM, Secrets Manager, SSM), Kubernetes (RBAC, Pod
Security), SAST, SCA, secret scanning, CI/CD security · **Tools:** nmap, Burp Suite, sqlmap, John the Ripper,
Impacket, kerbrute, kubectl, Bandit, gitleaks, pip-audit, Wireshark/tcpdump, Docker · **Languages/OS:** Python,
Bash, Linux, SQL · **Frameworks:** OWASP, MITRE ATT&CK, CWE, NIST/PICERL incident response, CIS Benchmarks

---

## How to tailor (quick guide)
- **SOC Analyst / Blue Team role:** lead with the Defensive section + the SIEM/DFIR bullets; keep 2–3 offensive
  bullets to show you understand attacks.
- **Junior Pentester / Red Team:** lead with Offensive; keep the reporting bullet prominent (reports are the
  real deliverable) and 1–2 blue-team bullets.
- **Cloud Security:** lead with Cloud/DevSecOps + the AWS, container, and Kubernetes bullets.
- Add real metrics where you can ("15 labs," "202/202 lab points," "15 reports") — concrete numbers beat
  adjectives.
- Link the GitHub repo and 2–3 flagship `report.md` files directly.
