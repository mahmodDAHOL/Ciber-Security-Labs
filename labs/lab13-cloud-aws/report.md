# Cloud Security Assessment: Northwind AWS Account

| | |
|---|---|
| **Engagement** | Lab 13 — AWS cloud security assessment (leaked-credential scenario) |
| **Target** | Northwind AWS account (S3, Secrets Manager, SSM) — emulated on LocalStack |
| **Starting access** | A set of leaked IAM access keys (found in a public git repo) |
| **Tester** | Mahmod Aldahol |
| **Date** | 2026-11-15 |
| **Overall risk** | **High** — leaked keys expose a public bucket, a DB backup, and plaintext secrets |

> Lab exercise. Flags shown as proof regenerate on reset — they prove access, not secrets. Everything here is
> a **customer-side** failure under the AWS shared responsibility model.

## 1. Executive summary
I started with a set of leaked AWS keys and, in a few `aws` commands, got to real data. The account has a
**public S3 bucket** anyone can read, a **database backup** sitting in another bucket, and **secrets in
plaintext** in Secrets Manager and SSM. None of it needed an exploit — just enumeration with keys that should
never have leaked. This is how most cloud breaches actually happen: a key gets exposed, and from there it's
`aws s3 ls`. The fixes are all standard AWS hygiene (§4), starting with rotating the leaked key.

## 2. Findings at a glance
| # | Finding | OWASP/Class | Severity |
|---|---------|-------------|----------|
| F-1 | Leaked IAM access keys (initial access) | Broken Auth / exposed creds | **High** |
| F-2 | Public S3 bucket (`Principal: *`) leaks data to anyone | S3 misconfiguration | **High** |
| F-3 | Sensitive DB backup readable in S3 | Excessive access | **High** |
| F-4 | Secret stored in Secrets Manager, broadly readable | Secrets management | Medium |
| F-5 | DB password in SSM `SecureString`, decryptable by the key | Secrets management | Medium |

## 3. Detailed findings

### F-1 — Leaked IAM credentials · High
**Description.** The engagement began with AWS access keys that had leaked publicly. They were valid and active.
**PoC:** `aws sts get-caller-identity` returned a valid identity — the keys work.
**Impact.** Everything below. Leaked keys are the #1 cause of cloud compromise.
**Remediation.** **Rotate/disable the key immediately.** Never commit keys; scan repos (gitleaks) and use
short-lived credentials (IAM roles / STS) instead of long-lived keys. Enable GuardDuty to flag anomalous key use.

### F-2 — Public S3 bucket · High
**Description.** The `northwind-public-web` bucket has a policy with `"Principal": "*"` and `s3:GetObject`,
making its objects readable by **anyone on the internet** — no credentials needed.
**PoC:**
```bash
aws s3api get-bucket-policy --bucket northwind-public-web   # -> "Principal":"*"
aws s3 cp s3://northwind-public-web/migration-note.txt -    # -> FLAG{cloud_s3pub_...}
```
**Impact.** Anonymous data disclosure; a note with migration/credential info leaked publicly.
**Remediation.** Enable **S3 Block Public Access** (account + bucket level); remove the `Principal: *` policy;
use least-privilege bucket policies. Audit all buckets for public access.

### F-3 — Sensitive DB backup in S3 · High
**Description.** `northwind-db-backups` holds a production database dump, readable with the leaked keys.
**PoC:** `aws s3 cp s3://northwind-db-backups/2026-10-20-prod.sql -` → `FLAG{cloud_s3bak_...}` (a recovery flag
in the dump).
**Impact.** Full database contents (credentials, PII) exposed to whoever holds the keys.
**Remediation.** Encrypt backups (SSE-KMS), scope read access to a dedicated backup role (least privilege),
enable access logging, and lifecycle/retention controls.

### F-4 — Secret in Secrets Manager · Medium
**Description.** An API key stored in Secrets Manager was retrievable with the leaked keys.
**PoC:** `aws secretsmanager get-secret-value --secret-id prod/erpnext/api-key` → `FLAG{cloud_secret_...}`.
**Impact.** Secrets Manager is the *right* place for secrets, but only as safe as the IAM around it — broad
`secretsmanager:GetSecretValue` means one `get` = all secrets.
**Remediation.** Scope secret access per-secret, per-role; rotate secrets; alert on bulk secret reads.

### F-5 — SSM SecureString decryptable · Medium
**Description.** A DB password in SSM Parameter Store as a `SecureString` was decryptable with the leaked key.
**PoC:** `aws ssm get-parameter --name /northwind/prod/db_password --with-decryption` → `FLAG{cloud_ssm_...}`.
**Impact.** `SecureString` only helps if the KMS key's IAM restricts who can decrypt — here the leaked key could.
**Remediation.** Tight KMS key policies; separate decrypt permission from read; least privilege.

## 4. Remediation summary (priority order)
| Priority | Action | Finding |
|----------|--------|---------|
| 1 | Rotate/disable the leaked keys; move to short-lived STS roles | F-1 |
| 2 | S3 Block Public Access + remove `Principal:*` policy | F-2 |
| 3 | Encrypt + least-privilege the backup bucket | F-3 |
| 4 | Scope Secrets Manager / SSM / KMS access per-role, rotate secrets | F-4, F-5 |
| — | **Ongoing:** CloudTrail + GuardDuty for detection; repo secret scanning to stop leaks at the source | all |

## 5. Lessons learned
- **Leaked keys are the whole ballgame.** Most of the impact here came from one exposed credential — rotate
  first, ask questions later, and prefer short-lived roles so a leak ages out fast.
- **"Encrypted" isn't "safe."** The SecureString and the Secrets Manager secret were both reachable because the
  *IAM* was too broad. Encryption at rest only matters with least-privilege access on top.
- **It's all customer-side.** Every finding is something the customer configured, not an AWS platform flaw —
  that's the shared responsibility model in one assessment.

> **YOUR NOTES:** add one real AWS service you'd want to learn next (e.g. IAM privilege-escalation paths, or
> ScoutSuite/Prowler for automated auditing) and why.
