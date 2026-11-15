# Lab 13: Cloud Security — AWS Enumeration & Misconfigurations

**Roadmap:** Phase 5 (Cloud security — IAM/S3 misconfig, CloudGoat-style) · **Time:** 3–5 hours · **Points:** 14

## Scenario
You recovered a set of **leaked AWS credentials** for Northwind's cloud account (they turned up in a public
git repo). You have an authorized remit to see how far they go. Enumerate the account, find the
**misconfigurations** — a public S3 bucket, a sensitive backup, secrets left in Secrets Manager and
Parameter Store — and recover the flag each one exposes. This is exactly how real cloud breaches start:
leaked keys + over-exposed storage.

> The account runs on **LocalStack** (a local AWS emulator), so everything is offline and safe — but you use
> the **real `aws` CLI**, and the commands are identical to real AWS.

## Start the lab
```powershell
cd "C:\Users\S I N O\Downloads\ciber security labs\labs\lab13-cloud-aws"
docker compose up -d --build
docker exec -it lab13-attacker bash
```
The attacker box is pre-loaded with the leaked creds and a helper: run **`awslocal <cmd>`** anywhere you'd
run `aws <cmd>` (it just points the CLI at the account endpoint). `jq` is installed for parsing JSON.

## Read first (about 45 min — beginner-friendly)
1. AWS shared responsibility model (who secures what), plain English: https://aws.amazon.com/compliance/shared-responsibility-model/
2. Common S3 bucket misconfigurations & how they leak: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
3. AWS CLI basics (configure, s3, s3api): https://docs.aws.amazon.com/cli/latest/userguide/cli-chap-welcome.html
4. "You found AWS access keys — now what?" (enumeration with found creds): https://hackingthe.cloud/aws/general-knowledge/using_stolen_iam_credentials/

## Enumeration cheat sheet
```bash
# who am I? (identity behind the leaked keys)
awslocal sts get-caller-identity

# S3: list buckets, list a bucket's objects, read an object, check its policy
awslocal s3 ls
awslocal s3 ls s3://<bucket>/
awslocal s3 cp s3://<bucket>/<key> -            # '-' prints to stdout
awslocal s3api get-bucket-policy --bucket <bucket>

# Secrets Manager & SSM Parameter Store (classic places secrets hide)
awslocal secretsmanager list-secrets
awslocal secretsmanager get-secret-value --secret-id <name>
awslocal ssm describe-parameters
awslocal ssm get-parameter --name <name> --with-decryption
```

---

## Tasks (14 pts)
Submit each value you recover.

| # | Task | Service | Pts |
|---|------|---------|-----|
| 1 | **Recon.** How many S3 buckets are in the account? | S3 | 2 |
| 2 | **Public bucket.** One bucket has a policy allowing anyone to read it (`Principal: *`). Find it, read the note inside, submit the flag. | S3 + bucket policy | 3 |
| 3 | **Sensitive backup.** Another bucket holds a production DB dump. Read it and submit the flag inside. | S3 | 3 |
| 4 | **Secrets Manager.** A secret (API key) is stored in Secrets Manager. Retrieve its value. | Secrets Manager | 3 |
| 5 | **Parameter Store.** A `SecureString` parameter holds a DB password. Retrieve the decrypted value. | SSM | 2 |
| 6 | **Knowledge.** What AWS model splits security duties between AWS and the customer? | — | 1 |

### Hints
<details><summary>Task 2</summary>Run <code>awslocal s3api get-bucket-policy --bucket &lt;name&gt;</code> on each bucket. The one whose statement has <code>"Principal": "*"</code> with <code>s3:GetObject</code> is world-readable — that's the misconfig. Then <code>awslocal s3 cp s3://&lt;that-bucket&gt;/migration-note.txt -</code>.</details>
<details><summary>Task 5</summary>Parameter Store encrypts <code>SecureString</code> values — you must add <code>--with-decryption</code> to read the plaintext.</details>

**Bonus (not graded):** run `awslocal iam list-users` / `list-roles` and `awslocal sts get-caller-identity`
to practise identity enumeration. In real AWS you'd then map the leaked key's permissions (e.g. with `enumerate-iam`
or ScoutSuite) to plan privilege escalation.

---

## Submitting
In chat: `lab 13 task 1: 3`, `lab 13 task 4: FLAG{cloud_secret_...}`, `lab 13 task 6: shared responsibility model`, etc.

## Write it up
In `lab13-cloud-aws/report.md`, write a **cloud security assessment**: each misconfiguration, the exact CLI
that found it, the impact, and the fix — **block public S3 access** (Block Public Access + least-privilege
bucket policies), **don't store secrets in objects/params in plaintext** (use KMS-encrypted secrets with tight
IAM), **rotate the leaked keys immediately**, and enable **CloudTrail + GuardDuty** to detect this enumeration.
Map it to the AWS shared responsibility model: these are all *customer-side* failures.

## Reset (new flags)
```powershell
docker compose down; docker compose up -d --build
```
Wait ~30s for LocalStack to re-seed the account.
