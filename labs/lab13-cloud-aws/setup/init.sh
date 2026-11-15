#!/bin/bash
# Runs inside LocalStack once it's ready. Seeds a small AWS account with misconfigurations:
# a public S3 bucket, a sensitive backup bucket, a Secrets Manager secret, and an SSM SecureString.
rand() { head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
F_PUB="FLAG{cloud_s3pub_$(rand)}"
F_BAK="FLAG{cloud_s3bak_$(rand)}"
F_SEC="FLAG{cloud_secret_$(rand)}"
F_SSM="FLAG{cloud_ssm_$(rand)}"

# --- S3: three buckets ---
awslocal s3 mb s3://northwind-public-web
awslocal s3 mb s3://northwind-db-backups
awslocal s3 mb s3://northwind-terraform-state

# public-web: world-readable bucket policy (the misconfiguration) + a note that leaked
printf '%s\n' "Internal note: migration creds below. $F_PUB" > /tmp/note.txt
awslocal s3 cp /tmp/note.txt s3://northwind-public-web/migration-note.txt
cat > /tmp/pol.json <<EOF
{"Version":"2012-10-17","Statement":[{"Sid":"PublicRead","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::northwind-public-web/*"}]}
EOF
awslocal s3api put-bucket-policy --bucket northwind-public-web --policy file:///tmp/pol.json

# db-backups: a sensitive production dump
printf '%s\n' "-- Northwind ERP prod dump 2026-10-20 --" "users: 4210" "recovery_flag=$F_BAK" > /tmp/dump.sql
awslocal s3 cp /tmp/dump.sql s3://northwind-db-backups/2026-10-20-prod.sql

# terraform-state: decoy
printf '%s\n' '{"version":4,"resources":[]}' > /tmp/tf.json
awslocal s3 cp /tmp/tf.json s3://northwind-terraform-state/terraform.tfstate

# --- Secrets Manager ---
awslocal secretsmanager create-secret --name prod/erpnext/api-key --secret-string "$F_SEC"

# --- SSM Parameter Store (SecureString) ---
awslocal ssm put-parameter --name /northwind/prod/db_password --type SecureString --value "$F_SSM"

# --- answer key for the grader ---
cat > /tmp/.lab13_answers.json <<EOF
{
  "bucket_count": "3",
  "s3_public": "$F_PUB",
  "s3_backup": "$F_BAK",
  "secret": "$F_SEC",
  "ssm": "$F_SSM"
}
EOF
echo "[*] Lab 13 AWS account seeded."
