#!/bin/sh
set -e
rnd() { head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
mkdir -p /srv
echo "FLAG{ssrf_internal_$(rnd)}" > /srv/.meta_flag
echo "FLAG{ssrf_iam_$(rnd)}" > /srv/.iam_flag
exec python3 /app/app.py
