#!/bin/sh
set -e
rnd() { head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
mkdir -p /srv
# local file only reachable via file:// SSRF
echo "FLAG{ssrf_file_$(rnd)}" > /srv/secret.txt
# internal admin key, served by the localhost-only admin on 127.0.0.1:9000
echo "FLAG{ssrf_admin_$(rnd)}" > /srv/.admin_flag
chmod 644 /srv/secret.txt /srv/.admin_flag
exec python3 /app/app.py
