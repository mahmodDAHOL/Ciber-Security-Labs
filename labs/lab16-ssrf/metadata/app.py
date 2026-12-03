#!/usr/bin/env python3
"""Mock cloud instance metadata service (like AWS IMDS at 169.254.169.254).
Internal-only: not exposed to the internet. Reachable only from inside the network — e.g. via SSRF."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def readflag(p):
    try:
        return open(p).read().strip()
    except Exception:
        return "?"


META = readflag("/srv/.meta_flag")
IAM = readflag("/srv/.iam_flag")


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        p = self.path.rstrip("/")
        if p in ("", "/latest", "/latest/meta-data"):
            body = "Northwind internal instance metadata service\nmarker: %s\n" % META
        elif p == "/latest/meta-data/iam/security-credentials":
            body = "northwind-ec2-role"
        elif p.startswith("/latest/meta-data/iam/security-credentials/northwind-ec2-role"):
            body = ('{\n  "AccessKeyId": "ASIA4NORTHWINDEXAMPLE",\n'
                    '  "SecretAccessKey": "%s",\n  "Token": "FQoGZXIvYXdzEXAMPLE..."\n}' % IAM)
        else:
            body = "metadata endpoint"
        self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
