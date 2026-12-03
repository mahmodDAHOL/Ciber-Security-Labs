#!/usr/bin/env python3
"""Northwind Link Preview - DELIBERATELY VULNERABLE to SSRF.
The /preview feature fetches any user-supplied URL server-side (no real validation),
which lets an attacker reach internal services, the cloud metadata endpoint, localhost,
and local files via file://. Do not copy this pattern."""
import os
import html
import threading
import urllib.request
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def readflag(path):
    try:
        return open(path).read().strip()
    except Exception:
        return "?"


ADMIN_FLAG = readflag("/srv/.admin_flag")


# ---- internal admin API, bound to localhost ONLY (reachable only from this host / via SSRF) ----
class Admin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers()
        self.wfile.write(("Northwind Internal Admin Console\nadmin_api_key: %s\n" % ADMIN_FLAG).encode())

    def log_message(self, *a):
        pass


def run_admin():
    ThreadingHTTPServer(("127.0.0.1", 9000), Admin).serve_forever()


# ---- public link-preview app ----
class Web(BaseHTTPRequestHandler):
    server_version = "NorthwindPreview/1.0"

    def _send(self, body, code=200):
        self.send_response(code); self.send_header("Content-Type", "text/html"); self.end_headers()
        self.wfile.write(("<html><body>%s</body></html>" % body).encode())

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/":
            self._send("<h1>Northwind Link Preview</h1>"
                       "<p>Paste a URL and we'll fetch a preview of it for you.</p>"
                       "<form action=/preview>URL <input name=url size=55 "
                       "value='https://example.com'><button>Preview</button></form>")
        elif u.path == "/preview":
            url = q.get("url", [""])[0]
            low = url.lower()
            # Weak, blocklist-based "SSRF protection" — blocks obvious localhost strings (bypassable).
            if "127.0.0.1" in low or "localhost" in low:
                self._send("<p>Blocked: access to localhost is not allowed.</p>"); return
            try:
                # VULNERABLE: fetches ANY user-supplied URL/scheme server-side (SSRF + file:// LFI)
                data = urllib.request.urlopen(url, timeout=5).read().decode("utf-8", "replace")
                self._send("<h3>Preview of %s</h3><pre>%s</pre>" % (html.escape(url), html.escape(data[:3000])))
            except Exception as e:
                self._send("<h3>Could not fetch</h3><pre>%s</pre>" % html.escape(str(e)))
        else:
            self._send("<p>Not found.</p>", 404)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    threading.Thread(target=run_admin, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 80), Web).serve_forever()
