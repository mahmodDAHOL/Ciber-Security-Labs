#!/usr/bin/env python3
"""Northwind Store - DELIBERATELY VULNERABLE web app, the target for a DAST (OWASP ZAP) scan.
Vulns a dynamic scanner will find: SQL injection, reflected XSS, missing security headers,
an insecure cookie, and verbose server banner. Do not copy these patterns."""
import html
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB = "/tmp/store.db"


def build_db():
    c = sqlite3.connect(DB)
    c.executescript("DROP TABLE IF EXISTS products;"
                    "CREATE TABLE products(id INTEGER, name TEXT, price TEXT);")
    c.executemany("INSERT INTO products VALUES (?,?,?)",
                  [(1, "Widget", "$9.99"), (2, "Gadget", "$14.50"), (3, "Gizmo", "$7.25")])
    c.commit(); c.close()


PAGE = """<!doctype html><html><head><title>Northwind Store</title></head><body>
<h1>Northwind Store</h1>
<form action=/search><input name=q placeholder=search><button>Search</button></form>
{body}</body></html>"""


class H(BaseHTTPRequestHandler):
    server_version = "NorthwindStore/1.0 Python/vuln"   # verbose banner (info leak)

    def _send(self, body, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        # NOTE: deliberately NO security headers (no CSP, X-Frame-Options, X-Content-Type-Options, etc.)
        # and a session cookie with no HttpOnly / Secure / SameSite flags.
        self.send_header("Set-Cookie", "session=8f3a9c2b1d; Path=/")
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/":
            self._send(PAGE.format(body="<p>Welcome to the Northwind Store.</p>"))
        elif u.path == "/search":
            term = q.get("q", [""])[0]
            # VULNERABLE: string-concatenated SQL (SQL injection) + reflected unescaped (XSS)
            sql = "SELECT name, price FROM products WHERE name LIKE '%" + term + "%'"
            rows, err = [], None
            try:
                con = sqlite3.connect(DB); rows = con.execute(sql).fetchall(); con.close()
            except Exception as e:
                err = str(e)
            out = "".join("<tr><td>%s</td><td>%s</td></tr>" % (r[0], r[1]) for r in rows)
            body = ("<h2>Results for: %s</h2>" % term +          # reflected -> XSS
                    "<table>%s</table>" % out)
            if err:
                body += "<pre>SQL error: %s</pre>" % html.escape(err)   # verbose SQL errors
            self._send(PAGE.format(body=body))
        else:
            self._send(PAGE.format(body="<p>Not found.</p>"), code=404)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    build_db()
    ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
