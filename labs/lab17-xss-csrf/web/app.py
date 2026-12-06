#!/usr/bin/env python3
"""Northwind Community Portal - deliberately vulnerable to XSS and CSRF (Lab 17)."""
import os, json, secrets
from flask import Flask, request, make_response, redirect, session, jsonify

SRV = "/srv"
os.makedirs(SRV, exist_ok=True)
FLAG_FILE = os.path.join(SRV, "flags.json")
EMAIL_FILE = os.path.join(SRV, "email")
COMMENTS_FILE = os.path.join(SRV, "comments")
QUEUE_FILE = os.path.join(SRV, "queue")
DEFAULT_EMAIL = "admin@northwind.local"

ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "S3cureAdmin!")

# --- generate per-run flags, persist so the grader can read ground truth ---
if os.path.exists(FLAG_FILE):
    FLAGS = json.load(open(FLAG_FILE))
else:
    h = lambda: secrets.token_hex(6)
    FLAGS = {
        "reflected": f"FLAG{{xss_reflected_{h()}}}",
        "stored":    f"FLAG{{xss_stored_{h()}}}",
        "dom":       f"FLAG{{domxss_{h()}}}",
        "csrf":      f"FLAG{{csrf_{h()}}}",
    }
    json.dump(FLAGS, open(FLAG_FILE, "w"))
if not os.path.exists(EMAIL_FILE):
    open(EMAIL_FILE, "w").write(DEFAULT_EMAIL)

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)
# NOTE: SameSite not set to Strict (the CSRF weakness); Lax lets top-level GET carry the cookie.

def read(path, default=""):
    try:
        return open(path).read()
    except OSError:
        return default

def is_admin():
    return session.get("user") == ADMIN_USER

PAGE = """<!doctype html><html><head><meta charset=utf-8><title>Northwind Portal</title>
<style>body{{font-family:system-ui,Arial;margin:2rem;max-width:760px}}
nav a{{margin-right:1rem}} .box{{background:#f4f4f8;padding:1rem;border-radius:8px}}
input,textarea{{font:inherit;padding:.3rem}}</style></head><body>
<nav><a href=/>Home</a><a href=/search?q=hello>Search</a><a href=/comments>Comments</a>
<a href=/welcome>Welcome</a><a href=/dashboard>Dashboard</a><a href=/profile>Profile</a></nav><hr>
{body}</body></html>"""

@app.route("/")
def home():
    return PAGE.format(body="<h2>Northwind Community Portal</h2>"
        "<p>Public pages: Search, Comments, Welcome. Admin-only: Dashboard, Profile.</p>"
        "<p>An admin reviews reported links. Report one for review below:</p>"
        "<form method=post action=/report><input name=url size=60 "
        "placeholder='http://web/...'> <button>Report to admin</button></form>")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if request.form.get("username") == ADMIN_USER and request.form.get("password") == ADMIN_PASS:
            session["user"] = ADMIN_USER
            resp = make_response(redirect("/dashboard"))
            # VULN: sensitive session token exposed to JavaScript (no HttpOnly)
            resp.set_cookie("auth", FLAGS["reflected"], httponly=False, samesite="Lax")
            return resp
        return PAGE.format(body="<p>Invalid login.</p>"), 401
    return PAGE.format(body="<h3>Login</h3><form method=post>"
        "<p>User <input name=username></p><p>Pass <input name=password type=password></p>"
        "<button type=submit>Log in</button></form>")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

# ---------------- Reflected XSS ----------------
@app.route("/search")
def search():
    q = request.args.get("q", "")
    # VULN: user input reflected into HTML with no encoding
    return PAGE.format(body=f"<h3>Search</h3><p>Results for: {q}</p>")

# ---------------- Stored XSS ----------------
@app.route("/comments")
def comments():
    items = "".join(f"<li>{c}</li>" for c in read(COMMENTS_FILE).splitlines())  # VULN: stored, unescaped
    return PAGE.format(body="<h3>Comments</h3><ul>" + items + "</ul>"
        "<form method=post action=/comment><textarea name=text rows=3 cols=50></textarea>"
        "<br><button>Post comment</button></form>")

@app.route("/comment", methods=["POST"])
def comment():
    text = request.form.get("text", "").replace("\n", " ").strip()
    if text:
        open(COMMENTS_FILE, "a").write(text + "\n")
    return redirect("/comments")

# ---------------- Admin dashboard (secret for Stored XSS) ----------------
@app.route("/dashboard")
def dashboard():
    if not is_admin():
        return PAGE.format(body="<p>Admin only. Please <a href=/login>log in</a>.</p>"), 403
    items = "".join(f"<li>{c}</li>" for c in read(COMMENTS_FILE).splitlines())  # stored XSS fires here
    return PAGE.format(body="<h3>Admin Dashboard</h3>"
        f"<div id=secret style=display:none>{FLAGS['stored']}</div>"
        "<p>Latest community comments:</p><ul>" + items + "</ul>")

# ---------------- DOM XSS ----------------
@app.route("/welcome")
def welcome():
    dom_secret = FLAGS["dom"] if is_admin() else ""   # secret only present in admin's browser
    return PAGE.format(body="<h3>Welcome</h3><div id=out></div>"
        "<script>"
        f"window.DOM_SECRET={json.dumps(dom_secret)};"
        # VULN: DOM sink - unsanitized location.hash into innerHTML
        "var h=decodeURIComponent(location.hash.slice(1));"
        "document.getElementById('out').innerHTML=h;"
        "</script>")

# ---------------- CSRF target ----------------
@app.route("/profile")
def profile():
    if not is_admin():
        return PAGE.format(body="<p>Admin only.</p>"), 403
    email = read(EMAIL_FILE, DEFAULT_EMAIL).strip()
    proof = ""
    if email != DEFAULT_EMAIL:
        proof = f"<p class=box>CSRF succeeded - account email was changed by a forged request: {FLAGS['csrf']}</p>"
    return PAGE.format(body=f"<h3>Admin Profile</h3><p>Current email: <b>{email}</b></p>{proof}")

@app.route("/profile/email")
def change_email():
    # VULN: state-changing GET, no anti-CSRF token
    if not is_admin():
        return "forbidden", 403
    email = request.args.get("email", "").strip()
    if email:
        open(EMAIL_FILE, "w").write(email)
    return redirect("/profile")

# ---------------- "Admin reviews reported links" queue ----------------
@app.route("/report", methods=["POST"])
def report():
    url = (request.form.get("url") or request.args.get("url") or "").strip()
    if url:
        open(QUEUE_FILE, "a").write(url + "\n")
    return PAGE.format(body="<p class=box>Thanks - an admin will review that link shortly.</p>")

@app.route("/admin/queue")
def admin_queue():
    if not is_admin():
        return "forbidden", 403
    urls = [u for u in read(QUEUE_FILE).splitlines() if u.strip()]
    open(QUEUE_FILE, "w").write("")   # drain
    return jsonify(urls)

if __name__ == "__main__":
    app.run("0.0.0.0", 80)
