#!/usr/bin/env python3
"""Northwind API Gateway - deliberately vulnerable JWT verification (Lab 18)."""
import os, json, secrets, hmac, hashlib, base64
import jwt  # PyJWT
from flask import Flask, request, jsonify
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

SRV = "/srv"
os.makedirs(SRV, exist_ok=True)
FLAG_FILE = os.path.join(SRV, "flags.json")
KEY_FILE = os.path.join(SRV, "rsa_private.pem")

USER, PW = "analyst", "Password123"
WEAK_SECRET = "s3cr3t"                     # v2: guessable HMAC key (in the lab wordlist)
V1_STRONG = secrets.token_hex(32)          # v1: strong key, so ONLY alg:none bypasses it

# --- per-run flags ---
if os.path.exists(FLAG_FILE):
    FLAGS = json.load(open(FLAG_FILE))
else:
    h = lambda: secrets.token_hex(6)
    FLAGS = {
        "alg_none":      f"FLAG{{jwt_alg_none_{h()}}}",
        "weak_secret":   f"FLAG{{jwt_weak_secret_{h()}}}",
        "key_confusion": f"FLAG{{jwt_key_confusion_{h()}}}",
        "readable":      f"FLAG{{jwt_readable_{h()}}}",
    }
    json.dump(FLAGS, open(FLAG_FILE, "w"))

# --- RSA keypair for the v3 key-confusion endpoint ---
if os.path.exists(KEY_FILE):
    priv = serialization.load_pem_private_key(open(KEY_FILE, "rb").read(), password=None)
else:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    open(KEY_FILE, "wb").write(priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
PUB_PEM = priv.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

app = Flask(__name__)

def bearer():
    a = request.headers.get("Authorization", "")
    if a.startswith("Bearer "):
        return a[7:].strip()
    return (request.args.get("token", "") or "").strip()

@app.route("/")
def home():
    return jsonify({
        "service": "Northwind API Gateway",
        "login": "POST /login  {\"username\":\"analyst\",\"password\":\"Password123\"}  -> a user JWT",
        "whoami": "GET /me            (Authorization: Bearer <token>)",
        "protected": {
            "GET /v1/admin": "requires role=admin  (verifier A)",
            "GET /v2/admin": "requires role=admin  (verifier B)",
            "GET /v3/admin": "requires role=admin  (verifier C)",
        },
        "hint": "Each /vN/admin verifies the token differently. GET /v3/pubkey for v3's public key.",
    })

@app.route("/login", methods=["POST"])
def login():
    d = request.get_json(force=True, silent=True) or request.form
    if d.get("username") == USER and d.get("password") == PW:
        # user token is HS256-signed with the weak secret; it also carries a 'secret_note' claim
        tok = jwt.encode(
            {"user": USER, "role": "user", "secret_note": FLAGS["readable"]},
            WEAK_SECRET, algorithm="HS256")
        return jsonify({"token": tok})
    return jsonify({"error": "invalid credentials"}), 401

@app.route("/me")
def me():
    try:
        payload = jwt.decode(bearer(), WEAK_SECRET, algorithms=["HS256"])
    except Exception as e:
        return jsonify({"error": str(e)}), 401
    return jsonify({"claims": payload})

# --- Verifier A: accepts alg:none (classic broken verification) ---
@app.route("/v1/admin")
def v1_admin():
    tok = bearer()
    try:
        header = jwt.get_unverified_header(tok)
        if header.get("alg", "").lower() == "none":
            payload = jwt.decode(tok, options={"verify_signature": False})  # VULN
        else:
            payload = jwt.decode(tok, V1_STRONG, algorithms=["HS256"])
    except Exception as e:
        return jsonify({"error": str(e)}), 401
    if payload.get("role") == "admin":
        return jsonify({"flag": FLAGS["alg_none"]})
    return jsonify({"error": "token valid but role is not admin"}), 403

# --- Verifier B: HS256 with a weak, crackable secret ---
@app.route("/v2/admin")
def v2_admin():
    try:
        payload = jwt.decode(bearer(), WEAK_SECRET, algorithms=["HS256"])  # VULN: weak key
    except Exception as e:
        return jsonify({"error": str(e)}), 401
    if payload.get("role") == "admin":
        return jsonify({"flag": FLAGS["weak_secret"]})
    return jsonify({"error": "token valid but role is not admin"}), 403

def _b64url_decode(s):
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)

# --- Verifier C: RS256 app that also accepts HS256 -> key confusion ---
# Verification is done by hand to reproduce a library that trusts the token's own
# 'alg' and verifies HS256 with the RSA *public* key (which the attacker can fetch).
@app.route("/v3/admin")
def v3_admin():
    tok = bearer()
    try:
        parts = tok.split(".")
        if len(parts) != 3:
            raise ValueError("malformed token")
        header = json.loads(_b64url_decode(parts[0]))
        signing_input = (parts[0] + "." + parts[1]).encode()
        sig = _b64url_decode(parts[2])
        alg = header.get("alg")
        if alg == "HS256":
            # VULN: HMAC verified with the PUBLIC key as the shared secret
            expected = hmac.new(PUB_PEM.encode(), signing_input, hashlib.sha256).digest()
            if not hmac.compare_digest(expected, sig):
                raise ValueError("signature verification failed")
        elif alg == "RS256":
            priv.public_key().verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise ValueError("unsupported alg")
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception as e:
        return jsonify({"error": str(e)}), 401
    if payload.get("role") == "admin":
        return jsonify({"flag": FLAGS["key_confusion"]})
    return jsonify({"error": "token valid but role is not admin"}), 403

@app.route("/v3/pubkey")
def v3_pubkey():
    return PUB_PEM, 200, {"Content-Type": "text/plain"}

if __name__ == "__main__":
    app.run("0.0.0.0", 80)
