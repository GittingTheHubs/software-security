import os
import re
import sqlite3
import subprocess
from flask import Flask, jsonify, request
from werkzeug.security import generate_password_hash

app = Flask(__name__)

# Fix CWE-798: Load secrets from environment variables instead of hardcoding
AWS_SECRET_ACCESS_KEY = os.environ.get("AWS_SECRET_ACCESS_KEY")
DB_PASSWORD = os.environ.get("DB_PASSWORD")


@app.route("/user")
def get_user():
    name = request.args.get("name", "")
    # Fix CWE-89 & CWE-200: Use parameterized query (?) and select only non-sensitive columns
    with sqlite3.connect("users.db") as conn:
        rows = conn.execute(
            "SELECT id, name FROM users WHERE name = ?", (name,)
        ).fetchall()
    return jsonify(rows)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # Fix CWE-78: Allowlist valid hostname/IP characters and pass argument list with shell=False
    if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", host):
        return jsonify({"error": "Invalid host"}), 400
    out = subprocess.check_output(["ping", "-c", "1", host], shell=False)
    return jsonify({"output": out.decode("utf-8", errors="replace")})


def hash_pw(pw):
    # Fix CWE-327: Replace broken MD5 with salted PBKDF2/scrypt password hashing
    return generate_password_hash(pw)


if __name__ == "__main__":
    # Fix CWE-489: Disable Flask debug mode in production
    app.run(debug=False)
