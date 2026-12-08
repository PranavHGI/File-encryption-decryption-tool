"""Keyfold: web app for password-protected file encryption with a recovery key."""
import io
import time
from collections import defaultdict
from datetime import datetime, timezone

from flask import Flask, jsonify, render_template, request, send_file
from flask_sqlalchemy import SQLAlchemy
from werkzeug.utils import secure_filename

from crypto_engine import (ALGS, KDFS, DecryptionError, decrypt_bytes, encrypt_bytes,
                           inspect_bytes, rewrap)

MAX_MB, MIN_PW, SUFFIX = 50, 8, ".enc"
MAX_FAILS, WINDOW = 8, 600  # failed attempts allowed per IP per 10 minutes

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///fencrypt.db"
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024
db = SQLAlchemy(app)
_fails = defaultdict(list)  # in-memory, per process: fine for one server, use Redis for several


class Activity(db.Model):
    """One row per attempt. Never holds passwords, recovery keys, keys or file contents."""
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(255), nullable=False)
    action = db.Column(db.String(10), nullable=False)      # encrypt / decrypt / reset
    algorithm = db.Column(db.String(30), nullable=False)
    status = db.Column(db.String(10), nullable=False)      # success / failed
    size_bytes = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(tzinfo=None))

    def to_dict(self):
        return {c: getattr(self, c) for c in ("filename", "action", "algorithm", "status", "size_bytes")} | \
               {"created_at": self.created_at.isoformat() + "Z"}


with app.app_context():
    db.create_all()


def error(message, code=400):
    return jsonify({"error": message}), code


def too_many(ip):
    _fails[ip] = [t for t in _fails[ip] if time.time() - t < WINDOW]
    return len(_fails[ip]) >= MAX_FAILS


def handle(action):
    ip = request.remote_addr
    if too_many(ip):
        return error("Too many failed attempts. Wait a few minutes and try again.", 429)
    upload, f = request.files.get("file"), request.form
    if not upload or not upload.filename:
        return error("Choose a file first.")
    name, data = secure_filename(upload.filename) or "file", upload.read()
    pw, rk, new = f.get("password", ""), f.get("recovery_key", "").strip(), f.get("new_password", "")
    algo, key, label = f.get("algorithm", "aes-256-gcm"), None, "-"
    try:
        if action == "encrypt":
            if len(pw) < MIN_PW:
                return error(f"Use a password with at least {MIN_PW} characters.")
            if not data:
                return error("This file is empty.")
            label = algo
            out, key = encrypt_bytes(data, pw, algo, f.get("kdf", "pbkdf2-sha256"), f.get("recovery") == "1")
            out_name = name + SUFFIX
        else:
            if action == "reset" and len(new) < MIN_PW:
                return error(f"Use a new password with at least {MIN_PW} characters.")
            label = inspect_bytes(data)["algorithm"]
            if action == "decrypt":
                out = decrypt_bytes(data, pw, rk)
                out_name = name[:-len(SUFFIX)] if name.lower().endswith(SUFFIX) and len(name) > 4 else name + ".decrypted"
            else:
                out, out_name = rewrap(data, new, pw, rk), name
    except DecryptionError as exc:
        _fails[ip].append(time.time())
        db.session.add(Activity(filename=name, action=action, algorithm=label, status="failed", size_bytes=len(data)))
        db.session.commit()
        return error(str(exc))
    except ValueError:
        return error("Unknown algorithm or key derivation option.")

    db.session.add(Activity(filename=name, action=action, algorithm=label, status="success", size_bytes=len(data)))
    db.session.commit()
    resp = send_file(io.BytesIO(out), mimetype="application/octet-stream", as_attachment=True, download_name=out_name)
    resp.headers["X-Download-Name"] = out_name
    if key:
        resp.headers["X-Recovery-Key"] = key  # shown once, never stored
    return resp


@app.get("/")
def index():
    return render_template("index.html", max_mb=MAX_MB, min_pw=MIN_PW, algs=ALGS.values(), kdfs=KDFS.values())


@app.post("/encrypt")
def encrypt_route():
    return handle("encrypt")


@app.post("/decrypt")
def decrypt_route():
    return handle("decrypt")


@app.post("/reset")
def reset_route():
    return handle("reset")


@app.post("/inspect")
def inspect_route():
    upload = request.files.get("file")
    if not upload:
        return error("Choose a file first.")
    try:
        return jsonify(inspect_bytes(upload.read()))
    except DecryptionError as exc:
        return error(str(exc))


@app.get("/history")
def history():
    return jsonify([r.to_dict() for r in Activity.query.order_by(Activity.id.desc()).limit(20).all()])


@app.after_request
def secure_headers(resp):
    resp.headers.update({
        "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'self'; script-src 'self'; connect-src 'self'; "
                                   "style-src 'self' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
                                   "font-src https://fonts.gstatic.com; frame-ancestors 'none'",
    })
    return resp


@app.errorhandler(413)
def too_large(_):
    return error(f"This file is larger than {MAX_MB} MB.", 413)


if __name__ == "__main__":
    app.run(debug=True)
