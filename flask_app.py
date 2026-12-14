import os
import re
import json
import time
import uuid
import hmac
import secrets
import logging
from io import BytesIO
from datetime import timedelta
from functools import wraps

from flask import Flask, render_template, request, send_file, session, redirect, url_for, abort
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

SECRETS_DIR = "/run/secrets"
STORAGE_DIR = "/app/data"
LOG_FILE = "/app/logs/flask_app.log"
MAX_FAILURES = 3
LOCK_SECONDS = 15 * 60
USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
FILE_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def read_secret(name):
    with open(os.path.join(SECRETS_DIR, name), "r") as f:
        return f.read().strip()


def load_key():
    key = bytes.fromhex(read_secret("encryption_key"))
    if len(key) != 32:
        raise RuntimeError("Encryption key must be 32 bytes (256-bit)")
    return key


def load_users():
    users = {}
    for line in read_secret("users").splitlines():
        line = line.strip()
        if line:
            name, pw_hash = line.split(":", 1)
            users[name] = pw_hash
    if not users:
        raise RuntimeError("No users configured")
    return users


app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
app.config.update(
    SECRET_KEY=read_secret("flask_secret_key"),
    MAX_CONTENT_LENGTH=10 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=15),
)

aesgcm = AESGCM(load_key())
USERS = load_users()
DUMMY_HASH = next(iter(USERS.values()))
failures = {}

logging.Formatter.converter = time.gmtime
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)sZ %(levelname)s %(message)s",
    handlers=[logging.FileHandler(LOG_FILE), logging.StreamHandler()],
)
audit = logging.getLogger("audit")


def audit_log(event, outcome, detail=""):
    user = session.get("user", "-")
    audit.info(
        f"event={event} outcome={outcome} user={user} client_ip={request.remote_addr} "
        f"method={request.method} path={request.path} {detail}".strip()
    )


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def make_session_permanent():
    session.permanent = True


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        token = session.get("csrf")
        if not token or not hmac.compare_digest(sent, token):
            audit_log("csrf_check", "FAILURE", "reason=bad_or_missing_token")
            if "user" not in session:
                return redirect(url_for("login"))
            abort(400)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            audit_log("access_denied", "FAILURE", "reason=not_logged_in")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def is_locked(name):
    now = time.time()
    recent = [t for t in failures.get(name, []) if now - t < LOCK_SECONDS]
    failures[name] = recent
    return len(recent) >= MAX_FAILURES


def aad_for(owner, file_id):
    return f"{owner}:{file_id}".encode()


def load_meta(file_id):
    with open(os.path.join(STORAGE_DIR, f"{file_id}.meta"), "r") as f:
        return json.load(f)


def user_files(owner):
    files = []
    for entry in sorted(os.listdir(STORAGE_DIR)):
        file_id = entry[:-5]
        if not entry.endswith(".meta") or not FILE_ID_RE.match(file_id):
            continue
        try:
            meta = load_meta(file_id)
        except (OSError, ValueError):
            continue
        if meta.get("owner") == owner:
            files.append({"id": file_id, "name": meta.get("name", "unnamed")})
    return files


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method != "POST":
        return render_template("login.html")
    name = request.form.get("username", "")
    password = request.form.get("password", "")
    if request.form.get("acknowledge") != "yes":
        audit_log("login", "FAILURE", "reason=notice_not_acknowledged")
        return render_template("login.html", error="You must acknowledge the notice to continue."), 400
    if not USERNAME_RE.match(name):
        check_password_hash(DUMMY_HASH, password)
        audit_log("login", "FAILURE", "attempted_user=invalid reason=bad_credentials")
        return render_template("login.html", error="Invalid username or password."), 401
    if is_locked(name):
        audit_log("login", "FAILURE", f"attempted_user={name} reason=account_locked")
        return render_template("login.html", error="Account locked. Try again later."), 403
    ok = check_password_hash(USERS.get(name, DUMMY_HASH), password)
    if ok and name in USERS:
        failures.pop(name, None)
        session.clear()
        session["user"] = name
        session.permanent = True
        audit_log("login", "SUCCESS")
        return redirect(url_for("encrypt"))
    failures.setdefault(name, []).append(time.time())
    if is_locked(name):
        audit_log("account_lockout", "FAILURE", f"attempted_user={name} reason=too_many_failures")
        return render_template("login.html", error="Account locked. Try again later."), 403
    audit_log("login", "FAILURE", f"attempted_user={name} reason=bad_credentials")
    return render_template("login.html", error="Invalid username or password."), 401


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    audit_log("logout", "SUCCESS")
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    return redirect(url_for("encrypt"))


@app.route("/encrypt", methods=["GET", "POST"])
@login_required
def encrypt():
    if request.method != "POST":
        return render_template("encrypt.html")
    file = request.files.get("file")
    if file is None or file.filename == "":
        audit_log("file_upload", "FAILURE", "reason=no_file")
        return render_template("encrypt.html", error="Please choose a file."), 400
    display_name = secure_filename(file.filename) or "unnamed"
    file_id = uuid.uuid4().hex
    owner = session["user"]
    try:
        data = file.read()
        nonce = os.urandom(12)
        blob = nonce + aesgcm.encrypt(nonce, data, aad_for(owner, file_id))
        with open(os.path.join(STORAGE_DIR, f"{file_id}.enc"), "wb") as f:
            f.write(blob)
        with open(os.path.join(STORAGE_DIR, f"{file_id}.meta"), "w") as f:
            json.dump({"owner": owner, "name": display_name}, f)
    except Exception as e:
        audit_log("file_upload", "FAILURE", f"reason={type(e).__name__}")
        return render_template("encrypt.html", error="Encryption failed."), 500
    audit_log("file_upload", "SUCCESS", f"file_id={file_id}")
    return render_template("encrypt.html", stored_name=display_name)


@app.route("/decrypt", methods=["GET", "POST"])
@login_required
def decrypt():
    owner = session["user"]
    if request.method != "POST":
        return render_template("decrypt.html", files=user_files(owner))
    file_id = request.form.get("file_id", "")
    if not FILE_ID_RE.match(file_id):
        audit_log("file_decrypt", "FAILURE", "reason=invalid_id")
        abort(400)
    try:
        meta = load_meta(file_id)
    except (OSError, ValueError):
        audit_log("file_decrypt", "FAILURE", f"file_id={file_id} reason=not_found")
        abort(404)
    if meta.get("owner") != owner:
        audit_log("file_decrypt", "FAILURE", f"file_id={file_id} reason=not_owner")
        abort(403)
    try:
        with open(os.path.join(STORAGE_DIR, f"{file_id}.enc"), "rb") as f:
            blob = f.read()
        data = aesgcm.decrypt(blob[:12], blob[12:], aad_for(owner, file_id))
    except InvalidTag:
        audit_log("file_decrypt", "FAILURE", f"file_id={file_id} reason=integrity_check_failed")
        return render_template("decrypt.html", files=user_files(owner),
                               error="File failed its integrity check and was not decrypted."), 500
    except OSError:
        audit_log("file_decrypt", "FAILURE", f"file_id={file_id} reason=not_found")
        abort(404)
    audit_log("file_decrypt", "SUCCESS", f"file_id={file_id}")
    return send_file(BytesIO(data), as_attachment=True, download_name=meta.get("name", "file"))


@app.errorhandler(413)
def too_large(e):
    audit_log("file_upload", "FAILURE", "reason=file_too_large")
    return render_template("encrypt.html", error="File too large (max 10 MB)."), 413


@app.after_request
def log_unknown_routes(response):
    if request.endpoint is None and response.status_code >= 400:
        audit_log("http_request", "FAILURE", f"status={response.status_code}")
    return response

