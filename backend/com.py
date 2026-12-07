"""Local development backend for the Communication document library.
OTPs are printed to the local server terminal. No email or SMS is sent.
First time: OTP -> Set Password (Word@Number)
Next time: Password tho direct login
"""
from __future__ import annotations
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from flask import Flask, g, jsonify, request, send_file, send_from_directory, session
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = BASE_DIR.parent / "frontend"
INSTANCE_DIR = BASE_DIR / "instance"
UPLOAD_DIR = INSTANCE_DIR / "uploads"
DATABASE_PATH = INSTANCE_DIR / "communication.db"
HTML_FILE = "com.html"
CSS_FILE = "com.css"

ALLOWED_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "png", "jpg", "jpeg"}
MAX_UPLOAD_BYTES = 25 * 1024 * 1024
OTP_LIFETIME_SECONDS = 5 * 60
OTP_RESEND_SECONDS = 60
OTP_MAX_ATTEMPTS = 5

INSTANCE_DIR.mkdir(exist_ok=True)
UPLOAD_DIR.mkdir(exist_ok=True)

def local_secret_key() -> str:
    configured = os.environ.get("COMMUNICATION_SECRET_KEY")
    if configured:
        return configured
    if os.environ.get("COMMUNICATION_ENV", "development").lower() == "production":
        raise RuntimeError("Set COMMUNICATION_SECRET_KEY before production startup.")
    key_path = INSTANCE_DIR / "local-secret.key"
    if not key_path.exists():
        try:
            with key_path.open("x", encoding="utf-8") as f:
                f.write(secrets.token_hex(32))
        except FileExistsError:
            pass
    return key_path.read_text(encoding="utf-8").strip()

app = Flask(__name__)
from flask_cors import CORS
CORS(app, supports_credentials=True, origins=["http://127.0.0.1:5500", "http://localhost:5500", "https://family-communication-1.onrender.com", "http://localhost:5000"])
app.config.update(
    SECRET_KEY=local_secret_key(),
    MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COMMUNICATION_HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
)

def now_utc() -> datetime:
    return datetime.now(timezone.utc)

def timestamp() -> str:
    return now_utc().isoformat(timespec="seconds")

def get_db() -> sqlite3.Connection:
    if "db" not in g:
        db = sqlite3.connect(DATABASE_PATH, timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        g.db = db
    return g.db

@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db() -> None:
    db = sqlite3.connect(DATABASE_PATH)
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, email TEXT UNIQUE, phone TEXT UNIQUE,
            password_hash TEXT,
            created_at TEXT NOT NULL,
            CHECK (email IS NOT NULL OR phone IS NOT NULL)
        );
        CREATE TABLE IF NOT EXISTS verification_challenges (
            id TEXT PRIMARY KEY, method TEXT NOT NULL CHECK (method IN ('email','phone')),
            identifier TEXT NOT NULL, code_hash TEXT NOT NULL,
            created_at REAL NOT NULL, expires_at REAL NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0, consumed INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_challenge_identifier_time ON verification_challenges(identifier, created_at DESC);
        CREATE TABLE IF NOT EXISTS documents (
            id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            storage_name TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL,
            size_bytes INTEGER NOT NULL, uploaded_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_documents_owner_date ON documents(user_id, uploaded_at DESC);
    """)
    # Old DB lo password column lekapothe add chey
    try:
        db.execute("ALTER TABLE users ADD COLUMN password_hash TEXT")
    except Exception:
        pass
    db.commit()
    db.close()

def json_error(message: str, status: int):
    return jsonify(error=message), status

def csrf_required(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        expected = session.get("csrf_token")
        supplied = request.headers.get("X-CSRF-Token", "")
        if not expected or not hmac.compare_digest(expected, supplied):
            return json_error("Page security check expired. Refresh and try again.", 400)
        return function(*args, **kwargs)
    return wrapped

def login_required(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return json_error("Please sign in to continue.", 401)
        return function(*args, **kwargs)
    return wrapped

def normalize_identifier(method: str, value: str) -> str | None:
    value = value.strip()
    if method == "email":
        value = value.lower()
        if len(value) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            return None
        return value
    if method == "phone":
        compact = re.sub(r"[\s().-]", "", value)
        if not re.fullmatch(r"\+?[0-9]{7,15}", compact):
            return None
        return compact
    return None

def mask_identifier(method: str, identifier: str) -> str:
    if method == "email":
        name, domain = identifier.split("@", 1)
        return f"{name[:1]}***@{domain}"
    return f"***{identifier[-4:]}"

def challenge_hash(challenge_id: str, code: str) -> str:
    message = f"{challenge_id}:{code}".encode("utf-8")
    key = app.config["SECRET_KEY"].encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()

@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("Cache-Control", "no-store")
    return response

@app.errorhandler(RequestEntityTooLarge)
def upload_too_large(_error):
    return json_error("That upload is too large. The current local limit is 25 MB.", 413)

@app.get("/")
def home():
    if (FRONTEND_DIR / HTML_FILE).exists():
        return send_from_directory(FRONTEND_DIR, HTML_FILE)
    if (BASE_DIR / HTML_FILE).exists():
        return send_from_directory(BASE_DIR, HTML_FILE)
    if (BASE_DIR / "frontend" / HTML_FILE).exists():
        return send_from_directory(BASE_DIR, "frontend", HTML_FILE)
    return jsonify(error="com.html not found. Check frontend folder."), 404

@app.get(f"/{CSS_FILE}")
def stylesheet():
    if (FRONTEND_DIR / CSS_FILE).exists():
        return send_from_directory(FRONTEND_DIR, CSS_FILE)
    if (BASE_DIR / CSS_FILE).exists():
        return send_from_directory(BASE_DIR, CSS_FILE)
    if (BASE_DIR / "frontend" / CSS_FILE).exists():
        return send_from_directory(BASE_DIR, "frontend", CSS_FILE)
    return jsonify(error="com.css not found."), 404

@app.get("/api/csrf")
def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify(csrf_token=session["csrf_token"])

@app.post("/api/auth/start")
@csrf_required
def start_sign_in():
    if os.environ.get("COMMUNICATION_ENV", "development").lower() == "production":
        return json_error("Real email or SMS delivery has not been configured.", 503)
    data = request.get_json(silent=True) or {}
    method = data.get("method", "")
    identifier = normalize_identifier(method, str(data.get("identifier", "")))
    if not identifier:
        return json_error("Enter a valid email address or phone number.", 400)
    db = get_db()
    now = now_utc().timestamp()
    recent = db.execute("SELECT created_at FROM verification_challenges WHERE identifier = ? ORDER BY created_at DESC LIMIT 1", (identifier,)).fetchone()
    if recent and now - recent["created_at"] < OTP_RESEND_SECONDS:
        return json_error("Please wait a minute before requesting another code.", 429)
    challenge_id = uuid.uuid4().hex
    code = f"{secrets.randbelow(1_000_000):06d}"
    db.execute("UPDATE verification_challenges SET consumed = 1 WHERE identifier = ? AND consumed = 0", (identifier,))
    db.execute("INSERT INTO verification_challenges (id, method, identifier, code_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
               (challenge_id, method, identifier, challenge_hash(challenge_id, code), now, now + OTP_LIFETIME_SECONDS))
    db.commit()
    print(f"[LOCAL DEVELOPMENT ONLY] Sign-in code for {mask_identifier(method, identifier)}: {code}", flush=True)
    return jsonify(challenge_id=challenge_id, message="Local sign-in code created."), 200

@app.post("/api/auth/verify")
@csrf_required
def verify_sign_in():
    data = request.get_json(silent=True) or {}
    challenge_id = str(data.get("challenge_id", ""))
    code = str(data.get("code", ""))
    if not re.fullmatch(r"[0-9]{6}", code):
        return json_error("Enter the 6-digit code.", 400)
    db = get_db()
    challenge = db.execute("SELECT * FROM verification_challenges WHERE id = ?", (challenge_id,)).fetchone()
    now = now_utc().timestamp()
    if not challenge or challenge["consumed"] or challenge["expires_at"] < now:
        return json_error("That code expired. Request a new one.", 400)
    if challenge["attempts"] >= OTP_MAX_ATTEMPTS:
        return json_error("Too many attempts. Request a new code later.", 429)
    db.execute("UPDATE verification_challenges SET attempts = attempts + 1 WHERE id = ?", (challenge_id,))
    if not hmac.compare_digest(challenge["code_hash"], challenge_hash(challenge_id, code)):
        db.commit()
        return json_error("That code does not match. Check the Python window and try again.", 400)
    db.execute("UPDATE verification_challenges SET consumed = 1 WHERE id = ?", (challenge_id,))
    email = challenge["identifier"] if challenge["method"] == "email" else None
    phone = challenge["identifier"] if challenge["method"] == "phone" else None
    user_id = uuid.uuid4().hex
    db.execute("INSERT OR IGNORE INTO users (id, email, phone, created_at) VALUES (?, ?, ?, ?)", (user_id, email, phone, timestamp()))
    if email:
        user = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    else:
        user = db.execute("SELECT id FROM users WHERE phone = ?", (phone,)).fetchone()
    # User ki password unda leda check chey
    full_user = db.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
    db.commit()
    # Password lekapothe - login ivvaku, password pettamani cheppu
    if not full_user["password_hash"]:
        return jsonify(identifier=challenge["identifier"], need_password=True, user_id=user["id"]), 200
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify(identifier=challenge["identifier"], csrf_token=session["csrf_token"])

@app.post("/api/auth/set-password")
@csrf_required
def set_password():
    data = request.get_json(silent=True) or {}
    user_id = str(data.get("user_id", ""))
    password = str(data.get("password", ""))
    # Rule: Word + @ + Number - Ex: Family@123
    if not re.fullmatch(r"[A-Za-z]+@[0-9]+", password):
        return json_error("Password ila undali: Word@Number Ex: Family@123", 400)
    pw_hash = hashlib.sha256(password.encode()).hexdigest()
    db = get_db()
    db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (pw_hash, user_id))
    db.commit()
    session.clear()
    session.permanent = True
    session["user_id"] = user_id
    session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify(csrf_token=session["csrf_token"])

@app.post("/api/auth/login-password")
@csrf_required
def login_password():
    data = request.get_json(silent=True) or {}
    method = data.get("method", "")
    identifier = normalize_identifier(method, str(data.get("identifier", "")))
    password = str(data.get("password", ""))
    if not identifier:
        return json_error("Enter valid email/phone.", 400)
    pw_hash = hashlib.sha256(password.encode()).hexdigest()
    db = get_db()
    if method == "email":
        user = db.execute("SELECT * FROM users WHERE email = ? AND password_hash = ?", (identifier, pw_hash)).fetchone()
    else:
        user = db.execute("SELECT * FROM users WHERE phone = ? AND password_hash = ?", (identifier, pw_hash)).fetchone()
    if not user:
        return json_error("Password wrong ra.", 400)
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify(identifier=identifier, csrf_token=session["csrf_token"])

@app.post("/api/auth/check-user")
@csrf_required
def check_user():
    data = request.get_json(silent=True) or {}
    method = data.get("method", "")
    identifier = normalize_identifier(method, str(data.get("identifier", "")))
    if not identifier:
        return jsonify(has_password=False)
    db = get_db()
    if method == "email":
        user = db.execute("SELECT password_hash FROM users WHERE email = ?", (identifier,)).fetchone()
    else:
        user = db.execute("SELECT password_hash FROM users WHERE phone = ?", (identifier,)).fetchone()
    if user and user["password_hash"]:
        return jsonify(has_password=True)
    return jsonify(has_password=False)

@app.post("/api/auth/logout")
@csrf_required
def logout():
    session.clear()
    return jsonify(ok=True)

@app.get("/api/me")
@login_required
def current_account():
    user = get_db().execute("SELECT email, phone FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    if not user:
        session.clear()
        return json_error("Please sign in again.", 401)
    return jsonify(identifier=user["email"] or user["phone"])

def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

@app.get("/api/files")
@login_required
def list_files():
    rows = get_db().execute("SELECT id, display_name, size_bytes, uploaded_at FROM documents WHERE user_id = ? ORDER BY uploaded_at DESC", (session["user_id"],)).fetchall()
    return jsonify(files=[{"id": r["id"], "name": r["display_name"], "size": r["size_bytes"], "uploaded_at": r["uploaded_at"]} for r in rows])

@app.post("/api/files")
@login_required
@csrf_required
def upload_file():
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return json_error("Choose a file first.", 400)
    if not allowed_file(uploaded.filename):
        return json_error("That file type is not in the starter app's allowed list.", 415)
    display_name = secure_filename(uploaded.filename) or "document"
    document_id = uuid.uuid4().hex
    storage_name = f"{uuid.uuid4().hex}.upload"
    storage_path = UPLOAD_DIR / storage_name
    uploaded.save(storage_path)
    size_bytes = storage_path.stat().st_size
    try:
        db = get_db()
        db.execute("INSERT INTO documents (id, user_id, storage_name, display_name, size_bytes, uploaded_at) VALUES (?, ?, ?, ?, ?, ?)",
                   (document_id, session["user_id"], storage_name, display_name, size_bytes, timestamp()))
        db.commit()
    except Exception:
        storage_path.unlink(missing_ok=True)
        raise
    return jsonify(id=document_id, name=display_name, size=size_bytes), 201

@app.get("/api/files/<document_id>/download")
@login_required
def download_file(document_id: str):
    row = get_db().execute("SELECT storage_name, display_name FROM documents WHERE id = ? AND user_id = ?", (document_id, session["user_id"])).fetchone()
    if not row:
        return json_error("Document not found.", 404)
    path = UPLOAD_DIR / row["storage_name"]
    if not path.is_file():
        return json_error("The stored file is missing from this computer.", 404)
    return send_file(path, as_attachment=True, download_name=row["display_name"], mimetype="application/octet-stream", max_age=0)

@app.delete("/api/files/<document_id>")
@login_required
@csrf_required
def delete_file(document_id: str):
    db = get_db()
    row = db.execute("SELECT storage_name FROM documents WHERE id = ? AND user_id = ?", (document_id, session["user_id"])).fetchone()
    if not row:
        return json_error("Document not found.", 404)
    path = UPLOAD_DIR / row["storage_name"]
    path.unlink(missing_ok=True)
    db.execute("DELETE FROM documents WHERE id = ? AND user_id = ?", (document_id, session["user_id"]))
    db.commit()
    return jsonify(ok=True)

if __name__ == "__main__":
    init_db()
    print("Communication is running locally at https://family-communication-1.onrender.com", flush=True)
    print("Local sign-in codes will appear in this window. Do not expose this server to the internet.", flush=True)
    app.run(host="127.0.0.1", port=5000, debug=False)