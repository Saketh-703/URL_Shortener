import ipaddress
import os
import secrets
import sqlite3
import string
from functools import wraps
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from dotenv import load_dotenv
from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
load_dotenv(BASE_DIR / "myenv.env", override=True)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET_KEY", "change-me-in-production")

DEFAULT_DB_PATH = BASE_DIR / "url_shortener.db"
SQLITE_DB_PATH = Path(os.getenv("SQLITE_DB_PATH", str(DEFAULT_DB_PATH)))
if not SQLITE_DB_PATH.is_absolute():
    SQLITE_DB_PATH = BASE_DIR / SQLITE_DB_PATH

CODE_ALPHABET = string.ascii_letters + string.digits
CODE_LENGTH = 6
DB_READY = False
SUSPICIOUS_TERMS = {
    "malware",
    "phish",
    "phishing",
    "ransom",
    "trojan",
    "carding",
    "darkweb",
    "warez",
    "crack",
    "torrent",
    "piracy",
}


def get_db_connection():
    connection = sqlite3.connect(
        SQLITE_DB_PATH,
        detect_types=sqlite3.PARSE_DECLTYPES | sqlite3.PARSE_COLNAMES,
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def ensure_database_ready():
    global DB_READY

    if DB_READY:
        return

    connection = get_db_connection()
    cursor = connection.cursor()

    try:
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS urls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                short_code TEXT NOT NULL UNIQUE,
                original_url TEXT NOT NULL,
                normalized_url TEXT NOT NULL,
                url_password_hash TEXT NULL,
                safety_status TEXT NOT NULL DEFAULT 'safe',
                safety_reason TEXT NULL,
                clicks INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_accessed_at TIMESTAMP NULL DEFAULT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        ensure_url_columns(cursor)
        connection.commit()
        DB_READY = True
    finally:
        cursor.close()
        connection.close()


def ensure_url_columns(cursor):
    cursor.execute("PRAGMA table_info(urls)")
    column_names = {row[1] for row in cursor.fetchall()}

    migrations = {
        "normalized_url": "ALTER TABLE urls ADD COLUMN normalized_url TEXT NULL",
        "url_password_hash": "ALTER TABLE urls ADD COLUMN url_password_hash TEXT NULL",
        "safety_status": "ALTER TABLE urls ADD COLUMN safety_status TEXT NOT NULL DEFAULT 'safe'",
        "safety_reason": "ALTER TABLE urls ADD COLUMN safety_reason TEXT NULL",
    }

    for column_name, statement in migrations.items():
        if column_name not in column_names:
            cursor.execute(statement)

    if "normalized_url" not in column_names:
        cursor.execute("UPDATE urls SET normalized_url = original_url WHERE normalized_url IS NULL")
    if "safety_status" not in column_names:
        cursor.execute("UPDATE urls SET safety_status = 'safe'")


def login_required(view_func):
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            if request.headers.get("X-Requested-With") == "XMLHttpRequest":
                return jsonify({"error": "Your session expired. Please log in again."}), 401
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    return wrapped_view


def generate_short_code(length=CODE_LENGTH):
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(length))


def normalize_url(value):
    parsed = urlparse(value.strip())
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path or "/"
    query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
    fragment = ""

    if (scheme == "http" and netloc.endswith(":80")) or (scheme == "https" and netloc.endswith(":443")):
        netloc = netloc.rsplit(":", 1)[0]

    return urlunparse((scheme, netloc, path, "", query, fragment))


def is_valid_url(value):
    parsed = urlparse(value)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def get_safety_assessment(value):
    parsed = urlparse(value)
    host = (parsed.hostname or "").lower()
    url_text = value.lower()

    if not host:
        return "blocked", "The URL host is missing."

    if host in {"localhost", "127.0.0.1", "::1"}:
        return "blocked", "Localhost links are not allowed."

    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return "blocked", "Private or internal IP addresses are not allowed."
    except ValueError:
        pass

    if any(term in url_text for term in SUSPICIOUS_TERMS):
        return "blocked", "The URL looks suspicious and has been blocked."

    return "safe", None


def get_user_by_email(email):
    ensure_database_ready()
    connection = get_db_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            "SELECT id, name, email, password_hash FROM users WHERE email = ? LIMIT 1",
            (email,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        cursor.close()
        connection.close()


def get_user_by_id(user_id):
    ensure_database_ready()
    connection = get_db_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            "SELECT id, name, email FROM users WHERE id = ? LIMIT 1",
            (user_id,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        cursor.close()
        connection.close()


def create_user(name, email, password):
    ensure_database_ready()
    connection = get_db_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            INSERT INTO users (name, email, password_hash)
            VALUES (?, ?, ?)
            """,
            (name, email, generate_password_hash(password)),
        )
        connection.commit()
        return cursor.lastrowid
    finally:
        cursor.close()
        connection.close()


def get_urls_for_user(user_id):
    ensure_database_ready()
    connection = get_db_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            SELECT id, short_code, original_url, normalized_url, url_password_hash,
                   safety_status, safety_reason, clicks, created_at, last_accessed_at
            FROM urls
            WHERE user_id = ?
            ORDER BY created_at DESC
            """,
            (user_id,),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        cursor.close()
        connection.close()


def find_existing_url(user_id, normalized_url, url_password):
    ensure_database_ready()
    connection = get_db_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            SELECT id, short_code, original_url, normalized_url, url_password_hash,
                   safety_status, safety_reason
            FROM urls
            WHERE user_id = ? AND normalized_url = ?
            ORDER BY id ASC
            """,
            (user_id, normalized_url),
        )
        rows = [dict(row) for row in cursor.fetchall()]
        for row in rows:
            saved_hash = row["url_password_hash"]
            if not saved_hash and not url_password:
                return row
            if saved_hash and url_password and check_password_hash(saved_hash, url_password):
                return row
        return None
    finally:
        cursor.close()
        connection.close()


def store_short_url(user_id, original_url, url_password=None, attempts=10):
    normalized_url = normalize_url(original_url)
    safety_status, safety_reason = get_safety_assessment(normalized_url)
    if safety_status != "safe":
        return {
            "status": "blocked",
            "reason": safety_reason,
            "normalized_url": normalized_url,
        }

    existing_url = find_existing_url(user_id, normalized_url, url_password)
    if existing_url:
        return {
            "status": "existing",
            "short_code": existing_url["short_code"],
            "normalized_url": normalized_url,
            "original_url": existing_url["original_url"],
            "password_protected": bool(existing_url["url_password_hash"]),
        }

    password_hash = generate_password_hash(url_password) if url_password else None
    ensure_database_ready()
    connection = get_db_connection()
    cursor = connection.cursor()
    try:
        for _ in range(attempts):
            short_code = generate_short_code()
            try:
                cursor.execute(
                    """
                    INSERT INTO urls (
                        user_id, short_code, original_url, normalized_url,
                        url_password_hash, safety_status, safety_reason
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        short_code,
                        original_url,
                        normalized_url,
                        password_hash,
                        safety_status,
                        safety_reason,
                    ),
                )
                connection.commit()
                return {
                    "status": "created",
                    "short_code": short_code,
                    "normalized_url": normalized_url,
                    "original_url": original_url,
                    "password_protected": bool(password_hash),
                }
            except sqlite3.IntegrityError:
                connection.rollback()

        raise RuntimeError("Unable to generate a unique short code.")
    finally:
        cursor.close()
        connection.close()


def get_url_by_code(short_code):
    ensure_database_ready()
    connection = get_db_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            SELECT id, original_url, normalized_url, url_password_hash, safety_status,
                   safety_reason, clicks, created_at
            FROM urls
            WHERE short_code = ?
            LIMIT 1
            """,
            (short_code,),
        )
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        cursor.close()
        connection.close()


def increment_click_count(url_id):
    ensure_database_ready()
    connection = get_db_connection()
    cursor = connection.cursor()
    try:
        cursor.execute(
            """
            UPDATE urls
            SET clicks = clicks + 1, last_accessed_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (url_id,),
        )
        connection.commit()
    finally:
        cursor.close()
        connection.close()


def is_link_unlocked(short_code):
    unlocked_codes = session.get("unlocked_codes", [])
    return short_code in unlocked_codes


def unlock_link(short_code):
    unlocked_codes = session.get("unlocked_codes", [])
    if short_code not in unlocked_codes:
        unlocked_codes.append(short_code)
        session["unlocked_codes"] = unlocked_codes


@app.context_processor
def inject_current_user():
    user = None
    if "user_id" in session:
        try:
            user = get_user_by_id(session["user_id"])
        except sqlite3.Error:
            user = None
    return {"current_user": user}


@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/health")
def health():
    try:
        ensure_database_ready()
        return jsonify({"status": "ok", "database": str(SQLITE_DB_PATH)})
    except sqlite3.Error as exc:
        return jsonify({"status": "error", "message": str(exc)}), 500


@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name or not email or not password:
            flash("All fields are required.", "danger")
            return render_template("register.html")

        if len(password) < 6:
            flash("Password must be at least 6 characters long.", "danger")
            return render_template("register.html")

        try:
            existing_user = get_user_by_email(email)
            if existing_user:
                flash("An account with that email already exists.", "warning")
                return render_template("register.html")

            user_id = create_user(name, email, password)
            session["user_id"] = user_id
            flash("Account created successfully.", "success")
            return redirect(url_for("dashboard"))
        except sqlite3.Error:
            flash("SQLite database error while creating the account.", "danger")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Email and password are required.", "danger")
            return render_template("login.html")

        try:
            user = get_user_by_email(email)
        except sqlite3.Error:
            flash("SQLite database error while logging in.", "danger")
            return render_template("login.html")

        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid email or password.", "danger")
            return render_template("login.html")

        session["user_id"] = user["id"]
        flash("Welcome back.", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    url_rows = []
    try:
        url_rows = get_urls_for_user(session["user_id"])
    except sqlite3.Error:
        flash("Could not load your saved URLs right now.", "warning")

    return render_template("dashboard.html", urls=url_rows)


@app.route("/api/shorten", methods=["POST"])
@login_required
def shorten_url():
    payload = request.get_json(silent=True) or request.form
    original_url = (payload.get("original_url") or "").strip()
    url_password = (payload.get("url_password") or "").strip()

    if not original_url:
        return jsonify({"error": "Please enter a URL."}), 400

    if not is_valid_url(original_url):
        return jsonify({"error": "Enter a valid URL starting with http:// or https://"}), 400

    if url_password and len(url_password) < 4:
        return jsonify({"error": "Link password must be at least 4 characters."}), 400

    try:
        result = store_short_url(session["user_id"], original_url, url_password or None)
    except sqlite3.Error:
        return jsonify({"error": "SQLite database error while saving the URL."}), 500
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 500

    if result["status"] == "blocked":
        return jsonify({"error": result["reason"]}), 400

    short_url = f"{request.host_url.rstrip('/')}/{result['short_code']}"
    return jsonify(
        {
            "message": (
                "Existing short URL reused for this link."
                if result["status"] == "existing"
                else "URL shortened successfully."
            ),
            "short_code": result["short_code"],
            "short_url": short_url,
            "original_url": result["original_url"],
            "normalized_url": result["normalized_url"],
            "password_protected": result["password_protected"],
            "reused_existing": result["status"] == "existing",
        }
    )


@app.route("/<short_code>", methods=["GET", "POST"])
def redirect_short_url(short_code):
    if len(short_code) > 32:
        return render_template("404.html"), 404

    try:
        url_row = get_url_by_code(short_code)
    except sqlite3.Error:
        flash("The short URL could not be resolved right now.", "danger")
        return redirect(url_for("login"))

    if not url_row:
        return render_template("404.html"), 404

    if url_row["safety_status"] != "safe":
        flash(url_row["safety_reason"] or "This URL has been blocked.", "danger")
        return redirect(url_for("dashboard" if "user_id" in session else "login"))

    if url_row["url_password_hash"]:
        if request.method == "POST":
            entered_password = request.form.get("link_password", "")
            if check_password_hash(url_row["url_password_hash"], entered_password):
                unlock_link(short_code)
                increment_click_count(url_row["id"])
                return redirect(url_row["original_url"], code=302)

            return render_template(
                "protected_link.html",
                short_code=short_code,
                error_message="Incorrect password for this short link.",
            )

        if not is_link_unlocked(short_code):
            return render_template("protected_link.html", short_code=short_code, error_message=None)

    increment_click_count(url_row["id"])
    return redirect(url_row["original_url"], code=302)


@app.errorhandler(404)
def page_not_found(_error):
    return render_template("404.html"), 404


if __name__ == "__main__":
    ensure_database_ready()
    app.run(
        debug=os.getenv("FLASK_DEBUG", "1") == "1",
        host=os.getenv("FLASK_RUN_HOST", "127.0.0.1"),
        port=int(os.getenv("FLASK_RUN_PORT", "5000")),
    )
