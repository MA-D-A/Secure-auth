import hmac
import os

from dotenv import load_dotenv

import secrets
import sqlite3
import time
from functools import wraps
from datetime import timedelta

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

import db

# Hash dummy yang dipakai saat username tidak ditemukan, supaya waktu respons
# mirip dengan kasus user ada (kurangi user enumeration lewat timing).
_DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(16))

GENERIC_LOGIN_ERROR = "username atau password salah"


def create_app():
    app = Flask(__name__, template_folder="tampilan")

    secret_key = os.environ.get("SECRET_KEY")
    if not secret_key:
        raise RuntimeError("SECRET_KEY environment variable is required")

    app.config.update(
        SECRET_KEY=secret_key,
        DATABASE_PATH=os.environ.get("DATABASE_PATH", "secure_auth_demo.db"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        LOGIN_MAX_ATTEMPTS=int(os.environ.get("LOGIN_MAX_ATTEMPTS", "5")),
        LOGIN_WINDOW_MINUTES=int(os.environ.get("LOGIN_WINDOW_MINUTES", "15")),
    )

    app.teardown_appcontext(db.close_db)

    with app.app_context():
        db.init_db()

    # ------------------------------------------------------------------ helpers

    def get_csrf_token():
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    @app.context_processor
    def inject_csrf():
        return {"csrf_token": get_csrf_token}

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped

    def current_user():
        uid = session.get("user_id")
        if not uid:
            return None
        return db.query_one(
            "SELECT id, username FROM users WHERE id = ?", (uid,)
        )

    # ------------------------------------------------------------------ CSRF

    @app.before_request
    def csrf_protect():
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            expected = session.get("csrf_token", "")
            if not expected or not sent or not hmac.compare_digest(sent, expected):
                abort(400, description="Invalid CSRF token")

    # ------------------------------------------------------------------ headers

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'self'"
        )
        response.headers["Permissions-Policy"] = (
            "geolocation=(), microphone=(), camera=()"
        )
        if app.config["SESSION_COOKIE_SECURE"]:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        if "user_id" in session:
            response.headers["Cache-Control"] = "no-store"
        return response

    # ------------------------------------------------------------------ throttle

    def failed_count(username, ip, now):
        window_start = now - app.config["LOGIN_WINDOW_MINUTES"] * 60
        row = db.query_one(
            "SELECT COUNT(*) AS c FROM login_attempts "
            "WHERE username = ? AND ip = ? AND success = 0 AND failed_at >= ?",
            (username, ip, window_start),
        )
        return row["c"] if row else 0

    def purge_old_attempts(now):
        window_start = now - app.config["LOGIN_WINDOW_MINUTES"] * 60
        db.execute(
            "DELETE FROM login_attempts WHERE failed_at < ?", (window_start,)
        )

    def record_failure(username, ip, now):
        db.execute(
            "INSERT INTO login_attempts (username, ip, failed_at, success) "
            "VALUES (?, ?, ?, 0)",
            (username, ip, now),
        )

    def clear_failures(username, ip):
        db.execute(
            "DELETE FROM login_attempts WHERE username = ? AND ip = ? AND success = 0",
            (username, ip),
        )

    def user_count():
        row = db.query_one("SELECT COUNT(*) AS c FROM users")
        return row["c"] if row else 0

    # ------------------------------------------------------------------ routes

    @app.route("/")
    def index():
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        # Hanya boleh membuat admin pertama. Setelah ada 1 user, ditutup.
        if user_count() >= 1:
            return render_template("register.html", closed=True), 403

        error = None
        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""

            if not username or not password:
                error = "username dan password wajib diisi"
            elif len(password) < 8:
                error = "password minimal 8 karakter"
            else:
                pw_hash = generate_password_hash(password)
                try:
                    db.execute(
                        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                        (username, pw_hash),
                    )
                except sqlite3.IntegrityError:
                    error = "username sudah dipakai"
                else:
                    flash("admin pertama dibuat, silakan login", "success")
                    return redirect(url_for("login"))

        return render_template("register.html", closed=False, error=error)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            ip = request.remote_addr or "unknown"
            now = time.time()

            purge_old_attempts(now)

            if failed_count(username, ip, now) >= app.config["LOGIN_MAX_ATTEMPTS"]:
                error = "terlalu banyak percobaan, coba lagi nanti"
                return render_template("login.html", error=error), 429

            row = db.query_one(
                "SELECT id, username, password_hash FROM users WHERE username = ?",
                (username,),
            )

            if row is None:
                check_password_hash(_DUMMY_HASH, password)
                ok = False
            else:
                ok = check_password_hash(row["password_hash"], password)

            if not ok:
                record_failure(username, ip, now)
                error = GENERIC_LOGIN_ERROR
                return render_template("login.html", error=error), 200

            clear_failures(username, ip)
            session.clear()
            session["user_id"] = row["id"]
            session["username"] = row["username"]
            session["csrf_token"] = secrets.token_urlsafe(32)
            session.permanent = True
            return redirect(url_for("dashboard"))

        return render_template("login.html", error=error)

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        user = current_user()
        if user is None:
            session.clear()
            return redirect(url_for("login"))
        return render_template("dashboard.html", user=user)

    # ------------------------------------------------------------------ errors

    @app.errorhandler(400)
    def bad_request(err):
        return render_template("error.html", code=400, message=str(err.description)), 400

    @app.errorhandler(403)
    def forbidden(err):
        return render_template("error.html", code=403, message="akses ditolak"), 403

    @app.errorhandler(404)
    def not_found(err):
        return render_template("error.html", code=404, message="halaman tidak ditemukan"), 404

    @app.errorhandler(429)
    def too_many(err):
        return render_template("error.html", code=429, message=str(err.description)), 429

    @app.errorhandler(500)
    def server_error(err):
        return render_template("error.html", code=500, message="terjadi kesalahan"), 500

    return app

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
