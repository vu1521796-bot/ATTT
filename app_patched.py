import logging
import os
import secrets
import sqlite3
import bcrypt
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.exceptions import HTTPException

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database_patched.db")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    storage_uri="memory://",
)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.after_request
def add_security_headers(response):
    # A02:2025 & A05:2025 - Security Headers giam thieu XSS/Clickjacking
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'"
    )
    return response


@app.errorhandler(429)
def handle_rate_limit(e):
    return render_template(
        "login.html",
        mode="patched",
        port=5001,
        error="Quá nhiều lần đăng nhập (tối đa 5 lần/phút). Vui lòng thử lại sau.",
    ), 429


@app.errorhandler(Exception)
def handle_unexpected_error(e):
    if isinstance(e, HTTPException):
        return e
    # A10:2025 - Ghi log noi bo, tra thong bao chung (khong lo stack trace)
    app.logger.exception("Unhandled exception: %s", e)
    return "Đã xảy ra lỗi hệ thống. Vui lòng thử lại sau.", 500


def check_admin_role_safe(user_id, simulate_error=False):
    try:
        if simulate_error:
            raise ConnectionError("Auth service timeout at 10.0.0.5:8080")
        conn = get_db()
        row = conn.execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()
        conn.close()
        return bool(row and isinstance(row["role"], str) and row["role"].upper() == "ADMIN")
    except Exception as e:
        # A10:2025 - FAIL-CLOSED: moi ngoai le deu mac dinh tu choi truy cap
        app.logger.error("Role verification failed for user_id=%s: %s", user_id, e)
        return False


@app.route("/")
def index():
    return redirect(url_for("dashboard" if "user_id" in session else "login"))


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])  # A07:2025 - Chong brute-force
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        pw_bytes = password.encode("utf-8")

        conn = get_db()
        # A05:2025 - Parameterized Query (Prepared Statement)
        user = conn.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        conn.close()

        valid = False
        if user and len(pw_bytes) <= 72:
            try:
                valid = bcrypt.checkpw(pw_bytes, user["password_hash"].encode("utf-8"))
            except ValueError:
                valid = False

        if valid:
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            app.logger.info("Login success for user=%s from ip=%s", username, request.remote_addr)
            return redirect(url_for("dashboard"))

        app.logger.warning("Login failed for user=%s from ip=%s", username, request.remote_addr)
        return render_template(
            "login.html",
            mode="patched",
            port=5001,
            error="Sai tên đăng nhập hoặc mật khẩu.",
        ), 401

    return render_template("login.html", mode="patched", port=5001)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db()
    invoices = conn.execute(
        "SELECT id, user_id, item_name, amount, secret_note FROM invoices WHERE user_id = ?",
        (session["user_id"],),
    ).fetchall()
    conn.close()

    return render_template(
        "dashboard.html",
        mode="patched",
        port=5001,
        username=session["username"],
        role=session["role"],
        invoices=invoices,
    )


@app.route("/api/invoice/note", methods=["POST"])
def update_note():
    if "user_id" not in session:
        return redirect(url_for("login"))

    inv_id = request.form.get("invoice_id", "")
    note = request.form.get("note", "")[:500]
    if not inv_id.isdigit():
        return jsonify({"error": "Invalid invoice ID"}), 400

    conn = get_db()
    # A01:2025 - Kiem tra quyen so huu khi cap nhat
    cur = conn.execute(
        "UPDATE invoices SET secret_note = ? WHERE id = ? AND user_id = ?",
        (note, int(inv_id), session["user_id"]),
    )
    conn.commit()
    conn.close()
    if cur.rowcount == 0:
        return jsonify({"error": "Forbidden"}), 403
    return redirect(url_for("dashboard"))


@app.route("/api/invoice")
def get_invoice():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    inv_id = request.args.get("id", "")
    if not inv_id.isdigit():
        return jsonify({"error": "Invalid invoice ID"}), 400

    conn = get_db()
    # A01:2025 - Kiem tra dong thoi id va user_id (Deny by Default)
    row = conn.execute(
        "SELECT id, user_id, item_name, amount, secret_note FROM invoices WHERE id = ? AND user_id = ?",
        (int(inv_id), session["user_id"]),
    ).fetchone()
    conn.close()

    if not row:
        app.logger.warning(
            "Blocked unauthorized invoice access: user_id=%s requested invoice_id=%s",
            session["user_id"],
            inv_id,
        )
        return jsonify({"error": "Forbidden: Bạn không có quyền truy cập hóa đơn này"}), 403
    return jsonify(dict(row))


@app.route("/admin")
def admin():
    if "user_id" not in session:
        return redirect(url_for("login"))

    role_check = request.args.get("role_check", "")
    if role_check == "crash":
        _ = 1 / 0

    if not check_admin_role_safe(session["user_id"], simulate_error=(role_check == "error")):
        return "403 Forbidden: Truy cập bị từ chối (Fail-Closed).", 403

    conn = get_db()
    users = conn.execute("SELECT id, username, role FROM users").fetchall()
    conn.close()

    return render_template(
        "admin.html",
        mode="patched",
        port=5001,
        username=session["username"],
        users=users,
        fail_open_note=None,
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)