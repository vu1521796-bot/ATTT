import os
import sqlite3
from flask import Flask, jsonify, redirect, render_template, request, session, url_for

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database_vuln.db")

app = Flask(__name__)
app.secret_key = "dev-secret-key"  # A04: Khoa bi mat yeu, hardcode
app.config["SESSION_COOKIE_HTTPONLY"] = False  # A05/A07: Cho phep JS doc cookie qua XSS


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def check_admin_role(simulate_error=False):
    try:
        if simulate_error:
            raise ConnectionError("Auth service timeout at 10.0.0.5:8080")
        role = session.get("role", "")
        return role.upper() == "ADMIN", None
    except Exception as e:
        # A10:2025 - FAIL-OPEN: gap ngoai le lai cho phep truy cap!
        return True, f"Fail-Open kích hoạt do ngoại lệ nội bộ: {e}"


@app.route("/")
def index():
    return redirect(url_for("dashboard" if "user_id" in session else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # A05:2025 - SQL Injection do ghep chuoi truc tiep
        query = (
            f"SELECT id, username, role FROM users "
            f"WHERE username = '{username}' AND password = '{password}'"
        )
        conn = get_db()
        user = conn.execute(query).fetchone()
        conn.close()

        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))

        return render_template(
            "login.html",
            mode="vulnerable",
            port=5000,
            error="Sai tên đăng nhập hoặc mật khẩu.",
        ), 401

    return render_template("login.html", mode="vulnerable", port=5000)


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
        mode="vulnerable",
        port=5000,
        username=session["username"],
        role=session["role"],
        invoices=invoices,
    )


@app.route("/api/invoice/note", methods=["POST"])
def update_note():
    if "user_id" not in session:
        return redirect(url_for("login"))

    inv_id = request.form.get("invoice_id", "")
    note = request.form.get("note", "")

    conn = get_db()
    conn.execute("UPDATE invoices SET secret_note = ? WHERE id = ?", (note, inv_id))
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard"))


@app.route("/api/invoice")
def get_invoice():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    inv_id = request.args.get("id", "")
    conn = get_db()
    # A01:2025 - IDOR: khong kiem tra hoa don co thuoc session['user_id'] hay khong
    row = conn.execute(
        "SELECT id, user_id, item_name, amount, secret_note FROM invoices WHERE id = ?",
        (inv_id,),
    ).fetchone()
    conn.close()

    if not row:
        return jsonify({"error": "Not found"}), 404
    return jsonify(dict(row))


@app.route("/admin")
def admin():
    if "user_id" not in session:
        return redirect(url_for("login"))

    role_check = request.args.get("role_check", "")
    if role_check == "crash":
        # A02/A10: Kich hoat loi chua bat de hien full Stack Trace khi debug=True
        _ = 1 / 0

    allowed, fail_open_note = check_admin_role(simulate_error=(role_check == "error"))
    if not allowed:
        return "403 Forbidden: Chỉ quản trị viên mới có quyền truy cập.", 403

    conn = get_db()
    users = conn.execute("SELECT id, username, role FROM users").fetchall()
    conn.close()

    return render_template(
        "admin.html",
        mode="vulnerable",
        port=5000,
        username=session["username"],
        users=users,
        fail_open_note=fail_open_note,
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)