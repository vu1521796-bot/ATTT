import os
import sqlite3
import bcrypt

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
VULN_DB = os.path.join(BASE_DIR, "database_vuln.db")
PATCHED_DB = os.path.join(BASE_DIR, "database_patched.db")

USERS = [
    (1, "admin", "Admin@123", "admin"),
    (2, "hung_user", "hung123", "user"),
    (3, "duong_user", "duong123", "user"),
]

INVOICES = [
    (101, 2, "Laptop học tập", "18.500.000 VNĐ", "Giao tại tòa B1 - ĐHBK Hà Nội"),
    (102, 3, "Máy chủ VPS cá nhân", "4.200.000 VNĐ", "[MẬT] Thẻ cuối: 8899 - Địa chỉ riêng: Quận Hai Bà Trưng"),
    (103, 1, "Giấy phép tường lửa WAF", "35.000.000 VNĐ", "[NỘI BỘ] Hợp đồng bảo mật năm 2026"),
]


def init_vuln_db():
    conn = sqlite3.connect(VULN_DB)
    cur = conn.cursor()
    cur.execute("DROP TABLE IF EXISTS invoices")
    cur.execute("DROP TABLE IF EXISTS users")
    cur.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE invoices (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            item_name TEXT NOT NULL,
            amount TEXT NOT NULL,
            secret_note TEXT
        )
    """)
    # Luu mat khau dang plaintext (A04/A07:2025)
    cur.executemany("INSERT INTO users VALUES (?, ?, ?, ?)", USERS)
    cur.executemany("INSERT INTO invoices VALUES (?, ?, ?, ?, ?)", INVOICES)
    conn.commit()
    conn.close()
    print(f"[OK] Đã tạo {VULN_DB} (mật khẩu plaintext)")


def init_patched_db():
    conn = sqlite3.connect(PATCHED_DB)
    cur = conn.cursor()
    cur.execute("DROP TABLE IF EXISTS invoices")
    cur.execute("DROP TABLE IF EXISTS users")
    cur.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE invoices (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            item_name TEXT NOT NULL,
            amount TEXT NOT NULL,
            secret_note TEXT
        )
    """)
    hashed_users = [
        (uid, uname, bcrypt.hashpw(pw.encode("utf-8"), bcrypt.gensalt()).decode("utf-8"), role)
        for uid, uname, pw, role in USERS
    ]
    cur.executemany("INSERT INTO users VALUES (?, ?, ?, ?)", hashed_users)
    cur.executemany("INSERT INTO invoices VALUES (?, ?, ?, ?, ?)", INVOICES)
    conn.commit()
    conn.close()
    print(f"[OK] Đã tạo {PATCHED_DB} (mật khẩu đã băm bằng bcrypt)")


if __name__ == "__main__":
    init_vuln_db()
    init_patched_db()