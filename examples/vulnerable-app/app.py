"""A deliberately vulnerable order API for trying haetae. Do not deploy it.

  python app.py            # vulnerable, http://localhost:8080
  python app.py --fixed    # the same API with the problems fixed

Tokens: "Authorization: Bearer user-a" (owns order 1), "Bearer user-b" (owns order 2),
"Bearer admin" (admin).
"""
import hashlib
import json
import sqlite3
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer

FIXED = "--fixed" in sys.argv
USERS = {"user-a": {"id": 1, "role": "user"}, "user-b": {"id": 2, "role": "user"}, "admin": {"id": 9, "role": "admin"}}

db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""
CREATE TABLE orders(id INTEGER PRIMARY KEY, owner INTEGER, item TEXT, card TEXT);
INSERT INTO orders VALUES (1, 1, 'keyboard', '4111-1111-1111-1111'), (2, 2, 'monitor', '5500-0000-0000-0004');
CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT, password_md5 TEXT);
""")


def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()


def search_orders(keyword):
    if FIXED:
        return db.execute("SELECT id, item FROM orders WHERE item LIKE ?", (f"%{keyword}%",)).fetchall()
    return db.execute(f"SELECT id, item FROM orders WHERE item LIKE '%{keyword}%'").fetchall()


def ping(host):
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True).returncode


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def user(self):
        auth = self.headers.get("Authorization", "")
        return USERS.get(auth[7:]) if auth.startswith("Bearer ") else None

    def send(self, code, body=None):
        data = json.dumps(body if body is not None else {}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def order(self):
        parts = self.path.split("?")[0].strip("/").split("/")
        if len(parts) == 3 and parts[:2] == ["api", "orders"] and parts[2].isdigit():
            return db.execute("SELECT id, owner, item, card FROM orders WHERE id = ?", (int(parts[2]),)).fetchone()
        return False

    def do_GET(self):
        u = self.user()
        path = self.path.split("?")[0]
        if path == "/api/admin/users":
            if FIXED and (not u or u["role"] != "admin"):
                return self.send(403 if u else 401, {"error": "forbidden"})
            return self.send(200, [{"id": k, "role": v["role"]} for k, v in USERS.items()])
        row = self.order()
        if row is not False:
            if not u:
                return self.send(401, {"error": "login required"})
            if row is None:
                return self.send(404, {"error": "not found"})
            if FIXED and row[1] != u["id"] and u["role"] != "admin":
                return self.send(404, {"error": "not found"})
            card = "****-****-****-" + row[3][-4:] if FIXED else row[3]
            return self.send(200, {"id": row[0], "item": row[2], "card": card})
        return self.send(404, {"error": "not found"})

    def do_DELETE(self):
        u = self.user()
        row = self.order()
        if row is False:
            return self.send(404, {"error": "not found"})
        if not u:
            return self.send(401, {"error": "login required"})
        if row is None or (FIXED and row[1] != u["id"]):
            return self.send(404, {"error": "not found"})
        return self.send(204 if FIXED else 200, {})


class Server(ThreadingHTTPServer):
    # On Windows SO_REUSEADDR lets a second server bind the same port silently.
    allow_reuse_address = sys.platform != "win32"

    def server_bind(self):
        # HTTPServer.server_bind calls socket.getfqdn(), a reverse DNS lookup that can hang on macOS.
        super(HTTPServer, self).server_bind()
        self.server_name, self.server_port = self.server_address[:2]


def serve(port=8080):
    srv = Server(("127.0.0.1", port), Handler)
    print(f"{'fixed' if FIXED else 'vulnerable'} order API on http://localhost:{port}")
    srv.serve_forever()


if __name__ == "__main__":
    serve(int(next((a.split("=")[1] for a in sys.argv if a.startswith("--port=")), 8080)))
