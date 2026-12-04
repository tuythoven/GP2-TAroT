import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from datetime import datetime, timezone

DB_PATH = Path(__file__).resolve().parent / "notes.db"
COOKIE_NAME = "sid"
TTL_SECONDS = 3600

INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>CS456 Secure Notes Application</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 760px; margin: 2rem auto; padding: 0 1rem; line-height: 1.4; }
    .card { border: 1px solid #ccc; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; }
    input, textarea, button { font: inherit; padding: 0.4rem 0.6rem; margin: 0.2rem 0; }
    textarea { width: 100%; box-sizing: border-box; }
    .note { border-top: 1px solid #eee; padding: 0.6rem 0; }
    pre { background: #f6f6f6; padding: 0.75rem; border-radius: 6px; overflow-x: auto; }
    .muted { color: #555; font-size: 0.9rem; }
  </style>
</head>
<body>
  <h1>CS456 Secure Notes Application</h1>
  <div class="card">
    <strong>Session Status:</strong> <span id="status">Loading...</span>
    <button onclick="logout()">Logout</button>
    <p class="muted">Test accounts: <code>user1 / User1Pass!2026</code> | <code>user2 / User2Pass!2026</code> | <code>admin / AdminPass!2026</code></p>
    <input id="username" placeholder="Username (e.g., user1)" />
    <input id="password" type="password" placeholder="Password" />
    <button onclick="login()">Login</button>
  </div>

  <div class="card">
    <h3>Create Note</h3>
    <input id="noteTitle" placeholder="Title" style="width: 100%; box-sizing: border-box;" />
    <textarea id="noteBody" rows="2" placeholder="Note content"></textarea>
    <button onclick="createNote()">Add Note</button>
  </div>

  <div class="card">
    <h3>My Accessible Notes <button onclick="loadNotes()">Refresh</button></h3>
    <div id="notesList"></div>
  </div>

  <div class="card">
    <h3>Access Control & Admin Tester</h3>
    <input id="targetId" type="number" placeholder="Note ID (e.g., 1 or 2)" />
    <button onclick="fetchNoteById()">GET /notes/:id</button>
    <button onclick="deleteNoteById()">DELETE /notes/:id</button>
    <button onclick="getAdminStats()">GET /admin/stats</button>
    <pre id="output">Response output will appear here...</pre>
  </div>

<script>
const out = (status, data) => {
  document.getElementById('output').textContent = `HTTP ${status}\\n` + JSON.stringify(data, null, 2);
};

async function refreshStatus() {
  const res = await fetch('/api/me');
  const data = await res.json();
  document.getElementById('status').textContent = data.authenticated
    ? `Authenticated as ${data.username} (role: ${data.role})`
    : 'Anonymous (unauthenticated)';
  if (data.authenticated) loadNotes();
  else document.getElementById('notesList').innerHTML = '<p class="muted">Log in to view notes.</p>';
}

async function login() {
  const username = document.getElementById('username').value;
  const password = document.getElementById('password').value;
  const res = await fetch('/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password })
  });
  out(res.status, await res.json());
  refreshStatus();
}

async function logout() {
  const res = await fetch('/logout', { method: 'POST' });
  out(res.status, await res.json());
  refreshStatus();
}

async function loadNotes() {
  const res = await fetch('/notes');
  const data = await res.json();
  const container = document.getElementById('notesList');
  if (!res.ok) {
    container.innerHTML = `<p class="muted">HTTP ${res.status}: ${data.error}</p>`;
    return;
  }
  container.innerHTML = data.notes.map(n => `
    <div class="note">
      <strong>#${n.id} (owner_id: ${n.owner_id}) — ${n.title}</strong>
      <p>${n.body}</p>
      <button onclick="editNote(${n.id})">Edit</button>
      <button onclick="deleteNote(${n.id})">Delete</button>
    </div>
  `).join('') || '<p class="muted">No notes yet.</p>';
}

async function createNote() {
  const title = document.getElementById('noteTitle').value;
  const body = document.getElementById('noteBody').value;
  const res = await fetch('/notes', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ title, body })
  });
  out(res.status, await res.json());
  loadNotes();
}

async function editNote(id) {
  const title = prompt('New title:');
  const body = prompt('New body:');
  if (title === null || body === null) return;
  const res = await fetch(`/notes/${id}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ title, body })
  });
  out(res.status, await res.json());
  loadNotes();
}

async function deleteNote(id) {
  const res = await fetch(`/notes/${id}`, { method: 'DELETE' });
  out(res.status, await res.json());
  loadNotes();
}

async function fetchNoteById() {
  const id = document.getElementById('targetId').value;
  const res = await fetch(`/notes/${id}`);
  out(res.status, await res.json());
}

async function deleteNoteById() {
  const id = document.getElementById('targetId').value;
  const res = await fetch(`/notes/${id}`, { method: 'DELETE' });
  out(res.status, await res.json());
  loadNotes();
}

async function getAdminStats() {
  const res = await fetch('/admin/stats');
  out(res.status, await res.json());
}

refreshStatus();
</script>
</body>
</html>
"""


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def hash_pw(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()
    return f"{salt}${digest}"


def verify_pw(password: str, stored: str) -> bool:
    salt, digest = stored.split("$", 1)
    check = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()
    return hmac.compare_digest(check, digest)


def init_db():
    with db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('user', 'admin'))
            );
            CREATE TABLE IF NOT EXISTS sessions (
                sid TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                role TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                FOREIGN KEY (owner_id) REFERENCES users(id)
            );
        """)
        for u, pw, role in [
            ("user1", "User1Pass!2026", "user"),
            ("user2", "User2Pass!2026", "user"),
            ("admin", "AdminPass!2026", "admin"),
        ]:
            conn.execute(
                "INSERT OR IGNORE INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (u, hash_pw(pw), role),
            )
        if conn.execute("SELECT COUNT(*) AS c FROM notes").fetchone()["c"] == 0:
            u1 = conn.execute("SELECT id FROM users WHERE username='user1'").fetchone()["id"]
            u2 = conn.execute("SELECT id FROM users WHERE username='user2'").fetchone()["id"]
            conn.executemany(
                "INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)",
                [
                    (u1, "User1 Note", "Private note for user1"),
                    (u2, "User2 Note", "Private note for user2"),
                ],
            )


def get_session(sid: str | None):
    if not sid:
        return None
    now = int(time.time())
    with db() as conn:
        row = conn.execute(
            """
            SELECT s.sid, s.user_id, s.role, s.expires_at, s.revoked, u.username
            FROM sessions s JOIN users u ON s.user_id = u.id
            WHERE s.sid = ?
            """,
            (sid,),
        ).fetchone()
    if not row or row["revoked"] or now >= row["expires_at"]:
        return None
    return dict(row)

def security_log(event, username="unknown"):
    timestamp = datetime.now(timezone.utc).isoformat()
    print(f"[SECURITY] {timestamp} | {event} | User: {username!r}")

class Handler(BaseHTTPRequestHandler):
    def _cookie_sid(self) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = cookies.SimpleCookie()
        jar.load(raw)
        return jar[COOKIE_NAME].value if COOKIE_NAME in jar else None

    def _json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode())

    
    def _send(self, code: int, payload: dict, set_cookie_header: str | None = None):
        data = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))

        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

        if set_cookie_header:
            self.send_header("Set-Cookie", set_cookie_header)
        self.end_headers()
        self.wfile.write(data)


    
    def _send_html(self, html: str):
        data = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))

        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

        self.end_headers()
        self.wfile.write(data)


    def _auth_session(self):
        sess = get_session(self._cookie_sid())
        if not sess:
            self._send(401, {"error": "Unauthorized"})
            return None
        return sess

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send_html(INDEX_HTML)
            return

        if path == "/api/me":
            sess = get_session(self._cookie_sid())
            if sess:
                self._send(200, {"authenticated": True, "username": sess["username"], "role": sess["role"]})
            else:
                self._send(200, {"authenticated": False, "role": "anonymous"})
            return

        sess = self._auth_session()
        if not sess:
            return

        if path == "/notes":
            with db() as conn:
                if sess["role"] == "admin":
                    rows = conn.execute("SELECT id, owner_id, title, body FROM notes").fetchall()
                else:
                    rows = conn.execute(
                        "SELECT id, owner_id, title, body FROM notes WHERE owner_id = ?",
                        (sess["user_id"],),
                    ).fetchall()
            self._send(200, {"notes": [dict(r) for r in rows]})

        elif path.startswith("/notes/"):
            note_id = int(path.rsplit("/", 1)[1])
            with db() as conn:
                row = conn.execute("SELECT id, owner_id, title, body FROM notes WHERE id = ?", (note_id,)).fetchone()
            if not row:
                self._send(404, {"error": "Not found"})
            elif row["owner_id"] != sess["user_id"] and sess["role"] != "admin":
                self._send(403, {"error": "Forbidden"})
            else:
                self._send(200, dict(row))

        elif path == "/admin/stats":
            if sess["role"] != "admin":
                security_log("ADMIN ACCESS DENIED", sess["username"])
                self._send(403, {"error": "Admin only"})
                return
            with db() as conn:
                users = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
                notes = conn.execute("SELECT COUNT(*) AS c FROM notes").fetchone()["c"]
            self._send(200, {"users": users, "notes": notes})

        else:
            self._send(404, {"error": "Not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        body = self._json_body()

        if path == "/login":
            username = body.get("username", "")
            password = body.get("password", "")
            with db() as conn:
                user = conn.execute(
                    "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                    (username,),
                ).fetchone()
            if not user or not verify_pw(password, user["password_hash"]):
                security_log("FAILED LOGIN", username)
                self._send(401, {"error": "Invalid credentials"})
                return

            sid = secrets.token_urlsafe(32)
            expires_at = int(time.time()) + TTL_SECONDS
            with db() as conn:
                conn.execute(
                    "INSERT INTO sessions (sid, user_id, role, expires_at, revoked) VALUES (?, ?, ?, ?, 0)",
                    (sid, user["id"], user["role"], expires_at),
                )
            cookie_val = f"{COOKIE_NAME}={sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age={TTL_SECONDS}"
            security_log("SUCCESSFUL LOGIN", user["username"])
            self._send(200, {"logged_in_as": user["username"], "role": user["role"]}, cookie_val)
            return

        sess = self._auth_session()
        if not sess:
            return

        if path == "/logout":
            with db() as conn:
                conn.execute("UPDATE sessions SET revoked = 1 WHERE sid = ?", (sess["sid"],))
                security_log("LOGOUT", sess["username"])
            self._send(200, {"logged_out": True}, f"{COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")

        elif path == "/notes":
            title = (body.get("title") or "").strip()
            note_body = body.get("body", "")
            if not title:
                self._send(400, {"error": "title required"})
                return
            with db() as conn:
                cur = conn.execute(
                    "INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)",
                    (sess["user_id"], title, str(note_body)),
                )
                nid = cur.lastrowid
            self._send(201, {"id": nid, "owner_id": sess["user_id"], "title": title, "body": str(note_body)})

        else:
            self._send(404, {"error": "Not found"})

    def do_PUT(self):
        sess = self._auth_session()
        if not sess or not self.path.startswith("/notes/"):
            return
        note_id = int(self.path.rsplit("/", 1)[1])
        body = self._json_body()
        with db() as conn:
            row = conn.execute("SELECT id, owner_id, title, body FROM notes WHERE id = ?", (note_id,)).fetchone()
            if not row:
                self._send(404, {"error": "Not found"})
                return
            if row["owner_id"] != sess["user_id"] and sess["role"] != "admin":
                self._send(403, {"error": "Forbidden"})
                return
            title = body.get("title", row["title"])
            note_body = body.get("body", row["body"])
            conn.execute("UPDATE notes SET title = ?, body = ? WHERE id = ?", (title, note_body, note_id))
        self._send(200, {"id": note_id, "owner_id": row["owner_id"], "title": title, "body": note_body})

    def do_DELETE(self):
        sess = self._auth_session()
        if not sess or not self.path.startswith("/notes/"):
            return
        note_id = int(self.path.rsplit("/", 1)[1])
        with db() as conn:
            row = conn.execute("SELECT id, owner_id FROM notes WHERE id = ?", (note_id,)).fetchone()
            if not row:
                self._send(404, {"error": "Not found"})
                return
            if row["owner_id"] != sess["user_id"] and sess["role"] != "admin":
                self._send(403, {"error": "Forbidden"})
                return
            conn.execute("DELETE FROM notes WHERE id = ?", (note_id,))
        self._send(200, {"deleted": note_id})

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    init_db()
    print("Running on http://localhost:8000")
    ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
