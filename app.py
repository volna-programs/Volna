# -*- coding: utf-8 -*-
"""Волна — сервер (Flask + Socket.IO). Запуск: python app.py"""
import os, sqlite3, hashlib, secrets, threading, time
from flask import Flask, request, jsonify, send_from_directory
from flask_socketio import SocketIO, emit, join_room, leave_room

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "volna.db")
app = Flask(__name__, static_folder="static", static_url_path="/static")
app.config["SECRET_KEY"] = secrets.token_hex(16)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

_lock = threading.Lock()

def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    with _lock:
        c = db()
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            pw_hash TEXT NOT NULL,
            bio TEXT DEFAULT '',
            color TEXT DEFAULT '#7c5cff',
            created REAL
        );
        CREATE TABLE IF NOT EXISTS tokens(
            token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created REAL
        );
        CREATE TABLE IF NOT EXISTS posts(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL, text TEXT NOT NULL, created REAL
        );
        CREATE TABLE IF NOT EXISTS likes(
            post_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
            PRIMARY KEY(post_id, user_id)
        );
        CREATE TABLE IF NOT EXISTS comments(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            post_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
            text TEXT NOT NULL, created REAL
        );
        CREATE TABLE IF NOT EXISTS messages(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            from_id INTEGER NOT NULL, to_id INTEGER NOT NULL,
            text TEXT NOT NULL, created REAL
        );
        CREATE TABLE IF NOT EXISTS rooms(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL
        );
        CREATE TABLE IF NOT EXISTS room_messages(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            room_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
            text TEXT NOT NULL, created REAL
        );
        CREATE TABLE IF NOT EXISTS notifications(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL, kind TEXT NOT NULL,
            text TEXT NOT NULL, created REAL, read INTEGER DEFAULT 0
        );
        """)
        c.commit()
        c.close()

# ---------- утилиты ----------
def hash_pw(pw, salt=None):
    if salt is None: salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 120000)
    return salt + ":" + h.hex()

def check_pw(pw, stored):
    try:
        salt, _ = stored.split(":", 1)
        return secrets.compare_digest(hash_pw(pw, salt), stored)
    except Exception:
        return False

def auth(required=True):
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    if not token:
        return None
    c = db()
    row = c.execute(
        "SELECT u.* FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token=?",
        (token,)).fetchone()
    c.close()
    return dict(row) if row else None

def need_user(fn):
    from functools import wraps
    @wraps(fn)
    def wrapper(*a, **kw):
        u = auth()
        if not u:
            return jsonify({"error": "need_auth"}), 401
        return fn(u, *a, **kw)
    return wrapper

def notify(user_id, kind, text):
    c = db()
    c.execute("INSERT INTO notifications(user_id,kind,text,created) VALUES(?,?,?,?)",
              (user_id, kind, text, time.time()))
    c.commit(); c.close()
    uid = "u_%s" % user_id
    socketio.emit("notify", {"kind": kind, "text": text}, room=uid)

def user_public(u):
    return {"id": u["id"], "username": u["username"], "bio": u["bio"], "color": u["color"]}

# ---------- страницы ----------
@app.route("/")
def index():
    return send_from_directory(".", "index.html")

@app.route("/<path:path>")
def static_files(path):
    if os.path.exists(os.path.join("static", path)):
        return send_from_directory("static", path)
    return send_from_directory(".", "index.html")

# ---------- авторизация ----------
@app.route("/api/register", methods=["POST"])
def register():
    d = request.get_json(force=True)
    username = (d.get("username") or "").strip()
    password = d.get("password") or ""
    if not username or not password:
        return jsonify({"error": "Заполните имя и пароль"}), 400
    if len(username) > 30 or len(password) < 4:
        return jsonify({"error": "Имя до 30 символов, пароль от 4"}), 400
    with _lock:
        c = db()
        if c.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            c.close()
            return jsonify({"error": "Такое имя уже занято"}), 400
        c.execute("INSERT INTO users(username,pw_hash,bio,created) VALUES(?,?,?,?)",
                  (username, hash_pw(password), "", time.time()))
        uid = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        token = secrets.token_hex(32)
        c.execute("INSERT INTO tokens(token,user_id,created) VALUES(?,?,?)",
                  (token, uid, time.time()))
        c.commit(); c.close()
    return jsonify({"token": token, "user": {"id": uid, "username": username}})

@app.route("/api/login", methods=["POST"])
def login():
    d = request.get_json(force=True)
    c = db()
    row = c.execute("SELECT * FROM users WHERE username=?",
                    ((d.get("username") or "").strip(),)).fetchone()
    if not row or not check_pw(d.get("password") or "", row["pw_hash"]):
        c.close()
        return jsonify({"error": "Неверное имя или пароль"}), 401
    token = secrets.token_hex(32)
    c.execute("INSERT INTO tokens(token,user_id,created) VALUES(?,?,?)",
              (token, row["id"], time.time()))
    c.commit(); c.close()
    return jsonify({"token": token, "user": user_public(row)})

# ---------- профиль ----------
@app.route("/api/me")
@need_user
def me(u):
    return jsonify({"user": user_public(u)})

@app.route("/api/profile", methods=["POST"])
@need_user
def profile(u):
    d = request.get_json(force=True)
    bio = (d.get("bio") or "")[:300]
    color = d.get("color") or u["color"]
    c = db()
    c.execute("UPDATE users SET bio=?, color=? WHERE id=?", (bio, color, u["id"]))
    c.commit()
    row = c.execute("SELECT * FROM users WHERE id=?", (u["id"],)).fetchone()
    c.close()
    return jsonify({"user": user_public(row)})

# ---------- люди ----------
@app.route("/api/people")
@need_user
def people(u):
    q = (request.args.get("q") or "").strip().lower()
    c = db()
    if q:
        rows = c.execute("SELECT * FROM users WHERE lower(username) LIKE ? ORDER BY id DESC LIMIT 30",
                         ("%" + q + "%",)).fetchall()
    else:
        rows = c.execute("SELECT * FROM users WHERE id!=? ORDER BY id DESC LIMIT 30",
                         (u["id"],)).fetchall()
    c.close()
    return jsonify({"people": [user_public(r) for r in rows]})

# ---------- посты ----------
@app.route("/api/posts", methods=["GET", "POST"])
@need_user
def posts(u):
    c = db()
    if request.method == "POST":
        text = (request.get_json(force=True).get("text") or "").strip()
        if not text:
            c.close(); return jsonify({"error": "Пустой пост"}), 400
        c.execute("INSERT INTO posts(user_id,text,created) VALUES(?,?,?)",
                  (u["id"], text[:2000], time.time()))
        c.commit()
    rows = c.execute("""
        SELECT p.id, p.text, p.created, u.username, u.color,
               (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS likes,
               (SELECT COUNT(*) FROM comments cm WHERE cm.post_id=p.id) AS comments,
               (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id AND l.user_id=?) AS liked
        FROM posts p JOIN users u ON u.id=p.user_id
        ORDER BY p.id DESC LIMIT 100""", (u["id"],)).fetchall()
    c.close()
    return jsonify({"posts": [dict(r) for r in rows]})

@app.route("/api/posts/<int:pid>/like", methods=["POST"])
@need_user
def like(u, pid):
    c = db()
    post = c.execute("SELECT p.*, u.username AS author FROM posts p JOIN users u ON u.id=p.user_id WHERE p.id=?", (pid,)).fetchone()
    if not post:
        c.close(); return jsonify({"error": "нет поста"}), 404
    if c.execute("SELECT 1 FROM likes WHERE post_id=? AND user_id=?", (pid, u["id"])).fetchone():
        c.execute("DELETE FROM likes WHERE post_id=? AND user_id=?", (pid, u["id"]))
        c.commit(); c.close()
        return jsonify({"liked": False})
    c.execute("INSERT INTO likes(post_id,user_id) VALUES(?,?)", (pid, u["id"]))
    c.commit(); c.close()
    if post["user_id"] != u["id"]:
        notify(post["user_id"], "like", "%s оценил ваш пост" % u["username"])
    return jsonify({"liked": True})

@app.route("/api/posts/<int:pid>/comments", methods=["GET", "POST"])
@need_user
def comments(u, pid):
    c = db()
    if request.method == "POST":
        text = (request.get_json(force=True).get("text") or "").strip()
        if not text:
            c.close(); return jsonify({"error": "пусто"}), 400
        c.execute("INSERT INTO comments(post_id,user_id,text,created) VALUES(?,?,?,?)",
                  (pid, u["id"], text[:1000], time.time()))
        c.commit()
        post = c.execute("SELECT user_id FROM posts WHERE id=?", (pid,)).fetchone()
        if post and post["user_id"] != u["id"]:
            notify(post["user_id"], "comment", "%s прокомментировал ваш пост" % u["username"])
    rows = c.execute("""
        SELECT cm.id, cm.text, cm.created, u.username, u.color
        FROM comments cm JOIN users u ON u.id=cm.user_id
        WHERE cm.post_id=? ORDER BY cm.id ASC""", (pid,)).fetchall()
    c.close()
    return jsonify({"comments": [dict(r) for r in rows]})

# ---------- личные сообщения ----------
@app.route("/api/messages/<int:peer_id>")
@need_user
def messages(u, peer_id):
    c = db()
    rows = c.execute("""
        SELECT m.id, m.from_id, m.to_id, m.text, m.created
        FROM messages m
        WHERE (m.from_id=? AND m.to_id=?) OR (m.from_id=? AND m.to_id=?)
        ORDER BY m.id ASC LIMIT 500""", (u["id"], peer_id, peer_id, u["id"])).fetchall()
    c.close()
    return jsonify({"messages": [dict(r) for r in rows]})

@app.route("/api/dialogs")
@need_user
def dialogs(u):
    c = db()
    rows = c.execute("""
        SELECT u.id, u.username, u.color, m.text AS last, m.created
        FROM users u
        LEFT JOIN messages m ON m.id = (
            SELECT mm.id FROM messages mm
            WHERE (mm.from_id=u.id AND mm.to_id=?) OR (mm.from_id=? AND mm.to_id=u.id)
            ORDER BY mm.id DESC LIMIT 1)
        WHERE u.id != ?
        ORDER BY (m.created IS NULL), m.created DESC""", (u["id"], u["id"], u["id"])).fetchall()
    c.close()
    return jsonify({"dialogs": [dict(r) for r in rows]})

# ---------- комнаты ----------
@app.route("/api/rooms", methods=["GET", "POST"])
@need_user
def rooms(u):
    c = db()
    if request.method == "POST":
        name = (request.get_json(force=True).get("name") or "").strip()
        if name:
            if not c.execute("SELECT 1 FROM rooms WHERE name=?", (name,)).fetchone():
                c.execute("INSERT INTO rooms(name) VALUES(?)", (name[:50],))
                c.commit()
    rows = c.execute("""
        SELECT r.id, r.name,
            (SELECT COUNT(*) FROM room_messages rm WHERE rm.room_id=r.id) AS msgs
        FROM rooms r ORDER BY r.id DESC LIMIT 50""").fetchall()
    c.close()
    return jsonify({"rooms": [dict(r) for r in rows]})

@app.route("/api/rooms/<int:rid>/messages")
@need_user
def room_messages(u, rid):
    c = db()
    rows = c.execute("""
        SELECT rm.id, rm.text, rm.created, u.username, u.color
        FROM room_messages rm JOIN users u ON u.id=rm.user_id
        WHERE rm.room_id=? ORDER BY rm.id ASC LIMIT 200""", (rid,)).fetchall()
    c.close()
    return jsonify({"messages": [dict(r) for r in rows]})

# ---------- уведомления ----------
@app.route("/api/notifications")
@need_user
def notifications(u):
    c = db()
    rows = c.execute("SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 50",
                     (u["id"],)).fetchall()
    c.execute("UPDATE notifications SET read=1 WHERE user_id=?", (u["id"],))
    c.commit(); c.close()
    return jsonify({"notifications": [dict(r) for r in rows]})

# ---------- Socket.IO: чат и звонки ----------
sids = {}  # sid -> user_id

def token_from_request():
    return (request.args.get("token") or request.headers.get("Authorization", "")
            .replace("Bearer ", ""))

@socketio.on("connect")
def on_connect():
    token = token_from_request()
    if not token:
        return False
    c = db()
    row = c.execute("SELECT user_id FROM tokens WHERE token=?", (token,)).fetchone()
    c.close()
    if not row:
        return False
    sids[request.sid] = row["user_id"]
    join_room("u_%s" % row["user_id"])

@socketio.on("disconnect")
def on_disconnect():
    sids.pop(request.sid, None)

def peer_sids(uid):
    return [s for s, v in sids.items() if v == uid]

@socketio.on("dm")
def on_dm(data):
    me_id = sids.get(request.sid)
    if me_id is None: return
    to = data.get("to"); text = (data.get("text") or "").strip()
    if not to or not text: return
    c = db()
    c.execute("INSERT INTO messages(from_id,to_id,text,created) VALUES(?,?,?,?)",
              (me_id, to, text[:2000], time.time()))
    c.commit(); c.close()
    payload = {"from": me_id, "text": text}
    emit("dm", payload, room="u_%s" % to)
    notify(to, "message", "Новое сообщение")

@socketio.on("room_msg")
def on_room_msg(data):
    me_id = sids.get(request.sid)
    if me_id is None: return
    rid = data.get("room"); text = (data.get("text") or "").strip()
    if not rid or not text: return
    c = db()
    uname = c.execute("SELECT username FROM users WHERE id=?", (me_id,)).fetchone()
    c.execute("INSERT INTO room_messages(room_id,user_id,text,created) VALUES(?,?,?,?)",
              (rid, me_id, text[:1000], time.time()))
    c.commit(); c.close()
    emit("room_msg", {"user": uname["username"] if uname else "?", "text": text},
         room="room_%s" % rid)

@socketio.on("join_room")
def on_join_room(data):
    me_id = sids.get(request.sid)
    if me_id is None: return
    for r in list(getattr(request, "volna_rooms", set()) or set()):
        leave_room(r)
    request.volna_rooms = set()
    r = "room_%s" % data.get("room")
    join_room(r)
    request.volna_rooms.add(r)

# --- звонки: сигналинг ---
def call_relay(event):
    def handler(data):
        me_id = sids.get(request.sid)
        if me_id is None: return
        to = data.get("to")
        if not to: return
        data = dict(data); data["from"] = me_id
        emit(event, data, room="u_%s" % to)
    return handler

socketio.on_event("call:offer", call_relay("call:offer"))
socketio.on_event("call:answer", call_relay("call:answer"))
socketio.on_event("call:ice", call_relay("call:ice"))
socketio.on_event("call:end", call_relay("call:end"))
socketio.on_event("call:decline", call_relay("call:decline"))

if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 8000))
    print("Волна запущена: http://localhost:%s" % port)
    socketio.run(app, host="0.0.0.0", port=port)
