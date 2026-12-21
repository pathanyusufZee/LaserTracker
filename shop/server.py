#!/usr/bin/env python3
"""Laser Shop Tracker server. Needs only Python 3.8+ (nothing to install). Run:  python server.py"""
import os, json, sqlite3, hashlib, secrets, time, threading, re, socket, datetime, shutil, hmac
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pymongo import MongoClient

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data"); FILES = os.path.join(DATA, "files"); BAK = os.path.join(BASE, "backups")
DBF = os.path.join(DATA, "laser.db")
PORT = int(os.environ.get("PORT", "3000"))
LOCK = threading.Lock(); FAILS = {}
for d in (DATA, FILES, BAK): os.makedirs(d, exist_ok=True)

# MongoDB holds the jobs collection (users, sessions and quotes stay in SQLite)
MONGO = MongoClient(os.environ.get("MONGO_URI", "mongodb://localhost:27017"), serverSelectionTimeoutMS=3000)
JOBS = MONGO[os.environ.get("MONGO_DB", "lasershop")]["jobs"]

def clean(d):
    d.pop("_id", None)
    return d

def conn():
    c = sqlite3.connect(DBF, timeout=20); c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); return c

def init():
    with conn() as c:
        c.executescript("""CREATE TABLE IF NOT EXISTS staff(id TEXT PRIMARY KEY,name TEXT,role TEXT,salt TEXT,hash TEXT);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,uid TEXT,created REAL);
        CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,data TEXT,upd REAL);
        CREATE TABLE IF NOT EXISTS quotes(id TEXT PRIMARY KEY,data TEXT,upd REAL);
        CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT);""")

def pw_hash(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200000).hex()

def backup():
    name = os.path.join(BAK, "laser-" + datetime.datetime.now().strftime("%Y%m%d-%H%M") + ".db")
    src = conn(); dst = sqlite3.connect(name); src.backup(dst); dst.close(); src.close()
    old = sorted(f for f in os.listdir(BAK) if f.endswith(".db"))
    for f in old[:-30]: os.remove(os.path.join(BAK, f))
    return name

def backup_loop():
    while True:
        time.sleep(24 * 3600)
        try: backup()
        except Exception as e: print("backup failed:", e)

rk = lambda r: r.get("k") or r.get("n")

class Err(Exception):
    def __init__(s, code, msg): s.code, s.msg = code, msg

def save_job(u, jid, new):
    admin = u["role"] == "admin"
    with LOCK:
        old = JOBS.find_one({"_id": jid})
        old = clean(old) if old else None
        oldr = {rk(r): r for r in (old or {}).get("revs", [])}
        out = {}
        for r in new.get("revs", []):
            o = oldr.get(rk(r))
            if o is None:
                if r.get("st") != "draft" and not admin: r["st"] = "draft"
            elif r.get("st") != o.get("st") and not admin: r["st"] = o.get("st")
            out[rk(r)] = r
        for k, o in oldr.items(): out.setdefault(k, o)
        new["revs"] = sorted(out.values(), key=lambda r: r.get("k") or 0)
        new["id"] = old["id"] if old else new.get("id")
        if old and new.get("status") != old.get("status"):
            if new["status"] == "Cutting" and not any(r.get("st") == "approved" for r in new["revs"]):
                raise Err(400, "Can't start cutting: no approved drawing.")
            if new["status"] == "Ready" and old.get("status") != "Cutting":
                raise Err(400, "A job must be in Cutting before it can be Ready.")
        if not old: new["status"] = "Waiting"
        new["upd"] = time.time()
        JOBS.replace_one({"_id": jid}, {**new, "_id": jid}, upsert=True)
        return new

def save_quote(jid, new):
    with LOCK, conn() as c:
        row = c.execute("SELECT data FROM quotes WHERE id=?", (jid,)).fetchone()
        if row: new["no"] = json.loads(row["data"]).get("no") or new.get("no")
        if not new.get("no"):
            r = c.execute("SELECT v FROM kv WHERE k='qseq'").fetchone(); n = (int(r["v"]) if r else 0) + 1
            c.execute("INSERT OR REPLACE INTO kv VALUES('qseq',?)", (str(n),))
            st = c.execute("SELECT v FROM kv WHERE k='settings'").fetchone()
            pre = (json.loads(st["v"]).get("prefix") if st else None) or "Q-"
            new["no"] = "%s%s-%04d" % (pre, datetime.date.today().year, n)
        new["id"] = int(jid); new["upd"] = time.time()
        c.execute("INSERT OR REPLACE INTO quotes VALUES(?,?,?)", (jid, json.dumps(new), new["upd"]))
        return new

class H(BaseHTTPRequestHandler):
    server_version = "LaserShop"
    def log_message(self, *a): pass
    def send(self, code, body=b"", ctype="application/json", extra=None):
        if not isinstance(body, bytes): body = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store"); self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)
    def body(self, raw=False):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 60 * 1024 * 1024: raise Err(413, "File too large.")
        b = self.rfile.read(n)
        return b if raw else (json.loads(b or b"{}"))
    def user(self):
        m = re.search(r"sid=([0-9a-f]+)", self.headers.get("Cookie", "")) or re.search(r"Bearer ([0-9a-f]+)", self.headers.get("Authorization", ""))
        if not m: return None
        with conn() as c:
            r = c.execute("SELECT s.id,s.name,s.role FROM sessions x JOIN staff s ON s.id=x.uid WHERE x.token=? AND x.created>?", (m.group(1), time.time() - 30 * 86400)).fetchone()
        return dict(r) if r else None
    def need(self, admin=False):
        u = self.user()
        if not u: raise Err(401, "Please log in.")
        if admin and u["role"] != "admin": raise Err(403, "Admins only.")
        return u
    def login_as(self, uid):
        t = self.tok = secrets.token_hex(24)
        with conn() as c: c.execute("INSERT INTO sessions VALUES(?,?,?)", (t, uid, time.time()))
        return {"Set-Cookie": f"sid={t}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000"}
    def route(self, method):
        try:
            p = self.path.split("?")[0]
            if method == "GET" and p in ("/", "/index.html"):
                return self.send(200, open(os.path.join(BASE, "index.html"), "rb").read(), "text/html; charset=utf-8")
            if method == "GET" and p == "/api/status":
                with conn() as c: return self.send(200, {"setup": c.execute("SELECT COUNT(*) FROM staff").fetchone()[0] == 0})
            if method == "POST" and p == "/api/setup":
                with LOCK, conn() as c:
                    if c.execute("SELECT COUNT(*) FROM staff").fetchone()[0]: raise Err(403, "Already set up.")
                    b = self.body(); uid = str(b.get("id", "")).strip().lower(); pw = str(b.get("pw", ""))
                    if not re.fullmatch(r"[a-z0-9._-]{2,30}", uid) or len(pw) < 4: raise Err(400, "ID: 2-30 letters/numbers. Password: at least 4 characters.")
                    salt = secrets.token_hex(16)
                    c.execute("INSERT INTO staff VALUES(?,?,?,?,?)", (uid, str(b.get("name") or uid)[:60], "admin", salt, pw_hash(pw, salt)))
                h = self.login_as(uid); return self.send(200, {"id": uid, "name": b.get("name") or uid, "role": "admin", "token": self.tok}, extra=h)
            if method == "POST" and p == "/api/login":
                ip = self.client_address[0]; f = [t for t in FAILS.get(ip, []) if t > time.time() - 300]
                if len(f) >= 10: raise Err(429, "Too many wrong tries. Wait 5 minutes.")
                b = self.body(); uid = str(b.get("id", "")).strip().lower()
                with conn() as c: r = c.execute("SELECT * FROM staff WHERE id=?", (uid,)).fetchone()
                if not r or not hmac.compare_digest(r["hash"], pw_hash(str(b.get("pw", "")), r["salt"])):
                    FAILS[ip] = f + [time.time()]; raise Err(401, "Wrong ID or password.")
                h = self.login_as(uid); return self.send(200, {"id": r["id"], "name": r["name"], "role": r["role"], "token": self.tok}, extra=h)
            if method == "POST" and p == "/api/logout":
                m = re.search(r"sid=([0-9a-f]+)", self.headers.get("Cookie", "")) or re.search(r"Bearer ([0-9a-f]+)", self.headers.get("Authorization", ""))
                if m:
                    with conn() as c: c.execute("DELETE FROM sessions WHERE token=?", (m.group(1),))
                return self.send(200, {})
            if method == "GET" and p == "/api/me": return self.send(200, self.need())
            if method == "GET" and p == "/api/jobs":
                self.need()
                return self.send(200, [clean(d) for d in JOBS.find().sort("_id", 1)])
            m = re.fullmatch(r"/api/jobs/(\d+)", p)
            if m and method == "GET":
                self.need()
                d = JOBS.find_one({"_id": m.group(1)})
                if not d: raise Err(404, "Job not found.")
                return self.send(200, clean(d))
            if m and method == "PUT":
                u = self.need(); return self.send(200, save_job(u, m.group(1), self.body()))
            if m and method == "DELETE":
                self.need(True)
                r = JOBS.delete_one({"_id": m.group(1)})
                if not r.deleted_count: raise Err(404, "Job not found.")
                return self.send(200, {})
            if p == "/api/settings" and method == "GET":
                self.need()
                with conn() as c: r = c.execute("SELECT v FROM kv WHERE k='settings'").fetchone()
                return self.send(200, json.loads(r["v"]) if r else {})
            if p == "/api/settings" and method == "PUT":
                self.need(True); b = self.body()
                with LOCK, conn() as c: c.execute("INSERT OR REPLACE INTO kv VALUES('settings',?)", (json.dumps(b),))
                return self.send(200, {})
            if p == "/api/quotes" and method == "GET":
                self.need()
                with conn() as c: return self.send(200, [json.loads(r["data"]) for r in c.execute("SELECT data FROM quotes ORDER BY id")])
            m = re.fullmatch(r"/api/quotes/(\d+)", p)
            if m and method == "PUT":
                self.need(); return self.send(200, save_quote(m.group(1), self.body()))
            if m and method == "DELETE":
                self.need(True)
                with LOCK, conn() as c: c.execute("DELETE FROM quotes WHERE id=?", (m.group(1),))
                return self.send(200, {})
            if p == "/api/staff" and method == "GET":
                self.need(True)
                with conn() as c: return self.send(200, [dict(r) for r in c.execute("SELECT id,name,role FROM staff ORDER BY id")])
            if p == "/api/staff" and method == "POST":
                self.need(True); b = self.body(); uid = str(b.get("id", "")).strip().lower(); pw = str(b.get("pw", ""))
                if not re.fullmatch(r"[a-z0-9._-]{2,30}", uid) or len(pw) < 4: raise Err(400, "ID: 2-30 letters/numbers. Password: at least 4 characters.")
                salt = secrets.token_hex(16)
                with LOCK, conn() as c:
                    if c.execute("SELECT 1 FROM staff WHERE id=?", (uid,)).fetchone(): raise Err(400, "That ID already exists.")
                    c.execute("INSERT INTO staff VALUES(?,?,?,?,?)", (uid, str(b.get("name") or uid)[:60], "admin" if b.get("role") == "admin" else "staff", salt, pw_hash(pw, salt)))
                return self.send(200, {})
            m = re.fullmatch(r"/api/staff/([a-z0-9._-]+)", p)
            if m and method == "PUT":
                self.need(True); pw = str(self.body().get("pw", ""))
                if len(pw) < 4: raise Err(400, "Password needs at least 4 characters.")
                salt = secrets.token_hex(16)
                with conn() as c:
                    c.execute("UPDATE staff SET salt=?,hash=? WHERE id=?", (salt, pw_hash(pw, salt), m.group(1)))
                    c.execute("DELETE FROM sessions WHERE uid=?", (m.group(1),))
                return self.send(200, {})
            if m and method == "DELETE":
                u = self.need(True)
                if m.group(1) == u["id"]: raise Err(400, "You can't remove yourself.")
                with conn() as c:
                    c.execute("DELETE FROM staff WHERE id=?", (m.group(1),)); c.execute("DELETE FROM sessions WHERE uid=?", (m.group(1),))
                return self.send(200, {})
            if p == "/api/files" and method == "POST":
                self.need(); fn = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(__import__("urllib.parse").parse.unquote(self.headers.get("X-Filename", "file"))))[:80]
                name = secrets.token_hex(6) + "_" + fn
                open(os.path.join(FILES, name), "wb").write(self.body(True))
                return self.send(200, {"url": "/files/" + name})
            m = re.fullmatch(r"/files/([A-Za-z0-9._-]+)", p)
            if m and method == "GET":
                self.need(); fp = os.path.join(FILES, m.group(1))
                if not os.path.isfile(fp): raise Err(404, "Not found.")
                return self.send(200, open(fp, "rb").read(), "application/octet-stream", {"Content-Disposition": 'attachment; filename="%s"' % m.group(1).split("_", 1)[-1]})
            if p == "/api/backup" and method == "GET":
                self.need(True); f = backup()
                return self.send(200, open(f, "rb").read(), "application/octet-stream", {"Content-Disposition": 'attachment; filename="%s"' % os.path.basename(f)})
            raise Err(404, "Not found.")
        except Err as e: self.send(e.code, {"error": e.msg})
        except Exception as e:
            print("error:", e); self.send(500, {"error": "Server error."})
    do_GET = lambda s: s.route("GET")
    do_POST = lambda s: s.route("POST")
    do_PUT = lambda s: s.route("PUT")
    do_DELETE = lambda s: s.route("DELETE")

def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); ip = s.getsockname()[0]; s.close(); return ip
    except Exception: return "this-computer-ip"

if __name__ == "__main__":
    init()
    try: backup()
    except Exception as e: print("backup failed:", e)
    threading.Thread(target=backup_loop, daemon=True).start()
    print(f"\nLaser Shop Tracker is running.\n  On this computer:   http://localhost:{PORT}\n  On other devices:   http://{lan_ip()}:{PORT}   (same Wi-Fi/network)\nKeep this window open. Data is saved in the 'data' folder; daily backups go in 'backups'.\n")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
