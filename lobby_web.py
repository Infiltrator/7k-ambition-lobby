# Seven Kingdoms: Ambition lobby server
# Copyright (C) 2026 Christos Tsiparidis (MegasX)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""Web API + UDP lobby in ONE process (shared in-memory state).

  POST /api/register   name, password[, email]   -> {"ok":true}   (email required when MAIL_REQUIRED=1)
  POST /api/email      name, password, email     -> {"ok":true}   add/change the e-mail of an existing account
  POST /api/reset/request  email                 -> always {"ok":true} (never says whether the address exists)
  POST /api/reset/confirm  token, password       -> {"ok":true} or {"ok":false,"error":...}
  POST /api/login      name, password            -> {"ok":true,"token":...}   (and marks your IP as logged in)
  POST /api/login      name, token               -> {"ok":true,"token":...}   (remembered login)
                                                  a failed token login returns {"ok":false,"error":""} (empty error = login expired)
  GET  /api/games                                -> [{"name","status":"open|playing|full","password"}] (public, no IPs)
  GET  /api/recent                               -> [{"name","password","ended"}] games that were played in the last 30 days

The UDP lobby only hands out a login id to an IP that logged in here in the last
LOGIN_TTL seconds with the same player name.  Run behind a reverse proxy with HTTPS in
production; set TRUST_PROXY=1 there so the real client IP is read from X-Forwarded-For.
"""
import asyncio, json, os, sqlite3, threading, time
from flask import Flask, jsonify, request
from werkzeug.serving import make_server

import lobby_server
from accounts import Accounts
from mailer import Mailer

LOGIN_TTL = 6 * 3600
RATE_LIMIT = (10, 300)            # 10 attempts / 5 min per IP for register+login
TRUST_PROXY = os.environ.get("TRUST_PROXY") == "1"
RECENT_FILE = os.environ.get("RECENT_FILE", "recent.json")   # only read once to import old entries
RECENT_MAX_AGE = 30 * 86400       # keep finished games for 30 days
RECENT_MAX = 50

accounts = Accounts(os.environ.get("ACCOUNTS_DB", "accounts.db"))
mailer = Mailer()
ip_logins = {}                    # ip -> (name_lc, expires)
attempts = {}                     # ip -> [timestamps]
lobby = None                      # set when the UDP lobby runs
live = {}                         # session id -> {"name","password","played","seen"}

# Finished games live in the same SQLite file as the accounts, table "games".
# Only the game name, a password flag and the end time are stored: no IPs, no player names.
rdb = sqlite3.connect(os.environ.get("ACCOUNTS_DB", "accounts.db"), check_same_thread=False, timeout=5)
rlock = threading.Lock()


def init_recent():
    with rlock:
        rdb.execute("""CREATE TABLE IF NOT EXISTS games(
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, password INTEGER NOT NULL, ended INTEGER NOT NULL)""")
        rdb.execute("CREATE INDEX IF NOT EXISTS games_ended ON games(ended)")
        rdb.commit()
        empty = rdb.execute("SELECT COUNT(*) FROM games").fetchone()[0] == 0
    if empty and os.path.exists(RECENT_FILE):          # one-time import of the old recent.json
        try:
            with open(RECENT_FILE, encoding="utf-8") as f:
                old = json.load(f)
            with rlock:
                for g in reversed([g for g in old if isinstance(g, dict) and "name" in g and "ended" in g]):
                    rdb.execute("INSERT INTO games(name, password, ended) VALUES(?,?,?)",
                                (str(g["name"])[:64], 1 if g.get("password") else 0, int(g["ended"])))
                rdb.commit()
            os.replace(RECENT_FILE, RECENT_FILE + ".imported")
        except (OSError, ValueError, TypeError):
            pass


def add_recent(name, password, ended):
    with rlock:
        rdb.execute("INSERT INTO games(name, password, ended) VALUES(?,?,?)", (name[:64], 1 if password else 0, int(ended)))
        rdb.commit()


def prune_recent():
    with rlock:
        rdb.execute("DELETE FROM games WHERE ended < ?", (int(time.time() - RECENT_MAX_AGE),))
        rdb.execute("DELETE FROM games WHERE id NOT IN (SELECT id FROM games ORDER BY ended DESC, id DESC LIMIT ?)",
                    (RECENT_MAX,))
        rdb.commit()


def get_recent(limit=20):
    with rlock:
        rows = rdb.execute("SELECT name, password, ended FROM games WHERE ended >= ? ORDER BY ended DESC, id DESC LIMIT ?",
                           (int(time.time() - RECENT_MAX_AGE), limit)).fetchall()
    return [{"name": n, "password": bool(p), "ended": e} for n, p, e in rows]


def track():
    """Called every few seconds: remember games that have started and later disappear.
    Only game names are stored, no IPs and no player names."""
    now = time.time()
    cur = {}
    if lobby:
        lobby.expire()
        for sid, s in list(lobby.sessions.items()):
            if s.addr:
                played = live.get(sid, {}).get("played", False) or not (s.flags & lobby_server.FLAG_PREGAME)
                cur[sid] = {"name": s.name, "password": bool(s.flags & lobby_server.FLAG_PASSWORD),
                            "played": played, "seen": now}
    for sid, g in live.items():
        if sid not in cur and g["played"]:
            add_recent(g["name"], g["password"], g["seen"])
    live.clear()
    live.update(cur)
    prune_recent()


def client_ip():
    if TRUST_PROXY and request.headers.get("X-Forwarded-For"):
        return request.headers["X-Forwarded-For"].split(",")[0].strip()
    return request.remote_addr


def limited(ip):
    now = time.time()
    lst = [t for t in attempts.get(ip, []) if now - t < RATE_LIMIT[1]]
    attempts[ip] = lst
    if len(lst) >= RATE_LIMIT[0]:
        return True
    lst.append(now)
    return False


def field(name):
    data = request.get_json(silent=True) or request.form
    return (data.get(name) or "").strip() if name == "name" else (data.get(name) or "")


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 4096


@app.after_request
def cors(resp):                    # only the website may call the API from a browser
    if request.headers.get("Origin") in ("https://7k-ambition.com", "https://www.7k-ambition.com"):
        resp.headers["Access-Control-Allow-Origin"] = request.headers["Origin"]
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return resp


@app.post("/api/register")
def register():
    if limited(client_ip()):
        return jsonify(ok=False, error="Too many attempts. Try again later."), 429
    name, err = accounts.register(field("name"), field("password"), field("email"),
                                  require_email=mailer.required)
    return (jsonify(ok=True), 200) if name else (jsonify(ok=False, error=err), 400)


@app.post("/api/email")
def set_email():
    if limited(client_ip()):
        return jsonify(ok=False, error="Too many attempts. Try again later."), 429
    ok, err = accounts.set_email(field("name"), field("password"), field("email"))
    return (jsonify(ok=True), 200) if ok else (jsonify(ok=False, error=err), 400)


@app.post("/api/reset/request")
def reset_request():
    if not mailer.enabled:
        return jsonify(ok=False, error="Password reset by e-mail is not available yet."), 503
    if limited(client_ip()):
        return jsonify(ok=False, error="Too many attempts. Try again later."), 429
    found = accounts.start_reset(field("email"))
    if found and mailer.allow(found[1]):
        mailer.send_reset(found[0], found[1], found[2])
    return jsonify(ok=True)                # same answer whether or not the address exists


@app.post("/api/reset/confirm")
def reset_confirm():
    if limited(client_ip()):
        return jsonify(ok=False, error="Too many attempts. Try again later."), 429
    ok, err = accounts.finish_reset(field("token"), field("password"))
    return (jsonify(ok=True), 200) if ok else (jsonify(ok=False, error=err), 400)


@app.post("/api/login")
def login():
    ip = client_ip()
    if limited(ip):
        return jsonify(ok=False, error="Too many attempts. Try again later."), 429
    name = field("name")
    who = accounts.check_password(name, field("password")) if field("password") \
        else accounts.check_token(name, field("token"))
    if not who:
        if not field("password"):
            # Token login failed (expired, unknown or after a reset): empty error, so the
            # client can show its own "Login expired. Please log in again." text.
            return jsonify(ok=False, error=""), 401
        return jsonify(ok=False, error="Wrong name or password."), 401
    ip_logins[ip] = (who[1].lower(), time.time() + LOGIN_TTL)
    token = accounts.new_token(who[0]) if field("password") else field("token")
    return jsonify(ok=True, name=who[1], token=token)


@app.get("/api/games")
def games():
    out = []
    if lobby:
        lobby.expire()
        for s in lobby.sessions.values():
            if s.addr:
                if not (s.flags & lobby_server.FLAG_PREGAME):
                    status = "playing"
                elif s.flags & lobby_server.FLAG_FULL:
                    status = "full"
                else:
                    status = "open"
                out.append({"name": s.name,
                            "status": status,
                            "password": bool(s.flags & lobby_server.FLAG_PASSWORD)})
    return jsonify(out)


@app.get("/api/recent")
def recent_games():
    return jsonify(get_recent(20))


class AuthLobby(lobby_server.Lobby):
    def issue_login(self, name, ip):
        rec = ip_logins.get(ip)
        if not rec or rec[1] < time.time() or rec[0] != name.lower():
            return None                   # not logged in on the web from this IP
        return super().issue_login(name, ip)


async def run_udp():
    global lobby
    loop = asyncio.get_running_loop()
    _, lobby = await loop.create_datagram_endpoint(AuthLobby, local_addr=("0.0.0.0", lobby_server.PORT))
    n = 0
    while True:
        await asyncio.sleep(10)
        track()
        n += 1
        if n % 6 == 0:
            accounts.purge()


def main():
    print("mail: %s, e-mail at registration: %s" % ("on" if mailer.enabled else "off",
                                                    "required" if mailer.required else "optional"), flush=True)
    init_recent()
    srv = make_server(os.environ.get("WEB_HOST", "127.0.0.1"), int(os.environ.get("WEB_PORT", "8080")), app)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    asyncio.run(run_udp())


if __name__ == "__main__":
    main()
