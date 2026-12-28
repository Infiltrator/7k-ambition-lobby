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
"""Accounts for the Ambition lobby: register / login / token, SQLite + scrypt.
The e-mail address (optional until the server requires it) is used ONLY to send a password reset
link. Reset tokens are random, stored hashed, valid for 30 minutes and single use. Stdlib only."""
import hashlib, hmac, os, re, secrets, sqlite3, time

NAME_RE = re.compile(r"^[A-Za-z0-9_\-]{3,24}$")
TOKEN_DAYS = 30
RESET_MINUTES = 30
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,120}\.[^@\s]{2,}$")
SCRYPT = dict(n=2**14, r=8, p=1, dklen=32)


def _hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)


class Accounts:
    def __init__(self, path="accounts.db"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("""CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, name_lc TEXT NOT NULL UNIQUE,
            salt BLOB NOT NULL, pw BLOB NOT NULL, created REAL NOT NULL)""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS tokens(
            user_id INTEGER NOT NULL, th BLOB NOT NULL UNIQUE, expires REAL NOT NULL)""")
        cols = [r[1] for r in self.db.execute("PRAGMA table_info(users)")]
        if "email" not in cols:                       # migration for databases created before e-mail existed
            self.db.execute("ALTER TABLE users ADD COLUMN email TEXT")
            self.db.execute("ALTER TABLE users ADD COLUMN email_lc TEXT")
        self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_email ON users(email_lc) WHERE email_lc IS NOT NULL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS reset_tokens(
            user_id INTEGER NOT NULL, th BLOB NOT NULL UNIQUE, expires REAL NOT NULL)""")
        self.db.commit()

    @staticmethod
    def clean_email(email):
        """-> (email, error). Empty input gives (None, None)."""
        email = (email or "").strip()
        if not email:
            return None, None
        if len(email) > 120 or not EMAIL_RE.match(email):
            return None, "Please enter a valid e-mail address."
        return email, None

    def register(self, name, password, email=None, require_email=False):
        if not NAME_RE.match(name or ""):
            return None, "Name: 3-24 characters, letters, digits, _ and - only."
        if len(password or "") < 8 or len(password) > 64:
            return None, "Password: 8 to 64 characters."
        email, err = self.clean_email(email)
        if err:
            return None, err
        if require_email and not email:
            return None, "An e-mail address is required."
        salt = os.urandom(16)
        try:
            self.db.execute("INSERT INTO users(name,name_lc,salt,pw,created,email,email_lc) VALUES(?,?,?,?,?,?,?)",
                            (name, name.lower(), salt, _hash(password, salt), time.time(),
                             email, email.lower() if email else None))
            self.db.commit()
        except sqlite3.IntegrityError as e:
            if "email" in str(e):
                return None, "This e-mail address is already registered."
            return None, "That name is already taken."
        return name, None

    def set_email(self, name, password, email):
        """Add or change the e-mail address of an existing account (needs the password)."""
        who = self.check_password(name, password)
        if not who:
            return False, "Wrong name or password."
        email, err = self.clean_email(email)
        if err or not email:
            return False, err or "Please enter a valid e-mail address."
        try:
            self.db.execute("UPDATE users SET email=?, email_lc=? WHERE id=?", (email, email.lower(), who[0]))
            self.db.commit()
        except sqlite3.IntegrityError:
            return False, "This e-mail address is already registered."
        return True, None

    def start_reset(self, email):
        """-> (player name, e-mail, token) if an account has this address, else None.
        Only one reset link per account is valid at a time."""
        email, err = self.clean_email(email)
        if err or not email:
            return None
        row = self.db.execute("SELECT id,name,email FROM users WHERE email_lc=?", (email.lower(),)).fetchone()
        if not row:
            return None
        tok = secrets.token_urlsafe(32)
        self.db.execute("DELETE FROM reset_tokens WHERE user_id=?", (row[0],))
        self.db.execute("INSERT INTO reset_tokens VALUES(?,?,?)",
                        (row[0], hashlib.sha256(tok.encode()).digest(), time.time() + RESET_MINUTES * 60))
        self.db.commit()
        return row[1], row[2], tok

    def finish_reset(self, token, password):
        """Set a new password with a valid reset token (single use). -> (ok, error)."""
        if len(password or "") < 8 or len(password) > 64:
            return False, "Password: 8 to 64 characters."
        th = hashlib.sha256((token or "").encode()).digest()
        row = self.db.execute("SELECT user_id,expires FROM reset_tokens WHERE th=?", (th,)).fetchone()
        if not row or row[1] < time.time():
            return False, "This link is invalid or has expired. Please request a new one."
        salt = os.urandom(16)
        self.db.execute("UPDATE users SET salt=?, pw=? WHERE id=?", (salt, _hash(password, salt), row[0]))
        self.db.execute("DELETE FROM reset_tokens WHERE user_id=?", (row[0],))
        self.db.execute("DELETE FROM tokens WHERE user_id=?", (row[0],))     # sign out everywhere
        self.db.commit()
        return True, None

    def check_password(self, name, password):
        row = self.db.execute("SELECT id,name,salt,pw FROM users WHERE name_lc=?",
                              ((name or "").lower(),)).fetchone()
        salt = row[2] if row else b"\0" * 16          # constant work for unknown names
        ok = hmac.compare_digest(_hash(password or "", salt), row[3] if row else b"\0" * 32)
        return (row[0], row[1]) if row and ok else None

    def new_token(self, user_id):
        tok = secrets.token_urlsafe(32)
        self.db.execute("INSERT INTO tokens VALUES(?,?,?)",
                        (user_id, hashlib.sha256(tok.encode()).digest(), time.time() + TOKEN_DAYS * 86400))
        self.db.commit()
        return tok

    def check_token(self, name, token):
        """Valid token -> (user_id, name); also extends it (sliding expiry)."""
        th = hashlib.sha256((token or "").encode()).digest()
        row = self.db.execute("""SELECT u.id,u.name,t.expires FROM tokens t JOIN users u ON u.id=t.user_id
                                 WHERE t.th=? AND u.name_lc=?""", (th, (name or "").lower())).fetchone()
        if not row or row[2] < time.time():
            return None
        self.db.execute("UPDATE tokens SET expires=? WHERE th=?", (time.time() + TOKEN_DAYS * 86400, th))
        self.db.commit()
        return row[0], row[1]

    def purge(self):
        self.db.execute("DELETE FROM tokens WHERE expires<?", (time.time(),))
        self.db.execute("DELETE FROM reset_tokens WHERE expires<?", (time.time(),))
        self.db.commit()
