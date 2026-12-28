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
"""Sends the password reset mails through Scaleway Transactional Email (SMTP).

Configuration comes from environment variables or from a KEY=VALUE file (default /opt/lobby/mail.env,
override with MAIL_ENV_FILE). The secret never lives in the code or in git. Keys:

  SMTP_HOST      default smtp.tem.scaleway.com
  SMTP_PORT      default 465
  SMTP_SECURITY  ssl (default) | starttls | none
  SMTP_USER      Scaleway SMTP username (the ID shown under "Username" on the domain page)
  SMTP_PASSWORD  Scaleway API secret key
  MAIL_FROM      default "7K Ambition Lobby <noreply@mail.7k-ambition.com>" (no colon in the display name)
  RESET_URL      default https://7k-ambition.com/play
  MAIL_REQUIRED  1 = registration needs an e-mail address (set this when play.html has MAIL_RESET = true)
  MAIL_DAILY_MAX default 60, hard stop per day so abuse cannot use up the free quota

Without SMTP_PASSWORD the feature is off: no mails are sent and /api/reset/* answers "not available".
"""
import os, smtplib, ssl, threading, time
import email.policy
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr

DEFAULT_FILE = "/opt/lobby/mail.env"


def _load():
    cfg = {}
    path = os.environ.get("MAIL_ENV_FILE", DEFAULT_FILE)
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    for k in list(cfg) + ["SMTP_HOST", "SMTP_PORT", "SMTP_SECURITY", "SMTP_USER", "SMTP_PASSWORD",
                          "MAIL_FROM", "RESET_URL", "MAIL_REQUIRED", "MAIL_DAILY_MAX"]:
        if k in os.environ:
            cfg[k] = os.environ[k]
    return cfg


class Mailer:
    def __init__(self):
        c = _load()
        self.host = c.get("SMTP_HOST", "smtp.tem.scaleway.com")
        self.port = int(c.get("SMTP_PORT", "465"))
        self.security = c.get("SMTP_SECURITY", "ssl")
        self.user = c.get("SMTP_USER", "")
        self.password = c.get("SMTP_PASSWORD", "")
        self.sender = c.get("MAIL_FROM", "7K Ambition Lobby <noreply@mail.7k-ambition.com>")
        self.reset_url = c.get("RESET_URL", "https://7k-ambition.com/play").rstrip("/")
        self.required = c.get("MAIL_REQUIRED") == "1"
        self.daily_max = int(c.get("MAIL_DAILY_MAX", "60"))
        self.enabled = bool(self.password) or self.security == "none" and bool(c.get("SMTP_HOST"))
        self._lock = threading.Lock()
        self._day = (0, 0)               # (day number, mails sent that day)
        self._per_addr = {}              # e-mail -> [timestamps]

    def allow(self, address):
        """Limits: 3 reset mails per address and hour, DAILY_MAX in total per day."""
        now = time.time()
        with self._lock:
            day = int(now // 86400)
            if self._day[0] != day:
                self._day = (day, 0)
            lst = [t for t in self._per_addr.get(address.lower(), []) if now - t < 3600]
            if len(lst) >= 3 or self._day[1] >= self.daily_max:
                return False
            lst.append(now)
            self._per_addr[address.lower()] = lst
            self._day = (day, self._day[1] + 1)
            return True

    def build(self, name, address, token):
        link = "%s#reset=%s" % (self.reset_url, token)
        msg = EmailMessage(policy=email.policy.SMTP.clone(max_line_length=200))   # keeps the link on one line, no quoted-printable
        msg["Subject"] = "Reset your Seven Kingdoms: Ambition password"
        msg["From"] = self.sender
        msg["To"] = address
        msg["Date"] = formatdate(localtime=False)
        domain = parseaddr(self.sender)[1].rsplit("@", 1)[-1] or "localhost"
        msg["Message-ID"] = make_msgid(domain=domain)
        msg.set_content(
            "Hello %s,\n\n"
            "someone asked to reset the password of your player account on the Seven Kingdoms: Ambition lobby.\n"
            "To choose a new password, open this link within 30 minutes:\n\n%s\n\n"
            "If you did not ask for this, you can ignore this mail. Your password stays as it is.\n\n"
            "-- 7K:Ambition Lobby (https://7k-ambition.com/play)\n" % (name, link))
        return msg

    def _send(self, msg):
        try:
            if self.security == "ssl":
                s = smtplib.SMTP_SSL(self.host, self.port, timeout=20, context=ssl.create_default_context())
            else:
                s = smtplib.SMTP(self.host, self.port, timeout=20)
                if self.security == "starttls":
                    s.starttls(context=ssl.create_default_context())
            with s:
                if self.user and self.password:
                    s.login(self.user, self.password)
                s.send_message(msg)
        except Exception as e:                # never log the address, token or password
            print("mail: sending failed: %s %s" % (type(e).__name__, getattr(e, "smtp_code", "")), flush=True)

    def send_reset(self, name, address, token):
        """Hand the mail to a background thread so the web request is not blocked."""
        threading.Thread(target=self._send, args=(self.build(name, address, token),), daemon=True).start()
