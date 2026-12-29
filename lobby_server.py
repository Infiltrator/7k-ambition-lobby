#!/usr/bin/env python3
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
"""
UDP lobby server for 7kaa / Seven Kingdoms: Ambition clients.

Based on the client protocol in src/enet/multiplayer.cpp and include/multiplayer.h
(Ambition v3.2.16). Clients reach it by setting `mp_service_addr = <host>` in config.txt.
Lobby port: UDP 19383.

Tested with Ambition v3.2.16 clients. Login is a stub here (see issue_login); lobby_web.py overrides it with real account logins.
All integers are little-endian (x86 raw structs). 'host' in addresses is the IPv4
address in network byte order (raw bytes), 'port' is little-endian uint16.
"""
import asyncio, os, socket, struct, time, uuid

PORT = int(os.environ.get("LOBBY_UDP_PORT", "19383"))
FLAG_HOSTING, FLAG_FULL, FLAG_PASSWORD, FLAG_PREGAME = 1, 2, 4, 8
NAME_LEN = 64            # MP_FRIENDLY_NAME_LEN
SESSION_TTL = 30         # seconds without a status/ping from the host
NULL_ID = b"\x00" * 16

MSG = {
    "USER_SESSION_STATUS": 0x1F960001, "REQ_LOGIN_ID": 0x1F960002, "LOGIN_ID": 0x1F960003,
    "REQ_SESSION_ID": 0x1F960004, "SESSION_ID": 0x1F960005, "POLL_SESSIONS": 0x1F960006,
    "SESSION": 0x1F960007, "REQ_SESSION_ADDR": 0x1F960008, "SESSION_ADDR": 0x1F960009,
    "PING": 0x1F96000A, "REQ_HOST_NAT_PUNCH": 0x1F96000B, "HOST_NAT_PUNCH": 0x1F96000C,
}
BY_ID = {v: k for k, v in MSG.items()}

def cstr(b):  # fixed-size char[] -> str
    return b.split(b"\0", 1)[0].decode("utf-8", "replace")

def pad(s, n=NAME_LEN):
    return s.encode("utf-8")[: n - 1].ljust(n, b"\0")

class Session:
    def __init__(self, sid, name, password, login_id):
        self.id, self.name, self.password, self.login_id = sid, name, password, login_id
        self.addr = None      # public ip:port of the host's GAME socket (learned from status msgs)
        self.flags = 0
        self.seen = time.time()

class Lobby(asyncio.DatagramProtocol):
    def __init__(self):
        self.logins = {}      # login_id(bytes) -> {"name":..., "ip":..., "t":...}
        self.sessions = {}    # session_id(bytes) -> Session

    def connection_made(self, transport):
        self.t = transport

    # --- helpers -------------------------------------------------------
    def issue_login(self, name, ip):
        """STUB: accepts everybody. For Discord login: only return an id if `ip` has
        recently logged in on the website (web login stores ip -> discord user)."""
        lid = uuid.uuid4().bytes
        self.logins[lid] = {"name": name, "ip": ip, "t": time.time()}
        return lid

    def ok_login(self, lid):
        return lid in self.logins

    def expire(self):
        now = time.time()
        for sid in [s for s, v in self.sessions.items() if now - v.seen > SESSION_TTL]:
            del self.sessions[sid]

    def send(self, data, addr):
        self.t.sendto(data, addr)

    @staticmethod
    def pack_addr(addr):  # (ip_str, port) -> (host bytes in network order, port)
        return socket.inet_aton(addr[0]), addr[1]

    # --- protocol ------------------------------------------------------
    def datagram_received(self, data, addr):
        if len(data) < 4:
            return
        (mid,) = struct.unpack_from("<I", data, 0)
        name = BY_ID.get(mid)
        print(f"[udp] {addr[0]}:{addr[1]} {name or hex(mid)} len={len(data)}", flush=True)
        self.expire()
        try:
            getattr(self, "on_" + name.lower())(data, addr) if name else None
        except struct.error:
            pass  # malformed packet: ignore

    def on_req_login_id(self, d, addr):
        # struct { u32 id; char name[64]; }
        pname = cstr(d[4:4 + NAME_LEN])
        lid = self.issue_login(pname, addr[0])
        self.send(struct.pack("<I16s", MSG["LOGIN_ID"], lid or NULL_ID), addr)

    def on_req_session_id(self, d, addr):
        # struct { u32 id; guuid login; char session_name[64]; char session_password[64]; }
        _, lid, sname, spw = struct.unpack_from("<I16s64s64s", d, 0)
        if not self.ok_login(lid):
            print("[lobby] REQ_SESSION_ID refused: unknown login id", flush=True)
            self.send(struct.pack("<I16s", MSG["SESSION_ID"], NULL_ID), addr)
            return
        # The client repeats REQ_SESSION_ID after 300 ms if the answer is late:
        # answer repeats with the same id, and drop older sessions of this login.
        for osid, o in list(self.sessions.items()):
            if o.login_id == lid:
                if o.name == cstr(sname) and o.password == cstr(spw):
                    self.send(struct.pack("<I16s", MSG["SESSION_ID"], osid), addr)
                    return
                del self.sessions[osid]
        sid = uuid.uuid4().bytes
        print(f"[lobby] session created: {cstr(sname)!r}", flush=True)
        self.sessions[sid] = Session(sid, cstr(sname), cstr(spw), lid)
        self.send(struct.pack("<I16s", MSG["SESSION_ID"], sid), addr)

    def on_user_session_status(self, d, addr):
        # struct { u32 id; guuid login; guuid session; u32 player_id; u32 flags; char name[64]; }
        # Sent by the host from its GAME socket -> addr is the host's public game endpoint.
        _, lid, sid, pid, flags, sname = struct.unpack_from("<I16s16sII64s", d, 0)
        s = self.sessions.get(sid)
        if not s:
            return
        if s.login_id == lid:
            print(f"[lobby] session status from {addr} flags={flags}", flush=True)
            s.addr, s.flags, s.seen = addr, flags, time.time()
            s.name = cstr(sname) or s.name
        elif self.ok_login(lid):
            # Any other logged-in player who knows the session id may report that the game
            # is still in progress (the host may have left). This only keeps the session
            # alive: address, flags and name stay under the control of the host.
            s.seen = time.time()

    def on_ping(self, d, addr):
        # Host keeps its NAT mapping to us alive via the monitor socket.
        for s in self.sessions.values():
            if s.addr and s.addr[0] == addr[0]:
                s.seen = time.time()

    def on_poll_sessions(self, d, addr):
        _, lid = struct.unpack_from("<I16s", d, 0)
        if not self.ok_login(lid):
            return
        for s in self.sessions.values():
            if s.addr:  # struct { u32 id; guuid session; u32 flags; char name[64]; }
                self.send(struct.pack("<I16sI64s", MSG["SESSION"], s.id, s.flags, pad(s.name)), addr)

    def on_req_session_addr(self, d, addr):
        # struct { u32 id; guuid login; guuid session; char session_password[64]; }
        _, lid, sid, spw = struct.unpack_from("<I16s16s64s", d, 0)
        s = self.sessions.get(sid)
        if not (self.ok_login(lid) and s and s.addr and cstr(spw) == s.password):
            self.send(struct.pack("<I16s4sHH", MSG["SESSION_ADDR"], NULL_ID, b"\0\0\0\0", 0, 0), addr)
            return
        host, port = self.pack_addr(s.addr)
        self.send(struct.pack("<I16s4sHH", MSG["SESSION_ADDR"], s.id, host, port, 0), addr)

    def on_req_host_nat_punch(self, d, addr):
        # Sent by the joiner from its GAME socket. Tell the host to ping that endpoint.
        _, lid, sid, spw = struct.unpack_from("<I16s16s64s", d, 0)
        s = self.sessions.get(sid)
        if not (self.ok_login(lid) and s and s.addr and cstr(spw) == s.password):
            return
        host, port = self.pack_addr(addr)
        self.send(struct.pack("<I4sHH", MSG["HOST_NAT_PUNCH"], host, port, 0), s.addr)

async def main():
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(Lobby, local_addr=("0.0.0.0", PORT))
    print(f"lobby listening on UDP {PORT}")
    await asyncio.Event().wait()

if __name__ == "__main__":
    asyncio.run(main())
