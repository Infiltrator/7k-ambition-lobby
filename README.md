# Seven Kingdoms: Ambition lobby server

The lobby server for [Seven Kingdoms: Ambition](https://7k-ambition.com): player accounts, a
web API for the website, and a UDP lobby that the game client talks to
(`mp_service_addr` in the game's `config.txt`). One Python process serves both.

The game client side lives in the Seven Kingdoms: Ambition source repository. This repository
contains only the server.

## What it does

- **Accounts:** register and log in with a player name and password (stored as a salted scrypt hash).
- **Password reset by e-mail:** an optional e-mail address is used *only* to send a reset link
  (random token, stored hashed, valid for 30 minutes, single use).
- **Lobby:** the game lists open and running games. Finished games are kept for 30 days
  (game name, password flag and end time only; no IP addresses, no player names).
- **Website API:** the same process answers the JSON API used by the website.

## Requirements

- Python 3 (developed and run on 3.13)
- Flask (`pip install flask`), everything else is the standard library

## Run

```bash
pip install flask
python3 lobby_web.py
```

By default the web API listens on `127.0.0.1:8080` and the UDP lobby on `0.0.0.0:19383`.
In production, run it behind a reverse proxy with HTTPS (for example Caddy) and set
`TRUST_PROXY=1` so the real client IP is read from `X-Forwarded-For`. Open UDP port 19383 in the firewall.

## Configuration

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `ACCOUNTS_DB` | `accounts.db` | SQLite file (accounts, tokens, finished games) |
| `WEB_HOST`, `WEB_PORT` | `127.0.0.1`, `8080` | where the web API listens |
| `LOBBY_UDP_PORT` | `19383` | UDP lobby port |
| `TRUST_PROXY` | off | `1` = read the client IP from `X-Forwarded-For` |
| `MAIL_ENV_FILE` | `/opt/lobby/mail.env` | file with the mail settings |

Mail settings (environment or the `MAIL_ENV_FILE` file, see `mail.env.example`):
`SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURITY` (`ssl`, `starttls`, `none`), `SMTP_USER`, `SMTP_PASSWORD`,
`MAIL_FROM`, `RESET_URL`, `MAIL_REQUIRED`, `MAIL_DAILY_MAX`. Without `SMTP_PASSWORD`, mail is off.
**Never commit the real `mail.env` or any database file.**

Note for the website origin: the API only allows browser requests from the site's own origin,
set in `lobby_web.py` (`cors`). Change it if you host your own website.

## API

| Method | Path | Body | Answer |
|---|---|---|---|
| POST | `/api/register` | `name`, `password`[, `email`] | `{"ok":true}` |
| POST | `/api/email` | `name`, `password`, `email` | adds or changes the e-mail of an account |
| POST | `/api/reset/request` | `email` | always `{"ok":true}`, never says whether the address exists |
| POST | `/api/reset/confirm` | `token`, `password` | sets a new password |
| POST | `/api/login` | `name`, `password` or `token` | `{"ok":true,"token":...}`, marks the client IP as logged in |
| GET | `/api/games` | | open and running games (no IP addresses) |
| GET | `/api/recent` | | games finished in the last 30 days |

Requests are rate limited (10 attempts per 5 minutes per IP) and limited to 4096 bytes.

The UDP lobby only hands out a login id to an IP address that logged in through the web API
in the last six hours with the same player name. As far as we know the game's connections (ENet) are IPv4 only, so keep the
web API reachable over IPv4 as well (an `A` record, no `AAAA` record) so that both come from the same address.

## Privacy

Stored: player name, salted password hash, optional e-mail address (reset link only), and
finished-game entries as described above. IP addresses are kept in memory for the login link and
may appear briefly in technical logs. There is no tracking and there are no ads.

## License

Copyright (C) 2026 Christos Tsiparidis (MegasX)

This program is free software: you can redistribute it and/or modify it under the terms of the
[GNU Affero General Public License](LICENSE) as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
It is distributed in the hope that it will be useful, but without any warranty.
