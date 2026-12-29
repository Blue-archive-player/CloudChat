<div align="center">
  <img src="static/favicon.svg" width="88" height="88" alt="CloudChat logo">
  <h1>CloudChat</h1>
  <p><strong>A lightweight, real-time, zero-dependency web chat server.</strong></p>
  <p>One Python backend file · SQLite persistence · native WebSockets · polished responsive UI · complete admin console</p>

  [![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
  [![Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-22c55e)](#why-cloudchat)
  [![License](https://img.shields.io/badge/license-MIT-6366f1)](LICENSE)

  [简体中文](README.md) · **English**
</div>

---

## Why CloudChat?

Most self-hosted chat stacks require Node.js, MongoDB/PostgreSQL, Redis, containers, or a large build toolchain. CloudChat takes a different approach:

- **Zero third-party runtime dependencies** — Python 3.11+ standard library only.
- **Single-file backend** — HTTP, WebSockets, authentication, rate limits, avatars, admin APIs and TLS live in `server.py`.
- **Tiny footprint** — roughly 20–35 MiB RSS at idle and near-zero CPU; comfortable on a 1–2 vCPU small VPS.
- **Production-minded** — SQLite WAL, built-in migrations, hardened systemd unit, ACME webroot support and consistent online backups.
- **Readable and hackable** — vanilla JavaScript, hand-written CSS and one Python backend; no bundler or framework required.

## Highlights

- **Real-time chat** — WebSocket messages, presence, typing indicators, own-message echo and reconnect resync.
- **Multiple public rooms** — default rooms, user-created rooms and paginated history.
- **Accounts** — registration, login/logout, 7-day sessions, HttpOnly/Secure/SameSite cookies and rate limits.
- **Avatars** — 12 colorful emoji presets, local image upload with automatic 256×256 crop/compression, reset to initials, live propagation.
- **Admin console** — live overview, self-registration toggle, user search/roles/disable/enable/password reset/delete, room rename/delete, cross-room message search and moderation, audit log.
- **Safety rails** — admins cannot disable, demote, delete or panel-reset themselves; the last admin cannot be deleted.
- **Responsive UI** — desktop three-column layout, tablet drawers, mobile horizontal admin tabs; no external CDN or web fonts.
- **Operations** — systemd sandbox with only `CAP_NET_BIND_SERVICE`, acme.sh certificate renewal, daily SQLite backups with 14-copy retention.

## Screenshots

| Desktop chat with preset avatar | Avatar picker: 12 presets, uploads and reset |
| --- | --- |
| ![Desktop chat](docs/screenshots/chat-preset-avatar.png) | ![Avatar picker](docs/screenshots/avatar-picker.png) |

| Admin overview | Admin users |
| --- | --- |
| ![Admin overview](docs/screenshots/admin-overview.png) | ![Admin users](docs/screenshots/admin-users.png) |

More screenshots: [rooms](docs/screenshots/admin-rooms.png), [moderation](docs/screenshots/admin-messages.png), [audit log](docs/screenshots/admin-audit.png), [mobile admin](docs/screenshots/admin-mobile.png).

## Architecture

```text
Browser ── HTTPS/WSS ──▶ Python asyncio server (server.py)
                            ├─ static/ vanilla HTML/CSS/JS
                            ├─ PBKDF2-HMAC-SHA256 + random session tokens
                            ├─ avatars, admin APIs, audit log
                            ├─ TLS 1.2+ and ACME webroot
                            └─ sqlite3 WAL ─▶ chat.db
```

- Password hashes use PBKDF2-HMAC-SHA256 with random salts and 310,000 iterations.
- Browser sessions hold random opaque tokens; SQLite stores only their SHA-256 digests.
- REST writes and history reads complement WebSocket broadcasts for messages, presence, typing, rooms and user updates.
- No server-side frontend framework, no build step, no ORM.

## Quick start

Requires **Python 3.11+**. Node.js is optional and only used for a JavaScript syntax check.

```bash
git clone https://github.com/<your-account>/cloudchat.git
cd cloudchat

# Local-only HTTP mode on 127.0.0.1:8080 (insecure cookies; never expose this mode)
cp config.local.example.json config.local.json

printf '%s\n' 'Admin#ChangeMe2026' | python3 manage.py \
  --config config.local.json create-user --username admin --password-stdin --admin

python3 server.py --config config.local.json --http-only
```

Open <http://127.0.0.1:8080>. New visitors can register regular accounts. Log in as `admin` and open **Admin Console** from the bottom-left sidebar.

Windows PowerShell:

```powershell
Copy-Item config.local.example.json config.local.json
'Admin#ChangeMe2026' | python manage.py --config config.local.json create-user --username admin --password-stdin --admin
python server.py --config config.local.json --http-only
```

### CLI administration

```bash
python3 manage.py --config config.local.json list-users
printf '%s\n' 'NewStrongPass#2026' | python3 manage.py --config config.local.json set-password --username alice --password-stdin
python3 manage.py --config config.local.json delete-user --username bob
```

## Production

Deploy on Debian 12 or Ubuntu 22.04+ with systemd, Let's Encrypt via acme.sh webroot, and automated backups. Full walkthrough: [docs/deployment.md](docs/deployment.md).

Configuration example: [config.example.json](config.example.json). Never commit the real `config.json`, SQLite files, logs or TLS private keys.

The app terminates TLS itself; **no Nginx is required**. The systemd unit runs as an unprivileged user with only the capability to bind ports 80/443 and a read-only filesystem except its data directory.

## Avatars and admin console

- Click your avatar/name to choose one of 12 gradient emoji presets, upload PNG/JPG/WebP (client crops to 256×256 JPEG; server independently verifies magic bytes and 256 KB limit), or reset to initials.
- Avatar blobs live in SQLite and are included in backups. Reads require authentication and use a versioned URL for cache invalidation.
- Admin console tabs: **Overview**, **Users**, **Rooms**, **Moderation**, **Audit log**.
- Every `/api/admin/*` request checks the current database role server-side. Hidden UI controls are not a security boundary.
- Disabling, deleting or resetting a user revokes sessions and closes their active WebSockets immediately.

## Security and limitations

See [SECURITY.md](SECURITY.md) for reporting and the full trust model. Highlights: text-only DOM rendering, strict CSP, frame denial, Origin checks on WebSockets, PBKDF2 password hashing, hashed opaque sessions, per-operation rate limits, magic-byte image validation and hardened systemd sandboxing.

CloudChat is intentionally small: it is **not** end-to-end encrypted, has **no SMTP/email password recovery**, no private rooms/DMs, and SQLite single-process storage is not designed for multi-node horizontal scaling. Administrators can read and moderate messages. Deployers own OS patching, SSH, DNS, certificate account keys and backup protection.

## API overview

Public: `GET /api/health`, `GET /api/site`, `POST /api/register`, `POST /api/login`, `POST /api/logout`.

Authenticated: `GET /api/me`, `PUT /api/me/avatar`, `GET /api/users/{id}/avatar`, `GET|POST /api/rooms`, `GET|POST /api/rooms/{id}/messages`, `DELETE /api/messages/{id}`.

Administrator: `/api/admin/overview`, `/api/admin/users`, `/api/admin/users/{id}/role`, `/status`, `/password`, `DELETE /api/admin/users/{id}`, `/api/admin/rooms`, `PATCH|DELETE /api/admin/rooms/{id}`, `/api/admin/messages`, `/api/admin/audit`, `PUT /api/admin/settings`.

WebSocket: `/ws` with authenticated session cookie. See [Chinese README](README.md#http-api-概览) for parameter details and [tests](tests) for executable examples.

## Tests

```bash
python3 tests/run.py
node --check static/app.js   # optional
```

`tests/run.py` launches an isolated server and temporary SQLite database for each suite. It exercises authentication, session revocation, persistence, paginated history, live WebSockets, input limits, moderation permissions, avatar validation, admin authorization (403 isolation), roles, disabling, password reset, cascade deletion, room editing, message search, registration toggle and audit logs. No external libraries or network are needed.

GitHub Actions runs both suites on Python 3.11 and 3.12 and checks JavaScript syntax.

## Contributing, security and license

- [Contributing guide](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)
- [MIT License](LICENSE) © 2026 CloudChat contributors.

Contributions are welcome: internationalization, themes, more presets, tested container recipes, private rooms, reactions, SMTP support, accessibility and observability improvements.
