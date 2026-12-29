# Changelog

All notable changes to CloudChat are documented here. The project follows [Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-29

### Added

- Personal avatars: 12 colorful emoji presets with individual gradients, browser-side upload crop/resize/compress to 256×256 JPEG, reset to initial, authenticated versioned avatar endpoint with ETag.
- SQLite avatar storage columns (`avatar_preset`, `avatar_mime`, `avatar_blob`, `avatar_version`) with backward-compatible migration.
- Administrator console in the responsive web client: overview statistics, registration toggle, user search, role promotion/demotion, disable/enable with immediate session and WebSocket revocation, admin password reset, permanent user deletion, room editing/deletion, cross-room message search/moderation, audit log.
- New `/api/site` endpoint and persisted `settings` table so self-registration can be toggled without restart (initialized from config on first run).
- Audit log table and recording for administrator actions; password material is never written to it.
- WebSocket events `user_updated`, `user_deleted`, `room_updated`, `room_deleted`; live presence/profile refresh.
- Admin self-protection and last-admin deletion guard.
- Public test runner, expanded end-to-end tests for avatars/admin/permissions, deployment templates, security and contribution docs.

### Changed

- User/message queries use explicit public columns; avatar BLOB is only fetched by the avatar endpoint.
- Default rooms are seeded only for an empty installation, so administrator renames/deletions are not undone on restart.
- WebSocket close code `4001` triggers immediate return to login after session revocation.
- Graceful shutdown closes active WebSockets before waiting for servers and bounds socket-close waits; restart typically completes under one second.
- Toast stack is capped to three visible notifications.

### Security

- All administrator APIs enforce current database role per request and return `403` to members/anonymous callers.
- Disabled/deleted/password-reset accounts lose sessions immediately; disabled login returns `403`.
- Avatar uploads accept only PNG/JPEG/WebP magic bytes, max decoded size 256 KB, reject SVG/HTML/spoofed MIME.
- Docs intentionally omit production credentials, private domains and user data.

## [1.0.0] - 2026-12-28

### Added

- Initial self-hosted CloudChat release.
- Dependency-free asyncio HTTP/WebSocket server with built-in TLS and SQLite WAL storage.
- Registration, login/logout, PBKDF2-HMAC-SHA256 password hashing, opaque hashed session tokens and rate limits.
- Multiple public rooms, persisted history pagination, live messages, presence, typing indicators and real-time room creation.
- Author message deletion and administrator moderation.
- Responsive Chinese web interface for desktop and mobile with CSP, HSTS, Origin validation and XSS-safe DOM rendering.
- systemd sandbox templates, acme.sh certificate renewal integration and online SQLite backups.

[1.1.0]: #110---2026-12-29
[1.0.0]: #100---2026-12-28
