#!/usr/bin/env python3
"""CloudChat: a dependency-free, real-time web chat server.

Uses only the Python standard library: asyncio HTTP/WebSocket, SQLite storage,
PBKDF2 password hashing and TLS terminated directly by the application.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import sqlite3
import ssl
import struct
import sys
import time
import traceback
from collections import defaultdict, deque
from email.utils import formatdate
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit


BASE_DIR = Path(__file__).resolve().parent
APP_NAME = "CloudChat"
APP_VERSION = "1.1.0"
PBKDF2_ITERATIONS = 310_000
MAX_BODY_BYTES = 1024 * 1024
MAX_AVATAR_BYTES = 256 * 1024
MAX_WS_MESSAGE = 64 * 1024

DEFAULT_CONFIG = {
    "domain": "chat.example.com",
    "bind_host": "0.0.0.0",
    "http_port": 80,
    "https_port": 443,
    "database": "/opt/cloudchat/data/chat.db",
    "static_dir": str(BASE_DIR / "static"),
    "acme_root": "/var/www/acme",
    "tls_cert": "/etc/cloudchat/tls/fullchain.pem",
    "tls_key": "/etc/cloudchat/tls/privkey.pem",
    "session_days": 7,
    "registration_open": True,
}

USERNAME_RE = re.compile(r"^[A-Za-z0-9_\u4e00-\u9fff]{2,20}$")
ROOM_NAME_RE = re.compile(r"^[A-Za-z0-9_\u4e00-\u9fff][A-Za-z0-9_\u4e00-\u9fff \-]{1,23}$")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
AVATAR_PRESETS = frozenset({"fox", "panda", "cat", "frog", "penguin", "unicorn", "lion", "koala", "rabbit", "tiger", "owl", "whale"})

STATUS_TEXT = {
    101: "Switching Protocols",
    200: "OK",
    201: "Created",
    204: "No Content",
    301: "Moved Permanently",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    426: "Upgrade Required",
    408: "Request Timeout",
    409: "Conflict",
    411: "Length Required",
    413: "Payload Too Large",
    415: "Unsupported Media Type",
    429: "Too Many Requests",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
    503: "Service Unavailable",
}

SECURITY_HEADERS = [
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"),
    (
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; "
        "form-action 'self'; frame-ancestors 'none'",
    ),
    ("Strict-Transport-Security", "max-age=31536000"),
]


def now_ms() -> int:
    return int(time.time() * 1000)


def log(message: str) -> None:
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
    print(f"{stamp} UTC [{APP_NAME}] {message}", flush=True)


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class SlidingWindow:
    """Small in-memory limiter; identities are hashed to avoid storing secrets."""

    def __init__(self) -> None:
        self.events: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, limit: int, window: float) -> bool:
        now = time.monotonic()
        queue = self.events[key]
        while queue and now - queue[0] > window:
            queue.popleft()
        if len(queue) >= limit:
            return False
        queue.append(now)
        return True

    def count(self, key: str, window: float) -> int:
        now = time.monotonic()
        queue = self.events[key]
        while queue and now - queue[0] > window:
            queue.popleft()
        return len(queue)

    def clear(self, key: str) -> None:
        self.events.pop(key, None)


def validate_username(value: object) -> str:
    if not isinstance(value, str):
        raise ApiError(400, "请输入用户名")
    username = value.strip()
    if not USERNAME_RE.fullmatch(username):
        raise ApiError(400, "用户名需为 2–20 位中文、字母、数字或下划线")
    return username


def validate_password(value: object) -> str:
    if not isinstance(value, str):
        raise ApiError(400, "请输入密码")
    if len(value) < 8 or len(value) > 128:
        raise ApiError(400, "密码长度需为 8–128 位")
    if not any(ch.isalpha() for ch in value) or not any(ch.isdigit() for ch in value):
        raise ApiError(400, "密码需同时包含字母和数字")
    return value


def validate_message(value: object) -> str:
    if not isinstance(value, str):
        raise ApiError(400, "消息内容格式不正确")
    text = value.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        raise ApiError(400, "消息不能为空")
    if len(text) > 2000:
        raise ApiError(400, "单条消息最多 2000 个字符")
    if CONTROL_RE.search(text):
        raise ApiError(400, "消息包含不支持的控制字符")
    return text


def validate_room_fields(body: dict) -> tuple[str, str]:
    name = body.get("name")
    description = body.get("description", "")
    if not isinstance(name, str):
        raise ApiError(400, "请输入房间名称")
    name = " ".join(name.strip().split())
    if not ROOM_NAME_RE.fullmatch(name):
        raise ApiError(400, "房间名为 2–24 位中文、字母、数字、空格、短横线或下划线")
    if not isinstance(description, str):
        raise ApiError(400, "房间简介格式不正确")
    description = description.strip()
    if len(description) > 120:
        raise ApiError(400, "房间简介最多 120 个字符")
    if CONTROL_RE.search(description):
        raise ApiError(400, "房间简介包含不支持的控制字符")
    return name, description


def detect_image_mime(data: bytes) -> str | None:
    """Identify raster formats by magic bytes; SVG/HTML are deliberately rejected."""
    if len(data) < 16:
        return None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def validate_avatar_preset(value: object) -> str:
    if not isinstance(value, str) or value not in AVATAR_PRESETS:
        raise ApiError(400, "请选择一个有效的预设头像")
    return value


def parse_avatar_upload(value: object) -> tuple[bytes, str]:
    if not isinstance(value, str):
        raise ApiError(400, "请选择要上传的图片")
    match = re.fullmatch(r"data:(image/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=]+)", value)
    if not match:
        raise ApiError(400, "仅支持 PNG、JPG 或 WebP 图片")
    try:
        data = base64.b64decode(match.group(2), validate=True)
    except Exception:
        raise ApiError(400, "图片数据损坏，请重新选择")
    if len(data) < 16 or len(data) > MAX_AVATAR_BYTES:
        raise ApiError(400, "头像图片过大，请使用 256 KB 以内的图片")
    mime = detect_image_mime(data)
    if mime is None:
        raise ApiError(400, "图片内容与格式不符，仅支持 PNG、JPG 或 WebP")
    return data, mime


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str, int]:
    if salt is None:
        salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32
    )
    return digest.hex(), salt.hex(), PBKDF2_ITERATIONS


def verify_password(password: str, expected_hex: str, salt_hex: str, iterations: int) -> bool:
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), iterations, dklen=32
    )
    return hmac.compare_digest(digest.hex(), expected_hex)


class Database:
    PUBLIC_USER_COLUMNS = (
        "u.id, u.username, u.role, u.created_at, u.is_disabled, "
        "u.avatar_preset, u.avatar_mime, u.avatar_version"
    )

    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path, timeout=10.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        if path != ":memory:":
            self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.execute("PRAGMA synchronous = NORMAL")
        self.conn.execute("PRAGMA busy_timeout = 5000")
        self._migrate()

    def _migrate(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                username_key TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                iterations INTEGER NOT NULL,
                role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('member', 'admin')),
                created_at INTEGER NOT NULL,
                is_disabled INTEGER NOT NULL DEFAULT 0,
                avatar_preset TEXT NOT NULL DEFAULT '',
                avatar_mime TEXT,
                avatar_blob BLOB,
                avatar_version INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
            CREATE TABLE IF NOT EXISTS rooms (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                name_key TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                room_id INTEGER NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                content TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_messages_room_id ON messages(room_id, id);
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                action TEXT NOT NULL,
                target_type TEXT NOT NULL DEFAULT '',
                target_id INTEGER,
                detail TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL
            );
            """
        )
        # In-place, additive migration for databases created by CloudChat 1.0.
        self._ensure_column("users", "is_disabled", "INTEGER NOT NULL DEFAULT 0")
        self._ensure_column("users", "avatar_preset", "TEXT NOT NULL DEFAULT ''")
        self._ensure_column("users", "avatar_mime", "TEXT")
        self._ensure_column("users", "avatar_blob", "BLOB")
        self._ensure_column("users", "avatar_version", "INTEGER NOT NULL DEFAULT 0")
        # Seed defaults only for an empty installation. Administrators may later
        # rename or remove defaults without them being recreated on restart.
        room_count = self.conn.execute("SELECT COUNT(*) FROM rooms").fetchone()[0]
        if room_count == 0:
            defaults = [
                ("大厅", "所有人的公共聊天室，来打个招呼吧。"),
                ("技术交流", "分享技术、提问和灵感。"),
            ]
            for name, description in defaults:
                self.conn.execute(
                    "INSERT INTO rooms(name, name_key, description, created_at) VALUES(?,?,?,?)",
                    (name, name.casefold(), description, now_ms()),
                )
        self.conn.commit()

    def _ensure_column(self, table: str, column: str, definition: str) -> None:
        columns = {row["name"] for row in self.conn.execute(f"PRAGMA table_info({table})")}
        if column not in columns:
            self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def close(self) -> None:
        self.conn.close()

    # ---------- users & sessions ----------
    @staticmethod
    def user_json(row: sqlite3.Row) -> dict:
        version = row["avatar_version"] if "avatar_version" in row.keys() else 0
        mime = row["avatar_mime"] if "avatar_mime" in row.keys() else None
        preset = row["avatar_preset"] if "avatar_preset" in row.keys() else ""
        disabled = row["is_disabled"] if "is_disabled" in row.keys() else 0
        return {
            "id": row["id"],
            "username": row["username"],
            "role": row["role"],
            "created_at": row["created_at"],
            "is_disabled": bool(disabled),
            "avatar_preset": preset or None,
            "avatar_url": f"/api/users/{row['id']}/avatar?v={version}" if mime else None,
        }

    @staticmethod
    def message_user_json(row: sqlite3.Row) -> dict:
        version = row["avatar_version"] if "avatar_version" in row.keys() else 0
        mime = row["avatar_mime"] if "avatar_mime" in row.keys() else None
        preset = row["avatar_preset"] if "avatar_preset" in row.keys() else ""
        return {
            "id": row["user_id"],
            "username": row["username"],
            "role": row["role"],
            "avatar_preset": preset or None,
            "avatar_url": f"/api/users/{row['user_id']}/avatar?v={version}" if mime else None,
        }

    def get_user(self, user_id: int) -> sqlite3.Row | None:
        return self.conn.execute(
            f"SELECT {self.PUBLIC_USER_COLUMNS} FROM users u WHERE u.id = ?", (user_id,)
        ).fetchone()

    def get_user_by_key(self, key: str) -> sqlite3.Row | None:
        return self.conn.execute(
            f"SELECT {self.PUBLIC_USER_COLUMNS}, u.password_hash, u.salt, u.iterations "
            "FROM users u WHERE u.username_key = ?",
            (key.casefold(),),
        ).fetchone()

    def create_user(self, username: str, password: str, role: str = "member") -> sqlite3.Row:
        password_hash, salt, iterations = hash_password(password)
        try:
            cur = self.conn.execute(
                "INSERT INTO users(username, username_key, password_hash, salt, iterations, role, created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (
                    username,
                    username.casefold(),
                    password_hash,
                    salt,
                    iterations,
                    role,
                    now_ms(),
                ),
            )
            self.conn.commit()
        except sqlite3.IntegrityError:
            self.conn.rollback()
            raise ApiError(409, "该用户名已被使用，请换一个")
        return self.get_user(cur.lastrowid)

    def create_session(self, user_id: int, days: int) -> str:
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        created = now_ms()
        expires = created + days * 86400 * 1000
        self.conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (created,))
        self.conn.execute(
            "INSERT INTO sessions(token_hash, user_id, expires_at, created_at) VALUES(?,?,?,?)",
            (token_hash, user_id, expires, created),
        )
        self.conn.commit()
        return token

    def get_session(self, token: str) -> sqlite3.Row | None:
        if not token or len(token) > 200:
            return None
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        return self.conn.execute(
            f"SELECT {self.PUBLIC_USER_COLUMNS} FROM sessions s JOIN users u ON u.id = s.user_id "
            "WHERE s.token_hash = ? AND s.expires_at > ? AND u.is_disabled = 0",
            (token_hash, now_ms()),
        ).fetchone()

    def delete_session(self, token: str) -> None:
        if not token:
            return
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        self.conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        self.conn.commit()

    def revoke_user_sessions(self, user_id: int) -> None:
        self.conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        self.conn.commit()

    def update_password(self, user_id: int, password: str) -> None:
        password_hash, salt, iterations = hash_password(password)
        self.conn.execute(
            "UPDATE users SET password_hash=?, salt=?, iterations=? WHERE id=?",
            (password_hash, salt, iterations, user_id),
        )
        self.conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        self.conn.commit()

    def update_avatar(self, user_id: int, kind: str, preset: str = "", mime: str | None = None, blob: bytes | None = None) -> sqlite3.Row | None:
        if kind == "preset":
            self.conn.execute(
                "UPDATE users SET avatar_preset=?, avatar_mime=NULL, avatar_blob=NULL, "
                "avatar_version=avatar_version+1 WHERE id=?",
                (preset, user_id),
            )
        elif kind == "image":
            self.conn.execute(
                "UPDATE users SET avatar_preset='', avatar_mime=?, avatar_blob=?, "
                "avatar_version=avatar_version+1 WHERE id=?",
                (mime, sqlite3.Binary(blob), user_id),
            )
        else:
            self.conn.execute(
                "UPDATE users SET avatar_preset='', avatar_mime=NULL, avatar_blob=NULL, "
                "avatar_version=avatar_version+1 WHERE id=?",
                (user_id,),
            )
        self.conn.commit()
        return self.get_user(user_id)

    def get_avatar(self, user_id: int) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT avatar_blob, avatar_mime, avatar_version FROM users WHERE id=? AND avatar_blob IS NOT NULL",
            (user_id,),
        ).fetchone()

    def set_user_role(self, user_id: int, role: str) -> sqlite3.Row | None:
        self.conn.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
        self.conn.commit()
        return self.get_user(user_id)

    def set_user_disabled(self, user_id: int, disabled: bool) -> sqlite3.Row | None:
        self.conn.execute("UPDATE users SET is_disabled=? WHERE id=?", (1 if disabled else 0, user_id))
        if disabled:
            self.conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        self.conn.commit()
        return self.get_user(user_id)

    def delete_user(self, user_id: int) -> None:
        self.conn.execute("DELETE FROM users WHERE id=?", (user_id,))
        self.conn.commit()

    def admin_users_json(self) -> list[dict]:
        rows = self.conn.execute(
            f"SELECT {self.PUBLIC_USER_COLUMNS}, COUNT(m.id) AS message_count "
            "FROM users u LEFT JOIN messages m ON m.user_id = u.id "
            "GROUP BY u.id ORDER BY u.id ASC"
        ).fetchall()
        result = []
        for row in rows:
            item = self.user_json(row)
            item["message_count"] = row["message_count"]
            result.append(item)
        return result

    # ---------- rooms & messages ----------
    def rooms_json(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT r.id, r.name, r.description, r.created_by, r.created_at, "
            "(SELECT COUNT(*) FROM messages m WHERE m.room_id = r.id) AS message_count "
            "FROM rooms r ORDER BY r.id ASC"
        ).fetchall()
        return [dict(row) for row in rows]

    def admin_rooms_json(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT r.id, r.name, r.description, r.created_by, r.created_at, u.username AS creator_username, "
            "(SELECT COUNT(*) FROM messages m WHERE m.room_id = r.id) AS message_count "
            "FROM rooms r LEFT JOIN users u ON u.id = r.created_by ORDER BY r.id ASC"
        ).fetchall()
        return [dict(row) for row in rows]

    def get_room(self, room_id: int) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM rooms WHERE id = ?", (room_id,)).fetchone()

    def room_json(self, room_id: int) -> dict | None:
        row = self.conn.execute(
            "SELECT r.id, r.name, r.description, r.created_by, r.created_at, "
            "(SELECT COUNT(*) FROM messages m WHERE m.room_id = r.id) AS message_count "
            "FROM rooms r WHERE r.id = ?",
            (room_id,),
        ).fetchone()
        return dict(row) if row else None

    def create_room(self, name: str, description: str, created_by: int) -> sqlite3.Row:
        try:
            cur = self.conn.execute(
                "INSERT INTO rooms(name, name_key, description, created_by, created_at) VALUES(?,?,?,?,?)",
                (name, name.casefold(), description, created_by, now_ms()),
            )
            self.conn.commit()
        except sqlite3.IntegrityError:
            self.conn.rollback()
            raise ApiError(409, "已存在同名房间，请换一个名称")
        return self.get_room(cur.lastrowid)

    def update_room(self, room_id: int, name: str, description: str) -> dict | None:
        try:
            self.conn.execute(
                "UPDATE rooms SET name=?, name_key=?, description=? WHERE id=?",
                (name, name.casefold(), description, room_id),
            )
            self.conn.commit()
        except sqlite3.IntegrityError:
            self.conn.rollback()
            raise ApiError(409, "已存在同名房间，请换一个名称")
        return self.room_json(room_id)

    def delete_room(self, room_id: int) -> None:
        self.conn.execute("DELETE FROM rooms WHERE id=?", (room_id,))
        self.conn.commit()

    @staticmethod
    def message_json(row: sqlite3.Row) -> dict:
        result = {
            "id": row["id"],
            "room_id": row["room_id"],
            "content": row["content"],
            "created_at": row["created_at"],
            "user": Database.message_user_json(row),
        }
        if "room_name" in row.keys():
            result["room_name"] = row["room_name"]
        return result

    def get_message(self, message_id: int) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT m.id, m.room_id, m.content, m.created_at, m.user_id, "
            "u.username, u.role, u.avatar_preset, u.avatar_mime, u.avatar_version "
            "FROM messages m JOIN users u ON u.id = m.user_id WHERE m.id = ?",
            (message_id,),
        ).fetchone()

    def create_message(self, room_id: int, user_id: int, content: str) -> sqlite3.Row:
        cur = self.conn.execute(
            "INSERT INTO messages(room_id, user_id, content, created_at) VALUES(?,?,?,?)",
            (room_id, user_id, content, now_ms()),
        )
        self.conn.commit()
        return self.get_message(cur.lastrowid)

    def list_messages(self, room_id: int, before: int | None, limit: int) -> tuple[list[dict], bool]:
        sql = (
            "SELECT m.id, m.room_id, m.content, m.created_at, m.user_id, u.username, u.role, "
            "u.avatar_preset, u.avatar_mime, u.avatar_version "
            "FROM messages m JOIN users u ON u.id = m.user_id WHERE m.room_id = ? "
        )
        params: list = [room_id]
        if before is not None:
            sql += "AND m.id < ? "
            params.append(before)
        sql += "ORDER BY m.id DESC LIMIT ?"
        params.append(limit + 1)
        rows = self.conn.execute(sql, params).fetchall()
        has_more = len(rows) > limit
        rows = rows[:limit]
        return [self.message_json(row) for row in reversed(rows)], has_more

    def list_admin_messages(self, query: str, room_id: int | None, limit: int) -> list[dict]:
        sql = (
            "SELECT m.id, m.room_id, m.content, m.created_at, m.user_id, u.username, u.role, "
            "u.avatar_preset, u.avatar_mime, u.avatar_version, r.name AS room_name "
            "FROM messages m JOIN users u ON u.id = m.user_id JOIN rooms r ON r.id = m.room_id WHERE 1=1 "
        )
        params: list = []
        if room_id is not None:
            sql += "AND m.room_id = ? "
            params.append(room_id)
        if query:
            escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            sql += "AND m.content LIKE ? ESCAPE '\\' "
            params.append("%" + escaped + "%")
        sql += "ORDER BY m.id DESC LIMIT ?"
        params.append(limit)
        return [self.message_json(row) for row in self.conn.execute(sql, params).fetchall()]

    def delete_message(self, message_id: int) -> None:
        self.conn.execute("DELETE FROM messages WHERE id = ?", (message_id,))
        self.conn.commit()

    def user_message_ids(self, user_id: int) -> list[int]:
        return [row[0] for row in self.conn.execute("SELECT id FROM messages WHERE user_id=? ORDER BY id", (user_id,))]

    def admin_stats(self, online: int) -> dict:
        now = now_ms()
        day_ago = now - 86400 * 1000
        week_ago = now - 7 * 86400 * 1000

        def scalar(sql: str, params: tuple = ()) -> int:
            return int(self.conn.execute(sql, params).fetchone()[0])

        return {
            "users_total": scalar("SELECT COUNT(*) FROM users"),
            "users_active": scalar("SELECT COUNT(*) FROM users WHERE is_disabled=0"),
            "users_disabled": scalar("SELECT COUNT(*) FROM users WHERE is_disabled=1"),
            "admins": scalar("SELECT COUNT(*) FROM users WHERE role='admin' AND is_disabled=0"),
            "online": online,
            "rooms": scalar("SELECT COUNT(*) FROM rooms"),
            "messages_total": scalar("SELECT COUNT(*) FROM messages"),
            "messages_24h": scalar("SELECT COUNT(*) FROM messages WHERE created_at>=?", (day_ago,)),
            "registrations_7d": scalar("SELECT COUNT(*) FROM users WHERE created_at>=?", (week_ago,)),
        }

    # ---------- settings & audit ----------
    def get_setting(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def set_setting(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )
        self.conn.commit()

    def ensure_setting(self, key: str, value: str) -> None:
        self.conn.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (key, value))
        self.conn.commit()

    def add_audit(self, actor_id: int | None, action: str, detail: str, target_type: str = "", target_id: int | None = None) -> None:
        self.conn.execute(
            "INSERT INTO audit_log(actor_id, action, target_type, target_id, detail, created_at) VALUES(?,?,?,?,?,?)",
            (actor_id, action, target_type, target_id, detail, now_ms()),
        )
        self.conn.commit()

    def list_audit(self, limit: int = 50) -> list[dict]:
        rows = self.conn.execute(
            "SELECT a.id, a.action, a.target_type, a.target_id, a.detail, a.created_at, "
            "COALESCE(u.username, '已删除管理员') AS actor_username "
            "FROM audit_log a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

class Request:
    def __init__(
        self,
        method: str,
        target: str,
        version: str,
        headers: dict[str, str],
        body: bytes,
        peer: str,
        is_tls: bool,
    ):
        self.method = method
        self.target = target
        self.version = version
        self.headers = headers
        self.body = body
        self.peer = peer
        self.is_tls = is_tls
        parsed = urlsplit(target)
        self.path = unquote(parsed.path or "/")
        self.query = parse_qs(parsed.query)

    def json(self) -> dict:
        if not self.body:
            return {}
        try:
            value = json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError(400, "请求数据格式不正确")
        if not isinstance(value, dict):
            raise ApiError(400, "请求数据必须为 JSON 对象")
        return value

    def cookie(self, name: str) -> str:
        for piece in self.headers.get("cookie", "").split(";"):
            key, sep, value = piece.strip().partition("=")
            if sep and key == name:
                return value.strip()
        return ""

    def client_ip(self) -> str:
        # Used only for rate limiting. A direct client could spoof this header,
        # so the global registration limit below does not rely on it.
        cf_ip = self.headers.get("cf-connecting-ip", "").strip()
        if re.fullmatch(r"[0-9a-fA-F:.]{3,45}", cf_ip):
            return cf_ip
        return self.peer


def http_response(
    status: int,
    body: bytes = b"",
    content_type: str | None = "application/json; charset=utf-8",
    extra_headers: list[tuple[str, str]] | None = None,
) -> tuple[int, dict[str, str], list[tuple[str, str]], bytes]:
    headers: dict[str, str] = {
        "Date": formatdate(usegmt=True),
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
        "Content-Security-Policy": SECURITY_HEADERS[4][1],
        "Strict-Transport-Security": "max-age=31536000",
    }
    if content_type:
        headers["Content-Type"] = content_type
    headers["Content-Length"] = str(len(body))
    headers["Connection"] = "close"
    extras = extra_headers or []
    for key, value in extras:
        if key.lower() == "set-cookie":
            continue
        headers[key] = value
    return status, headers, extras, body


def json_response(status: int, payload: object, extra_headers: list[tuple[str, str]] | None = None):
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    result = http_response(status, body, "application/json; charset=utf-8", extra_headers)
    result[1]["Cache-Control"] = "no-store"
    return result


async def write_http_response(
    writer: asyncio.StreamWriter,
    status: int,
    headers: dict[str, str],
    extras: list[tuple[str, str]],
    body: bytes,
) -> None:
    lines = [f"HTTP/1.1 {status} {STATUS_TEXT.get(status, 'Unknown')}"]
    lines.extend(f"{key}: {value}" for key, value in headers.items())
    lines.extend(f"{key}: {value}" for key, value in extras)
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    writer.write(head)
    if body:
        writer.write(body)
    await writer.drain()


async def read_request(reader: asyncio.StreamReader, peer: str, is_tls: bool) -> Request:
    try:
        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15)
    except asyncio.TimeoutError:
        raise ApiError(408, "请求超时")
    except asyncio.LimitOverrunError:
        raise ApiError(431, "请求头过大")
    except asyncio.IncompleteReadError:
        raise ApiError(400, "请求不完整")
    if len(raw_head) > 65536:
        raise ApiError(431, "请求头过大")
    try:
        lines = raw_head[:-4].decode("latin-1").split("\r\n")
        method, target, version = lines[0].split(" ", 2)
    except (UnicodeDecodeError, ValueError):
        raise ApiError(400, "请求格式不正确")
    if version not in ("HTTP/1.1", "HTTP/1.0") or not target.startswith("/"):
        raise ApiError(400, "请求格式不正确")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if not sep or not name.strip():
            raise ApiError(400, "请求头格式不正确")
        key = name.strip().lower()
        val = value.strip()
        if key in headers:
            headers[key] = headers[key] + "; " + val if key == "cookie" else val
        else:
            headers[key] = val
    length_raw = headers.get("content-length", "0")
    try:
        length = int(length_raw)
    except ValueError:
        raise ApiError(400, "Content-Length 不正确")
    if length < 0 or length > MAX_BODY_BYTES:
        raise ApiError(413, "请求内容过大")
    if "transfer-encoding" in headers and length != 0:
        raise ApiError(411, "不支持分块传输")
    body = b""
    if length:
        try:
            body = await asyncio.wait_for(reader.readexactly(length), timeout=15)
        except asyncio.IncompleteReadError:
            raise ApiError(400, "请求内容不完整")
        except asyncio.TimeoutError:
            raise ApiError(408, "读取请求超时")
    return Request(method, target, version, headers, body, peer, is_tls)


class WSConnection:
    def __init__(self, user: sqlite3.Row, writer: asyncio.StreamWriter):
        self.user = Database.user_json(user)
        self.writer = writer
        self.last_typing = 0.0

    async def send_raw(self, raw: bytes) -> None:
        if self.writer.is_closing():
            raise ConnectionError("socket closed")
        self.writer.write(raw)
        await asyncio.wait_for(self.writer.drain(), timeout=5)


def ws_frame(opcode: int, payload: bytes) -> bytes:
    first = 0x80 | (opcode & 0x0F)
    length = len(payload)
    if length < 126:
        return bytes((first, length)) + payload
    if length <= 0xFFFF:
        return bytes((first, 126)) + struct.pack("!H", length) + payload
    return bytes((first, 127)) + struct.pack("!Q", length) + payload


class ChatHub:
    def __init__(self, db: Database, config: dict):
        self.db = db
        self.config = config
        self.clients: set[WSConnection] = set()

    def presence_payload(self) -> dict:
        unique: dict[int, dict] = {}
        for client in self.clients:
            unique[client.user["id"]] = client.user
        users = sorted(unique.values(), key=lambda value: value["username"].casefold())
        return {"type": "presence", "users": users, "count": len(users)}

    async def broadcast(self, payload: dict, exclude: WSConnection | None = None) -> None:
        if not self.clients:
            return
        raw = ws_frame(0x1, json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        targets = [client for client in list(self.clients) if client is not exclude]
        if not targets:
            return
        results = await asyncio.gather(
            *(client.send_raw(raw) for client in targets), return_exceptions=True
        )
        dead = [client for client, result in zip(targets, results) if isinstance(result, BaseException)]
        if dead:
            for client in dead:
                self.clients.discard(client)
                try:
                    client.writer.close()
                except Exception:
                    pass
            if payload.get("type") != "presence":
                await self.broadcast_presence()

    async def broadcast_presence(self) -> None:
        await self.broadcast(self.presence_payload())

    async def register(self, client: WSConnection) -> None:
        self.clients.add(client)
        await self.broadcast_presence()

    async def unregister(self, client: WSConnection) -> None:
        if client in self.clients:
            self.clients.discard(client)
            await self.broadcast_presence()


    async def profile_updated(self, user_row: sqlite3.Row) -> None:
        """Push fresh public profile fields to online sockets and watchers."""
        profile = Database.user_json(user_row)
        for client in list(self.clients):
            if client.user["id"] == profile["id"]:
                client.user = dict(profile)
        await self.broadcast({"type": "user_updated", "user": profile})
        await self.broadcast_presence()

    async def disconnect_user(self, user_id: int) -> None:
        targets = [client for client in list(self.clients) if client.user["id"] == user_id]
        for client in targets:
            try:
                await client.send_raw(ws_frame(0x8, struct.pack("!H", 4001)))
            except Exception:
                pass
            try:
                client.writer.close()
            except Exception:
                pass


class App:
    def __init__(self, config: dict):
        self.config = config
        self.db = Database(config["database"])
        self.db.ensure_setting("registration_open", "1" if config.get("registration_open", True) else "0")
        self.hub = ChatHub(self.db, config)
        self.static_dir = Path(config["static_dir"]).resolve()
        self.domain = config["domain"]
        self.registration_limiter = SlidingWindow()
        self.login_limiter = SlidingWindow()
        self.message_limiter = SlidingWindow()
        self.room_limiter = SlidingWindow()
        self.acme_root = Path(config["acme_root"]).resolve()

    # ---------- authentication helpers ----------
    def current_user(self, req: Request) -> sqlite3.Row | None:
        token = req.cookie("cloudchat_session")
        if not token:
            return None
        return self.db.get_session(token)

    def require_user(self, req: Request) -> sqlite3.Row:
        user = self.current_user(req)
        if user is None:
            raise ApiError(401, "登录已过期，请重新登录")
        return user

    def require_admin(self, req: Request) -> sqlite3.Row:
        user = self.require_user(req)
        if user["role"] != "admin":
            raise ApiError(403, "需要管理员权限")
        return user

    def registration_open_now(self) -> bool:
        return self.db.get_setting("registration_open") != "0"

    def session_cookie(self, token: str, max_age: int | None = None) -> tuple[str, str]:
        if max_age is None:
            max_age = int(self.config["session_days"]) * 86400
        value = (
            f"cloudchat_session={token}; Path=/; Max-Age={max_age}; HttpOnly; "
            "SameSite=Lax"
        )
        if not self.config.get("http_only_test"):
            value += "; Secure"
        return ("Set-Cookie", value)

    def clear_cookie(self) -> tuple[str, str]:
        return (
            "Set-Cookie",
            "cloudchat_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
            + ("" if self.config.get("http_only_test") else "; Secure"),
        )

    # ---------- API handlers ----------
    async def api_register(self, req: Request) -> tuple:
        if not self.registration_open_now():
            raise ApiError(403, "当前暂未开放注册")
        ip = req.client_ip()
        if not self.registration_limiter.allow("global", 60, 3600):
            raise ApiError(429, "注册人数较多，请稍后再试")
        if not self.registration_limiter.allow("ip:" + ip, 8, 3600):
            raise ApiError(429, "该网络注册过于频繁，请稍后再试")
        body = req.json()
        username = validate_username(body.get("username"))
        password = validate_password(body.get("password"))
        # Hash off the event loop so a burst of sign-ups cannot stall WebSockets.
        password_hash, salt, iterations = await asyncio.to_thread(hash_password, password)
        try:
            cur = self.db.conn.execute(
                "INSERT INTO users(username, username_key, password_hash, salt, iterations, role, created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (username, username.casefold(), password_hash, salt, iterations, "member", now_ms()),
            )
            self.db.conn.commit()
        except sqlite3.IntegrityError:
            self.db.conn.rollback()
            raise ApiError(409, "该用户名已被使用，请换一个")
        user = self.db.get_user(cur.lastrowid)
        token = self.db.create_session(user["id"], int(self.config["session_days"]))
        return json_response(
            201, {"user": Database.user_json(user)}, [self.session_cookie(token)]
        )

    async def api_login(self, req: Request) -> tuple:
        body = req.json()
        raw_username = body.get("username")
        password = body.get("password")
        if not isinstance(raw_username, str) or not isinstance(password, str) or not raw_username or not password:
            raise ApiError(400, "请输入用户名和密码")
        if len(raw_username) > 64 or len(password) > 256:
            raise ApiError(400, "用户名或密码过长")
        key = raw_username.strip().casefold()
        ip = req.client_ip()
        user_limit_key = "user:" + hashlib.sha256(key.encode()).hexdigest()[:24]
        if self.login_limiter.count(user_limit_key, 600) >= 8 or self.login_limiter.count("ip:" + ip, 600) >= 30:
            raise ApiError(429, "登录尝试过于频繁，请 10 分钟后再试")
        user = self.db.get_user_by_key(key)
        if user is None:
            # Perform a comparable PBKDF2 operation to reduce timing differences.
            await asyncio.to_thread(verify_password, password, "00" * 32, "00" * 16, PBKDF2_ITERATIONS)
            valid = False
        else:
            valid = await asyncio.to_thread(
                verify_password, password, user["password_hash"], user["salt"], user["iterations"]
            )
        if not valid:
            self.login_limiter.allow(user_limit_key, 8, 600)
            self.login_limiter.allow("ip:" + ip, 30, 600)
            raise ApiError(401, "用户名或密码不正确")
        self.login_limiter.clear(user_limit_key)
        if user["is_disabled"]:
            raise ApiError(403, "该账号已被管理员停用，请联系管理员")
        token = self.db.create_session(user["id"], int(self.config["session_days"]))
        return json_response(200, {"user": Database.user_json(user)}, [self.session_cookie(token)])

    async def api_logout(self, req: Request) -> tuple:
        self.db.delete_session(req.cookie("cloudchat_session"))
        return json_response(200, {"ok": True}, [self.clear_cookie()])

    async def api_me(self, req: Request) -> tuple:
        user = self.require_user(req)
        return json_response(
            200,
            {
                "user": Database.user_json(user),
                "app": APP_NAME,
                "version": APP_VERSION,
                "domain": self.domain,
            },
        )

    async def api_rooms(self, req: Request) -> tuple:
        self.require_user(req)
        return json_response(200, {"rooms": self.db.rooms_json()})

    async def api_create_room(self, req: Request) -> tuple:
        user = self.require_user(req)
        if not self.room_limiter.allow("user:" + str(user["id"]), 6, 600):
            raise ApiError(429, "创建房间过于频繁，请稍后再试")
        name, description = validate_room_fields(req.json())
        room = self.db.create_room(name, description, user["id"])
        payload = self.db.room_json(room["id"])
        await self.hub.broadcast({"type": "room_created", "room": payload})
        return json_response(201, {"room": payload})

    async def api_messages_get(self, req: Request, room_id: int) -> tuple:
        self.require_user(req)
        if self.db.get_room(room_id) is None:
            raise ApiError(404, "房间不存在")
        before_raw = req.query.get("before", [None])[0]
        before: int | None = None
        if before_raw is not None:
            try:
                before = int(before_raw)
            except ValueError:
                raise ApiError(400, "分页参数不正确")
            if before <= 0:
                raise ApiError(400, "分页参数不正确")
        try:
            limit = int(req.query.get("limit", ["50"])[0])
        except ValueError:
            raise ApiError(400, "分页参数不正确")
        limit = max(1, min(limit, 100))
        messages, has_more = self.db.list_messages(room_id, before, limit)
        return json_response(200, {"messages": messages, "has_more": has_more})

    async def api_message_create(self, req: Request, room_id: int) -> tuple:
        user = self.require_user(req)
        if self.db.get_room(room_id) is None:
            raise ApiError(404, "房间不存在")
        if not self.message_limiter.allow("user:" + str(user["id"]), 15, 10):
            raise ApiError(429, "发送太快了，请稍等几秒再试")
        content = validate_message(req.json().get("content"))
        row = self.db.create_message(room_id, user["id"], content)
        message = Database.message_json(row)
        await self.hub.broadcast({"type": "message", "message": message})
        return json_response(201, {"message": message})

    async def api_message_delete(self, req: Request, message_id: int) -> tuple:
        user = self.require_user(req)
        row = self.db.get_message(message_id)
        if row is None:
            raise ApiError(404, "消息不存在或已被删除")
        if row["user_id"] != user["id"] and user["role"] != "admin":
            raise ApiError(403, "你只能删除自己发送的消息")
        self.db.delete_message(message_id)
        if user["role"] == "admin":
            author = row["username"]
            actor_note = "自己的消息" if row["user_id"] == user["id"] else f"{author} 的消息"
            if row["user_id"] != user["id"]:
                self.db.add_audit(user["id"], "message.delete", f"删除了 {actor_note}（ID {message_id}）", "message", message_id)
            else:
                self.db.add_audit(user["id"], "message.delete", f"删除了{actor_note}（ID {message_id}）", "message", message_id)
        await self.hub.broadcast(
            {"type": "message_deleted", "id": message_id, "room_id": row["room_id"]}
        )
        return json_response(200, {"ok": True})

    # ---------- site, profiles & avatars ----------
    async def api_site(self, req: Request) -> tuple:
        return json_response(
            200,
            {
                "app": APP_NAME,
                "version": APP_VERSION,
                "registration_open": self.registration_open_now(),
            },
        )

    async def api_avatar_get(self, req: Request, user_id: int) -> tuple:
        self.require_user(req)
        row = self.db.get_avatar(user_id)
        if row is None:
            raise ApiError(404, "该用户尚未上传头像")
        etag = f'"{user_id}-{row["avatar_version"]}"'
        if req.headers.get("if-none-match") == etag:
            result = http_response(304, b"", None, [("ETag", etag)])
            result[1].pop("Content-Length", None)
        else:
            result = http_response(200, bytes(row["avatar_blob"]), row["avatar_mime"], [("ETag", etag)])
        result[1]["Cache-Control"] = "private, max-age=3600"
        result[1]["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return result

    async def api_avatar_update(self, req: Request) -> tuple:
        user = self.require_user(req)
        body = req.json()
        kind = body.get("type")
        if kind == "preset":
            preset = validate_avatar_preset(body.get("preset"))
            updated = self.db.update_avatar(user["id"], "preset", preset=preset)
        elif kind == "image":
            image, mime = parse_avatar_upload(body.get("data"))
            updated = self.db.update_avatar(user["id"], "image", mime=mime, blob=image)
        elif kind in ("initial", "default", "reset"):
            updated = self.db.update_avatar(user["id"], "initial")
        else:
            raise ApiError(400, "头像设置类型不正确")
        await self.hub.profile_updated(updated)
        return json_response(200, {"user": Database.user_json(updated)})

    # ---------- administration ----------
    async def api_admin_overview(self, req: Request) -> tuple:
        self.require_admin(req)
        online = self.hub.presence_payload()["count"]
        stats = self.db.admin_stats(online)
        return json_response(
            200,
            {
                "stats": stats,
                "settings": {"registration_open": self.registration_open_now()},
                "recent_audit": self.db.list_audit(10),
            },
        )

    async def api_admin_users(self, req: Request) -> tuple:
        self.require_admin(req)
        query = req.query.get("q", [""])[0].strip().casefold()[:64]
        users = self.db.admin_users_json()
        if query:
            users = [u for u in users if query in u["username"].casefold() or query == str(u["id"])]
        online = {c.user["id"] for c in self.hub.clients}
        for user in users:
            user["is_online"] = user["id"] in online
        return json_response(200, {"users": users})

    async def api_admin_set_role(self, req: Request, user_id: int) -> tuple:
        actor = self.require_admin(req)
        role = req.json().get("role")
        if role not in ("admin", "member"):
            raise ApiError(400, "角色参数不正确")
        target = self.db.get_user(user_id)
        if target is None:
            raise ApiError(404, "用户不存在")
        if target["id"] == actor["id"]:
            raise ApiError(400, "不能修改自己的管理员角色")
        if target["role"] == role:
            online = {c.user["id"] for c in self.hub.clients}
            result = Database.user_json(target)
            result["is_online"] = result["id"] in online
            return json_response(200, {"user": result})
        updated = self.db.set_user_role(user_id, role)
        await self.hub.profile_updated(updated)
        if role == "admin":
            detail = f"将 {target['username']} 设为管理员"
            action = "user.promote"
        else:
            detail = f"取消 {target['username']} 的管理员角色"
            action = "user.demote"
        self.db.add_audit(actor["id"], action, detail, "user", user_id)
        return json_response(200, {"user": Database.user_json(updated)})

    async def api_admin_set_status(self, req: Request, user_id: int) -> tuple:
        actor = self.require_admin(req)
        disabled = req.json().get("disabled")
        if not isinstance(disabled, bool):
            raise ApiError(400, "状态参数不正确")
        target = self.db.get_user(user_id)
        if target is None:
            raise ApiError(404, "用户不存在")
        if target["id"] == actor["id"]:
            raise ApiError(400, "不能停用自己的账号")
        updated = self.db.set_user_disabled(user_id, disabled)
        if disabled:
            await self.hub.disconnect_user(user_id)
        await self.hub.profile_updated(updated)
        action = "user.disable" if disabled else "user.enable"
        detail = f"{'停用' if disabled else '恢复'}用户 {target['username']}"
        self.db.add_audit(actor["id"], action, detail, "user", user_id)
        return json_response(200, {"user": Database.user_json(updated)})

    async def api_admin_reset_password(self, req: Request, user_id: int) -> tuple:
        actor = self.require_admin(req)
        target = self.db.get_user(user_id)
        if target is None:
            raise ApiError(404, "用户不存在")
        if target["id"] == actor["id"]:
            raise ApiError(400, "请通过服务器运维命令修改自己的密码")
        password = validate_password(req.json().get("password"))
        self.db.update_password(user_id, password)
        await self.hub.disconnect_user(user_id)
        self.db.add_audit(actor["id"], "user.reset_password", f"重置用户 {target['username']} 的密码并撤销其登录会话", "user", user_id)
        return json_response(200, {"ok": True})

    async def api_admin_delete_user(self, req: Request, user_id: int) -> tuple:
        actor = self.require_admin(req)
        target = self.db.get_user(user_id)
        if target is None:
            raise ApiError(404, "用户不存在")
        if target["id"] == actor["id"]:
            raise ApiError(400, "不能删除自己的账号")
        if target["role"] == "admin":
            admin_count = self.db.conn.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]
            if admin_count <= 1:
                raise ApiError(409, "不能删除最后一位管理员")
        removed_ids = self.db.user_message_ids(user_id)
        username = target["username"]
        self.db.delete_user(user_id)
        await self.hub.disconnect_user(user_id)
        await self.hub.broadcast(
            {"type": "user_deleted", "id": user_id, "username": username, "removed_message_ids": removed_ids}
        )
        self.db.add_audit(actor["id"], "user.delete", f"删除用户 {username} 及其 {len(removed_ids)} 条消息", "user", user_id)
        return json_response(200, {"ok": True, "removed_message_ids": removed_ids})

    async def api_admin_rooms(self, req: Request) -> tuple:
        self.require_admin(req)
        return json_response(200, {"rooms": self.db.admin_rooms_json()})

    async def api_admin_update_room(self, req: Request, room_id: int) -> tuple:
        actor = self.require_admin(req)
        room = self.db.get_room(room_id)
        if room is None:
            raise ApiError(404, "房间不存在")
        name, description = validate_room_fields(req.json())
        updated = self.db.update_room(room_id, name, description)
        await self.hub.broadcast({"type": "room_updated", "room": updated})
        self.db.add_audit(actor["id"], "room.update", f"修改房间「{updated['name']}」的名称或简介（ID {room_id}）", "room", room_id)
        return json_response(200, {"room": updated})

    async def api_admin_delete_room(self, req: Request, room_id: int) -> tuple:
        actor = self.require_admin(req)
        room = self.db.get_room(room_id)
        if room is None:
            raise ApiError(404, "房间不存在")
        room_count = self.db.conn.execute("SELECT COUNT(*) FROM rooms").fetchone()[0]
        if room_count <= 1:
            raise ApiError(409, "至少需要保留一个聊天房间")
        name = room["name"]
        self.db.delete_room(room_id)
        await self.hub.broadcast({"type": "room_deleted", "id": room_id, "name": name})
        self.db.add_audit(actor["id"], "room.delete", f"删除房间「{name}」及其全部消息（ID {room_id}）", "room", room_id)
        return json_response(200, {"ok": True})

    async def api_admin_messages(self, req: Request) -> tuple:
        self.require_admin(req)
        query = req.query.get("q", [""])[0].strip()[:100]
        room_raw = req.query.get("room_id", [""])[0].strip()
        room_id: int | None = None
        if room_raw:
            try:
                room_id = int(room_raw)
            except ValueError:
                raise ApiError(400, "房间筛选参数不正确")
        try:
            limit = int(req.query.get("limit", ["100"])[0])
        except ValueError:
            raise ApiError(400, "数量参数不正确")
        limit = max(1, min(limit, 200))
        return json_response(200, {"messages": self.db.list_admin_messages(query, room_id, limit), "limit": limit})

    async def api_admin_audit(self, req: Request) -> tuple:
        self.require_admin(req)
        try:
            limit = int(req.query.get("limit", ["100"])[0])
        except ValueError:
            raise ApiError(400, "数量参数不正确")
        limit = max(1, min(limit, 200))
        return json_response(200, {"entries": self.db.list_audit(limit)})

    async def api_admin_settings(self, req: Request) -> tuple:
        actor = self.require_admin(req)
        body = req.json()
        if "registration_open" not in body or not isinstance(body["registration_open"], bool):
            raise ApiError(400, "设置参数不正确")
        opened = body["registration_open"]
        previous = self.registration_open_now()
        self.db.set_setting("registration_open", "1" if opened else "0")
        if previous != opened:
            text = "开放自助注册" if opened else "关闭自助注册"
            self.db.add_audit(actor["id"], "settings.update", f"将站点设置为：{text}", "settings", None)
        return json_response(200, {"settings": {"registration_open": opened}})

    # ---------- HTTP routing ----------
    def serve_static(self, path: str) -> tuple:
        if path in ("/", "/index.html"):
            file_path = self.static_dir / "index.html"
            cache = "no-cache"
        elif path == "/robots.txt":
            result = http_response(200, b"User-agent: *\nDisallow: /\n", "text/plain; charset=utf-8")
            result[1]["Cache-Control"] = "public, max-age=3600"
            return result
        elif path.startswith("/static/"):
            relative = path[len("/static/"):]
            if not relative or ".." in relative or "\\" in relative or "\x00" in relative:
                raise ApiError(404, "页面不存在")
            file_path = (self.static_dir / relative).resolve()
            try:
                file_path.relative_to(self.static_dir)
            except ValueError:
                raise ApiError(404, "页面不存在")
            cache = "no-cache"
        else:
            raise ApiError(404, "页面不存在")
        if not file_path.is_file():
            raise ApiError(404, "页面不存在")
        suffix = file_path.suffix.lower()
        content_types = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".ico": "image/x-icon",
            ".json": "application/json; charset=utf-8",
            ".webmanifest": "application/manifest+json",
        }
        if suffix not in content_types:
            raise ApiError(404, "页面不存在")
        result = http_response(200, file_path.read_bytes(), content_types[suffix])
        result[1]["Cache-Control"] = cache
        return result

    def serve_acme(self, path: str) -> tuple:
        prefix = "/.well-known/acme-challenge/"
        if not path.startswith(prefix):
            raise ApiError(404, "Not found")
        token = path[len(prefix):]
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", token):
            raise ApiError(404, "Not found")
        challenge_dir = (self.acme_root / ".well-known" / "acme-challenge").resolve()
        file_path = (challenge_dir / token).resolve()
        try:
            file_path.relative_to(challenge_dir)
        except ValueError:
            raise ApiError(404, "Not found")
        if not file_path.is_file():
            raise ApiError(404, "Not found")
        result = http_response(200, file_path.read_bytes(), "text/plain")
        result[1]["Cache-Control"] = "no-store"
        return result

    async def handle_api(self, req: Request) -> tuple:
        path = req.path
        method = req.method
        if path == "/api/health":
            if method != "GET":
                raise ApiError(405, "不支持的请求方法")
            return json_response(200, {"status": "ok", "app": APP_NAME, "version": APP_VERSION})
        if path == "/api/site":
            if method != "GET":
                raise ApiError(405, "不支持的请求方法")
            return await self.api_site(req)
        if path == "/api/register":
            if method != "POST":
                raise ApiError(405, "不支持的请求方法")
            return await self.api_register(req)
        if path == "/api/login":
            if method != "POST":
                raise ApiError(405, "不支持的请求方法")
            return await self.api_login(req)
        if path == "/api/logout":
            if method != "POST":
                raise ApiError(405, "不支持的请求方法")
            return await self.api_logout(req)
        if path == "/api/me":
            if method != "GET":
                raise ApiError(405, "不支持的请求方法")
            return await self.api_me(req)
        if path == "/api/me/avatar":
            if method not in ("PUT", "POST"):
                raise ApiError(405, "不支持的请求方法")
            return await self.api_avatar_update(req)
        match = re.fullmatch(r"/api/users/([0-9]{1,10})/avatar", path)
        if match:
            if method != "GET":
                raise ApiError(405, "不支持的请求方法")
            return await self.api_avatar_get(req, int(match.group(1)))
        if path == "/api/rooms":
            if method == "GET":
                return await self.api_rooms(req)
            if method == "POST":
                return await self.api_create_room(req)
            raise ApiError(405, "不支持的请求方法")
        match = re.fullmatch(r"/api/rooms/([0-9]{1,10})/messages", path)
        if match:
            room_id = int(match.group(1))
            if method == "GET":
                return await self.api_messages_get(req, room_id)
            if method == "POST":
                return await self.api_message_create(req, room_id)
            raise ApiError(405, "不支持的请求方法")
        match = re.fullmatch(r"/api/messages/([0-9]{1,10})", path)
        if match:
            if method != "DELETE":
                raise ApiError(405, "不支持的请求方法")
            return await self.api_message_delete(req, int(match.group(1)))
        if path == "/api/admin/overview":
            if method != "GET":
                raise ApiError(405, "不支持的请求方法")
            return await self.api_admin_overview(req)
        if path == "/api/admin/users":
            if method != "GET":
                raise ApiError(405, "不支持的请求方法")
            return await self.api_admin_users(req)
        match = re.fullmatch(r"/api/admin/users/([0-9]{1,10})/(role|status|password)", path)
        if match:
            if method not in ("POST", "PATCH"):
                raise ApiError(405, "不支持的请求方法")
            user_id, action = int(match.group(1)), match.group(2)
            if action == "role":
                return await self.api_admin_set_role(req, user_id)
            if action == "status":
                return await self.api_admin_set_status(req, user_id)
            return await self.api_admin_reset_password(req, user_id)
        match = re.fullmatch(r"/api/admin/users/([0-9]{1,10})", path)
        if match:
            if method != "DELETE":
                raise ApiError(405, "不支持的请求方法")
            return await self.api_admin_delete_user(req, int(match.group(1)))
        if path == "/api/admin/rooms":
            if method != "GET":
                raise ApiError(405, "不支持的请求方法")
            return await self.api_admin_rooms(req)
        match = re.fullmatch(r"/api/admin/rooms/([0-9]{1,10})", path)
        if match:
            room_id = int(match.group(1))
            if method in ("PATCH", "PUT"):
                return await self.api_admin_update_room(req, room_id)
            if method == "DELETE":
                return await self.api_admin_delete_room(req, room_id)
            raise ApiError(405, "不支持的请求方法")
        if path == "/api/admin/messages":
            if method != "GET":
                raise ApiError(405, "不支持的请求方法")
            return await self.api_admin_messages(req)
        if path == "/api/admin/audit":
            if method != "GET":
                raise ApiError(405, "不支持的请求方法")
            return await self.api_admin_audit(req)
        if path == "/api/admin/settings":
            if method not in ("PUT", "PATCH", "POST"):
                raise ApiError(405, "不支持的请求方法")
            return await self.api_admin_settings(req)
        raise ApiError(404, "接口不存在")

    async def handle_http(self, req: Request, tls_port: bool) -> tuple:
        if not tls_port:
            if req.path.startswith("/.well-known/acme-challenge/"):
                return self.serve_acme(req.path)
            if not self.config.get("http_only_test"):
                location = f"https://{self.domain}{req.target if req.target.startswith('/') else '/'}"
                result = http_response(301, b"", None, [("Location", location)])
                result[1]["Cache-Control"] = "no-store"
                return result
        if req.path.startswith("/api/"):
            try:
                return await self.handle_api(req)
            except ApiError:
                raise
            except Exception:
                log("Unhandled API error:\n" + traceback.format_exc())
                raise ApiError(500, "服务器内部错误，请稍后再试")
        if req.path == "/ws":
            raise ApiError(426, "需要 WebSocket 升级")
        if req.method not in ("GET", "HEAD"):
            raise ApiError(405, "不支持的请求方法")
        result = self.serve_static(req.path)
        if req.method == "HEAD":
            result = (result[0], result[1], result[2], b"")
        return result

    # ---------- WebSocket ----------
    async def handle_websocket(
        self, req: Request, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        user = self.current_user(req)
        if user is None:
            raise ApiError(401, "请先登录后再连接聊天服务")
        origin = req.headers.get("origin", "")
        if origin:
            try:
                origin_host = (urlsplit(origin).hostname or "").lower()
            except ValueError:
                origin_host = ""
            request_host = req.headers.get("host", "").split(":")[0].lower()
            if origin_host not in (self.domain.lower(), request_host):
                raise ApiError(403, "WebSocket 来源校验失败")
        key = req.headers.get("sec-websocket-key", "")
        if (
            req.headers.get("upgrade", "").lower() != "websocket"
            or req.headers.get("sec-websocket-version") != "13"
            or not key
        ):
            raise ApiError(400, "WebSocket 握手参数不正确")
        accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()
        writer.write(
            (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("latin-1")
        )
        await writer.drain()
        client = WSConnection(user, writer)
        await self.hub.register(client)
        fragments = bytearray()
        fragment_opcode: int | None = None
        try:
            while True:
                header = await reader.readexactly(2)
                first, second = header[0], header[1]
                fin = bool(first & 0x80)
                opcode = first & 0x0F
                masked = bool(second & 0x80)
                length = second & 0x7F
                if first & 0x70:
                    raise ApiError(400, "不支持扩展帧")
                if not masked:
                    raise ApiError(400, "客户端帧必须掩码")
                if length == 126:
                    length = struct.unpack("!H", await reader.readexactly(2))[0]
                elif length == 127:
                    length = struct.unpack("!Q", await reader.readexactly(8))[0]
                if length > MAX_WS_MESSAGE or len(fragments) + length > MAX_WS_MESSAGE:
                    raise ApiError(413, "WebSocket 消息过大")
                mask = await reader.readexactly(4)
                payload = bytearray(await reader.readexactly(length))
                for index in range(length):
                    payload[index] ^= mask[index % 4]
                if opcode == 0x8:
                    if not fin or length > 125:
                        raise ApiError(400, "关闭帧不正确")
                    close_payload = bytes(payload[:2]) if len(payload) >= 2 else b""
                    await client.send_raw(ws_frame(0x8, close_payload))
                    break
                if opcode == 0x9:
                    if not fin or length > 125:
                        raise ApiError(400, "Ping 帧不正确")
                    await client.send_raw(ws_frame(0xA, bytes(payload)))
                    continue
                if opcode == 0xA:
                    continue
                if opcode == 0x1:
                    if fragment_opcode is not None:
                        raise ApiError(400, "分片帧顺序不正确")
                    if fin:
                        await self.handle_ws_message(client, bytes(payload))
                    else:
                        fragment_opcode = 0x1
                        fragments = payload
                    continue
                if opcode == 0x0:
                    if fragment_opcode != 0x1:
                        raise ApiError(400, "意外的续帧")
                    fragments.extend(payload)
                    if fin:
                        data = bytes(fragments)
                        fragments.clear()
                        fragment_opcode = None
                        await self.handle_ws_message(client, data)
                    continue
                raise ApiError(400, "不支持的 WebSocket 帧")
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError):
            pass
        except ApiError as exc:
            try:
                await client.send_raw(ws_frame(0x8, struct.pack("!H", 1008) + exc.message.encode("utf-8")[:120]))
            except Exception:
                pass
        finally:
            await self.hub.unregister(client)

    async def handle_ws_message(self, client: WSConnection, payload: bytes) -> None:
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return
        if not isinstance(data, dict):
            return
        if data.get("type") == "typing":
            room_id = data.get("room_id")
            if not isinstance(room_id, int) or self.db.get_room(room_id) is None:
                return
            now = time.monotonic()
            if now - client.last_typing < 0.7:
                return
            client.last_typing = now
            await self.hub.broadcast(
                {
                    "type": "typing",
                    "room_id": room_id,
                    "user": {"id": client.user["id"], "username": client.user["username"]},
                },
                exclude=client,
            )

    # ---------- connection entry point ----------
    async def handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, tls_port: bool
    ) -> None:
        peer_info = writer.get_extra_info("peername")
        peer = str(peer_info[0]) if peer_info else "unknown"
        upgraded = False
        try:
            try:
                req = await read_request(reader, peer, tls_port)
                if (
                    req.path == "/ws"
                    and req.headers.get("upgrade", "").lower() == "websocket"
                ):
                    upgraded = True
                    await self.handle_websocket(req, reader, writer)
                    return
                try:
                    status, headers, extras, body = await self.handle_http(req, tls_port)
                except ApiError as exc:
                    status, headers, extras, body = json_response(exc.status, {"error": exc.message})
                if req.method == "HEAD":
                    body_to_send = b""
                else:
                    body_to_send = body
                await write_http_response(writer, status, headers, extras, body_to_send)
            except ApiError as exc:
                result = json_response(exc.status, {"error": exc.message})
                try:
                    await write_http_response(writer, *result)
                except (ConnectionError, asyncio.TimeoutError, OSError):
                    # Peer disconnected before the error response was delivered.
                    pass
            except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError, OSError):
                pass
            except Exception:
                log("Unhandled connection error:\n" + traceback.format_exc())
                try:
                    result = json_response(500, {"error": "服务器内部错误"})
                    await write_http_response(writer, *result)
                except Exception:
                    pass
        finally:
            if not writer.is_closing():
                writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1)
            except (Exception, asyncio.CancelledError):
                # A TLS peer may disappear mid-close; never let socket cleanup
                # hold systemd shutdown until its SIGKILL timeout.
                pass


def load_config(path: str | None) -> dict:
    config = dict(DEFAULT_CONFIG)
    if path:
        with open(path, "r", encoding="utf-8") as handle:
            override = json.load(handle)
        if not isinstance(override, dict):
            raise ValueError("config file must contain a JSON object")
        config.update(override)
    return config


async def run_server(config: dict, http_only: bool) -> None:
    app = App(config)
    servers: list[asyncio.AbstractServer] = []
    host = config["bind_host"]
    started: list[str] = []
    if http_only or config.get("http_only_test"):
        http_port = int(config["http_port"])
        server = await asyncio.start_server(
            lambda r, w: app.handle_connection(r, w, False),
            host,
            http_port,
            limit=131072,
            reuse_address=True,
        )
        servers.append(server)
        started.append(f"http://{host}:{http_port}")
    else:
        http_port = int(config["http_port"])
        http_server = await asyncio.start_server(
            lambda r, w: app.handle_connection(r, w, False),
            host,
            http_port,
            limit=131072,
            reuse_address=True,
        )
        servers.append(http_server)
        started.append(f"http://{host}:{http_port} (redirect + ACME)")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(config["tls_cert"], config["tls_key"])
        https_port = int(config["https_port"])
        https_server = await asyncio.start_server(
            lambda r, w: app.handle_connection(r, w, True),
            host,
            https_port,
            ssl=context,
            limit=131072,
            reuse_address=True,
            ssl_handshake_timeout=15,
        )
        servers.append(https_server)
        started.append(f"https://{host}:{https_port}")
    log(f"{APP_NAME} {APP_VERSION} listening on " + ", ".join(started))
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    try:
        await stop.wait()
    except asyncio.CancelledError:
        pass
    finally:
        # Stop accepting new sockets and close active WebSockets first: on
        # Python 3.11 Server.wait_closed() does not return while connections
        # are still open, so waiting before closing them would deadlock until
        # systemd's stop timeout and force an unclean SIGKILL.
        for server in servers:
            server.close()
        for client in list(app.hub.clients):
            try:
                client.writer.close()
            except Exception:
                pass
        try:
            await asyncio.wait_for(
                asyncio.gather(*(server.wait_closed() for server in servers), return_exceptions=True),
                timeout=8,
            )
        except asyncio.TimeoutError:
            log("shutdown timed out waiting for connections")
        app.db.close()
        log("server stopped")


def main() -> int:
    parser = argparse.ArgumentParser(description="CloudChat real-time chat server")
    parser.add_argument("--config", help="Path to JSON configuration")
    parser.add_argument("--http-only", action="store_true", help="Run without TLS (development only)")
    args = parser.parse_args()
    config = load_config(args.config)
    try:
        asyncio.run(run_server(config, args.http_only))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
