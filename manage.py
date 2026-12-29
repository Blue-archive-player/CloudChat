#!/usr/bin/env python3
"""Administrative CLI for CloudChat. Run as the service user (chat)."""

from __future__ import annotations

import argparse
import sys

from server import DEFAULT_CONFIG, Database, hash_password, load_config, validate_password, validate_username


def main() -> int:
    parser = argparse.ArgumentParser(description="CloudChat administration")
    parser.add_argument("--config", default="/opt/cloudchat/config.json")
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create-user", help="Create a user; with --admin grants administrator role")
    create.add_argument("--username", required=True)
    create.add_argument("--password-stdin", action="store_true")
    create.add_argument("--admin", action="store_true")

    reset = sub.add_parser("set-password", help="Reset a password and revoke existing sessions")
    reset.add_argument("--username", required=True)
    reset.add_argument("--password-stdin", action="store_true")

    remove = sub.add_parser("delete-user", help="Delete a user, sessions and messages authored by that user")
    remove.add_argument("--username", required=True)

    sub.add_parser("list-users", help="List users without password material")
    args = parser.parse_args()
    config = load_config(args.config)
    db = Database(config["database"])
    try:
        if args.command == "create-user":
            username = validate_username(args.username)
            if not args.password_stdin:
                raise SystemExit("--password-stdin is required (avoids secrets in process arguments)")
            password = validate_password(sys.stdin.read().rstrip("\r\n"))
            user = db.create_user(username, password, "admin" if args.admin else "member")
            print(f"created user id={user['id']} username={user['username']} role={user['role']}")
        elif args.command == "set-password":
            if not args.password_stdin:
                raise SystemExit("--password-stdin is required")
            password = validate_password(sys.stdin.read().rstrip("\r\n"))
            user = db.get_user_by_key(args.username.strip())
            if user is None:
                raise SystemExit("user not found")
            password_hash, salt, iterations = hash_password(password)
            db.conn.execute(
                "UPDATE users SET password_hash=?, salt=?, iterations=? WHERE id=?",
                (password_hash, salt, iterations, user["id"]),
            )
            db.conn.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
            db.conn.commit()
            print(f"password updated for {user['username']}; existing sessions revoked")
        elif args.command == "delete-user":
            user = db.get_user_by_key(args.username.strip())
            if user is None:
                raise SystemExit("user not found")
            if user["role"] == "admin":
                admin_count = db.conn.execute(
                    "SELECT COUNT(*) FROM users WHERE role='admin'"
                ).fetchone()[0]
                if admin_count <= 1:
                    raise SystemExit("refusing to delete the last administrator")
            db.conn.execute("DELETE FROM users WHERE id=?", (user["id"],))
            db.conn.commit()
            print(f"deleted user id={user['id']} username={user['username']}")
        else:
            rows = db.conn.execute(
                "SELECT id, username, role, created_at FROM users ORDER BY id"
            ).fetchall()
            for row in rows:
                print(f"{row['id']}\t{row['username']}\t{row['role']}\t{row['created_at']}")
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
