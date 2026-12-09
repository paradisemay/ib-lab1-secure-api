import re
import sqlite3
from flask import Blueprint, g, jsonify, request

from .db import get_db
from .security import (
    create_access_token,
    hash_password,
    require_auth,
    sanitize_text,
    verify_password,
)

bp = Blueprint("api", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


@bp.get("/health")
def health():
    return jsonify({"status": "ok"}), 200


@bp.post("/auth/register")
def register():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON payload"}), 400

    username = body.get("username")
    password = body.get("password")

    if not isinstance(username, str) or not USERNAME_RE.match(username):
        return (
            jsonify(
                {
                    "error": (
                        "Username must be 3-32 characters "
                        "(letters, digits, '.', '_', '-')"
                    )
                }
            ),
            400,
        )

    if not isinstance(password, str) or len(password) < 8 or len(password) > 128:
        return (
            jsonify({"error": "Password must be between 8 and 128 characters"}),
            400,
        )

    password_hash = hash_password(password)
    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists"}), 409

    return (
        jsonify(
            {
                "id": cursor.lastrowid,
                "username": sanitize_text(username),
                "message": "User registered successfully",
            }
        ),
        201,
    )


@bp.post("/auth/login")
def login():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON payload"}), 400

    username = body.get("username")
    password = body.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify({"error": "Username and password are required"}), 400

    db = get_db()
    user = db.execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    if user is None or not verify_password(password, user["password_hash"]):
        return jsonify({"error": "Invalid credentials"}), 401

    token = create_access_token(user["id"], user["username"])
    return (
        jsonify(
            {
                "access_token": token,
                "token_type": "Bearer",
                "username": sanitize_text(user["username"]),
            }
        ),
        200,
    )


@bp.get("/api/data")
@require_auth
def get_data():
    db = get_db()
    rows = db.execute(
        """
        SELECT id, title, content, created_at
        FROM notes
        WHERE user_id = ?
        ORDER BY id DESC
        """,
        (g.current_user["id"],),
    ).fetchall()

    items = [
        {
            "id": row["id"],
            "title": sanitize_text(row["title"]),
            "content": sanitize_text(row["content"]),
            "created_at": row["created_at"],
        }
        for row in rows
    ]

    return (
        jsonify(
            {
                "user": sanitize_text(g.current_user["username"]),
                "count": len(items),
                "items": items,
            }
        ),
        200,
    )


@bp.post("/api/data")
@require_auth
def create_data():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid JSON payload"}), 400

    title = body.get("title")
    content = body.get("content")

    if not isinstance(title, str) or not title.strip() or len(title) > 120:
        return jsonify({"error": "Title must be a non-empty string up to 120 chars"}), 400

    if not isinstance(content, str) or not content.strip() or len(content) > 2000:
        return jsonify({"error": "Content must be a non-empty string up to 2000 chars"}), 400

    db = get_db()
    cursor = db.execute(
        "INSERT INTO notes (user_id, title, content) VALUES (?, ?, ?)",
        (g.current_user["id"], title.strip(), content.strip()),
    )
    db.commit()

    return (
        jsonify(
            {
                "id": cursor.lastrowid,
                "title": sanitize_text(title.strip()),
                "content": sanitize_text(content.strip()),
            }
        ),
        201,
    )
