
import sqlite3
import secrets
import hashlib
from datetime import datetime, timedelta, timezone

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from database import get_db_connection


def register_user(username, email, password):

    # Password ko secure hash mein convert karo
    password_hash = generate_password_hash(password)

    connection = get_db_connection()

    try:
        connection.execute(
            """
            INSERT INTO users (username, email, password_hash)
            VALUES (?, ?, ?)
            """,
            (username, email, password_hash)
        )

        connection.commit()
        return True

    except sqlite3.IntegrityError:
        return False

    finally:
        connection.close()


def verify_user(email, password):

    connection = get_db_connection()

    try:
        user = connection.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        if user and check_password_hash(
            user["password_hash"], password
        ):
            return user

        return None

    finally:
        connection.close()
def change_password(user_id, current_password, new_password):

    connection = get_db_connection()

    try:
        user = connection.execute(
            """
            SELECT password_hash
            FROM users
            WHERE id = ?
            """,
            (user_id,)
        ).fetchone()

        if not user:
            return False

        if not check_password_hash(
            user["password_hash"],
            current_password
        ):
            return False

        new_password_hash = generate_password_hash(new_password)

        connection.execute(
            """
            UPDATE users
            SET password_hash = ?
            WHERE id = ?
            """,
            (new_password_hash, user_id)
        )

        connection.commit()
        return True

    finally:
        connection.close()
def create_password_reset_token(email):

    connection = get_db_connection()

    try:
        user = connection.execute(
            "SELECT id FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        if not user:
            return None

        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()

        expires_at = (
            datetime.now(timezone.utc) + timedelta(minutes=30)
        ).isoformat()

        connection.execute(
            """
            INSERT INTO password_reset_tokens
            (user_id, token_hash, expires_at)
            VALUES (?, ?, ?)
            """,
            (user["id"], token_hash, expires_at)
        )

        connection.commit()

        return token

    finally:
        connection.close()
def reset_password_with_token(token, new_password):

    token_hash = hashlib.sha256(token.encode()).hexdigest()

    connection = get_db_connection()

    try:
        reset_record = connection.execute(
            """
            SELECT id, user_id, expires_at
            FROM password_reset_tokens
            WHERE token_hash = ? AND used = 0
            """,
            (token_hash,)
        ).fetchone()

        if not reset_record:
            return False

        expiry = datetime.fromisoformat(reset_record["expires_at"])

        if expiry <= datetime.now(timezone.utc):
            return False

        new_password_hash = generate_password_hash(new_password)

        connection.execute(
            """
            UPDATE users
            SET password_hash = ?
            WHERE id = ?
            """,
            (new_password_hash, reset_record["user_id"])
        )

        connection.execute(
            """
            UPDATE password_reset_tokens
            SET used = 1
            WHERE id = ?
            """,
            (reset_record["id"],)
        )

        connection.commit()
        return True

    finally:
        connection.close()