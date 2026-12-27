
import sqlite3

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
