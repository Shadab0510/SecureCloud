
import sqlite3
import os
from pathlib import Path

DATA_DIR = Path(
    os.environ.get(
        "SECURECLOUD_DATA_DIR",
        Path(__file__).resolve().parent
    )
)

DATABASE_PATH = DATA_DIR / "instance" / "securecloud.db"


def get_db_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():

    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = get_db_connection()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                original_filename TEXT NOT NULL,
                stored_filename TEXT UNIQUE NOT NULL,
                file_size INTEGER NOT NULL DEFAULT 0,
                file_hash TEXT,
                uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        columns = connection.execute(
            "PRAGMA table_info(files)"
        ).fetchall()

        column_names = [column["name"] for column in columns]

        if "file_size" not in column_names:
            connection.execute("""
                ALTER TABLE files
                ADD COLUMN file_size INTEGER NOT NULL DEFAULT 0
            """)

        if "file_hash" not in column_names:
            connection.execute("""
                ALTER TABLE files
                ADD COLUMN file_hash TEXT
            """)

        # Add role column to existing users table
        user_columns = connection.execute(
            "PRAGMA table_info(users)"
        ).fetchall()

        user_column_names = [
            column["name"] for column in user_columns
        ]

        if "role" not in user_column_names:
            connection.execute("""
                ALTER TABLE users
                ADD COLUMN role TEXT NOT NULL DEFAULT 'user'
            """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                action TEXT NOT NULL,
                details TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        # Password Reset Tokens
        connection.execute("""
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at TIMESTAMP NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)
        connection.commit()

    finally:
        connection.close()


def log_activity(user_id, action, details=""):

    connection = get_db_connection()

    try:
        connection.execute(
            """
            INSERT INTO security_logs (user_id, action, details)
            VALUES (?, ?, ?)
            """,
            (user_id, action, details)
        )

        connection.commit()

    finally:
        connection.close()
