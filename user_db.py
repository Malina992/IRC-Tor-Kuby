#!/usr/bin/env python3
"""
SQLite user database for IRC server authentication.
Passwords are stored exclusively as salted PBKDF2-HMAC-SHA256 hashes.
"""
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone

DEFAULT_DB_PATH = os.getenv('USER_DB_PATH', '/data/users.db')
PBKDF2_ITERATIONS = 260_000
SALT_BYTES = 16
USERNAME_RE = re.compile(r'^[A-Za-z0-9_.\-]{1,32}$')


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')


def hash_password(password: str, salt: bytes | None = None, iterations: int = PBKDF2_ITERATIONS) -> tuple[str, str]:
    """Return (salt_hex, hash_spec) using PBKDF2-HMAC-SHA256."""
    if salt is None:
        salt = secrets.token_bytes(SALT_BYTES)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
    return salt.hex(), f"pbkdf2_sha256${iterations}${dk.hex()}"


def verify_password(password: str, salt_hex: str, stored_hash: str) -> bool:
    """Verify password against stored PBKDF2-HMAC-SHA256 hash in constant time."""
    try:
        salt = bytes.fromhex(salt_hex)
        algo, iter_str, expected_hex = stored_hash.split('$', 2)
        if algo != 'pbkdf2_sha256':
            return False
        iterations = int(iter_str)
        dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def validate_username(username: str) -> str:
    """Validate and normalize username."""
    username = username.strip()
    if not USERNAME_RE.match(username):
        raise ValueError("Invalid username (allowed: A-Z, a-z, 0-9, _, ., -; length 1-32)")
    return username


def _connect(db_path: str) -> sqlite3.Connection:
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA journal_mode=WAL;')
    conn.execute('PRAGMA busy_timeout=10000;')
    return conn


def init_db(db_path: str = DEFAULT_DB_PATH) -> None:
    """Ensure database file and schema exist with restrictive permissions."""
    conn = _connect(db_path)
    try:
        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                last_login TEXT,
                note TEXT DEFAULT ''
            )
            '''
        )
        conn.commit()
    finally:
        conn.close()
    try:
        os.chmod(db_path, 0o600)
    except OSError:
        pass


def add_user(username: str, password: str, note: str = '', db_path: str = DEFAULT_DB_PATH) -> None:
    """Add a new user to the database."""
    username = validate_username(username)
    if not password:
        raise ValueError("Password cannot be empty")
    init_db(db_path)
    salt_hex, pw_hash = hash_password(password)
    conn = _connect(db_path)
    try:
        conn.execute(
            '''
            INSERT INTO users (username, password_hash, salt, active, created_at, note)
            VALUES (?, ?, ?, 1, ?, ?)
            ''',
            (username, pw_hash, salt_hex, _utc_now(), note.strip()),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        raise ValueError(f"User '{username}' already exists") from exc
    finally:
        conn.close()


def set_password(username: str, password: str, db_path: str = DEFAULT_DB_PATH) -> bool:
    """Update password for an existing user. Returns True if user existed."""
    if not password:
        raise ValueError("Password cannot be empty")
    init_db(db_path)
    salt_hex, pw_hash = hash_password(password)
    conn = _connect(db_path)
    try:
        cur = conn.execute(
            'UPDATE users SET password_hash = ?, salt = ? WHERE username = ? COLLATE NOCASE',
            (pw_hash, salt_hex, username.strip()),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def delete_user(username: str, db_path: str = DEFAULT_DB_PATH) -> bool:
    """Delete user by username. Returns True if deleted."""
    init_db(db_path)
    conn = _connect(db_path)
    try:
        cur = conn.execute(
            'DELETE FROM users WHERE username = ? COLLATE NOCASE',
            (username.strip(),),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def set_active(username: str, active: bool, db_path: str = DEFAULT_DB_PATH) -> bool:
    """Enable or disable a user account. Returns True if user existed."""
    init_db(db_path)
    conn = _connect(db_path)
    try:
        cur = conn.execute(
            'UPDATE users SET active = ? WHERE username = ? COLLATE NOCASE',
            (1 if active else 0, username.strip()),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def list_users(db_path: str = DEFAULT_DB_PATH) -> list[dict]:
    """Return list of users without password hashes."""
    init_db(db_path)
    conn = _connect(db_path)
    try:
        rows = conn.execute(
            'SELECT username, active, created_at, last_login, note FROM users ORDER BY username COLLATE NOCASE'
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def count_users(db_path: str = DEFAULT_DB_PATH) -> int:
    """Return total number of users in the database."""
    init_db(db_path)
    conn = _connect(db_path)
    try:
        row = conn.execute('SELECT COUNT(*) AS cnt FROM users').fetchone()
        return int(row['cnt']) if row else 0
    finally:
        conn.close()


def verify_user(username: str, password: str, db_path: str = DEFAULT_DB_PATH, update_last_login: bool = True) -> tuple[bool, str | None]:
    """
    Verify credentials against the SQLite database.
    Returns (True, canonical_username) on success, (False, None) on failure.
    Performs a dummy PBKDF2 check on unknown users to reduce timing differences.
    """
    if not username or not password:
        return False, None
    init_db(db_path)
    conn = _connect(db_path)
    try:
        row = conn.execute(
            'SELECT id, username, password_hash, salt, active FROM users WHERE username = ? COLLATE NOCASE',
            (username.strip(),),
        ).fetchone()
        if not row:
            # Dummy verification to equalize timing for non-existent usernames
            hash_password(password, salt=b'\x00' * SALT_BYTES)
            return False, None
        if not row['active']:
            hash_password(password, salt=b'\x00' * SALT_BYTES)
            return False, None
        ok = verify_password(password, row['salt'], row['password_hash'])
        if ok:
            if update_last_login:
                conn.execute(
                    'UPDATE users SET last_login = ? WHERE id = ?',
                    (_utc_now(), row['id']),
                )
                conn.commit()
            return True, row['username']
        return False, None
    finally:
        conn.close()
