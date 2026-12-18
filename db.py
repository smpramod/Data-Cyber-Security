"""
db.py
-----
MySQL database connection helper for the Flask application.

Reads connection credentials from environment variables (with local defaults)
so you can configure MySQL without editing source code:
    MYSQL_HOST     (default: localhost)
    MYSQL_PORT     (default: 3306)
    MYSQL_USER     (default: root)
    MYSQL_PASSWORD (default: "")
    MYSQL_DATABASE (default: cybersecurity_db)
"""

import os
import mysql.connector
from mysql.connector import Error
from werkzeug.security import generate_password_hash

DB_CONFIG = {
    "host": os.environ.get("MYSQL_HOST", "localhost"),
    "port": int(os.environ.get("MYSQL_PORT", "3306")),
    "user": os.environ.get("MYSQL_USER", "root"),
    "password": os.environ.get("MYSQL_PASSWORD", ""),
    "database": os.environ.get("MYSQL_DATABASE", "cybersecurity_db"),
}


def get_db_connection():
    """
    Create and return a new MySQL connection using DB_CONFIG.
    Logs connection details (without exposing the raw password) to the console
    so any credential or database issues are immediately visible.
    """
    pw = DB_CONFIG["password"]
    try:
        return mysql.connector.connect(**DB_CONFIG)
    except Error as exc:
        print(
            f"[DB ERROR] Failed to connect to MySQL "
            f"(host={DB_CONFIG['host']}, port={DB_CONFIG['port']}, "
            f"user={DB_CONFIG['user']}, database={DB_CONFIG['database']}, "
            f"password_set={bool(pw)}, password_len={len(pw)}): {exc}"
        )
        raise


def ensure_default_admin() -> None:
    """
    Seed a default admin account (username: 'admin', password: 'admin123')
    if the `admin` table is currently empty.
    Safe to call at startup; silently skips if MySQL is not yet initialized.
    """
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT COUNT(*) AS total FROM admin")
        row = cursor.fetchone()
        if row and row["total"] == 0:
            default_hash = generate_password_hash("admin123")
            cursor.execute(
                "INSERT INTO admin (username, password_hash) VALUES (%s, %s)",
                ("admin", default_hash),
            )
            conn.commit()
    except Error:
        # Database or tables may not exist yet before schema.sql is executed.
        pass
    finally:
        if cursor is not None:
            cursor.close()
        if conn is not None and conn.is_connected():
            conn.close()

