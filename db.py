import sqlite3
from pathlib import Path

from werkzeug.security import generate_password_hash


BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "shopshare.db"


def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db():
    connection = get_db()
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'staff', 'guest')),
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '',
            ip TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS monitor_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            target TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('up', 'down'))
        );
        """
    )
    connection.commit()

    user_count = connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if user_count == 0:
        default_users = [
            ("admin", "admin"),
            ("staff1", "staff"),
            ("guest1", "guest"),
        ]
        for username, role in default_users:
            connection.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, generate_password_hash("ChangeMe123!"), role),
            )
        connection.commit()
        print("WARNING: Default accounts were created.")
        print("admin / ChangeMe123! (admin)")
        print("staff1 / ChangeMe123! (staff)")
        print("guest1 / ChangeMe123! (guest)")
        print("Change these passwords immediately.")
    connection.close()


def get_user_by_id(user_id):
    connection = get_db()
    user = connection.execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    connection.close()
    return user


def get_user_by_username(username):
    connection = get_db()
    user = connection.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()
    connection.close()
    return user


def reset_failed_attempts(user_id):
    connection = get_db()
    connection.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
        (user_id,),
    )
    connection.commit()
    connection.close()


def set_failed_attempts(user_id, attempts, locked_until):
    connection = get_db()
    connection.execute(
        "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
        (attempts, locked_until, user_id),
    )
    connection.commit()
    connection.close()


def create_user(username, password_hash, role):
    connection = get_db()
    connection.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        (username, password_hash, role),
    )
    connection.commit()
    connection.close()


def update_user(user_id, role, password_hash=None):
    connection = get_db()
    if password_hash:
        connection.execute(
            "UPDATE users SET role = ?, password_hash = ?, failed_attempts = 0, locked_until = NULL WHERE id = ?",
            (role, password_hash, user_id),
        )
    else:
        connection.execute(
            "UPDATE users SET role = ? WHERE id = ?",
            (role, user_id),
        )
    connection.commit()
    connection.close()


def delete_user(user_id):
    connection = get_db()
    connection.execute("DELETE FROM users WHERE id = ?", (user_id,))
    connection.commit()
    connection.close()


def list_users():
    connection = get_db()
    users = connection.execute(
        "SELECT id, username, role, failed_attempts, locked_until FROM users ORDER BY username"
    ).fetchall()
    connection.close()
    return users


def add_audit(username, action, detail, ip):
    from datetime import datetime, timezone

    connection = get_db()
    connection.execute(
        "INSERT INTO audit_log (timestamp, username, action, detail, ip) VALUES (?, ?, ?, ?, ?)",
        (datetime.now(timezone.utc).isoformat(timespec="seconds"), username, action, detail, ip),
    )
    connection.commit()
    connection.close()


def list_audit():
    connection = get_db()
    entries = connection.execute(
        "SELECT * FROM audit_log ORDER BY id DESC"
    ).fetchall()
    connection.close()
    return entries


def add_monitor_check(timestamp, target, status):
    connection = get_db()
    connection.execute(
        "INSERT INTO monitor_checks (timestamp, target, status) VALUES (?, ?, ?)",
        (timestamp, target, status),
    )
    connection.commit()
    connection.close()


def list_monitor_checks(limit=20):
    connection = get_db()
    entries = connection.execute(
        "SELECT timestamp, target, status FROM monitor_checks ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    connection.close()
    return entries


def get_monitor_uptime(since):
    connection = get_db()
    rows = connection.execute(
        """
        SELECT target,
               SUM(CASE WHEN status = 'up' THEN 1 ELSE 0 END) AS up_checks,
               COUNT(*) AS total_checks
        FROM monitor_checks
        WHERE timestamp >= ?
        GROUP BY target
        """,
        (since,),
    ).fetchall()
    connection.close()
    return {
        row["target"]: (row["up_checks"] / row["total_checks"]) * 100
        for row in rows
    }


def get_latest_monitor_statuses():
    connection = get_db()
    rows = connection.execute(
        """
        SELECT checks.target, checks.status
        FROM monitor_checks AS checks
        JOIN (
            SELECT target, MAX(id) AS latest_id
            FROM monitor_checks
            GROUP BY target
        ) AS latest ON checks.id = latest.latest_id
        """
    ).fetchall()
    connection.close()
    return {row["target"]: row["status"] for row in rows}
