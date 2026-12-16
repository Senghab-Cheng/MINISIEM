"""SQLite persistence for Mini SIEM alerts."""

from __future__ import annotations

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any

DATABASE_PATH = Path(__file__).with_name("siem_history.db")


def _connect() -> sqlite3.Connection:
    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=30,
        check_same_thread=False,
    )
    connection.execute("PRAGMA busy_timeout = 30000")
    connection.execute("PRAGMA journal_mode = WAL")
    return connection


def init_db() -> None:
    """Create the local alert database and table if they do not exist."""
    with closing(_connect()) as connection:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT,
                    alert_type TEXT,
                    severity TEXT,
                    username TEXT,
                    source_ip TEXT,
                    recommendation TEXT NOT NULL DEFAULT '',
                    details TEXT,
                    notified INTEGER DEFAULT 0
                )
                """
            )
            columns = {
                row[1] for row in connection.execute("PRAGMA table_info(alerts)")
            }
            if "recommendation" not in columns:
                connection.execute(
                    "ALTER TABLE alerts ADD COLUMN recommendation TEXT NOT NULL DEFAULT ''"
                )


def _alert_id(timestamp: str, alert_type: str, username: str) -> str:
    identity = json.dumps(
        [timestamp, alert_type, username],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def save_alerts(alerts_list: list[dict[str, Any]]) -> int:
    """Save alerts once by deterministic ID; return the number newly inserted."""
    init_db()
    inserted = 0
    with closing(_connect()) as connection:
        with connection:
            for index, alert in enumerate(alerts_list):
                try:
                    timestamp = str(alert["timestamp"])
                    alert_type = str(alert["alert_type"])
                    username = str(alert["username"])
                    values = (
                        _alert_id(timestamp, alert_type, username),
                        timestamp,
                        alert_type,
                        str(alert["severity"]),
                        username,
                        str(alert["source_ip"]),
                        str(alert.get("recommendation", "")),
                        str(alert["details"]),
                    )
                except KeyError as exc:
                    raise ValueError(
                        f"Alert {index + 1} is missing required field {exc.args[0]!r}."
                    ) from exc

                cursor = connection.execute(
                    """
                    INSERT OR IGNORE INTO alerts
                    (id, timestamp, alert_type, severity, username, source_ip, recommendation, details)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    values,
                )
                inserted += cursor.rowcount
    return inserted


def get_unnotified_alerts() -> list[dict[str, Any]]:
    """Return alert records that have not yet been notified."""
    init_db()
    with closing(_connect()) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT * FROM alerts WHERE notified = 0 ORDER BY timestamp"
        ).fetchall()
    return [dict(row) for row in rows]


def mark_as_notified(alert_id: str) -> None:
    """Mark one alert as notified."""
    init_db()
    with closing(_connect()) as connection:
        with connection:
            connection.execute(
                "UPDATE alerts SET notified = 1 WHERE id = ?",
                (alert_id,),
            )


def load_all_alerts() -> list[dict[str, Any]]:
    """Return all stored alerts, newest first."""
    init_db()
    with closing(_connect()) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT * FROM alerts ORDER BY timestamp DESC"
        ).fetchall()
    return [dict(row) for row in rows]