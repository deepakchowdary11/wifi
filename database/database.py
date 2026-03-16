"""Database utilities for scan results and logs."""

import sqlite3
import os
from typing import Dict, Any, List

DB_PATH = os.path.join(os.path.dirname(__file__), "scan_logs.db")

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    ssid TEXT NOT NULL,
    bssid TEXT NOT NULL,
    signal REAL NOT NULL,
    security TEXT NOT NULL,
    channel INTEGER,
    frequency REAL,
    risk_score INTEGER,
    risk_label TEXT,
    detection_reasons TEXT
);
"""


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.execute(CREATE_TABLE_SQL)
    return conn


def log_scan(record: Dict[str, Any]) -> None:
    """Persist a single scan record to the local SQLite database."""
    conn = get_connection()
    conn.execute(
        """
        INSERT INTO scans (timestamp, ssid, bssid, signal, security, channel, frequency, risk_score, risk_label, detection_reasons)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record.get("timestamp"),
            record.get("ssid"),
            record.get("bssid"),
            record.get("signal"),
            record.get("security"),
            record.get("channel"),
            record.get("frequency"),
            record.get("risk_score"),
            record.get("risk_label"),
            ", ".join(record.get("detection_reasons", [])),
        ),
    )
    conn.commit()
    conn.close()


def fetch_recent_scans(limit: int = 100) -> List[Dict[str, Any]]:
    conn = get_connection()
    cursor = conn.execute(
        "SELECT timestamp, ssid, bssid, signal, security, channel, frequency, risk_score, risk_label, detection_reasons FROM scans ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    rows = cursor.fetchall()
    conn.close()
    return [
        {
            "timestamp": r[0],
            "ssid": r[1],
            "bssid": r[2],
            "signal": r[3],
            "security": r[4],
            "channel": r[5],
            "frequency": r[6],
            "risk_score": r[7],
            "risk_label": r[8],
            "detection_reasons": r[9].split(", ") if r[9] else [],
        }
        for r in rows
    ]
