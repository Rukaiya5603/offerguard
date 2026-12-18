import json
import sqlite3
from datetime import datetime, timezone


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    title TEXT NOT NULL,
    sender_email TEXT DEFAULT '',
    offer_text TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    severity TEXT NOT NULL,
    flags_json TEXT NOT NULL,
    summary TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_severity ON scans(severity);
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
"""


def get_connection(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str) -> None:
    conn = get_connection(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()


def insert_scan(db_path: str, record: dict) -> int:
    conn = get_connection(db_path)
    try:
        cur = conn.execute(
            """
            INSERT INTO scans (
                created_at, title, sender_email, offer_text,
                risk_score, severity, flags_json, summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.get("created_at") or datetime.now(timezone.utc).isoformat(),
                record["title"],
                record.get("sender_email", ""),
                record["offer_text"],
                record["risk_score"],
                record["severity"],
                json.dumps(record["flags"]),
                record["summary"],
            ),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def list_scans(db_path: str, severity: str = "", query: str = "", limit: int = 100) -> list[dict]:
    conn = get_connection(db_path)
    try:
        sql = "SELECT * FROM scans WHERE 1=1"
        params = []
        if severity in ("Low", "Medium", "High"):
            sql += " AND severity = ?"
            params.append(severity)
        if query:
            sql += " AND (title LIKE ? OR sender_email LIKE ? OR offer_text LIKE ? OR summary LIKE ?)"
            like = f"%{query}%"
            params.extend([like, like, like, like])
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        rows = conn.execute(sql, params).fetchall()
        results = []
        for r in rows:
            results.append({
                "id": r["id"],
                "created_at": r["created_at"],
                "title": r["title"],
                "sender_email": r["sender_email"],
                "offer_text": r["offer_text"],
                "risk_score": r["risk_score"],
                "severity": r["severity"],
                "flags": json.loads(r["flags_json"]),
                "summary": r["summary"],
            })
        return results
    finally:
        conn.close()


def get_scan(db_path: str, scan_id: int) -> dict | None:
    conn = get_connection(db_path)
    try:
        r = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not r:
            return None
        return {
            "id": r["id"],
            "created_at": r["created_at"],
            "title": r["title"],
            "sender_email": r["sender_email"],
            "offer_text": r["offer_text"],
            "risk_score": r["risk_score"],
            "severity": r["severity"],
            "flags": json.loads(r["flags_json"]),
            "summary": r["summary"],
        }
    finally:
        conn.close()


def get_stats(db_path: str) -> dict:
    conn = get_connection(db_path)
    try:
        total = conn.execute("SELECT COUNT(*) AS c FROM scans").fetchone()["c"]
        counts = {"Low": 0, "Medium": 0, "High": 0}
        for row in conn.execute("SELECT severity, COUNT(*) AS c FROM scans GROUP BY severity"):
            counts[row["severity"]] = row["c"]
        avg_row = conn.execute("SELECT AVG(risk_score) AS avg_score FROM scans").fetchone()
        avg_score = round(float(avg_row["avg_score"]), 1) if avg_row["avg_score"] is not None else 0.0
        return {
            "total": total,
            "counts": counts,
            "avg_score": avg_score,
        }
    finally:
        conn.close()
