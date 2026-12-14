import sqlite3
from pathlib import Path
from datetime import datetime, timezone

DB_PATH = "logs/incidents.db"

Path("logs").mkdir(exist_ok=True)

def init_database():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_id TEXT UNIQUE NOT NULL,
                attack_type TEXT NOT NULL,
                confidence REAL NOT NULL,
                risk_score INTEGER NOT NULL,
                severity TEXT NOT NULL
            )
        """)

def save_incident(
    event_id,
    attack_type,
    confidence,
    risk_score,
    severity
):
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            INSERT OR IGNORE INTO incidents
            (timestamp, event_id, attack_type,
             confidence, risk_score, severity)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            datetime.now(timezone.utc).isoformat(),
            event_id,
            attack_type,
            float(confidence),
            int(risk_score),
            severity
        ))

def clear_incidents():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM incidents")

init_database()

if __name__ == "__main__":
    print("DroneGuard database initialized.")
