import sqlite3
from pathlib import Path


DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DB_PATH = DATA_DIR / "sentinel.db"
_initialized = False


def initialize():
    global _initialized
    if _initialized and DB_PATH.exists():
        return
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS events ("
            "id INTEGER PRIMARY KEY, "
            "created_at TEXT DEFAULT CURRENT_TIMESTAMP, "
            "event TEXT NOT NULL)"
        )
        db.execute("CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at)")
    _initialized = True


def log_event(event):
    initialize()
    with sqlite3.connect(DB_PATH) as db:
        db.execute("INSERT INTO events (event) VALUES (?)", (str(event),))


def recent_events(limit=15):
    initialize()
    limit = max(1, min(int(limit), 100))
    with sqlite3.connect(DB_PATH) as db:
        return db.execute(
            "SELECT created_at, event FROM events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()


# Author: nastylex
