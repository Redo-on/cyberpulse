import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).with_name("cyberpulse.db")

AI_COLS = {"ai_summary": "TEXT", "ai_why": "TEXT", "ai_tags": "TEXT", "ai_status": "TEXT",
           "alert_ack": "INTEGER DEFAULT 0"}


def conn():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def init():
    with conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS items(
                id TEXT PRIMARY KEY, source TEXT, title TEXT, link TEXT, summary TEXT,
                published INTEGER, fetched INTEGER, severity TEXT,
                is_read INTEGER DEFAULT 0, saved INTEGER DEFAULT 0)"""
        )
        c.execute("CREATE INDEX IF NOT EXISTS idx_pub ON items(published DESC)")
        existing = {r[1] for r in c.execute("PRAGMA table_info(items)")}
        for col, typ in AI_COLS.items():  # lightweight migration for older DBs
            if col not in existing:
                c.execute(f"ALTER TABLE items ADD COLUMN {col} {typ}")
        c.execute("UPDATE items SET ai_status=NULL WHERE ai_status='failed'")  # retry on restart


def count():
    with conn() as c:
        return c.execute("SELECT COUNT(*) FROM items").fetchone()[0]
