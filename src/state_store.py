"""SQLite persistence незалежної AutoGen team."""

import json
import sqlite3
from pathlib import Path


class TeamStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS teams(thread TEXT PRIMARY KEY, state TEXT NOT NULL)")

    def load(self, thread):
        with sqlite3.connect(self.path) as db:
            row = db.execute("SELECT state FROM teams WHERE thread=?", (thread,)).fetchone()
        return json.loads(row[0]) if row else {}

    def save(self, thread, state):
        with sqlite3.connect(self.path) as db:
            db.execute("INSERT INTO teams VALUES (?, ?) ON CONFLICT(thread) DO UPDATE SET state=excluded.state",
                       (thread, json.dumps(state, ensure_ascii=False, default=str)))