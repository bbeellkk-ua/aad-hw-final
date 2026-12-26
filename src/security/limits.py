"""Rolling-window limiter; in-memory counters не переживають restart."""

import time
import sqlite3
from pathlib import Path
from collections import defaultdict, deque


class RateLimiter:
    """Обмежити кількість запитів окремої сесії."""

    def __init__(self, max_calls=30, window_sec=60):
        self.max_calls, self.window_sec = max_calls, window_sec
        self.calls = defaultdict(deque)

    def check(self, session_id):
        now = time.monotonic()
        calls = self.calls[session_id]
        while calls and now - calls[0] >= self.window_sec:
            calls.popleft()
        if len(calls) >= self.max_calls:
            return False, "Перевищено ліміт сесії"
        calls.append(now)
        return True, "OK"


class PersistentRateLimiter:
    """SQLite rolling window із транзакційним admission між процесами."""

    def __init__(self, path, max_calls=30, window_sec=60):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_calls, self.window_sec = max_calls, window_sec
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS rate_calls(session TEXT, timestamp REAL)")
            db.execute("CREATE INDEX IF NOT EXISTS rate_session ON rate_calls(session, timestamp)")

    def check(self, session_id):
        now = time.time()
        with sqlite3.connect(self.path, timeout=30) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM rate_calls WHERE timestamp <= ?", (now - self.window_sec,))
            count = db.execute("SELECT count(*) FROM rate_calls WHERE session=?", (session_id,)).fetchone()[0]
            if count >= self.max_calls:
                return False, "Перевищено ліміт сесії"
            db.execute("INSERT INTO rate_calls VALUES (?, ?)", (session_id, now))
        return True, "OK"