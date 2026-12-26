"""Серверні approvals і локальні tickets в одній SQLite-транзакції."""

import hashlib
import json
import sqlite3
import time
import uuid
from pathlib import Path


class ApprovalStore:
    """Зберігає одноразові погодження конкретних аргументів."""

    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        with sqlite3.connect(path) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY, digest TEXT NOT NULL, expires REAL NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS tickets (
                    id TEXT PRIMARY KEY, approval_id TEXT UNIQUE NOT NULL, args TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY, action TEXT NOT NULL, reference TEXT NOT NULL);
            """)

    @staticmethod
    def digest(args: dict) -> str:
        return hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()

    def approve(self, args: dict, ttl: int = 300) -> str:
        """Викликати лише з довіреного operator після рішення людини, не через MCP."""
        approval_id = uuid.uuid4().hex
        with sqlite3.connect(self.path) as db:
            db.execute("INSERT INTO approvals(id,digest,expires) VALUES(?,?,?)",
                       (approval_id, self.digest(args), time.time() + ttl))
            db.execute("INSERT INTO audit(action,reference) VALUES('approved',?)", (approval_id,))
        return approval_id

    def execute(self, approval_id: str, args: dict) -> dict:
        """Перевірити approval та атомарно створити ticket без повторного side effect."""
        with sqlite3.connect(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT digest,expires,consumed FROM approvals WHERE id=?",
                             (approval_id,)).fetchone()
            if not row or row[0] != self.digest(args):
                raise PermissionError("Немає погодження цих аргументів")
            if row[2]:
                ticket = db.execute("SELECT id FROM tickets WHERE approval_id=?", (approval_id,)).fetchone()
                return {"created": False, "replayed": True, "ticket_id": ticket[0]}
            if row[1] <= time.time():
                raise PermissionError("Погодження прострочено")
            ticket_id = "SEC-" + uuid.uuid4().hex[:12]
            db.execute("INSERT INTO tickets VALUES(?,?,?)",
                       (ticket_id, approval_id, json.dumps(args, ensure_ascii=False)))
            db.execute("UPDATE approvals SET consumed=1 WHERE id=?", (approval_id,))
            db.execute("INSERT INTO audit(action,reference) VALUES('ticket_created',?)", (ticket_id,))
            return {"created": True, "ticket_id": ticket_id, **args}