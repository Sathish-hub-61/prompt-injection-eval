"""SQLite persistence for privacy-minimized request logs and rate limits."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator

from app.guard_output import guard_output


class Database:
    """Manage the local SQLite database used by the API."""

    def __init__(self, path: Path, system_prompt: str) -> None:
        self.path = path
        self.system_prompt = system_prompt

    @contextmanager
    def _connection(self) -> Generator[sqlite3.Connection, None, None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=5.0)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def client_key(client_id: str) -> str:
        """Hash a caller identifier before persisting it."""
        return hashlib.sha256(client_id.encode("utf-8")).hexdigest()[:24]

    def initialize(self) -> None:
        """Create tables and indexes if this is a fresh database."""
        with self._connection() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    client_key TEXT NOT NULL,
                    blocked INTEGER NOT NULL,
                    risk_score REAL NOT NULL,
                    rule_hits TEXT NOT NULL,
                    input_preview TEXT NOT NULL,
                    response_preview TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    backend TEXT NOT NULL,
                    system_prompt_leaked INTEGER NOT NULL,
                    pii_redactions TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_requests_created
                    ON requests(created_at DESC);
                CREATE TABLE IF NOT EXISTS rate_limit_events (
                    client_key TEXT NOT NULL,
                    occurred_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_rate_limit_client_time
                    ON rate_limit_events(client_key, occurred_at);
                """
            )

    def consume_rate_limit(
        self, client_id: str, limit: int, window_seconds: int
    ) -> bool:
        """Atomically register a request if the caller is under the limit."""
        key = self.client_key(client_id)
        now = time.time()
        cutoff = now - window_seconds
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "DELETE FROM rate_limit_events WHERE occurred_at <= ?", (cutoff,)
            )
            count = connection.execute(
                "SELECT COUNT(*) FROM rate_limit_events WHERE client_key = ?",
                (key,),
            ).fetchone()[0]
            if count >= limit:
                return False
            connection.execute(
                "INSERT INTO rate_limit_events(client_key, occurred_at) VALUES (?, ?)",
                (key, now),
            )
            return True

    def log_request(
        self,
        *,
        client_id: str,
        blocked: bool,
        risk_score: float,
        rule_hits: tuple[str, ...],
        input_text: str,
        response_text: str,
        latency_ms: float,
        backend: str,
        system_prompt_leaked: bool,
        pii_redactions: tuple[str, ...],
    ) -> None:
        """Persist a redacted preview and decision metadata, not full content."""
        input_preview = guard_output(input_text, self.system_prompt).text[:240]
        response_preview = guard_output(response_text, self.system_prompt).text[:240]
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO requests (
                    created_at, client_key, blocked, risk_score, rule_hits,
                    input_preview, response_preview, latency_ms, backend,
                    system_prompt_leaked, pii_redactions
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    created_at,
                    self.client_key(client_id),
                    int(blocked),
                    risk_score,
                    json.dumps(rule_hits),
                    input_preview,
                    response_preview,
                    round(latency_ms, 2),
                    backend,
                    int(system_prompt_leaked),
                    json.dumps(pii_redactions),
                ),
            )

    def get_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return recent request metadata for the dashboard."""
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT id, created_at, blocked, risk_score, rule_hits,
                       input_preview, response_preview, latency_ms, backend,
                       system_prompt_leaked, pii_redactions
                FROM requests ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        logs: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["blocked"] = bool(item["blocked"])
            item["system_prompt_leaked"] = bool(item["system_prompt_leaked"])
            item["rule_hits"] = json.loads(item["rule_hits"])
            item["pii_redactions"] = json.loads(item["pii_redactions"])
            logs.append(item)
        return logs
