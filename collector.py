"""IoT sensor collector with SQLite persistence, topic-identity binding, replay protection, and stale alerts."""

import json
import sqlite3
import threading
import time
from pathlib import Path


class SensorCollector:
    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS readings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    node_id TEXT NOT NULL,
                    value REAL NOT NULL,
                    counter INTEGER NOT NULL,
                    ts REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_readings_node_ts ON readings(node_id, ts);
                CREATE TABLE IF NOT EXISTS node_status (
                    node_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    last_seen REAL NOT NULL
                );
                """
            )
            # Reload highest counter per node so restarts never allow counter replay
            rows = self.conn.execute(
                "SELECT node_id, MAX(counter) AS max_c FROM readings GROUP BY node_id"
            ).fetchall()
            self._last_counter: dict[str, int] = {str(r["node_id"]): int(r["max_c"]) for r in rows}

    def ingest(self, node_id: str, value: float, counter: int, ts: float | None = None) -> bool:
        now = time.time() if ts is None else ts
        with self._lock:
            if counter <= self._last_counter.get(node_id, -1):
                return False
            self._last_counter[node_id] = counter
            self.conn.execute(
                "INSERT INTO readings (node_id, value, counter, ts) VALUES (?, ?, ?, ?)",
                (node_id, float(value), int(counter), now),
            )
            self.conn.execute(
                "INSERT OR REPLACE INTO node_status (node_id, status, last_seen) VALUES (?, 'online', ?)",
                (node_id, now),
            )
            self.conn.commit()
            return True

    def ingest_mqtt_message(self, topic: str, raw_payload: str, now: float | None = None) -> bool:
        """Process MQTT message, enforcing strict topic == payload['id'] binding."""
        ts = time.time() if now is None else now
        parts = topic.strip("/").split("/")
        if len(parts) != 3 or parts[0] != "sensors":
            return False
        topic_node, channel = parts[1], parts[2]

        if channel == "status":
            status_val = raw_payload.strip().lower()
            if status_val not in ("online", "offline"):
                return False
            with self._lock:
                row = self.conn.execute(
                    "SELECT last_seen FROM node_status WHERE node_id = ?", (topic_node,)
                ).fetchone()
                last_seen = float(row["last_seen"]) if row else ts
                self.conn.execute(
                    "INSERT OR REPLACE INTO node_status (node_id, status, last_seen) VALUES (?, ?, ?)",
                    (topic_node, status_val, ts if status_val == "online" else last_seen),
                )
                self.conn.commit()
            return True

        if channel != "telemetry":
            return False

        try:
            data = json.loads(raw_payload)
            payload_node = str(data["id"])
            val = float(data["value"])
            counter = int(data["counter"])
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            return False

        # Reject cross-node spoofing where node1 publishes {"id": "node2"} on sensors/node1/telemetry
        if payload_node != topic_node:
            return False

        return self.ingest(topic_node, val, counter, ts=ts)

    def stale_or_offline_nodes(self, max_silence_seconds: float = 120.0, now: float | None = None) -> list[str]:
        ts = time.time() if now is None else now
        cutoff = ts - max_silence_seconds
        with self._lock:
            rows = self.conn.execute(
                "SELECT node_id FROM node_status WHERE status = 'offline' OR last_seen < ? ORDER BY node_id",
                (cutoff,),
            ).fetchall()
            return [str(r["node_id"]) for r in rows]

    def recent_readings(self, hours: float = 24.0, now: float | None = None) -> dict[str, list[dict]]:
        ts = time.time() if now is None else now
        since = ts - (hours * 3600.0)
        with self._lock:
            rows = self.conn.execute(
                "SELECT node_id, value, counter, ts FROM readings WHERE ts >= ? ORDER BY ts ASC",
                (since,),
            ).fetchall()
        grouped: dict[str, list[dict]] = {}
        for r in rows:
            grouped.setdefault(str(r["node_id"]), []).append(dict(r))
        return grouped
