"""IoT sensor collector with SQLite persistence, explicit node FSM, topic-identity binding, and replay protection."""

import json
import math
import re
import sqlite3
import threading
import time
from enum import Enum
from pathlib import Path

NODE_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")
MAX_SQLITE_INT = (1 << 63) - 1


class CollectorNodeState(Enum):
    UNKNOWN = "unknown"
    ONLINE = "online"
    STALE = "stale"
    OFFLINE = "offline"


COLLECTOR_NODE_TRANSITIONS: dict[CollectorNodeState, frozenset[CollectorNodeState]] = {
    CollectorNodeState.UNKNOWN: frozenset({CollectorNodeState.ONLINE, CollectorNodeState.OFFLINE}),
    CollectorNodeState.ONLINE: frozenset(
        {CollectorNodeState.ONLINE, CollectorNodeState.STALE, CollectorNodeState.OFFLINE}
    ),
    CollectorNodeState.STALE: frozenset(
        {CollectorNodeState.STALE, CollectorNodeState.ONLINE, CollectorNodeState.OFFLINE}
    ),
    CollectorNodeState.OFFLINE: frozenset({CollectorNodeState.OFFLINE, CollectorNodeState.ONLINE}),
}


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Rejected non-finite JSON constant: {value}")


def _validate_node_transition(current: CollectorNodeState, target: CollectorNodeState) -> None:
    if target not in COLLECTOR_NODE_TRANSITIONS[current]:
        raise RuntimeError(f"Illegal CollectorNodeState transition: {current.value} -> {target.value}")


def _validate_node_id(node_id: str) -> str:
    if not isinstance(node_id, str) or not NODE_ID_RE.fullmatch(node_id):
        raise ValueError(f"Invalid node_id: {node_id!r}")
    return node_id


def _validate_counter(counter: int) -> int:
    if isinstance(counter, bool) or not isinstance(counter, int):
        raise ValueError("counter must be an integer")
    if counter < 0 or counter > MAX_SQLITE_INT:
        raise ValueError("counter out of valid non-negative 64-bit integer range")
    return counter


def _validate_finite_float(val: float, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
        raise ValueError(f"{name} must be a finite number")
    return float(val)


class SensorCollector:
    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._lock = threading.RLock()
        self._closed = False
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
                    ts REAL NOT NULL,
                    UNIQUE(node_id, counter)
                );
                CREATE INDEX IF NOT EXISTS idx_readings_node_ts ON readings(node_id, ts);
                CREATE TABLE IF NOT EXISTS node_status (
                    node_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    last_seen REAL NOT NULL
                );
                """
            )
            self.conn.commit()
            rows = self.conn.execute(
                "SELECT node_id, MAX(counter) AS max_c FROM readings GROUP BY node_id"
            ).fetchall()
            self._last_counter: dict[str, int] = {str(r["node_id"]): int(r["max_c"]) for r in rows}

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self.conn.close()

    def _get_state_locked(self, node_id: str) -> CollectorNodeState:
        row = self.conn.execute(
            "SELECT status FROM node_status WHERE node_id = ?", (node_id,)
        ).fetchone()
        if row is None:
            return CollectorNodeState.UNKNOWN
        return CollectorNodeState(str(row["status"]))

    def get_node_state(self, node_id: str) -> CollectorNodeState:
        _validate_node_id(node_id)
        with self._lock:
            return self._get_state_locked(node_id)

    def ingest(self, node_id: str, value: float, counter: int, ts: float | None = None) -> bool:
        _validate_node_id(node_id)
        val_f = _validate_finite_float(value, "value")
        ctr_i = _validate_counter(counter)
        now = time.time() if ts is None else _validate_finite_float(ts, "ts")

        with self._lock:
            if ctr_i <= self._last_counter.get(node_id, -1):
                return False
            current_state = self._get_state_locked(node_id)
            _validate_node_transition(current_state, CollectorNodeState.ONLINE)
            try:
                self.conn.execute(
                    "INSERT INTO readings (node_id, value, counter, ts) VALUES (?, ?, ?, ?)",
                    (node_id, val_f, ctr_i, now),
                )
                self.conn.execute(
                    "INSERT OR REPLACE INTO node_status (node_id, status, last_seen) VALUES (?, ?, ?)",
                    (node_id, CollectorNodeState.ONLINE.value, now),
                )
                self.conn.commit()
            except sqlite3.Error:
                self.conn.rollback()
                return False
            # Update in-memory counter ONLY after SQLite commit succeeds (prevents counter poisoning DoS).
            self._last_counter[node_id] = ctr_i
            return True

    def ingest_mqtt_message(self, topic: str, raw_payload: str, now: float | None = None) -> bool:
        """Process MQTT message, rejecting leading/trailing slashes and enforcing topic == payload['id']."""
        if not isinstance(topic, str) or not isinstance(raw_payload, str):
            return False
        if not topic or topic.startswith("/") or topic.endswith("/"):
            return False
        parts = topic.split("/")
        if len(parts) != 3 or parts[0] != "sensors":
            return False
        topic_node, channel = parts[1], parts[2]
        if not NODE_ID_RE.fullmatch(topic_node):
            return False

        try:
            ts = time.time() if now is None else _validate_finite_float(now, "now")
        except ValueError:
            return False

        if channel == "status":
            status_val = raw_payload.strip().lower()
            if status_val not in (CollectorNodeState.ONLINE.value, CollectorNodeState.OFFLINE.value):
                return False
            target_state = CollectorNodeState(status_val)
            with self._lock:
                current_state = self._get_state_locked(topic_node)
                _validate_node_transition(current_state, target_state)
                row = self.conn.execute(
                    "SELECT last_seen FROM node_status WHERE node_id = ?", (topic_node,)
                ).fetchone()
                last_seen = float(row["last_seen"]) if row else ts
                try:
                    self.conn.execute(
                        "INSERT OR REPLACE INTO node_status (node_id, status, last_seen) VALUES (?, ?, ?)",
                        (
                            topic_node,
                            target_state.value,
                            ts if target_state is CollectorNodeState.ONLINE else last_seen,
                        ),
                    )
                    self.conn.commit()
                except sqlite3.Error:
                    self.conn.rollback()
                    return False
            return True

        if channel != "telemetry":
            return False

        try:
            data = json.loads(raw_payload, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError):
            return False
        if not isinstance(data, dict):
            return False

        payload_node = data.get("id")
        if not isinstance(payload_node, str) or payload_node != topic_node:
            return False

        try:
            val = _validate_finite_float(data["value"], "value")
            counter = _validate_counter(data["counter"])
        except (KeyError, TypeError, ValueError):
            return False

        return self.ingest(topic_node, val, counter, ts=ts)

    def stale_or_offline_nodes(self, max_silence_seconds: float = 120.0, now: float | None = None) -> list[str]:
        ts = time.time() if now is None else _validate_finite_float(now, "now")
        cutoff = ts - max_silence_seconds
        with self._lock:
            stale_candidates = self.conn.execute(
                "SELECT node_id, status FROM node_status WHERE status = ? AND last_seen < ?",
                (CollectorNodeState.ONLINE.value, cutoff),
            ).fetchall()
            if stale_candidates:
                try:
                    for r in stale_candidates:
                        _validate_node_transition(CollectorNodeState.ONLINE, CollectorNodeState.STALE)
                        self.conn.execute(
                            "UPDATE node_status SET status = ? WHERE node_id = ?",
                            (CollectorNodeState.STALE.value, r["node_id"]),
                        )
                    self.conn.commit()
                except sqlite3.Error:
                    self.conn.rollback()
                    raise

            rows = self.conn.execute(
                "SELECT node_id FROM node_status WHERE status IN (?, ?) OR last_seen < ? ORDER BY node_id",
                (CollectorNodeState.OFFLINE.value, CollectorNodeState.STALE.value, cutoff),
            ).fetchall()
            return [str(r["node_id"]) for r in rows]

    def recent_readings(self, hours: float = 24.0, now: float | None = None) -> dict[str, list[dict]]:
        ts = time.time() if now is None else _validate_finite_float(now, "now")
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
