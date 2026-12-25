"""IoT sensor node with explicit connection lifecycle FSM, persisted counter, NTP check, TLS CA check, and Last Will."""

import json
import math
import os
import re
import socket
import ssl
import tempfile
import time
from enum import Enum, auto
from pathlib import Path

NODE_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")


class NodeState(Enum):
    DISCONNECTED = auto()
    TIME_SYNCED = auto()
    CONNECTING = auto()
    ONLINE = auto()


NODE_TRANSITIONS: dict[NodeState, frozenset[NodeState]] = {
    NodeState.DISCONNECTED: frozenset({NodeState.TIME_SYNCED}),
    NodeState.TIME_SYNCED: frozenset({NodeState.CONNECTING, NodeState.DISCONNECTED}),
    NodeState.CONNECTING: frozenset({NodeState.ONLINE, NodeState.TIME_SYNCED, NodeState.DISCONNECTED}),
    NodeState.ONLINE: frozenset({NodeState.TIME_SYNCED, NodeState.DISCONNECTED}),
}

MIN_VALID_EPOCH = 1_700_000_000.0  # Reject uninitialized RTC clocks (1970) before TLS


class SensorNode:
    def __init__(
        self,
        node_id: str,
        ca_cert_path: str | Path,
        state_path: str | Path | None = None,
    ) -> None:
        if not isinstance(node_id, str) or not NODE_ID_RE.fullmatch(node_id):
            raise ValueError(f"Invalid node_id: {node_id!r}")
        self.node_id = node_id
        self.ca_cert_path = Path(ca_cert_path)
        self.state_path = Path(state_path) if state_path is not None else None
        self.state = NodeState.DISCONNECTED
        self.counter = self._load_counter()

    def _load_counter(self) -> int:
        if self.state_path is None or not self.state_path.exists():
            return 0
        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Node state file must be a JSON object")
        val = raw.get("counter", 0)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError("Persisted counter must be a non-negative integer")
        return val

    def _persist_counter(self) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".node_state_", dir=str(self.state_path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"node_id": self.node_id, "counter": self.counter}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.state_path)
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def _transition(self, target: NodeState) -> None:
        if target not in NODE_TRANSITIONS[self.state]:
            raise RuntimeError(f"Illegal node FSM transition: {self.state} -> {target}")
        self.state = target

    def sync_clock(self, current_epoch: float | None = None) -> None:
        ts = time.time() if current_epoch is None else current_epoch
        if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
            raise ValueError("System clock timestamp must be a finite number")
        if ts < MIN_VALID_EPOCH:
            raise ValueError("System clock not synchronized; refusing TLS handshake")
        self._transition(NodeState.TIME_SYNCED)

    def build_tls_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        ctx.load_verify_locations(cafile=str(self.ca_cert_path))
        return ctx

    def connect_tls_probe(self, host: str, port: int, server_hostname: str = "localhost") -> bool:
        """Probe TLS connectivity and CA verification; transitions back to TIME_SYNCED once probe socket closes."""
        if self.state != NodeState.TIME_SYNCED:
            raise RuntimeError("Clock must be synchronized (TIME_SYNCED) before TLS connection")
        self._transition(NodeState.CONNECTING)
        ctx = self.build_tls_context()
        try:
            with socket.create_connection((host, port), timeout=5.0) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=server_hostname):
                    self._transition(NodeState.ONLINE)
            # Probe socket is now closed; reflect accurate post-probe state.
            self._transition(NodeState.TIME_SYNCED)
            return True
        except Exception:
            if self.state is NodeState.CONNECTING or self.state is NodeState.ONLINE:
                self._transition(NodeState.TIME_SYNCED)
            raise

    def mark_connecting(self) -> None:
        self._transition(NodeState.CONNECTING)

    def mark_online(self) -> None:
        self._transition(NodeState.ONLINE)

    def disconnect(self, *, reset_clock: bool = False) -> None:
        self._transition(NodeState.DISCONNECTED if reset_clock else NodeState.TIME_SYNCED)

    def last_will_spec(self) -> dict:
        return {
            "topic": f"sensors/{self.node_id}/status",
            "payload": "offline",
            "qos": 1,
            "retain": True,
        }

    def next_reading_message(self, value: float, now: float | None = None) -> tuple[str, str]:
        if self.state is not NodeState.ONLINE:
            raise RuntimeError(f"Cannot emit telemetry while in state {self.state.name}; NodeState.ONLINE required")
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValueError("Sensor reading value must be a finite number")
        self.counter += 1
        self._persist_counter()
        topic = f"sensors/{self.node_id}/telemetry"
        payload = json.dumps(
            {
                "id": self.node_id,
                "value": round(float(value), 4),
                "counter": self.counter,
                "ts": time.time() if now is None else now,
            }
        )
        return topic, payload
