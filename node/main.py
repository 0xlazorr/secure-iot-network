"""IoT sensor node with explicit connection lifecycle FSM, NTP clock prerequisite, TLS CA check, and Last Will."""

import json
import socket
import ssl
import time
from enum import Enum, auto
from pathlib import Path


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
    def __init__(self, node_id: str, ca_cert_path: str | Path) -> None:
        self.node_id = node_id
        self.ca_cert_path = Path(ca_cert_path)
        self.state = NodeState.DISCONNECTED
        self.counter = 0

    def _transition(self, target: NodeState) -> None:
        if target not in NODE_TRANSITIONS[self.state]:
            raise RuntimeError(f"Illegal node FSM transition: {self.state} -> {target}")
        self.state = target

    def sync_clock(self, current_epoch: float | None = None) -> None:
        ts = time.time() if current_epoch is None else current_epoch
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

    def connect_tls_probe(self, host: str, port: int, server_hostname: str = "localhost") -> None:
        if self.state != NodeState.TIME_SYNCED:
            raise RuntimeError("Clock must be synchronized (TIME_SYNCED) before TLS connection")
        self._transition(NodeState.CONNECTING)
        ctx = self.build_tls_context()
        try:
            with socket.create_connection((host, port), timeout=5.0) as raw_sock:
                with ctx.wrap_socket(raw_sock, server_hostname=server_hostname):
                    self._transition(NodeState.ONLINE)
        except Exception:
            self._transition(NodeState.TIME_SYNCED)
            raise

    def last_will_spec(self) -> dict:
        return {
            "topic": f"sensors/{self.node_id}/status",
            "payload": "offline",
            "qos": 1,
            "retain": True,
        }

    def next_reading_message(self, value: float, now: float | None = None) -> tuple[str, str]:
        self.counter += 1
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
