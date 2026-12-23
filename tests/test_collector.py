"""Tests for Secure IoT Sensor Network: collector, replay, ACL topic spoofing, TLS certs, and Last Will."""

import socket
import ssl
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "node"))

from collector import SensorCollector
from dashboard import create_dashboard
from main import SensorNode


def test_ingest_replay_across_restart_spoofing_and_stale_alerts(tmp_path: Path):
    db_file = tmp_path / "iot.db"
    c = SensorCollector(db_file)
    node = SensorNode("node1", tmp_path / "dummy_ca.crt")

    t1, p1 = node.next_reading_message(22.5, now=1000.0)
    t2, p2 = node.next_reading_message(22.8, now=1030.0)
    assert c.ingest_mqtt_message(t1, p1, now=1000.0) is True
    assert c.ingest_mqtt_message(t2, p2, now=1030.0) is True

    # Reopen collector DB: counter state must persist and block replay of counter=2
    c_restarted = SensorCollector(db_file)
    assert c_restarted.ingest_mqtt_message(t2, p2, now=1040.0) is False

    # Topic vs payload ID spoofing rejected (node1 trying to write payload {"id": "node2"})
    spoof_payload = '{"id": "node2", "value": 99.9, "counter": 1}'
    assert c_restarted.ingest_mqtt_message("sensors/node1/telemetry", spoof_payload, now=1050.0) is False

    # Stale node check: healthy at t=1100s (70s silence), stale at t=1200s (170s > 120s silence)
    assert c_restarted.stale_or_offline_nodes(now=1100.0) == []
    assert c_restarted.stale_or_offline_nodes(now=1200.0) == ["node1"]

    # Last Will offline message marks node offline immediately
    lwt = node.last_will_spec()
    assert c_restarted.ingest_mqtt_message(lwt["topic"], lwt["payload"], now=1035.0) is True
    assert c_restarted.stale_or_offline_nodes(now=1040.0) == ["node1"]

    # Dashboard renders readings cleanly
    app = create_dashboard(c_restarted)
    resp = app.test_client().get("/")
    assert resp.status_code == 200 and b"node1" in resp.data


def test_tls_ca_verification_wrong_ca_and_unsynced_clock(tmp_path: Path):
    gen_script = ROOT / "broker" / "gen_certs.sh"
    good_certs = tmp_path / "good_certs"
    other_certs = tmp_path / "other_certs"
    subprocess.run(["bash", str(gen_script), str(good_certs)], check=True)
    subprocess.run(["bash", str(gen_script), str(other_certs)], check=True)

    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(certfile=str(good_certs / "server.crt"), keyfile=str(good_certs / "server.key"))

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]

    stop = threading.Event()

    def _serve_tls():
        listener.settimeout(0.5)
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            try:
                with srv_ctx.wrap_socket(conn, server_side=True):
                    pass
            except ssl.SSLError:
                conn.close()

    t = threading.Thread(target=_serve_tls, daemon=True)
    t.start()
    try:
        node = SensorNode("node1", good_certs / "ca.crt")
        # Unsynced clock (1970) rejected before TLS
        with pytest.raises(ValueError, match="clock"):
            node.sync_clock(100.0)

        node.sync_clock(1_750_000_000.0)
        node.connect_tls_probe("127.0.0.1", port, server_hostname="localhost")

        # Wrong CA certificate must fail TLS handshake verification
        bad_node = SensorNode("node1", other_certs / "ca.crt")
        bad_node.sync_clock(1_750_000_000.0)
        with pytest.raises(ssl.SSLCertVerificationError):
            bad_node.connect_tls_probe("127.0.0.1", port, server_hostname="localhost")
    finally:
        stop.set()
        t.join(timeout=2.0)
        listener.close()
