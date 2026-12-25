"""Tests for Secure IoT Sensor Network: collector, poisoning defense, FSMs, TLS X.509v3 certs, and dashboard."""

import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "node"))

from collector import CollectorNodeState, SensorCollector
from dashboard import create_dashboard
from main import NodeState, SensorNode


def test_ingest_replay_across_restart_spoofing_poisoning_and_status_recovery(tmp_path: Path):
    db_file = tmp_path / "iot.db"
    node_state_file = tmp_path / "node1_state.json"
    c = SensorCollector(db_file)
    try:
        node = SensorNode("node1", tmp_path / "dummy_ca.crt", state_path=node_state_file)
        assert node.state is NodeState.DISCONNECTED

        # Telemetry rejected unless node is ONLINE
        with pytest.raises(RuntimeError, match="ONLINE"):
            node.next_reading_message(22.5)

        now = time.time()
        node.sync_clock(now)
        node.mark_connecting()
        node.mark_online()

        t1, p1 = node.next_reading_message(22.5, now=now - 60.0)
        t2, p2 = node.next_reading_message(22.8, now=now - 30.0)
        assert c.ingest_mqtt_message(t1, p1, now=now - 60.0) is True
        assert c.ingest_mqtt_message(t2, p2, now=now - 30.0) is True
        assert c.get_node_state("node1") is CollectorNodeState.ONLINE

        # Restarted SensorNode resumes monotonic counter from disk state file
        node_restarted = SensorNode("node1", tmp_path / "dummy_ca.crt", state_path=node_state_file)
        assert node_restarted.counter == 2
        node_restarted.sync_clock(now)
        node_restarted.mark_connecting()
        node_restarted.mark_online()
        t3, p3 = node_restarted.next_reading_message(23.1, now=now)
        assert '"counter": 3' in p3

        # Reopen collector DB: persisted counter blocks replay of counter=2
        c_restarted = SensorCollector(db_file)
        try:
            assert c_restarted.ingest_mqtt_message(t2, p2, now=now) is False

            # Counter poisoning DoS defense: NaN/Infinity/bool/negative/overflow payloads MUST NOT poison counter!
            assert c_restarted.ingest_mqtt_message(
                "sensors/node1/telemetry", '{"id": "node1", "value": NaN, "counter": 999999}', now=now
            ) is False
            assert c_restarted.ingest_mqtt_message(
                "sensors/node1/telemetry", '{"id": "node1", "value": Infinity, "counter": 999999}', now=now
            ) is False
            assert c_restarted.ingest_mqtt_message(
                "sensors/node1/telemetry", '{"id": "node1", "value": true, "counter": 999999}', now=now
            ) is False
            assert c_restarted.ingest_mqtt_message(
                "sensors/node1/telemetry", '{"id": "node1", "value": 20.0, "counter": true}', now=now
            ) is False
            assert c_restarted.ingest_mqtt_message(
                "sensors/node1/telemetry", '{"id": "node1", "value": 20.0, "counter": -5}', now=now
            ) is False
            assert c_restarted.ingest_mqtt_message(
                "sensors/node1/telemetry",
                f'{{"id": "node1", "value": 20.0, "counter": {1 << 70}}}',
                now=now,
            ) is False

            # Legitimate counter=3 MUST STILL SUCCEED after all poisoning attempts!
            assert c_restarted.ingest_mqtt_message(t3, p3, now=now) is True

            # Leading/trailing slashes and invalid node IDs rejected
            assert c_restarted.ingest_mqtt_message("/sensors/node1/telemetry", p3, now=now) is False
            assert c_restarted.ingest_mqtt_message("sensors/node1/telemetry/", p3, now=now) is False
            assert c_restarted.ingest_mqtt_message(
                "sensors/bad$id/telemetry", '{"id": "bad$id", "value": 1.0, "counter": 1}', now=now
            ) is False

            # Topic vs payload ID spoofing rejected
            spoof_payload = '{"id": "node2", "value": 99.9, "counter": 1}'
            assert c_restarted.ingest_mqtt_message("sensors/node1/telemetry", spoof_payload, now=now) is False

            # Dashboard renders actual telemetry readings with injectable clock
            app = create_dashboard(c_restarted, clock=lambda: now + 10.0)
            resp = app.test_client().get("/")
            assert resp.status_code == 200
            assert b"node1 (3 readings)" in resp.data
            assert b"seq=3 val=23.1" in resp.data
            assert b"All nodes healthy" in resp.data

            # Stale transition: ONLINE -> STALE after >120s silence
            assert c_restarted.stale_or_offline_nodes(now=now + 70.0) == []
            assert c_restarted.stale_or_offline_nodes(now=now + 180.0) == ["node1"]
            assert c_restarted.get_node_state("node1") is CollectorNodeState.STALE

            # Status recovery: STALE -> ONLINE via telemetry
            t4, p4 = node_restarted.next_reading_message(23.4, now=now + 190.0)
            assert c_restarted.ingest_mqtt_message(t4, p4, now=now + 190.0) is True
            assert c_restarted.get_node_state("node1") is CollectorNodeState.ONLINE

            # Last Will offline message marks node OFFLINE, then explicit "online" recovers to ONLINE
            lwt = node_restarted.last_will_spec()
            assert c_restarted.ingest_mqtt_message(lwt["topic"], lwt["payload"], now=now + 200.0) is True
            assert c_restarted.get_node_state("node1") is CollectorNodeState.OFFLINE
            assert c_restarted.stale_or_offline_nodes(now=now + 205.0) == ["node1"]
            assert c_restarted.ingest_mqtt_message(lwt["topic"], "online", now=now + 210.0) is True
            assert c_restarted.get_node_state("node1") is CollectorNodeState.ONLINE
            assert c_restarted.stale_or_offline_nodes(now=now + 215.0) == []
        finally:
            c_restarted.close()
    finally:
        c.close()


def test_tls_x509v3_ca_verification_wrong_ca_and_node_fsm(tmp_path: Path):
    gen_script = ROOT / "broker" / "gen_certs.sh"
    good_certs = tmp_path / "good_certs"
    other_certs = tmp_path / "other_certs"
    subprocess.run(["bash", str(gen_script), str(good_certs)], check=True)
    subprocess.run(["bash", str(gen_script), str(other_certs)], check=True)

    # Verify explicit X.509v3 CA and leaf extensions
    ca_txt = subprocess.run(
        ["openssl", "x509", "-in", str(good_certs / "ca.crt"), "-text", "-noout"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "CA:TRUE" in ca_txt
    assert "Certificate Sign" in ca_txt

    srv_txt = subprocess.run(
        ["openssl", "x509", "-in", str(good_certs / "server.crt"), "-text", "-noout"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "CA:FALSE" in srv_txt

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
        # Illegal transition before clock sync
        with pytest.raises(RuntimeError, match="TIME_SYNCED"):
            node.connect_tls_probe("127.0.0.1", port, server_hostname="localhost")

        # Unsynced clock (1970) rejected before TLS
        with pytest.raises(ValueError, match="clock"):
            node.sync_clock(100.0)
        assert node.state is NodeState.DISCONNECTED

        node.sync_clock(1_750_000_000.0)
        assert node.state is NodeState.TIME_SYNCED

        # Probe succeeds and accurately transitions back to TIME_SYNCED once probe socket closes
        assert node.connect_tls_probe("127.0.0.1", port, server_hostname="localhost") is True
        assert node.state is NodeState.TIME_SYNCED

        # Wrong CA certificate fails TLS verification and returns to TIME_SYNCED
        bad_node = SensorNode("node1", other_certs / "ca.crt")
        bad_node.sync_clock(1_750_000_000.0)
        with pytest.raises(ssl.SSLCertVerificationError):
            bad_node.connect_tls_probe("127.0.0.1", port, server_hostname="localhost")
        assert bad_node.state is NodeState.TIME_SYNCED
    finally:
        stop.set()
        t.join(timeout=2.0)
        listener.close()
