# secure-iot-network

TLS-authenticated MQTT IoT sensor nodes, topic ACLs, replay-safe collector, and dashboard.

## Architecture

Configures Mosquitto TLS 1.2+ with X.509v3 CA and server certificates, per-device topic ACLs, explicit sensor-node and collector state machines, persisted monotonic replay counters across restarts, topic-to-payload identity binding, Last-Will offline detection, and a 24-hour Flask telemetry dashboard.

## Broker Authentication Setup

`broker/mosquitto.conf` disables anonymous access (`allow_anonymous false`) and authenticates clients via username/password (`password_file /etc/mosquitto/passwd`) authorized by `broker/acl`, over server-authenticated TLS 1.2+ (`require_certificate false`; set `require_certificate true` and issue per-node client certificates for mutual TLS). Generate the broker password file before starting Mosquitto:

```bash
./broker/gen_certs.sh ./certs
mosquitto_passwd -c /etc/mosquitto/passwd node1
mosquitto_passwd /etc/mosquitto/passwd node2
mosquitto_passwd /etc/mosquitto/passwd collector
```

## Usage & Verification

```bash
pytest -q tests/test_collector.py
```
