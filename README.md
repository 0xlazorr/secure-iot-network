# secure-iot-network

TLS-authenticated MQTT IoT sensor nodes, topic ACLs, replay-safe collector, and dashboard.

## Architecture

Configures Mosquitto TLS 1.2+ and per-device topic ACLs, enforces clock synchronization and CA certificate verification in the sensor node FSM, binds MQTT topic identities to telemetry payloads with persisted monotonic counters in SQLite, flags stale or Last-Will offline nodes, and renders a 24-hour dashboard.

## Usage & Verification

```bash
./broker/gen_certs.sh ./certs
pytest -q tests/test_collector.py
```
