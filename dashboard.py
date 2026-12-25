"""Flask 24-hour sensor telemetry and stale-node alert dashboard."""

import time
from typing import Callable
from flask import Flask, render_template_string
from collector import SensorCollector

TEMPLATE = """<!doctype html>
<html>
<head><title>IoT Sensor Dashboard</title></head>
<body>
  <h1>IoT Sensor Network (Last 24h)</h1>
  <h2>Offline / Stale Alerts</h2>
  <ul>
  {% for n in stale %}
    <li class="alert">{{ n }}</li>
  {% else %}
    <li>All nodes healthy</li>
  {% endfor %}
  </ul>
  {% for node_id, points in series.items() %}
    <h3>{{ node_id }} ({{ points|length }} readings)</h3>
    <ul>
    {% for p in points %}
      <li>seq={{ p.counter }} val={{ p.value }}</li>
    {% endfor %}
    </ul>
  {% endfor %}
</body>
</html>"""


def create_dashboard(
    collector: SensorCollector,
    *,
    clock: Callable[[], float] = time.time,
) -> Flask:
    app = Flask(__name__)

    @app.after_request
    def _headers(resp):
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    @app.get("/")
    def home():
        now = clock()
        return render_template_string(
            TEMPLATE,
            stale=collector.stale_or_offline_nodes(now=now),
            series=collector.recent_readings(24.0, now=now),
        )

    return app
