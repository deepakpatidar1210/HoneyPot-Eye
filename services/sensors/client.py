"""Authenticated HTTP collector client used by isolated honeypot sensors.

Sensors have ZERO direct access to PostgreSQL/SQLite or JWT secrets. They emit
normalized JSON telemetry strictly to POST /api/ingest with X-Sensor-Key.
"""

from __future__ import annotations

import threading
from typing import Any

import requests


class CollectorClient:
    """Thread-safe emitter sending sensor telemetry to the Core Collector API."""

    def __init__(self, api_url: str, sensor_key: str, sensor_id: str = "edge-node-01") -> None:
        self.ingest_url = api_url.rstrip("/") + "/api/ingest"
        self.sensor_key = sensor_key
        self.sensor_id = sensor_id

    def emit(self, event: dict[str, Any], async_send: bool = True) -> bool:
        body = {
            "sensor_id": self.sensor_id,
            "source": event.get("source", "live_sensor"),
            **event,
        }

        def _post() -> bool:
            try:
                r = requests.post(
                    self.ingest_url,
                    json=body,
                    headers={"X-Sensor-Key": self.sensor_key},
                    timeout=3,
                )
                return r.status_code in (200, 201)
            except Exception:
                return False

        if async_send:
            threading.Thread(target=_post, daemon=True).start()
            return True
        return _post()
