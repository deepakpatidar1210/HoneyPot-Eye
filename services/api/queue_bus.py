"""Dual-mode event stream bus: Redis Streams (prod) with in-memory fallback (local)."""

from __future__ import annotations

import json
import queue
import threading
from typing import Any


class QueueBus:
    """Broadcasts enriched telemetry events to live SSE subscribers and optional Redis Streams."""

    def __init__(self, redis_url: str = "", stream_key: str = "sentinelnet:events") -> None:
        self.stream_key = stream_key
        self._lock = threading.Lock()
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._redis: Any = None
        self.backend = "memory"

        if redis_url:
            try:
                import redis  # installed locally & in Docker

                client = redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=2)
                client.ping()
                self._redis = client
                self.backend = "redis_streams"
            except Exception:
                self._redis = None
                self.backend = "memory"

    def publish(self, event: dict[str, Any]) -> None:
        if self._redis is not None:
            try:
                self._redis.xadd(self.stream_key, {"event": json.dumps(event)}, maxlen=5000, approximate=True)
            except Exception:
                pass

        with self._lock:
            stale: list[queue.Queue[dict[str, Any]]] = []
            for sub in self._subscribers:
                try:
                    sub.put_nowait(event)
                except queue.Full:
                    stale.append(sub)
            for s in stale:
                self._subscribers.remove(s)

    def subscribe(self, maxsize: int = 200) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=maxsize)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)
