"""Defensive alerting engine storing high/critical alerts and calling optional webhooks."""

from __future__ import annotations

import threading
from typing import Any

import requests


def dispatch_webhook_async(webhook_url: str, alert: dict[str, Any]) -> None:
    """Send a defensive alert notification to Discord/Slack/generic webhook if configured."""
    if not webhook_url:
        return

    def _send() -> None:
        try:
            text = (
                f"**[SentinelNet {alert['severity'].upper()} ALERT]** "
                f"`{alert['service'].upper()}` · `{alert['src_ip']}` ({alert['source']}) · "
                f"MITRE: `{', '.join(alert.get('mitre_techniques', []))}`\n"
                f"> {alert['summary']}"
            )
            requests.post(
                webhook_url,
                json={"content": text, "text": text, "alert": alert},
                timeout=4,
            )
        except Exception:
            pass

    threading.Thread(target=_send, daemon=True).start()
