"""Separate Blue-Team SOC Web Console serving the Defender UI."""

from __future__ import annotations

import os
from pathlib import Path

from flask import Flask, render_template


def create_soc_app() -> Flask:
    base = Path(__file__).resolve().parent
    app = Flask(
        __name__,
        template_folder=str(base / "templates"),
        static_folder=str(base / "static"),
    )
    api_url = os.getenv("PUBLIC_API_URL", "http://127.0.0.1:8000").rstrip("/")
    lab_url = os.getenv("PUBLIC_LAB_URL", "http://127.0.0.1:5002").rstrip("/")

    @app.get("/")
    def index() -> str:
        return render_template("index.html", api_url=api_url, lab_url=lab_url)

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "sentinelnet-v2-soc-ui", "api_url": api_url}

    return app


if __name__ == "__main__":
    port = int(os.getenv("PORT", os.getenv("SOC_PORT", "5001")))
    host = os.getenv("SOC_HOST", "127.0.0.1")
    print(f"[+] SentinelNet v2 Blue-Team SOC UI running at http://{host}:{port}")
    create_soc_app().run(host=host, port=port, threaded=True, use_reloader=False)
