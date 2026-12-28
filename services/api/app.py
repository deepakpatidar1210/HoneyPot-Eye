"""SentinelNet v2 Core Collector & REST API Service."""

from __future__ import annotations

import json
import queue
import sys
import uuid
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, request, stream_with_context
from pydantic import ValidationError

API_ROOT = Path(__file__).resolve().parent
if str(API_ROOT) not in sys.path:
    sys.path.insert(0, str(API_ROOT))

from alerter import dispatch_webhook_async
from auth import create_access_token, require_auth, require_sensor_key, verify_password
from config import APIConfig
from db import Repository, resolve_geo, seed_initial_events, utc_now_iso
from ioc import export_blocklist, export_stix, export_yara, extract_iocs
from queue_bus import QueueBus
from rule_engine import YAMLRuleEngine
from schemas import CreateCaseRequest, IngestEventSchema, LoginRequest, UpdateCaseRequest


def _apply_cors(resp: Response, origins: str) -> Response:
    resp.headers["Access-Control-Allow-Origin"] = origins
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Sensor-Key"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, DELETE, OPTIONS"
    return resp


def create_api_app(config: APIConfig | None = None) -> Flask:
    cfg = config or APIConfig()
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False

    repo = Repository(cfg.database_url)
    rules = YAMLRuleEngine(cfg.rules_dir)
    bus = QueueBus(cfg.redis_url)
    app.extensions["repo"] = repo

    def ingest_event_dict(raw: dict[str, Any]) -> dict[str, Any]:
        parsed = IngestEventSchema.model_validate(raw)
        mitre, severity, stage, matched, tool = rules.evaluate(
            parsed.action, parsed.payload, parsed.metadata
        )
        geo = resolve_geo(parsed.src_ip)
        ev = {
            "event_id": str(uuid.uuid4()),
            "timestamp": parsed.timestamp or utc_now_iso(),
            "source": parsed.source,
            "sensor_id": parsed.sensor_id,
            "session_id": parsed.session_id or f"{parsed.service}-{uuid.uuid4().hex[:6]}",
            "service": parsed.service,
            "action": parsed.action,
            "src_ip": parsed.src_ip,
            "src_port": parsed.src_port,
            "dst_port": parsed.dst_port,
            "username": parsed.username,
            "password": parsed.password,
            "payload": parsed.payload,
            "metadata": parsed.metadata,
            "mitre_techniques": mitre,
            "matched_rules": matched,
            "kill_chain_stage": stage,
            "severity": severity,
            "tool_signature": parsed.tool_signature or tool,
            "country": geo["country"],
            "city": geo["city"],
            "lat": geo["lat"],
            "lon": geo["lon"],
        }
        repo.insert_event(ev)
        bus.publish(ev)

        if severity in ("high", "critical"):
            alert = repo.insert_alert(ev)
            if cfg.alert_webhook_url:
                dispatch_webhook_async(cfg.alert_webhook_url, alert)
        return ev

    if cfg.seed_demo_if_empty and repo.get_overview("all", rules.technique_meta())["totals"]["events"] == 0:
        seed_initial_events(ingest_event_dict)
        if not repo.list_cases():
            repo.create_case(
                title="SSH lateral movement + MySQL enum from 198.51.100.14",
                src_ip="198.51.100.14",
                severity="high",
                source="live_sensor",
                summary="Operator attempted credential login, ran discovery commands, probed internal SSH, and queried mysql.user.",
                author="SOC Admin",
            )

    @app.after_request
    def add_cors(resp: Response) -> Response:
        return _apply_cors(resp, cfg.cors_origins)

    @app.route("/api/<path:_any>", methods=["OPTIONS"])
    def cors_preflight(_any: str) -> Response:
        return _apply_cors(Response(status=204), cfg.cors_origins)

    @app.get("/api/health")
    def health() -> Any:
        return jsonify({
            "status": "ok",
            "service": "sentinelnet-v2-api",
            "db_backend": repo.backend,
            "queue_backend": bus.backend,
            "rules_loaded": len(rules.rules),
        })

    @app.get("/api/openapi.json")
    def openapi() -> Any:
        return jsonify({
            "openapi": "3.0.3",
            "info": {"title": "SentinelNet v2 Collector & SOC API", "version": "2.0.0"},
            "paths": {
                "/api/health": {"get": {"summary": "Service health & backend status"}},
                "/api/ingest": {"post": {"summary": "Authenticated sensor/lab telemetry ingestion (X-Sensor-Key)"}},
                "/api/auth/login": {"post": {"summary": "Authenticate SOC user and issue JWT"}},
                "/api/overview": {"get": {"summary": "Aggregated KPIs, geo, MITRE, profiles (source filter)"}},
                "/api/events": {"get": {"summary": "Searchable telemetry logs"}},
                "/api/sessions": {"get": {"summary": "Session list for replay"}},
                "/api/alerts": {"get": {"summary": "High/Critical security alerts"}},
                "/api/cases": {"get": {"summary": "List incident cases"}, "post": {"summary": "Create incident case"}},
                "/api/rules": {"get": {"summary": "List loaded Sigma-style YAML rules"}},
                "/api/export/stix": {"get": {"summary": "Export STIX 2.1 bundle (admin/analyst)"}},
                "/api/export/yara": {"get": {"summary": "Export YARA detection rules"}},
                "/api/export/blocklist": {"get": {"summary": "Export firewall blocklist"}},
            },
        })

    # ---------- Sensor / Lab Ingestion ----------
    @app.post("/api/ingest")
    @require_sensor_key(cfg.sensor_api_key)
    def ingest() -> Any:
        raw = request.get_json(silent=True) or {}
        try:
            ev = ingest_event_dict(raw)
            return jsonify({"status": "accepted", "event": ev}), 201
        except ValidationError as exc:
            return jsonify({"error": "Validation failed", "details": exc.errors()}), 422

    # ---------- Auth ----------
    @app.post("/api/auth/login")
    def login() -> Any:
        try:
            body = LoginRequest.model_validate(request.get_json(silent=True) or {})
        except ValidationError as exc:
            return jsonify({"error": "Invalid login payload", "details": exc.errors()}), 422
        user = repo.get_user_by_email(body.email)
        if not user or not verify_password(body.password, user["password_hash"]):
            return jsonify({"error": "Invalid email or password"}), 401
        token = create_access_token(user, cfg.jwt_secret)
        return jsonify({
            "access_token": token,
            "user": {"id": user["id"], "email": user["email"], "name": user["name"], "role": user["role"]},
        })

    @app.get("/api/auth/me")
    @require_auth(cfg.jwt_secret, "viewer")
    def me() -> Any:
        return jsonify({"user": request.current_user})  # type: ignore[attr-defined]

    # ---------- SOC Read APIs ----------
    @app.get("/api/overview")
    @require_auth(cfg.jwt_secret, "viewer")
    def overview() -> Any:
        source = request.args.get("source", "all")
        data = repo.get_overview(source, rules.technique_meta())
        data["db_backend"] = repo.backend
        data["queue_backend"] = bus.backend
        return jsonify(data)

    @app.get("/api/events")
    @require_auth(cfg.jwt_secret, "viewer")
    def events() -> Any:
        items = repo.query_events(
            limit=request.args.get("limit", default=120, type=int),
            source=request.args.get("source", "all"),
            service=request.args.get("service") or None,
            severity=request.args.get("severity") or None,
            search=request.args.get("q") or None,
        )
        return jsonify({"count": len(items), "events": items})

    @app.get("/api/sessions")
    @require_auth(cfg.jwt_secret, "viewer")
    def sessions() -> Any:
        items = repo.get_sessions(
            source=request.args.get("source", "all"),
            service=request.args.get("service") or None,
            limit=request.args.get("limit", default=40, type=int),
        )
        return jsonify({"count": len(items), "sessions": items})

    @app.get("/api/sessions/<session_id>")
    @require_auth(cfg.jwt_secret, "viewer")
    def session_detail(session_id: str) -> Any:
        evs = repo.query_events(session_id=session_id, limit=500, ascending=True)
        if not evs:
            return jsonify({"error": "Session not found"}), 404
        return jsonify({"session_id": session_id, "service": evs[0]["service"], "source": evs[0]["source"], "src_ip": evs[0]["src_ip"], "events": evs})

    @app.get("/api/alerts")
    @require_auth(cfg.jwt_secret, "viewer")
    def alerts() -> Any:
        items = repo.list_alerts(source=request.args.get("source", "all"), limit=100)
        return jsonify({"count": len(items), "alerts": items})

    @app.post("/api/alerts/<alert_id>/ack")
    @require_auth(cfg.jwt_secret, "analyst")
    def ack_alert(alert_id: str) -> Any:
        if not repo.ack_alert(alert_id):
            return jsonify({"error": "Alert not found"}), 404
        return jsonify({"status": "acknowledged", "alert_id": alert_id})

    # ---------- Case Management ----------
    @app.get("/api/cases")
    @require_auth(cfg.jwt_secret, "viewer")
    def list_cases() -> Any:
        items = repo.list_cases()
        return jsonify({"count": len(items), "cases": items})

    @app.post("/api/cases")
    @require_auth(cfg.jwt_secret, "analyst")
    def create_case() -> Any:
        try:
            body = CreateCaseRequest.model_validate(request.get_json(silent=True) or {})
        except ValidationError as exc:
            return jsonify({"error": "Invalid case payload", "details": exc.errors()}), 422
        author = request.current_user["name"]  # type: ignore[attr-defined]
        created = repo.create_case(body.title, body.src_ip, body.severity, body.source, body.summary, author)
        return jsonify(created), 201

    @app.patch("/api/cases/<case_id>")
    @require_auth(cfg.jwt_secret, "analyst")
    def update_case(case_id: str) -> Any:
        try:
            body = UpdateCaseRequest.model_validate(request.get_json(silent=True) or {})
        except ValidationError as exc:
            return jsonify({"error": "Invalid update payload", "details": exc.errors()}), 422
        author = request.current_user["name"]  # type: ignore[attr-defined]
        updated = repo.update_case(case_id, body.status, body.severity, body.note, author)
        if not updated:
            return jsonify({"error": "Case not found"}), 404
        return jsonify(updated)

    # ---------- YAML Rules ----------
    @app.get("/api/rules")
    @require_auth(cfg.jwt_secret, "viewer")
    def list_rules() -> Any:
        return jsonify({"count": len(rules.rules), "rules": rules.list_rules()})

    @app.post("/api/rules/reload")
    @require_auth(cfg.jwt_secret, "admin")
    def reload_rules() -> Any:
        count = rules.reload()
        return jsonify({"status": "reloaded", "count": count})

    # ---------- IOCs & Threat Intel Exports ----------
    @app.get("/api/iocs")
    @require_auth(cfg.jwt_secret, "viewer")
    def iocs() -> Any:
        return jsonify(extract_iocs(repo, source=request.args.get("source", "live_sensor")))

    @app.get("/api/export/stix")
    @require_auth(cfg.jwt_secret, "analyst")
    def stix() -> Response:
        src = request.args.get("source", "live_sensor")
        return Response(json.dumps(export_stix(repo, source=src), indent=2), mimetype="application/json",
                        headers={"Content-Disposition": f'attachment; filename="sentinelnet-stix-{src}.json"'})

    @app.get("/api/export/yara")
    @require_auth(cfg.jwt_secret, "analyst")
    def yara() -> Response:
        src = request.args.get("source", "live_sensor")
        return Response(export_yara(repo, source=src), mimetype="text/plain; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="sentinelnet-{src}.yar"'})

    @app.get("/api/export/blocklist")
    @require_auth(cfg.jwt_secret, "admin")
    def blocklist() -> Response:
        src = request.args.get("source", "live_sensor")
        fmt = request.args.get("format", "txt").lower()
        return Response(export_blocklist(repo, source=src, fmt=fmt), mimetype="text/plain; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="sentinelnet-blocklist-{src}.{fmt}"'})

    # ---------- SSE Live Stream ----------
    @app.get("/api/stream")
    @require_auth(cfg.jwt_secret, "viewer")
    def stream() -> Response:
        sub = bus.subscribe()

        def gen():
            try:
                yield f'event: connected\ndata: {{"queue":"{bus.backend}"}}\n\n'
                while True:
                    try:
                        ev = sub.get(timeout=15.0)
                        yield f"event: telemetry\ndata: {json.dumps(ev)}\n\n"
                    except queue.Empty:
                        yield ": keepalive\n\n"
            finally:
                bus.unsubscribe(sub)

        return Response(stream_with_context(gen()), mimetype="text/event-stream",
                        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    return app


if __name__ == "__main__":
    cfg = APIConfig()
    app = create_api_app(cfg)
    print(f"[+] SentinelNet v2 Core API running at http://{cfg.host}:{cfg.port} (docs: /api/openapi.json)")
    app.run(host=cfg.host, port=cfg.port, threaded=True, use_reloader=False)
