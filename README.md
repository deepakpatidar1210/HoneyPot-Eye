# SentinelNet v2 — Multi-Service Honeypot & SOC Platform

A properly separated, enterprise-style **deception & threat-intelligence platform** with **two independent websites** (`Blue-Team SOC` and `Purple-Team Lab Portal`), an **isolated 6-service honeypot sensor network**, a **JWT/RBAC Collector API**, **Sigma-style YAML detection rules**, **Incident Case Management**, **Discord/Slack webhook alerting**, **PostgreSQL + Redis Streams** support, and **Docker Compose / Render** deployment.

```mermaid
flowchart LR
    LAB["Lab Portal Website<br/>:5002 (Attacker View)<br/>source=lab_simulation"]
    SENS["6 Isolated Sensors<br/>SSH/HTTP/FTP/SMB/MySQL/Redis<br/>source=live_sensor"]
    API["Core Collector API<br/>:8000 · X-Sensor-Key<br/>JWT/RBAC · YAML Rules"]
    DB[("PostgreSQL 16<br/>(or SQLite WAL locally)")]
    Q["Redis 7 Streams<br/>(or Memory Queue locally)"]
    WH["Discord / Slack Webhook<br/>(High/Critical Alerts)"]
    SOC["Blue-Team SOC Website<br/>:5001 · Login · Cases<br/>Replay · MITRE · IOCs"]

    LAB -->|"POST /api/ingest"| API
    SENS -->|"POST /api/ingest"| API
    API --> DB
    API --> Q
    API --> WH
    Q -->|"SSE /api/stream"| SOC
    DB --> SOC
```

## Key Architectural Improvements (Why v2 Exists)
- **Zero Clutter:** Separate **Blue-Team SOC Website** (`:5001`) and separate **Purple-Team Lab Website** (`:5002`) — put them side-by-side during interviews!
- **Strict Source Separation:** Every event is tagged `source=live_sensor` or `source=lab_simulation`. The SOC UI has a global filter so lab demos never pollute real blocklists or IOC exports.
- **Sensor Isolation:** Honeypot sensors have **zero database access** and **zero JWT secrets** — they emit JSON strictly over HTTP with `X-Sensor-Key`.
- **Auth & RBAC:** PBKDF2-SHA256 hashed passwords + HS256 JWT tokens with `viewer` / `analyst` / `admin` role enforcement.
- **Sigma-Style YAML Rules:** Detection rules live in `rules/*.yml` and reload dynamically (`POST /api/rules/reload`).
- **Case Management & Alerting:** Create incident cases from attacker IPs, track `open → investigating → mitigated → closed`, acknowledge alerts, and trigger optional webhooks via `ALERT_WEBHOOK_URL`.

## Demo Credentials (SOC Website `:5001`)
| Role | Email | Password | Permissions |
| --- | --- | --- | --- |
| **Admin** | `admin@sentinelnet.local` | `Admin@123!` | Full access + Reload Rules + Blocklist Export |
| **Analyst** | `analyst@sentinelnet.local` | `Analyst@123!` | Cases, Alert Ack, STIX/YARA Exports |
| **Viewer** | `viewer@sentinelnet.local` | `Viewer@123!` | Read-only monitoring & Session Replay |

## Quick Start (Local — No Docker Needed)
```powershell
cd sentinelnet-v2
python run_local.py
```
- **Blue-Team SOC Website:** http://127.0.0.1:5001
- **Separate Lab Website:** http://127.0.0.1:5002
- **Collector API & OpenAPI:** http://127.0.0.1:8000/api/openapi.json

## Full Production Stack (Docker Compose)
```bash
docker compose up --build
```
Starts `postgres:16-alpine`, `redis:7-alpine`, `api`, `sensors`, `soc-ui`, and `lab-portal`.

## Free Cloud Deployment (3 Live URLs via Render Blueprint)
Push `sentinelnet-v2/` to GitHub → **Render.com → New + → Blueprint** (`render.yaml`). It provisions:
1. `sentinelnet-v2-api` (Collector API + Auth + Rules)
2. `sentinelnet-v2-soc` (Blue-Team SOC Website)
3. `sentinelnet-v2-lab` (Separate Lab Portal Website)

*(Optional: attach free **Neon.tech / Supabase** PostgreSQL via `DATABASE_URL` and **Upstash** Redis via `REDIS_URL`.)*

## Run Tests
```powershell
python -m unittest discover -s tests -v
```

## Safety & Ethics Notice
- Decoy SSH shells are strictly **in-memory** (zero OS command execution or outbound requests).
- The Lab Portal never accepts arbitrary external IPs or URLs — it talks solely to your own authenticated Collector API.
