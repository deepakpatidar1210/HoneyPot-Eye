# SentinelNet v2: Multi-Service Honeypot and SOC Platform

SentinelNet v2 is a deception and monitoring platform built with Python and Flask. It runs decoy network services, records what is done to them, classifies each event with YAML detection rules mapped to MITRE ATT&CK, and shows the results in a Security Operations Center (SOC) dashboard.

It is a learning and portfolio project, not a production security product.

## Components

| Component | Port | Purpose |
| --- | --- | --- |
| Collector API (`services/api`) | 8000 | Receives events, applies rules, stores data, handles login and roles |
| SOC dashboard (`services/soc_ui`) | 5001 | Alerts, cases, session replay, MITRE heat map, exports |
| Lab portal (`services/lab_portal`) | 5002 | Decoy shop (“NovaStore”) for safe attack simulation |
| Sensors (`services/sensors`) | see below | Six low-interaction decoy TCP services |

## Architecture

```mermaid
flowchart LR
    SENS[Sensors x6] -->|POST /api/ingest| API[Collector API]
    LAB[Lab portal] -->|POST /api/ingest| API
    API --> RULES[YAML rule engine]
    API --> DB[(SQLite or PostgreSQL)]
    API -->|high and critical| HOOK[Discord or Slack webhook]
    API -->|Server-Sent Events| SOC[SOC dashboard]
    SOC -->|REST with JWT| API
```

Sensors and the lab portal never touch the database. They send JSON to the API, authenticated with the `X-Sensor-Key` header. Every event is tagged `live_sensor` or `lab_simulation`.

## Sensors

| Service | Port | What it records |
| --- | --- | --- |
| SSH-like | 2222 | Client banner; over plain TCP, also credentials and commands in a fake shell |
| HTTP | 8080 | Method, path and User-Agent |
| FTP | 2121 | Credentials and upload file names |
| SMB-like | 4450 | First packet, share names and MS17-010 markers |
| MySQL-like | 3307 | First client packet |
| Redis-like | 6380 | Commands, including replication and miner indicators |

## Features

- 22 detection rules in `rules/*.yml`, reloadable at runtime
- JWT authentication with `viewer`, `analyst` and `admin` roles
- Attacker profiles with a risk score
- Incident case tracking and alert acknowledgement
- Session replay and live event feed
- STIX 2.1, YARA and firewall blocklist exports
- SQLite by default, PostgreSQL through `DATABASE_URL`

## Run locally

```bash
git clone https://github.com/deepakpatidar1210/HoneyPot
cd HoneyPot
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r services/api/requirements.txt
python run_local.py
```

Open the dashboard at http://127.0.0.1:5001 and the lab portal at http://127.0.0.1:5002.

## Run with Docker Compose

```bash
docker compose up --build
```

This starts PostgreSQL, Redis and all four application services. Sensor ports are bound to `127.0.0.1` by default.

## Deploy on Render

`render.yaml` deploys the API, dashboard and lab portal. The sensors need a host that accepts raw TCP connections, such as a dedicated virtual server.

1. In Render, choose **New > Blueprint** and select the repository.
2. Set `DATABASE_URL` to a PostgreSQL connection string. For a temporary demo, use `sqlite:////app/data/sentinelnet.db`.
3. If your service URLs differ from those in `render.yaml`, update the URL variables.

To connect sensors running elsewhere:

```bash
export API_COLLECTOR_URL=https://your-api.onrender.com
export SENSOR_API_KEY=your-sensor-key
export SENSORS_HOST=0.0.0.0      # only on a dedicated honeypot host
python services/sensors/run_sensors.py
```

## Configuration

| Variable | Used by | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | API | Database connection |
| `REDIS_URL` | API | Optional Redis Streams copy of events |
| `JWT_SECRET` | API | Signs login tokens |
| `SENSOR_API_KEY` | API, lab, sensors | Shared ingest key |
| `ADMIN_PASSWORD`, `ANALYST_PASSWORD`, `VIEWER_PASSWORD` | API | Initial account passwords |
| `ALERT_WEBHOOK_URL` | API | Optional alert notifications |
| `SEED_DEMO_IF_EMPTY` | API | Set `false` to skip sample data |
| `PUBLIC_API_URL`, `PUBLIC_LAB_URL` | Dashboard | Links to other services |
| `API_COLLECTOR_URL`, `PUBLIC_SOC_URL` | Lab portal | Links to other services |

Accounts are `admin@sentinelnet.local`, `analyst@sentinelnet.local` and `viewer@sentinelnet.local`. The development passwords are in `services/api/db.py`. Set your own before the first start; they are only applied when the accounts are created.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Known limitations

- The SSH sensor does not implement the SSH protocol, so real SSH clients are only logged as a connection.
- Sensors are low-interaction. FTP uploads are not received, and the recorded hash is derived from the session and file name, not file content.
- Country and city values are simulated, not real geolocation.
- Sample data created on first start is tagged `live_sensor`.
- The dashboard does not fully escape attribute values, so untrusted session IDs can lead to stored XSS. Fix this before exposing it to others.
- The demo login buttons contain the development passwords.
- Redis receives a copy of events, but the live feed uses an in-memory queue, so run a single API worker.
- Without `DATABASE_URL`, the Docker image tries to write to `/data` and may fail to start.

## Safety

The fake shells are in memory and execute no system commands. Run internet-facing sensors only on an isolated host that holds no real data, and only where your provider allows it.
