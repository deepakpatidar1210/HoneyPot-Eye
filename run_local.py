"""One-command local launcher starting all 4 separated SentinelNet v2 services.

Starts:
  1. Core Collector API     -> http://127.0.0.1:8000  (/api/openapi.json)
  2. Isolated Sensors (x6)  -> 127.0.0.1:2222,8080,2121,4450,3307,6380
  3. Blue-Team SOC Website  -> http://127.0.0.1:5001  (Login: admin@sentinelnet.local / Admin@123!)
  4. Lab Portal Website     -> http://127.0.0.1:5002  (Separate Attacker-View Sandbox)
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main() -> None:
    env = os.environ.copy()
    env.setdefault("API_COLLECTOR_URL", "http://127.0.0.1:8000")
    env.setdefault("PUBLIC_API_URL", "http://127.0.0.1:8000")
    env.setdefault("PUBLIC_SOC_URL", "http://127.0.0.1:5001")
    env.setdefault("PUBLIC_LAB_URL", "http://127.0.0.1:5002")
    env.setdefault("SENSOR_API_KEY", "dev-sensor-key-change-me")

    procs = [
        subprocess.Popen([sys.executable, str(ROOT / "services/api/app.py")], env=env),
        subprocess.Popen([sys.executable, str(ROOT / "services/soc_ui/app.py")], env=env),
        subprocess.Popen([sys.executable, str(ROOT / "services/lab_portal/app.py")], env=env),
    ]
    time.sleep(1.0)
    procs.append(subprocess.Popen([sys.executable, str(ROOT / "services/sensors/run_sensors.py")], env=env))

    print("\n=== SentinelNet v2 Running (4 Separate Services) ===")
    print("  Blue-Team SOC Website : http://127.0.0.1:5001  (admin@sentinelnet.local / Admin@123!)")
    print("  Lab Portal Website    : http://127.0.0.1:5002  (Attacker-View Sandbox)")
    print("  Core Collector API    : http://127.0.0.1:8000/api/openapi.json")
    print("  Press Ctrl+C to stop all services cleanly.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Stopping all SentinelNet v2 services...")
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    main()
