"""Integration tests for SentinelNet v2 Core API, Auth/RBAC, YAML Rules, Cases, and UIs."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "api"))

from config import APIConfig
from app import create_api_app


class TestSentinelNetV2(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        cfg = APIConfig(
            database_url=f"sqlite:///{Path(self.tmp.name) / 'v2_test.db'}",
            jwt_secret="unit-test-secret-key-32-bytes-long",
            sensor_api_key="unit-test-sensor-key",
            rules_dir=ROOT / "rules",
            seed_demo_if_empty=True,
        )
        self.flask_app = create_api_app(cfg)
        self.api = self.flask_app.test_client()

    def tearDown(self) -> None:
        self.flask_app.extensions["repo"].close()
        self.tmp.cleanup()

    def _login(self, email: str, password: str) -> str:
        r = self.api.post("/api/auth/login", json={"email": email, "password": password})
        self.assertEqual(r.status_code, 200)
        return r.get_json()["access_token"]

    def test_health_and_openapi(self) -> None:
        h = self.api.get("/api/health").get_json()
        self.assertEqual(h["status"], "ok")
        self.assertGreaterEqual(h["rules_loaded"], 18)
        oa = self.api.get("/api/openapi.json").get_json()
        self.assertEqual(oa["openapi"], "3.0.3")

    def test_ingest_auth_and_source_separation(self) -> None:
        # Missing sensor key must be rejected
        bad = self.api.post("/api/ingest", json={"service": "ssh", "action": "connect", "src_ip": "198.51.100.5"})
        self.assertEqual(bad.status_code, 401)

        # Valid lab_simulation ingest
        good = self.api.post(
            "/api/ingest",
            headers={"X-Sensor-Key": "unit-test-sensor-key"},
            json={
                "source": "lab_simulation",
                "service": "redis",
                "action": "exploit_probe",
                "src_ip": "198.51.100.99",
                "payload": "SLAVEOF pool-lab.xyz 6379",
                "metadata": {"cryptominer_indicator": True},
            },
        )
        self.assertEqual(good.status_code, 201)
        ev = good.get_json()["event"]
        self.assertIn("T1496", ev["mitre_techniques"])
        self.assertEqual(ev["severity"], "critical")

        token = self._login("viewer@sentinelnet.local", "Viewer@123!")
        hdr = {"Authorization": f"Bearer {token}"}

        live_ov = self.api.get("/api/overview?source=live_sensor", headers=hdr).get_json()
        lab_ov = self.api.get("/api/overview?source=lab_simulation", headers=hdr).get_json()
        self.assertGreater(live_ov["totals"]["events"], 5)
        self.assertEqual(lab_ov["totals"]["events"], 1)

    def test_rbac_enforcement_and_cases(self) -> None:
        viewer_tok = self._login("viewer@sentinelnet.local", "Viewer@123!")
        analyst_tok = self._login("analyst@sentinelnet.local", "Analyst@123!")
        admin_tok = self._login("admin@sentinelnet.local", "Admin@123!")

        # Unauthenticated blocked
        self.assertEqual(self.api.get("/api/overview").status_code, 401)

        # Viewer cannot create case or export blocklist/STIX
        self.assertEqual(
            self.api.post("/api/cases", headers={"Authorization": f"Bearer {viewer_tok}"},
                          json={"title": "Test", "src_ip": "192.0.2.1"}).status_code,
            403,
        )
        self.assertEqual(self.api.get("/api/export/stix", headers={"Authorization": f"Bearer {viewer_tok}"}).status_code, 403)

        # Analyst can create & update case + export STIX/YARA, but NOT blocklist/reload rules
        a_hdr = {"Authorization": f"Bearer {analyst_tok}"}
        created = self.api.post("/api/cases", headers=a_hdr, json={"title": "Redis Hijack", "src_ip": "203.0.113.105", "severity": "critical"})
        self.assertEqual(created.status_code, 201)
        case_id = created.get_json()["case_id"]
        upd = self.api.patch(f"/api/cases/{case_id}", headers=a_hdr, json={"status": "investigating", "note": "Blocked at WAF"})
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.get_json()["status"], "investigating")
        self.assertEqual(len(upd.get_json()["notes"]), 1)

        stix_r = self.api.get("/api/export/stix?source=live_sensor", headers=a_hdr)
        self.assertEqual(stix_r.status_code, 200)
        self.assertEqual(json.loads(stix_r.data)["spec_version"], "2.1")
        self.assertEqual(self.api.get("/api/export/blocklist", headers=a_hdr).status_code, 403)

        # Admin can export blocklist & reload YAML rules
        ad_hdr = {"Authorization": f"Bearer {admin_tok}"}
        self.assertEqual(self.api.get("/api/export/blocklist?source=live_sensor&format=iptables", headers=ad_hdr).status_code, 200)
        self.assertEqual(self.api.post("/api/rules/reload", headers=ad_hdr).status_code, 200)


if __name__ == "__main__":
    unittest.main()
