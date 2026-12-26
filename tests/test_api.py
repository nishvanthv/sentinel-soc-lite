import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

# The database URL is read at import time, so point it at a throwaway file first.
_directory = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ["DATABASE_URL"] = f"sqlite:///{_directory.name}/test.db"
os.environ["SENTINEL_API_KEY"] = "test-key"

from fastapi.testclient import TestClient  # noqa: E402

from src.api import app  # noqa: E402
from src.database import Base, engine  # noqa: E402

BASE = datetime(2026, 11, 5, 9, tzinfo=timezone.utc)


def event(seconds, username="admin", ip="192.0.2.1", status="FAILED"):
    return {"timestamp": (BASE + timedelta(seconds=seconds)).isoformat(), "username": username, "source_ip": ip, "status": status}


class ApiTests(unittest.TestCase):
    def setUp(self):
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)
        self.client = TestClient(app, headers={"X-API-Key": "test-key"})

    def tearDown(self):
        engine.dispose()

    def ingest(self, *events):
        response = self.client.post("/api/v1/events/ingest", json={"events": list(events)})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def rules(self):
        return sorted(a["rule_id"] for a in self.client.get("/api/v1/alerts").json())

    def test_key_is_required_everywhere_but_health(self):
        anonymous = TestClient(app)
        self.assertEqual(anonymous.get("/health").status_code, 200)
        for path in ("summary", "alerts", "incidents"):
            self.assertEqual(anonymous.get(f"/api/v1/{path}").status_code, 401)
            self.assertEqual(anonymous.get(f"/api/v1/{path}", headers={"X-API-Key": "wrong"}).status_code, 401)

    def test_unconfigured_server_refuses_requests(self):
        saved = os.environ.pop("SENTINEL_API_KEY")
        try:
            self.assertEqual(self.client.get("/api/v1/summary").status_code, 503)
        finally:
            os.environ["SENTINEL_API_KEY"] = saved

    def test_brute_force_split_over_requests_is_detected_once(self):
        created = [self.ingest(event(i * 20))["alerts_created"] for i in range(8)]
        self.assertEqual(created, [0, 0, 0, 0, 1, 0, 0, 0])
        self.assertEqual(self.rules(), ["AUTH-BRUTE-FORCE"])

    def test_resending_a_batch_creates_no_second_alert(self):
        batch = [event(i * 20, username=f"user{i}") for i in range(5)]
        self.ingest(*batch)
        before = self.rules()
        self.ingest(*batch)
        self.assertEqual(self.rules(), before)

    def test_success_after_failures_is_critical(self):
        self.ingest(*[event(i * 20) for i in range(5)], event(120, status="SUCCESS"))
        alerts = self.client.get("/api/v1/alerts").json()
        self.assertEqual([(a["rule_id"], a["severity"]) for a in alerts], [("AUTH-SUCCESS-AFTER-FAILURES", "CRITICAL")])

    def test_two_accounts_under_distributed_attack_get_separate_alerts(self):
        for user in ("alice", "bob"):
            self.ingest(*[event(i * 20, username=user, ip=f"198.51.100.{i + (50 if user == 'bob' else 1)}") for i in range(5)])
        self.assertEqual(self.rules(), ["AUTH-DISTRIBUTED-BRUTE"] * 2)

    def test_offsets_are_normalised_to_utc(self):
        ist = timezone(timedelta(hours=5, minutes=30))
        for i in range(5):
            stamp = BASE + timedelta(seconds=i * 20)
            row = event(0)
            row["timestamp"] = (stamp.astimezone(ist) if i % 2 else stamp).isoformat()
            self.ingest(row)
        self.assertEqual(self.rules(), ["AUTH-BRUTE-FORCE"])

    def test_invalid_input_is_rejected(self):
        for change in ({"source_ip": "999.1.1.1"}, {"status": "MAYBE"}, {"timestamp": "2026-11-05T09:00:00"}, {"username": ""}):
            response = self.client.post("/api/v1/events/ingest", json={"events": [{**event(0), **change}]})
            self.assertEqual(response.status_code, 422, change)

    def test_incident_can_be_triaged(self):
        self.ingest(*[event(i * 20) for i in range(5)])
        incident = self.client.get("/api/v1/incidents").json()[0]
        url = f"/api/v1/incidents/{incident['id']}"
        self.assertEqual(self.client.patch(url, json={"status": "RESOLVED"}).json()["status"], "RESOLVED")
        self.assertEqual(self.client.get("/api/v1/summary").json()["incidents_open"], 0)
        self.assertEqual(self.client.patch(url, json={"status": "DELETED"}).status_code, 422)


if __name__ == "__main__":
    unittest.main()
