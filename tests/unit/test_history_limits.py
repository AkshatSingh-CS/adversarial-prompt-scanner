"""Contract tests for the history endpoint without performing scans."""

from collections import deque
from unittest import TestCase
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.api.routes.metrics import router


class HistoryLimitTests(TestCase):
    def setUp(self):
        app = FastAPI()
        app.include_router(router)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        self.records = [{"request_id": str(i)} for i in range(60, 0, -1)]
        patcher = patch(
            "backend.api.routes.metrics.audit_history",
            deque(self.records, maxlen=100),
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_default_and_positive_limits_preserve_newest_first_order(self):
        response = self.client.get("/metrics/history")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), self.records[:50])
        response = self.client.get("/metrics/history", params={"limit": 2})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), self.records[:2])

    def test_zero_and_limits_larger_than_available_history(self):
        for limit, expected in [(0, []), (1000, self.records)]:
            with self.subTest(limit=limit):
                response = self.client.get("/metrics/history", params={"limit": limit})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json(), expected)

    def test_negative_and_noninteger_limits_are_rejected(self):
        for limit in (-1, -50, "1.5", "many"):
            with self.subTest(limit=limit):
                response = self.client.get("/metrics/history", params={"limit": limit})
                self.assertEqual(response.status_code, 422)
                self.assertEqual(response.json()["detail"][0]["loc"], ["query", "limit"])
