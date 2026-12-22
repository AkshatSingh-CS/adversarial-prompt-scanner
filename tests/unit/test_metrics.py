"""Isolated tests for the in-memory metrics collector (no external services)."""

import unittest

from backend.core.metrics import MetricsCollector


class MetricsCollectorTests(unittest.TestCase):
    def test_new_collector_starts_empty(self):
        self.assertEqual(
            MetricsCollector().snapshot(),
            {"requests": 0, "blocked": 0, "allowed": 0, "layer_hits": {}},
        )

    def test_counts_requests_outcomes_and_repeated_layer_hits(self):
        collector = MetricsCollector()
        for _ in range(3):
            collector.increment_requests()
        collector.increment_blocked()
        collector.increment_allowed()
        collector.increment_allowed()
        collector.record_layer_hit("regex")
        collector.record_layer_hit("regex")
        collector.record_layer_hit("semantic")

        self.assertEqual(
            collector.snapshot(),
            {
                "requests": 3,
                "blocked": 1,
                "allowed": 2,
                "layer_hits": {"regex": 2, "semantic": 1},
            },
        )

    def test_snapshots_do_not_alias_live_state(self):
        collector = MetricsCollector()
        collector.record_layer_hit("regex")
        first = collector.snapshot()
        collector.record_layer_hit("regex")
        self.assertEqual(first["layer_hits"]["regex"], 1)
        first["layer_hits"]["regex"] = 999
        first["requests"] = 999
        self.assertEqual(collector.snapshot()["layer_hits"]["regex"], 2)
        self.assertEqual(collector.snapshot()["requests"], 0)

    def test_collectors_have_independent_state(self):
        first, second = MetricsCollector(), MetricsCollector()
        first.increment_requests()
        first.record_layer_hit("regex")
        self.assertEqual(second.snapshot()["requests"], 0)
        self.assertEqual(second.snapshot()["layer_hits"], {})


if __name__ == "__main__":
    unittest.main()
