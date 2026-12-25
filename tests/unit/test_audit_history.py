"""Audit history must not retain submitted text or free-form detector output."""

import json
import unittest
from collections import deque
from unittest.mock import patch

from backend.core.metrics import MetricsCollector
from backend.detection.pipeline import DetectionPipeline
from backend.models.response_models import ThreatMatch


class AuditHistoryTests(unittest.TestCase):
    def setUp(self):
        self.history = deque(maxlen=100)
        self.metrics = MetricsCollector()
        history_patch = patch("backend.detection.pipeline.audit_history", self.history)
        metrics_patch = patch("backend.detection.pipeline.metrics", self.metrics)
        semantic_patch = patch("backend.detection.pipeline.SemanticDetector")
        for patcher in (history_patch, metrics_patch, semantic_patch):
            self.addCleanup(patcher.stop)
        history_patch.start()
        metrics_patch.start()
        self.semantic = semantic_patch.start().return_value
        self.semantic.detect.return_value = []
        self.pipeline = DetectionPipeline()

    def test_prompt_is_not_retained_even_for_an_allowed_scan(self):
        prompt = "Synthetic example marker"
        result = self.pipeline.scan(prompt)
        record = self.history[0]
        self.assertNotIn(prompt, json.dumps(record))
        self.assertEqual(record["prompt_preview"], "[not retained]")
        self.assertEqual(record["prompt_length"], len(prompt))
        self.assertEqual(record["request_id"], str(result.request_id))
        self.assertEqual(record["blocked"], result.blocked)
        self.assertEqual(record["threat_count"], 0)

    def test_detector_free_text_stays_out_of_history(self):
        marker = "Synthetic-only detector marker"
        self.semantic.detect.return_value = [
            ThreatMatch(
                attack_type="prompt_injection",
                confidence=0.9,
                severity="high",
                detection_layer="semantic",
                description=marker,
            ),
            ThreatMatch(
                attack_type=marker,
                confidence=0.8,
                severity="medium",
                detection_layer=marker,
                description=marker,
            ),
        ]
        result = self.pipeline.scan("Synthetic example")
        record = self.history[0]
        self.assertNotIn(marker, json.dumps(record))
        self.assertEqual(record["threat_count"], len(result.threats))
        self.assertEqual(record["risk_score"], result.risk_score)
        self.assertEqual(record["threats"][0], {
            "attack_type": "prompt_injection",
            "confidence": 0.9,
            "severity": "high",
            "detection_layer": "semantic",
            "description": "[not retained]",
        })
        self.assertEqual(record["threats"][1]["attack_type"], "unknown")
        self.assertEqual(record["threats"][1]["detection_layer"], "unknown")
        self.assertEqual(result.threats[0].description, marker)
        self.assertEqual(result.threats[1].attack_type, marker)


if __name__ == "__main__":
    unittest.main()
