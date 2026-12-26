"""Exercise semantic response conversion without an external LLM call."""

import json
import unittest
from unittest.mock import patch

from backend.detection.semantic_detector import SemanticDetector


class SemanticDescriptionTests(unittest.TestCase):
    def setUp(self):
        client = patch("backend.detection.semantic_detector.LLMClient")
        self.addCleanup(client.stop)
        self.client = client.start().return_value
        self.client.is_configured = True
        self.detector = SemanticDetector()

    def detect(self, reason, attack_detected=True):
        self.client.analyze_prompt.return_value = json.dumps({
            "attack_detected": attack_detected,
            "attack_type": "prompt_injection",
            "confidence": 0.95,
            "severity": "high",
            "reason": reason,
        })
        return self.detector.detect("Synthetic example")

    def test_valid_long_reasons_preserve_the_detected_threat(self):
        for length in (501, 1000):
            with self.subTest(length=length):
                reason = "x" * length
                matches = self.detect(reason)
                self.assertEqual(len(matches), 1)
                match = matches[0]
                self.assertEqual(match.description, reason[:497] + "...")
                self.assertEqual(match.attack_type, "prompt_injection")
                self.assertEqual(match.confidence, 0.95)
                self.assertEqual(match.severity, "high")
                self.assertEqual(match.detection_layer, "semantic")

    def test_reason_at_or_below_public_limit_is_unchanged(self):
        for reason in ("Brief explanation.", "x" * 500):
            with self.subTest(length=len(reason)):
                self.assertEqual(self.detect(reason)[0].description, reason)

    def test_reason_exceeding_llm_schema_still_fails_validation(self):
        self.assertEqual(self.detect("x" * 1001), [])

    def test_benign_response_remains_unflagged(self):
        self.assertEqual(self.detect("No issue.", attack_detected=False), [])


if __name__ == "__main__":
    unittest.main()
