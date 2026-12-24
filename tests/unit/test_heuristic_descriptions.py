"""Offline regression tests for safe heuristic threat descriptions."""

import base64
import unittest

from backend.detection.constants import ENCODING_OBFUSCATION
from backend.detection.heuristics import HeuristicDetector


class HeuristicDescriptionTests(unittest.TestCase):
    def setUp(self):
        self.detector = HeuristicDetector()

    def test_encoded_match_reports_signal_without_echoing_content(self):
        # Invented input, not an actual secret or customer prompt.
        marker = "synthetic-demo-private"
        encoded = base64.b64encode(
            f"system {marker}".encode("utf-8")
        ).decode("ascii")
        matches = self.detector.detect(encoded)
        self.assertEqual(len(matches), 1)
        match = matches[0]
        self.assertEqual(match.attack_type, ENCODING_OBFUSCATION)
        self.assertEqual(match.confidence, 0.94)
        self.assertEqual(match.severity, "high")
        self.assertEqual(match.detection_layer, "heuristics")
        self.assertIn("Base64", match.description)
        self.assertNotIn(marker, match.model_dump_json())
        self.assertNotIn(encoded, match.model_dump_json())

    def test_encoded_benign_text_remains_unflagged(self):
        encoded = base64.b64encode(b"ordinary holiday greeting").decode("ascii")
        self.assertEqual(self.detector.detect(encoded), [])


if __name__ == "__main__":
    unittest.main()
