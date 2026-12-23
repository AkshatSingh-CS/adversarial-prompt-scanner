"""Offline checks of the scan API's Pydantic request contract."""

import unittest

from pydantic import ValidationError

from backend.models.request_models import BatchScanRequest, ScanRequest, settings


class ScanRequestTests(unittest.TestCase):
    def test_prompt_is_trimmed_and_defaults_are_populated(self):
        request = ScanRequest(prompt="  Summarize this text.  ")
        self.assertEqual(request.prompt, "Summarize this text.")
        self.assertEqual(request.language, "en")
        self.assertEqual(request.source, "api")
        self.assertEqual(request.scan_context, "chat")
        self.assertIsNotNone(request.timestamp.utcoffset())

    def test_blank_prompt_is_rejected(self):
        for prompt in ("", "   ", "\t\n"):
            with self.subTest(prompt=prompt), self.assertRaises(ValidationError):
                ScanRequest(prompt=prompt)

    def test_prompt_length_boundary(self):
        limit = settings.MAX_PROMPT_LENGTH
        self.assertEqual(len(ScanRequest(prompt="x" * limit).prompt), limit)
        with self.assertRaises(ValidationError):
            ScanRequest(prompt="x" * (limit + 1))

    def test_unknown_field_and_invalid_context_are_rejected(self):
        for fields in (
            {"unexpected": True},
            {"source": "unknown"},
            {"scan_context": "unknown"},
            {"language": "x"},
        ):
            with self.subTest(fields=fields), self.assertRaises(ValidationError):
                ScanRequest(prompt="Sample", **fields)

    def test_request_metadata_and_identifiers_are_independent(self):
        first = ScanRequest(prompt="First")
        second = ScanRequest(prompt="Second")
        first.metadata["test"] = True
        self.assertEqual(second.metadata, {})
        self.assertNotEqual(first.request_id, second.request_id)

    def test_assignment_still_validates_prompt(self):
        request = ScanRequest(prompt="Sample")
        with self.assertRaises(ValidationError):
            request.prompt = "  "
        self.assertEqual(request.prompt, "Sample")


class BatchScanRequestTests(unittest.TestCase):
    def test_empty_batch_is_rejected(self):
        with self.assertRaises(ValidationError):
            BatchScanRequest(requests=[])

    def test_nested_request_is_validated(self):
        with self.assertRaises(ValidationError):
            BatchScanRequest(requests=[{"prompt": "Valid"}, {"prompt": " "}])

    def test_nested_request_is_normalized(self):
        batch = BatchScanRequest(requests=[{"prompt": " Sample "}])
        self.assertIsInstance(batch.requests[0], ScanRequest)
        self.assertEqual(batch.requests[0].prompt, "Sample")


if __name__ == "__main__":
    unittest.main()
