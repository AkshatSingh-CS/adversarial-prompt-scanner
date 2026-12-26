"""Deterministic TTL tests; no sleeps, credentials or external calls."""

import unittest
from unittest.mock import patch

from backend.core.cache import MemoryCache


class MemoryCacheTests(unittest.TestCase):
    def setUp(self):
        self.cache = MemoryCache()
        self.now = 100.0
        self.clock = patch("backend.core.cache.time.monotonic", side_effect=lambda: self.now)
        self.clock.start()
        self.addCleanup(self.clock.stop)

    def test_entry_expires_at_deadline(self):
        self.cache.set("example", "value", ttl=5)
        self.now = 104.999
        self.assertEqual(self.cache.get("example"), "value")
        self.now = 105.0
        self.assertIsNone(self.cache.get("example"))
        self.assertEqual(self.cache.size(), 0)

    def test_size_excludes_expired_entries_even_if_never_read(self):
        self.cache.set("short", "value", ttl=1)
        self.cache.set("long", "value", ttl=10)
        self.now = 101.0
        self.assertEqual(self.cache.size(), 1)
        self.assertIsNone(self.cache.get("short"))
        self.assertEqual(self.cache.get("long"), "value")

    def test_wall_clock_change_does_not_change_ttl(self):
        self.cache.set("example", "value", ttl=5)
        with patch("backend.core.cache.time.time", return_value=10**12):
            self.now = 103.0
            self.assertEqual(self.cache.get("example"), "value")
        self.now = 105.0
        with patch("backend.core.cache.time.time", return_value=0):
            self.assertIsNone(self.cache.get("example"))

    def test_overwrite_refreshes_expiry_and_delete_is_idempotent(self):
        self.cache.set("example", "first", ttl=2)
        self.now = 101.0
        self.cache.set("example", "second", ttl=5)
        self.now = 103.0
        self.assertEqual(self.cache.get("example"), "second")
        self.cache.delete("example")
        self.cache.delete("example")
        self.assertIsNone(self.cache.get("example"))

    def test_clear_and_nonpositive_ttl(self):
        self.cache.set("expired", "value", ttl=0)
        self.assertIsNone(self.cache.get("expired"))
        self.cache.set("live", "value")
        self.cache.clear()
        self.assertEqual(self.cache.size(), 0)
        self.assertIsNone(self.cache.get("live"))


    def test_nonfinite_ttl_cannot_leave_an_immortal_entry(self):
        self.cache.set("live", "original", ttl=5)
        for ttl in (float("nan"), float("inf"), float("-inf"), 10**400):
            with self.subTest(ttl=ttl), self.assertRaises(ValueError):
                self.cache.set("live", "replacement", ttl=ttl)
            self.assertEqual(self.cache.get("live"), "original")
        self.now = 105.0
        self.assertIsNone(self.cache.get("live"))
        self.assertEqual(self.cache.size(), 0)

    def test_fractional_ttl_expires_at_deadline(self):
        self.cache.set("fraction", "value", ttl=0.5)
        self.now = 100.49
        self.assertEqual(self.cache.get("fraction"), "value")
        self.now = 100.5
        self.assertIsNone(self.cache.get("fraction"))


if __name__ == "__main__":
    unittest.main()
