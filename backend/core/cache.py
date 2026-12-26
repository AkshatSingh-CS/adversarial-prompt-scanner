"""
Simple in-memory cache with TTL support.

Expiry uses a monotonic clock so system clock corrections cannot change TTLs.
Entries are removed when read after expiry or when size() is called.

This cache is intended for:
- Prompt hash caching
- Semantic inference caching
- Temporary security state

Later it can be replaced by Redis without changing
the rest of the application.
"""

from __future__ import annotations

import math
import time
from threading import RLock
from typing import Any


class MemoryCache:
    """Simple TTL cache."""

    def __init__(self) -> None:
        self._cache: dict[str, tuple[Any, float]] = {}
        self._lock = RLock()

    def set(
        self,
        key: str,
        value: Any,
        ttl: float = 300,
    ) -> None:
        """
        Store an item in the cache.

        Args:
            key: Cache key.
            value: Cached value.
            ttl: Finite time-to-live in seconds (nonpositive expires immediately).

        Raises:
            ValueError: if the TTL cannot produce a finite expiry.
        """
        with self._lock:
            try:
                expiry = time.monotonic() + ttl
            except OverflowError as error:
                raise ValueError("TTL must produce a finite expiry") from error
            if not math.isfinite(expiry):
                raise ValueError("TTL must produce a finite expiry")
            self._cache[key] = (value, expiry)

    def get(self, key: str) -> Any | None:
        """
        Retrieve an item from the cache.

        Returns:
            Cached value or None if missing/expired.
        """
        with self._lock:
            item = self._cache.get(key)

            if item is None:
                return None

            value, expiry = item

            if expiry <= time.monotonic():
                del self._cache[key]
                return None

            return value

    def delete(self, key: str) -> None:
        """Delete an item from the cache."""
        with self._lock:
            self._cache.pop(key, None)

    def clear(self) -> None:
        """Clear all cache entries."""
        with self._lock:
            self._cache.clear()

    def size(self) -> int:
        """Return the number of active cache entries."""
        with self._lock:
            now = time.monotonic()
            expired = [key for key, (_, expiry) in self._cache.items() if expiry <= now]
            for key in expired:
                del self._cache[key]
            return len(self._cache)


cache = MemoryCache()
