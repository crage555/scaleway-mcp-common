"""TTL cache, loading guard and blob source for lazily loaded data blobs
(e.g. KEV/EPSS indexes) with stale fallback. stdlib only."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict


class TTLCache:
    def __init__(self, ttl_s, maxsize=None):
        self.ttl_s = ttl_s
        self.maxsize = maxsize
        self._data = OrderedDict()

    def _fresh(self, ts, now):
        return now - ts < self.ttl_s

    def get(self, key):
        item = self._data.get(key)
        if item is not None and self._fresh(item[1], time.time()):
            return item[0]
        return None

    def get_any(self, key):
        item = self._data.get(key)
        if item is None:
            return None, False
        return item[0], not self._fresh(item[1], time.time())

    def set(self, key, value):
        self._data[key] = (value, time.time())
        self._data.move_to_end(key)
        if self.maxsize is not None:
            while len(self._data) > self.maxsize:
                self._data.popitem(last=False)

    def expire(self, key):
        item = self._data.get(key)
        if item is not None:
            self._data[key] = (item[0], 1.0)

    def clear(self):
        self._data.clear()

    def __contains__(self, key):
        return key in self._data

    def __len__(self):
        return len(self._data)


class LoadingGuard:
    """Keys currently being loaded (cold start); enter() returns False if the
    key is already loading, so duplicate loads raise instead of piling up.
    enter/exit are lock-guarded — the check-then-add would be racy without
    the lock (issue #49), silently degrading the duplicate-load protection."""

    def __init__(self):
        self._loading = set()
        self._lock = threading.Lock()

    def enter(self, key):
        with self._lock:
            if key in self._loading:
                return False
            self._loading.add(key)
            return True

    def exit(self, key):
        with self._lock:
            self._loading.discard(key)

    def __contains__(self, key):
        with self._lock:
            return key in self._loading


class SourceUnavailable(Exception):
    pass


class BlobSource:
    """Single-blob lazy source: one fetch+parse, TTL-cached, stale fallback, raises exc on cold-start failure."""

    def __init__(self, ttl_s, key, fetch_fn, parse_fn, exc=SourceUnavailable):
        self.cache = TTLCache(ttl_s)
        self.key = key
        self._fetch = fetch_fn
        self._parse = parse_fn
        self._exc = exc
        self._guard = LoadingGuard()

    def ensure(self):
        cached = self.cache.get(self.key)
        if cached is not None:
            return cached, False
        if not self._guard.enter(self.key):
            raise self._exc(f"{self.key} still loading, retry later")
        try:
            value = self._parse(self._fetch())
        except Exception:
            old, _stale = self.cache.get_any(self.key)
            if old is not None:
                return old, True
            raise self._exc(f"{self.key} not loaded yet") from None
        finally:
            self._guard.exit(self.key)
        self.cache.set(self.key, value)
        return value, False

    def peek(self):
        return self.cache.get_any(self.key)
