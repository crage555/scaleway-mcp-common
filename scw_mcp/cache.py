"""TTL cache, loading guard, blob source and source registry for lazily
loaded data blobs (e.g. KEV/EPSS indexes) with stale fallback, plus the
transient-failure exception base. stdlib only."""

from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict


class TTLCache:
    """Lock-guarded like LoadingGuard and the readiness cache (the issue #49
    check-then-act lesson): BlobSource reaches the cache from multiple
    threads, and an unguarded OrderedDict can raise KeyError inside the
    eviction loop under load (security review round 2)."""

    def __init__(self, ttl_s, maxsize=None):
        self.ttl_s = ttl_s
        self.maxsize = maxsize
        self._data = OrderedDict()
        self._lock = threading.Lock()

    def _fresh(self, ts, now):
        return now - ts < self.ttl_s

    def get(self, key):
        with self._lock:
            item = self._data.get(key)
            if item is not None and self._fresh(item[1], time.time()):
                return item[0]
            return None

    def get_any(self, key):
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return None, False
            return item[0], not self._fresh(item[1], time.time())

    def get_entry(self, key):
        """Fresh (value, ts) entry or None — unlike get(), a cached None
        VALUE is distinguishable from a miss (BlobSource relies on this)."""
        with self._lock:
            item = self._data.get(key)
            if item is not None and self._fresh(item[1], time.time()):
                return item
            return None

    def set(self, key, value):
        with self._lock:
            self._data[key] = (value, time.time())
            self._data.move_to_end(key)
            if self.maxsize is not None:
                while len(self._data) > self.maxsize:
                    self._data.popitem(last=False)

    def expire(self, key):
        with self._lock:
            item = self._data.get(key)
            if item is not None:
                # 1.0 = unix epoch: always stale, regardless of ttl_s
                self._data[key] = (item[0], 1.0)

    def clear(self):
        with self._lock:
            self._data.clear()

    def __contains__(self, key):
        with self._lock:
            return key in self._data

    def __len__(self):
        with self._lock:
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


class BackendUnavailable(RuntimeError):
    """Transient backend failure — the scw_mcp gateway maps this class (and
    subclasses) via `unavailable_exceptions=...` to HTTP 503 + Retry-After,
    checked before tool_error_classes, so MCP clients back off instead of
    treating the error as permanent (-32000 / HTTP 200). Permanent errors
    (HTTP 4xx, auth errors, protocol-level errors) stay RuntimeError ->
    -32000."""


class SourceUnavailable(BackendUnavailable):
    """Blob source not loaded (cold start / still loading / first fetch
    failed). A BackendUnavailable: the gateway maps it to 503 + Retry-After
    via unavailable_exceptions."""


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
        entry = self.cache.get_entry(self.key)
        if entry is not None:
            return entry[0], False
        if not self._guard.enter(self.key):
            raise self._exc(f"{self.key} still loading, retry later")
        try:
            value = self._parse(self._fetch())
            # cache.set INSIDE the guard (security review round 2): the old
            # code released the guard before storing, so a second thread in
            # that window re-loaded the same blob. A legitimate None from
            # parse_fn is cached and returned — it no longer loops forever
            # (get() could not distinguish a cached None from a miss).
            self.cache.set(self.key, value)
        except Exception:
            old, _stale = self.cache.get_any(self.key)
            if old is not None:
                return old, True
            raise self._exc(f"{self.key} not loaded yet") from None
        finally:
            self._guard.exit(self.key)
        return value, False

    def peek(self):
        return self.cache.get_any(self.key)


# Source registry (issue #67): thin glue over the cache primitives above.
# Consumers register their upstream blob sources once; the registry collects
# the per-source exception classes for the handler's 503 mapping and builds
# the /health sources map, so health shape and 503 wiring stay identical
# across consumers.
_REGISTRY: dict = {}


def register_blob_source(
    key, ttl_s, fetch_fn, parse_fn, label, exc, status_fn, blob_key=None
):
    """Create + register a BlobSource. `key` is the /health name, `blob_key`
    the internal cache key (kept stable for tests)."""
    if key in _REGISTRY:
        raise ValueError(f"duplicate blob source {key!r}")
    src = BlobSource(ttl_s, blob_key or key, fetch_fn, parse_fn, exc=exc)
    _REGISTRY[key] = {"label": label, "exc": exc, "src": src, "status_fn": status_fn}
    return src


def unavailable_exceptions():
    """All registered source exceptions, for the handler's 503 mapping."""
    return tuple(r["exc"] for r in _REGISTRY.values())


def health_sources():
    """{key: status} for /health, built from the registry."""
    return {key: r["status_fn"]() for key, r in _REGISTRY.items()}


def _reset_registry():
    """For tests only."""
    _REGISTRY.clear()


# Readiness probing with a TTL cache (issue #67, part 3, from a consumer's
# mcp_common/readiness.py): a health probe never triggers a real backend
# action more than 1x/TTL, probe failures degrade to {"ready": False} and
# never raise into /health, and only ready + bool fields (plus an optional
# short error_kind label) are returned — no strings/hosts/paths leak via the
# public /health.
_readiness_cache: dict = {}
_readiness_lock = threading.Lock()
_rlog = logging.getLogger(__name__)


def cached_readiness(key, probe, ttl_s=None, default_ttl_s=30):
    """Run probe with a TTL cache; result = {"ready": bool, ...}.

    Cache reads/writes are lock-guarded (issue #49 lesson: check-then-act on
    shared state); the lock is NOT held while the probe runs, so a slow
    backend cannot block other keys — concurrent first calls may duplicate
    one probe, which is harmless for a health check."""
    if ttl_s is None:
        ttl_s = default_ttl_s
    now = time.monotonic()
    with _readiness_lock:
        ent = _readiness_cache.get(key)
    if ent is not None and ent[0] > now:
        return ent[1]
    try:
        result = dict(probe() or {})
    except Exception as e:
        _rlog.warning("readiness probe %s failed: %s", key, type(e).__name__)
        result = {"ready": False}
    clean = {"ready": bool(result.get("ready", True))}
    for k, v in result.items():
        if k != "ready" and isinstance(v, bool):
            clean[k] = v
    if isinstance(result.get("error_kind"), str):
        clean["error_kind"] = result["error_kind"]
    with _readiness_lock:
        _readiness_cache[key] = (now + max(1, ttl_s), clean)
    return clean


def reset_readiness_cache():
    """For tests only."""
    with _readiness_lock:
        _readiness_cache.clear()
