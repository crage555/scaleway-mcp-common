"""In-memory sliding-window rate limits: per token (only after auth) and
pre-auth per client IP (protects fail-closed/public mode from 401 floods)."""

from __future__ import annotations

import hashlib
import threading
import time
from collections import deque

from .validate import env_int

# Rate limit: in-memory sliding window per function instance (reset on
# maxScale>1 or cold start) -> burst protection, not a hard quota.
# - per token ONLY after successful auth: RATE_LIMIT_PER_MINUTE (default 60)
# - pre-auth per client IP BEFORE auth: PREAUTH_RATE_LIMIT_PER_MINUTE (default 120)
# - 0 disables the respective limit.
# - RATE_LIMIT_MAX_BUCKETS caps the bucket tables (issue #39): an attacker
#   cycling keys (e.g. fake X-Forwarded-For values) cannot grow the tables
#   unboundedly; inactive buckets are swept and the oldest entries evicted.
RATE_WINDOW_SECONDS = 60
DEFAULT_RATE_LIMIT_PER_MINUTE = 60
DEFAULT_PREAUTH_RATE_LIMIT_PER_MINUTE = 120
DEFAULT_MAX_BUCKETS = 10_000

_RATE_BUCKETS: dict[str, deque] = {}
_PREAUTH_BUCKETS: dict[str, deque] = {}
_RATE_LOCK = threading.Lock()


def _sweep(buckets: dict[str, deque], now: float, max_buckets: int) -> None:
    """Make room for a new key (issue #39): first drop inactive buckets (all
    entries outside the window), then evict the oldest-inserted ones until
    the table is below the cap. dict keeps insertion order, so next(iter())
    is the oldest key; periodically touched keys keep their original slot,
    making this an approximation of oldest-active eviction."""
    if len(buckets) < max_buckets:
        return
    for key in [
        k for k, b in buckets.items() if b and now - b[-1] >= RATE_WINDOW_SECONDS
    ]:
        del buckets[key]
        if len(buckets) < max_buckets:
            return
    while len(buckets) >= max_buckets:
        del buckets[next(iter(buckets))]


def _window_hit(
    buckets: dict[str, deque], key: str, limit: int, cost: int = 1
) -> bool:
    """True if the limit is reached (reject the request with 429)."""
    if cost < 1:
        return False
    now = time.time()
    with _RATE_LOCK:
        bucket = buckets.get(key)
        if bucket is None:
            # the bucket cap is only needed when a NEW key arrives — read
            # it there, not on every request (hot-path micro-optimization)
            max_buckets = env_int("RATE_LIMIT_MAX_BUCKETS", DEFAULT_MAX_BUCKETS)
            if max_buckets < 1:
                max_buckets = 1
            _sweep(buckets, now, max_buckets)
            bucket = buckets[key] = deque()
        while bucket and now - bucket[0] >= RATE_WINDOW_SECONDS:
            bucket.popleft()
        if len(bucket) + cost > limit:
            return True
        bucket.extend([now] * cost)
        return False


def _hashed_key(value: str) -> str:
    # token/IP never stored in plaintext as bucket key
    return hashlib.sha256(value.encode()).hexdigest()


def rate_limit_hit(token: str, cost: int = 1) -> bool:
    """True if the limit is reached (reject the request with 429).
    Limit per token via RATE_LIMIT_PER_MINUTE (default 60, 0 = off)."""
    limit = env_int("RATE_LIMIT_PER_MINUTE", DEFAULT_RATE_LIMIT_PER_MINUTE)
    if limit <= 0:
        return False
    return _window_hit(_RATE_BUCKETS, _hashed_key(token), limit, cost)


def preauth_rate_limit_hit(client_ip: str, cost: int = 1) -> bool:
    """True if the pre-auth limit is reached (reject the request with 429).
    Limit per client IP via PREAUTH_RATE_LIMIT_PER_MINUTE (default 120, 0 = off).
    Runs BEFORE bearer auth so 401 floods cannot exhaust the process."""
    limit = env_int(
        "PREAUTH_RATE_LIMIT_PER_MINUTE", DEFAULT_PREAUTH_RATE_LIMIT_PER_MINUTE
    )
    if limit <= 0:
        return False
    return _window_hit(_PREAUTH_BUCKETS, _hashed_key(client_ip), limit, cost)
