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
RATE_WINDOW_SECONDS = 60
DEFAULT_RATE_LIMIT_PER_MINUTE = 60
DEFAULT_PREAUTH_RATE_LIMIT_PER_MINUTE = 120

_RATE_BUCKETS: dict[str, deque] = {}
_PREAUTH_BUCKETS: dict[str, deque] = {}
_RATE_LOCK = threading.Lock()


def _window_hit(buckets: dict[str, deque], key: str, limit: int) -> bool:
    """True if the limit is reached (reject the request with 429)."""
    now = time.time()
    with _RATE_LOCK:
        bucket = buckets.setdefault(key, deque())
        while bucket and now - bucket[0] >= RATE_WINDOW_SECONDS:
            bucket.popleft()
        if len(bucket) >= limit:
            return True
        bucket.append(now)
        return False


def _hashed_key(value: str) -> str:
    # token/IP never stored in plaintext as bucket key
    return hashlib.sha256(value.encode()).hexdigest()


def rate_limit_hit(token: str) -> bool:
    """True if the limit is reached (reject the request with 429).
    Limit per token via RATE_LIMIT_PER_MINUTE (default 60, 0 = off)."""
    limit = env_int("RATE_LIMIT_PER_MINUTE", DEFAULT_RATE_LIMIT_PER_MINUTE)
    if limit <= 0:
        return False
    return _window_hit(_RATE_BUCKETS, _hashed_key(token), limit)


def preauth_rate_limit_hit(client_ip: str) -> bool:
    """True if the pre-auth limit is reached (reject the request with 429).
    Limit per client IP via PREAUTH_RATE_LIMIT_PER_MINUTE (default 120, 0 = off).
    Runs BEFORE bearer auth so 401 floods cannot exhaust the process."""
    limit = env_int(
        "PREAUTH_RATE_LIMIT_PER_MINUTE", DEFAULT_PREAUTH_RATE_LIMIT_PER_MINUTE
    )
    if limit <= 0:
        return False
    return _window_hit(_PREAUTH_BUCKETS, _hashed_key(client_ip), limit)
