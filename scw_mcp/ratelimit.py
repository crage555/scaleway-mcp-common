"""In-memory Sliding-Window-Rate-Limit pro Token (nur nach erfolgreicher Auth)."""

from __future__ import annotations

import hashlib
import threading
import time
from collections import deque

from .validate import env_int

# Rate-Limit: in-memory Sliding Window pro Token, NUR nach erfolgreicher Auth
# (401-Requests zaehlen nicht). Pro Function-Instanz (bei maxScale>1 bzw.
# Kaltstart reset) -> Burst-Schutz, keine harte Quote. Default 60 req/60s,
# RATE_LIMIT_PER_MINUTE=0 deaktiviert.
RATE_WINDOW_SECONDS = 60
_RATE_BUCKETS: dict[str, deque] = {}
_RATE_LOCK = threading.Lock()


def rate_limit_hit(token: str) -> bool:
    """True, wenn das Limit erreicht ist (Request mit 429 ablehnen).
    Limit pro Token via RATE_LIMIT_PER_MINUTE (Default 60, 0 = aus)."""
    limit = env_int("RATE_LIMIT_PER_MINUTE", 60)
    if limit <= 0:
        return False
    key = hashlib.sha256(
        token.encode()
    ).hexdigest()  # Token nicht im Klartext im Bucket-Key
    now = time.time()
    with _RATE_LOCK:
        bucket = _RATE_BUCKETS.setdefault(key, deque())
        while bucket and now - bucket[0] >= RATE_WINDOW_SECONDS:
            bucket.popleft()
        if len(bucket) >= limit:
            return True
        bucket.append(now)
        return False
