"""In-memory Sliding-Window-Rate-Limits: pro Token (nur nach Auth) und
pre-auth pro Client-IP (schuetzt fail-closed/public-Modus vor 401-Floods)."""

from __future__ import annotations

import hashlib
import threading
import time
from collections import deque

from .validate import env_int

# Rate-Limit: in-memory Sliding Window, pro Function-Instanz (bei maxScale>1
# bzw. Kaltstart reset) -> Burst-Schutz, keine harte Quote.
# - pro Token NUR nach erfolgreicher Auth: RATE_LIMIT_PER_MINUTE (Default 60)
# - pre-auth pro Client-IP VOR der Auth: PREAUTH_RATE_LIMIT_PER_MINUTE (Default 120)
# - je 0 deaktiviert das jeweilige Limit.
RATE_WINDOW_SECONDS = 60
DEFAULT_RATE_LIMIT_PER_MINUTE = 60
DEFAULT_PREAUTH_RATE_LIMIT_PER_MINUTE = 120

_RATE_BUCKETS: dict[str, deque] = {}
_PREAUTH_BUCKETS: dict[str, deque] = {}
_RATE_LOCK = threading.Lock()


def _window_hit(buckets: dict[str, deque], key: str, limit: int) -> bool:
    """True, wenn das Limit erreicht ist (Request mit 429 ablehnen)."""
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
    # Token/IP nicht im Klartext als Bucket-Key
    return hashlib.sha256(value.encode()).hexdigest()


def rate_limit_hit(token: str) -> bool:
    """True, wenn das Limit erreicht ist (Request mit 429 ablehnen).
    Limit pro Token via RATE_LIMIT_PER_MINUTE (Default 60, 0 = aus)."""
    limit = env_int("RATE_LIMIT_PER_MINUTE", DEFAULT_RATE_LIMIT_PER_MINUTE)
    if limit <= 0:
        return False
    return _window_hit(_RATE_BUCKETS, _hashed_key(token), limit)


def preauth_rate_limit_hit(client_ip: str) -> bool:
    """True, wenn das pre-auth Limit erreicht ist (Request mit 429 ablehnen).
    Limit pro Client-IP via PREAUTH_RATE_LIMIT_PER_MINUTE (Default 120, 0 = aus).
    Greift VOR der Bearer-Auth, damit 401-Floods den Prozess nicht auslasten."""
    limit = env_int(
        "PREAUTH_RATE_LIMIT_PER_MINUTE", DEFAULT_PREAUTH_RATE_LIMIT_PER_MINUTE
    )
    if limit <= 0:
        return False
    return _window_hit(_PREAUTH_BUCKETS, _hashed_key(client_ip), limit)
