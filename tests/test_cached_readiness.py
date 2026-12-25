"""Issue #67, part 3: cached_readiness — TTL-cached health probe wrapper
(behavior identical to the hub's mcp_common/readiness.py implementation)."""

import scw_mcp.cache as cache_mod
from scw_mcp import cached_readiness, reset_readiness_cache


class Clock:
    """Fake monotonic clock; cache.py reads time.monotonic() per call."""

    def __init__(self):
        self.t = 1000.0

    def monotonic(self):
        return self.t


def setup_function():
    reset_readiness_cache()


def _install_clock(monkeypatch):
    clock = Clock()
    monkeypatch.setattr(cache_mod.time, "monotonic", clock.monotonic)
    return clock


def test_probe_runs_once_per_ttl(monkeypatch):
    clock = _install_clock(monkeypatch)
    calls = []

    def probe():
        calls.append(1)
        return {"ready": True, "auth_ok": True}

    r1 = cached_readiness("dav", probe, ttl_s=30)
    clock.t += 10
    r2 = cached_readiness("dav", probe, ttl_s=30)
    assert r1 == r2 == {"ready": True, "auth_ok": True}
    assert len(calls) == 1  # within TTL: cached, no re-probe


def test_probe_reruns_after_ttl(monkeypatch):
    clock = _install_clock(monkeypatch)
    calls = []

    def probe():
        calls.append(1)
        return {"ready": True}

    cached_readiness("imap", probe, ttl_s=30)
    clock.t += 31  # past the TTL window
    r = cached_readiness("imap", probe, ttl_s=30)
    assert r == {"ready": True}
    assert len(calls) == 2


def test_ttl_clamped_to_one_second(monkeypatch):
    """ttl_s=0 or negative still caches for 1s (max(1, ttl_s)) — a probe
    storm cannot hammer the backend."""
    clock = _install_clock(monkeypatch)
    calls = []

    def probe():
        calls.append(1)
        return {"ready": True}

    cached_readiness("smtp", probe, ttl_s=0)
    clock.t += 0.5
    cached_readiness("smtp", probe, ttl_s=0)
    assert len(calls) == 1
    clock.t += 1.0
    cached_readiness("smtp", probe, ttl_s=0)
    assert len(calls) == 2


def test_probe_failure_degrades_to_not_ready(monkeypatch, caplog):
    """A raising probe never raises into /health: {"ready": False}, and the
    log names only the exception *type* — no messages/hosts leak."""
    _install_clock(monkeypatch)

    def probe():
        raise RuntimeError("backend host down: internal.example.com")

    r = cached_readiness("api", probe, ttl_s=30)
    assert r == {"ready": False}
    probe_logs = [m for m in caplog.messages if "readiness probe api failed" in m]
    assert probe_logs == ["readiness probe api failed: RuntimeError"]
    assert "internal.example.com" not in caplog.text


def test_field_filtering_only_bools_and_error_kind(monkeypatch):
    """Only ready + bool fields (plus a short error_kind label) survive —
    strings/paths from the probe never reach the public /health."""
    _install_clock(monkeypatch)

    def probe():
        return {
            "ready": True,
            "auth_ok": True,
            "timeout": False,
            "host": "internal.example.com",  # dropped: string
            "count": 5,  # dropped: not a bool
            "error_kind": "auth",  # kept: short label
        }

    r = cached_readiness("dav", probe, ttl_s=30)
    assert r == {"ready": True, "auth_ok": True, "timeout": False, "error_kind": "auth"}


def test_defaults_and_coercion(monkeypatch):
    _install_clock(monkeypatch)

    # empty probe result -> ready defaults to True
    assert cached_readiness("a", lambda: {}, ttl_s=30) == {"ready": True}
    # None result -> treated as {}
    assert cached_readiness("b", lambda: None, ttl_s=30) == {"ready": True}
    # non-bool ready coerced to bool
    assert cached_readiness("c", lambda: {"ready": "yes"}, ttl_s=30) == {"ready": True}
    assert cached_readiness("d", lambda: {"ready": ""}, ttl_s=30) == {"ready": False}


def test_reset_clears_the_cache(monkeypatch):
    clock = _install_clock(monkeypatch)
    calls = []

    def probe():
        calls.append(1)
        return {"ready": True}

    cached_readiness("kev", probe, ttl_s=30)
    clock.t += 0.1  # well within TTL
    reset_readiness_cache()
    cached_readiness("kev", probe, ttl_s=30)
    assert len(calls) == 2  # cache was gone -> re-probe


def test_keys_are_cached_independently(monkeypatch):
    _install_clock(monkeypatch)
    cached_readiness("x", lambda: {"ready": True}, ttl_s=30)
    r = cached_readiness("y", lambda: {"ready": False}, ttl_s=30)
    assert r == {"ready": False}
