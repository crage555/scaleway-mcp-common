"""Tests fuer scw_mcp.http (SSRF-Redirect-Schutz, fetch_urls) und scw_mcp.cache."""

import urllib.request

import pytest

from scw_mcp import (
    BlobSource,
    LoadingGuard,
    SameOriginRedirectHandler,
    SourceUnavailable,
    TTLCache,
    fetch_urls,
)
from scw_mcp import http as http_mod


def test_same_origin_redirect_handler_blocks_cross_origin():
    handler = SameOriginRedirectHandler()
    req = urllib.request.Request("https://dav.example.com/cal/")
    with pytest.raises(RuntimeError, match="fremde Origin"):
        handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/x")
    # gleiche Origin darf durch
    assert (
        handler.redirect_request(
            req, None, 302, "Found", {}, "https://dav.example.com/cal/other"
        )
        is not None
    )


def test_tls_context_hardened():
    assert http_mod.TLS_CONTEXT.minimum_version == http_mod.ssl.TLSVersion.TLSv1_2
    assert http_mod.TLS_CONTEXT.verify_mode == http_mod.ssl.CERT_REQUIRED


def test_fetch_urls_first_success_and_last_error(monkeypatch):
    calls = []

    def fake_open(url, timeout_s, data=None, headers=None):
        calls.append(url)
        if "bad" in url:
            raise OSError("boom")
        return _Resp(b"payload")

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    assert fetch_urls(["https://x/bad", "https://x/good"], 5) == b"payload"
    assert calls == ["https://x/bad", "https://x/good"]

    def always_fail(url, timeout_s, data=None, headers=None):
        raise OSError(f"fail {url}")

    monkeypatch.setattr(http_mod, "http_open", always_fail)
    with pytest.raises(OSError, match="fail https://x/bad"):
        fetch_urls(["https://x/bad"], 5, attempts=2, backoff_s=0)


class _Resp:
    def __init__(self, data):
        self._data = data

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_ttl_cache_expiry_and_maxsize(monkeypatch):
    cache = TTLCache(ttl_s=60, maxsize=2)
    cache.set("a", 1)
    assert cache.get("a") == 1
    assert "a" in cache and len(cache) == 1
    cache.expire("a")
    assert cache.get("a") is None
    assert cache.get_any("a") == (1, True)  # stale
    cache.set("b", 2)
    cache.set("c", 3)  # maxsize=2 -> a wird verdraengt
    assert "a" not in cache and len(cache) == 2


def test_loading_guard():
    guard = LoadingGuard()
    assert guard.enter("k") is True
    assert guard.enter("k") is False  # laedt bereits
    assert "k" in guard
    guard.exit("k")
    assert guard.enter("k") is True


def test_blob_source_cold_start_stale_and_loading():
    state = {"fail": True}
    src = BlobSource(
        ttl_s=60,
        key="kev",
        fetch_fn=lambda: (
            (_ for _ in ()).throw(OSError("down")) if state["fail"] else b"data"
        ),
        parse_fn=lambda b: b.decode(),
    )
    with pytest.raises(SourceUnavailable, match="not loaded yet"):
        src.ensure()
    # jetzt erfolgreich laden
    state["fail"] = False
    value, stale = src.ensure()
    assert value == "data" and stale is False
    assert src.ensure() == ("data", False)  # aus dem Cache
    # stale fallback: Cache wert + fetch schlaegt fehl
    src.cache.expire("kev")
    state["fail"] = True
    value, stale = src.ensure()
    assert value == "data" and stale is True


def test_blob_source_concurrent_load_raises():
    src = BlobSource(ttl_s=60, key="k", fetch_fn=lambda: b"x", parse_fn=lambda b: b)
    assert src._guard.enter("k") is True
    with pytest.raises(SourceUnavailable, match="still loading"):
        src.ensure()
    src._guard.exit("k")
