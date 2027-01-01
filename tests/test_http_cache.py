"""Tests for scw_mcp.http_client (SSRF redirect protection, fetch_urls) and
scw_mcp.cache, plus the deprecation shim scw_mcp.http."""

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
from scw_mcp import http_client as http_mod


def test_same_origin_redirect_handler_blocks_cross_origin():
    handler = SameOriginRedirectHandler()
    req = urllib.request.Request("https://dav.example.com/cal/")
    with pytest.raises(RuntimeError, match="foreign origin") as exc:
        handler.redirect_request(
            req,
            None,
            302,
            "Found",
            {},
            "https://evil.example/x?token=secret-token",
        )
    assert "secret-token" not in str(exc.value)
    # same origin is allowed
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


def test_read_bounded_rejects_response_over_limit():
    response = _Resp(b"x" * 11)
    with pytest.raises(ValueError, match="response limit"):
        http_mod.read_bounded(response, max_bytes=10)


def test_read_bounded_accepts_response_at_limit():
    response = _Resp(b"x" * 10)
    assert http_mod.read_bounded(response, max_bytes=10) == b"x" * 10


def test_read_bounded_limit_env_override(monkeypatch):
    """MAX_RESPONSE_BYTES env var raises the default cap — consumers with
    legitimately larger upstream payloads are not cut off at 5.5 MB."""
    monkeypatch.setenv("MAX_RESPONSE_BYTES", "100")
    resp_default = _Resp(b"x" * 100)
    assert http_mod.read_bounded(resp_default) == b"x" * 100
    with pytest.raises(ValueError, match="response limit"):
        http_mod.read_bounded(_Resp(b"x" * 101))
    # an explicit max_bytes argument still wins over the env var
    with pytest.raises(ValueError, match="response limit"):
        http_mod.read_bounded(_Resp(b"x" * 11), max_bytes=10)


def test_read_bounded_requires_amount_aware_read():
    """No unbounded fallback: a response object whose read() takes no
    argument (the historical test seam) is a TypeError, not a silent
    full read — the CWE-770 pattern must not reappear."""

    class _Argless:
        def read(self):
            return b"x" * 100

    with pytest.raises(TypeError):
        http_mod.read_bounded(_Argless(), max_bytes=10)


class _Resp:
    def __init__(self, data):
        self._data = data

    def read(self, amount=None):
        if amount is not None:
            return self._data[:amount]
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
    cache.set("c", 3)  # maxsize=2 -> a is evicted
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
    # now load successfully
    state["fail"] = False
    value, stale = src.ensure()
    assert value == "data" and stale is False
    assert src.ensure() == ("data", False)  # from the cache
    # stale fallback: cached value + fetch fails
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


# --- fetch_many: keep-alive session (issue #35) -------------------------

import http.server
import threading
import urllib.error
import urllib.parse

from scw_mcp import fetch_many


class _CountingHandler(http.server.BaseHTTPRequestHandler):
    """Serves /page?n=<i> as body[i>0]; `close_after_first` closes the
    connection after the first response (stale idle keep-alive)."""

    protocol_version = "HTTP/1.1"
    close_after_first = False
    connections = 0
    requests = 0

    def do_GET(self):
        type(self).requests += 1
        n = int(
            urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get(
                "n", ["0"]
            )[0]
        )
        body = f"page-{n}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        if type(self).close_after_first and type(self).requests == 1:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass

    def setup(self):
        type(self).connections += 1
        super().setup()


def _serve(handler_cls):
    handler_cls.connections = 0
    handler_cls.requests = 0
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()


def test_fetch_many_reuses_one_connection():
    for base in _serve(_CountingHandler):
        bodies = fetch_many(
            f"{base}/page",
            [{"n": 0}, {"n": 1}, {"n": 2}, {}],
            5,
            headers={"X-Auth-Token": "secret"},
        )
    assert [b.decode() for b in bodies] == ["page-0", "page-1", "page-2", "page-0"]
    assert _CountingHandler.connections == 1  # one handshake for N requests
    assert _CountingHandler.requests == 4


def test_fetch_many_retries_stale_connection_once():
    class _Stale(_CountingHandler):
        close_after_first = True

    for base in _serve(_Stale):
        bodies = fetch_many(f"{base}/page", [{"n": 1}, {"n": 2}], 5)
    assert [b.decode() for b in bodies] == ["page-1", "page-2"]
    # the closed connection is retried once on a fresh connection
    assert _Stale.connections == 2
    assert _Stale.requests == 2


def test_fetch_many_raises_http_error_like_http_open():
    class _Err(_CountingHandler):
        def do_GET(self):
            type(self).requests += 1
            body = b"denied"
            self.send_response(403)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    for base in _serve(_Err):
        with pytest.raises(urllib.error.HTTPError) as exc:
            fetch_many(f"{base}/page", [{"n": 0}], 5)
    assert exc.value.code == 403


def test_fetch_many_rejects_non_http_base_url():
    with pytest.raises(ValueError, match="absolute http"):
        fetch_many("ftp://example.com/x", [{}], 5)


# --- get_with_retry: bounded retry for idempotent GETs (issue #41) ------

import urllib.error

from scw_mcp import get_with_retry


class _Resp:
    def __init__(self, data=b"ok"):
        self._data = data

    def read(self, amount=None):
        return self._data[:amount] if amount is not None else self._data

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_get_with_retry_recovers_from_transient_5xx(monkeypatch):
    calls = []
    sleeps = []

    def fake_open(url, timeout_s, data=None, headers=None):
        calls.append(url)
        if len(calls) < 3:
            raise urllib.error.HTTPError(url, 503, "Unavailable", {}, None)
        return _Resp(b"page-3")

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    monkeypatch.setattr(http_mod.time, "sleep", lambda s: sleeps.append(s))
    assert (
        get_with_retry("https://api.example.com/page?n=3", 5, attempts=3) == b"page-3"
    )
    assert len(calls) == 3
    assert len(sleeps) == 2  # backoff only between attempts
    # jittered backoff: 0.5*backoff_s .. 1.5*backoff_s
    assert all(0.25 <= s <= 0.75 for s in sleeps)


def test_get_with_retry_recovers_from_connection_error(monkeypatch):
    calls = []

    def fake_open(url, timeout_s, data=None, headers=None):
        calls.append(url)
        if len(calls) < 2:
            raise urllib.error.URLError(OSError("connection reset"))
        return _Resp(b"ok")

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    monkeypatch.setattr(http_mod.time, "sleep", lambda s: None)
    assert get_with_retry("https://api.example.com/x", 5, attempts=2) == b"ok"
    assert len(calls) == 2


def test_get_with_retry_never_retries_4xx(monkeypatch):
    calls = []
    sleeps = []

    def fake_open(url, timeout_s, data=None, headers=None):
        calls.append(url)
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    monkeypatch.setattr(http_mod.time, "sleep", lambda s: sleeps.append(s))
    with pytest.raises(urllib.error.HTTPError) as exc:
        get_with_retry("https://api.example.com/x", 5)
    assert exc.value.code == 404
    assert len(calls) == 1  # no retry on 4xx
    assert sleeps == []


def test_get_with_retry_never_retries_429(monkeypatch):
    calls = []

    def fake_open(url, timeout_s, data=None, headers=None):
        calls.append(url)
        raise urllib.error.HTTPError(url, 429, "Too Many Requests", {}, None)

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    monkeypatch.setattr(http_mod.time, "sleep", lambda s: None)
    with pytest.raises(urllib.error.HTTPError) as exc:
        get_with_retry("https://api.example.com/x", 5)
    assert exc.value.code == 429
    assert len(calls) == 1  # consumers run their own rate limits


def test_get_with_retry_gives_up_after_attempts(monkeypatch):
    calls = []

    def fake_open(url, timeout_s, data=None, headers=None):
        calls.append(url)
        raise urllib.error.HTTPError(url, 502, "Bad Gateway", {}, None)

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    monkeypatch.setattr(http_mod.time, "sleep", lambda s: None)
    with pytest.raises(urllib.error.HTTPError) as exc:
        get_with_retry("https://api.example.com/x", 5, attempts=3, backoff_s=0.1)
    assert exc.value.code == 502
    assert len(calls) == 3  # bounded: exactly `attempts`, never more


def test_get_with_retry_attempts_lower_bound_one(monkeypatch):
    calls = []

    def fake_open(url, timeout_s, data=None, headers=None):
        calls.append(url)
        raise urllib.error.URLError(OSError("boom"))

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    monkeypatch.setattr(http_mod.time, "sleep", lambda s: None)
    with pytest.raises(urllib.error.URLError):
        get_with_retry("https://api.example.com/x", 5, attempts=0)
    assert len(calls) == 1  # attempts>=1, broken config disables retries


def test_get_with_retry_success_on_first_try(monkeypatch):
    calls = []
    sleeps = []

    def fake_open(url, timeout_s, data=None, headers=None):
        calls.append(url)
        return _Resp(b"direct")

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    monkeypatch.setattr(http_mod.time, "sleep", lambda s: sleeps.append(s))
    assert get_with_retry("https://api.example.com/x", 5) == b"direct"
    assert len(calls) == 1
    assert sleeps == []


def test_loading_guard_lock_guarded_and_thread_safe():
    """Issue #49: enter/exit must be atomic — the check-then-add would be
    racy without the lock, silently degrading the duplicate-load guard."""
    import threading

    from scw_mcp.cache import LoadingGuard

    g = LoadingGuard()
    assert g.enter("k1") is True
    assert "k1" in g
    assert g.enter("k1") is False  # duplicate load rejected
    g.exit("k1")
    assert "k1" not in g
    assert g.enter("k1") is True  # re-enter after exit

    # thread race: exactly one winner among N concurrent enters
    g2 = LoadingGuard()
    barrier = threading.Barrier(8)
    wins = []

    def racer(i):
        barrier.wait()
        wins.append(g2.enter("shared"))

    threads = [threading.Thread(target=racer, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(wins) == 1  # exactly one True


def test_no_global_opener_install_on_import():
    """Security review round 2: importing scw_mcp.http_client must not change
    urllib.request.urlopen() process-wide — install_opener mutated global
    state for consumer code that never opted in. The hardened path is
    explicit: http_open / OPENER.open."""
    import urllib.request

    assert urllib.request._opener is None


def test_redirect_downgrade_https_to_http_rejected():
    """Security review round 2: the redirect handler compared only the
    netloc — https -> http on the same host silently downgraded the
    connection to plaintext."""
    from scw_mcp.http_client import SameOriginRedirectHandler

    handler = SameOriginRedirectHandler()

    class _Req:
        full_url = "https://api.example.com/v1"

    try:
        handler.redirect_request(
            _Req(), None, 301, "Moved", {}, "http://api.example.com/v1"
        )
    except RuntimeError as exc:
        assert "foreign origin" in str(exc)
    else:
        raise AssertionError("https->http downgrade was not rejected")

    # same origin AND same scheme stays allowed (delegates to urllib's
    # redirect handling — a real Request, since super() needs get_method)
    import urllib.request

    req = urllib.request.Request("https://api.example.com/v1")
    result = handler.redirect_request(
        req, None, 302, "Found", {}, "https://api.example.com/v2"
    )
    assert result.full_url == "https://api.example.com/v2"


def test_scheme_allowlist_blocks_non_http_schemes():
    """Security review round 2: http_open is the choke point — file:// and
    ftp:// must be rejected for http_open, fetch_urls and get_with_retry
    alike (only fetch_many validated schemes before)."""
    import pytest

    from scw_mcp.http_client import fetch_urls, get_with_retry, http_open

    bad_urls = [
        "file:///etc/passwd",
        "ftp://example.com/file",
        "gopher://example.com",
        "not-a-url",
        "/relative/path",
    ]
    for url in bad_urls:
        with pytest.raises(ValueError):
            http_open(url, 1)
        with pytest.raises(ValueError):
            fetch_urls([url], 1)
        with pytest.raises(ValueError):
            get_with_retry(url, 1, attempts=1)


def test_user_agent_matches_current_release():
    """Security review round 2: the User-Agent was still scw-mcp/1.0 while
    the package is at v2.2.1 — the release-alignment PRs must keep it in
    sync (valuable for debugging in Scaleway logs)."""
    from scw_mcp.http_client import USER_AGENT

    assert USER_AGENT == "scw-mcp/2.4.0"


def test_install_hardened_opener_is_explicit_opt_in():
    """The global opener is gone from module import (security review round 2)
    — but one explicit call restores the hardened urlopen() behavior
    process-wide, for consumers with direct urlopen() calls."""
    import urllib.request

    from scw_mcp import OPENER, install_hardened_opener
    from scw_mcp.http_client import SameOriginRedirectHandler

    try:
        assert urllib.request._opener is None  # not installed at import
        returned = install_hardened_opener()
        assert returned is OPENER
        assert urllib.request._opener is OPENER
        # the installed opener really is the hardened one
        handlers = [type(h) for h in OPENER.handlers]
        assert SameOriginRedirectHandler in handlers
    finally:
        # restore the stdlib default for the other tests
        urllib.request.install_opener(None)
        assert urllib.request._opener is None


def test_deprecated_http_shim_reexports_everything():
    """Issue #82: scw_mcp.http is a deprecation shim for the renamed
    scw_mcp.http_client — every public name re-exports identically and the
    first import warns. Removed in v3.0."""
    import subprocess
    import sys
    import warnings

    import scw_mcp.http_client as hc
    import scw_mcp.http as shim

    # the import-time DeprecationWarning fired (fresh interpreter, since a
    # second import in this process would not re-warn)
    out = subprocess.run(
        [
            sys.executable,
            "-W",
            "always::DeprecationWarning",
            "-c",
            "import scw_mcp.http",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert "scw_mcp.http is deprecated" in out.stderr

    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        for name in (
            "OPENER",
            "RETRYABLE_STATUSES",
            "TLS_CONTEXT",
            "USER_AGENT",
            "SameOriginRedirectHandler",
            "fetch_many",
            "fetch_urls",
            "get_with_retry",
            "http_open",
            "install_hardened_opener",
        ):
            assert getattr(shim, name) is getattr(hc, name), name
