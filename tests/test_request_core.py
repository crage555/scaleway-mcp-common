"""Issue #97 PR 1: request core, retry policies, get_with_retry consolidation.

The policy contract (issue #97 comments): policies are pure functions of
(attempt, method, mapped_exc) -> RetryDecision | None, offline-testable
without any network — the outcome is just an exception object."""

import json
import logging
import urllib.error

import pytest

from scw_mcp import (
    RetryDecision,
    get_with_retry,
    idempotent_retry,
    request,
    request_json,
    retry_after_pacing,
)
from scw_mcp import http_client as http_mod


class _FullResp:
    """Response with status + headers (the full request() contract)."""

    def __init__(self, status=200, headers=None, body=b"ok"):
        self.status = status
        self.headers = headers or {"Content-Type": "application/json"}
        self._body = body

    def read(self, amount=None):
        if amount is not None:
            return self._body[:amount]
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _BareResp:
    """Body-only fake (the historical get_with_retry test seam)."""

    def __init__(self, body=b"bare"):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _http_error(code, headers=None):
    return urllib.error.HTTPError(
        "https://api.example.com/x", code, "Boom", headers or {}, None
    )


# --- request core --------------------------------------------------------


def test_request_rejects_non_http_schemes():
    for url in ("file:///etc/passwd", "ftp://x/y", "/relative"):
        with pytest.raises(ValueError, match="absolute http"):
            request("GET", url, timeout_s=5)


def test_request_serializes_params_and_appends_query(monkeypatch):
    seen = {}

    def fake_open(url, timeout_s, data=None, headers=None, method=None):
        seen["url"] = url
        seen["data"] = data
        seen["headers"] = headers
        seen["method"] = method
        return _FullResp()

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    status, headers, body = request(
        "GET",
        "https://api.example.com/v1?a=1",
        timeout_s=5,
        params={"b": "x y", "c": 2},
    )
    assert seen["url"] == "https://api.example.com/v1?a=1&b=x+y&c=2"
    assert seen["method"] == "GET"
    assert status == 200
    assert headers["Content-Type"] == "application/json"
    assert body == b"ok"


def test_request_explicit_get_with_body_preserves_get_method(monkeypatch):
    seen = {}

    def fake_open(url, timeout_s, data=None, headers=None, method=None):
        seen.update(data=data, method=method)
        return _FullResp()

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    request(
        "GET",
        "https://api.example.com/v1/search",
        timeout_s=5,
        body=b'{"query":"value"}',
        content_type="application/json",
    )
    assert seen["method"] == "GET"
    assert seen["data"] == b'{"query":"value"}'


def test_request_body_str_encoded_with_content_type(monkeypatch):
    seen = {}

    def fake_open(url, timeout_s, data=None, headers=None, method=None):
        seen.update(data=data, headers=headers, method=method)
        return _FullResp(status=201)

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    status, _, _ = request(
        "PROPFIND",
        "https://dav.example.com/cal/",
        timeout_s=5,
        body="<x/>",
        content_type="application/xml",
    )
    assert seen["data"] == b"<x/>"
    assert seen["headers"]["Content-Type"] == "application/xml"
    assert seen["method"] == "PROPFIND"
    assert status == 201


def test_request_bare_fake_yields_none_status(monkeypatch):
    monkeypatch.setattr(http_mod, "http_open", lambda *a, **k: _BareResp(b"x"))
    status, headers, body = request("GET", "https://x/y", timeout_s=5)
    assert (status, headers, body) == (None, {}, b"x")


def test_request_rejects_oversized_response(monkeypatch):
    monkeypatch.setattr(
        http_mod,
        "http_open",
        lambda *a, **k: _FullResp(body=b"x" * (http_mod.MAX_RESPONSE_BYTES + 1)),
    )
    with pytest.raises(ValueError, match="response limit"):
        request("GET", "https://x/y", timeout_s=5)


def test_request_error_mapper_maps_before_policy(monkeypatch):
    calls = []

    def fake_open(*a, **k):
        raise _http_error(404)

    class ConsumerError(RuntimeError):
        pass

    def mapper(exc):
        calls.append(exc.code)
        return ConsumerError(f"resource gone ({exc.code})")

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    with pytest.raises(ConsumerError, match="resource gone"):
        request("GET", "https://x/y", timeout_s=5, error_mapper=mapper)
    assert calls == [404]


def test_request_policy_decision_sleeps_and_retries(monkeypatch):
    sleeps = []
    attempts = []

    def fake_open(*a, **k):
        attempts.append(1)
        if len(attempts) == 1:
            raise _http_error(503)
        return _FullResp()

    def policy(attempt, method, exc):
        attempts.append(f"policy:{attempt}")
        return RetryDecision(0.25, exc)

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    monkeypatch.setattr(http_mod.time, "sleep", lambda s: sleeps.append(s))
    status, _, body = request("GET", "https://x/y", timeout_s=5, retry_policy=policy)
    assert status == 200
    assert body == b"ok"
    assert sleeps == [0.25]


def test_request_policy_none_raises_mapped(monkeypatch):
    monkeypatch.setattr(
        http_mod, "http_open", lambda *a, **k: (_ for _ in ()).throw(_http_error(502))
    )
    seen = []

    def policy(attempt, method, exc):
        seen.append(attempt)
        return None

    with pytest.raises(urllib.error.HTTPError) as exc:
        request("GET", "https://x/y", timeout_s=5, retry_policy=policy)
    assert exc.value.code == 502
    assert seen == [1]


def test_request_non_transport_exception_propagates_untouched(monkeypatch):
    def fake_open(*a, **k):
        raise KeyError("unexpected")

    monkeypatch.setattr(http_mod, "http_open", fake_open)
    with pytest.raises(KeyError):
        request("GET", "https://x/y", timeout_s=5)


def test_request_never_logs_secrets(monkeypatch):
    """Issue #97 secret hygiene: status may travel, Authorization/Bearer/
    token values never — checked with a root-level capture handler."""

    class _Cap(logging.Handler):
        def __init__(self):
            super().__init__(level=logging.DEBUG)
            self.messages = []

        def emit(self, record):
            self.messages.append(record.getMessage())

    token = "SECRET-TOKEN-VALUE-42"
    monkeypatch.setattr(
        http_mod,
        "http_open",
        lambda *a, **k: (_ for _ in ()).throw(_http_error(500, {"Retry-After": "9"})),
    )
    cap = _Cap()
    root = logging.getLogger()
    root.addHandler(cap)
    try:
        for _ in range(3):
            try:
                request(
                    "GET",
                    "https://x/y",
                    timeout_s=1,
                    headers={"Authorization": f"Bearer {token}"},
                    retry_policy=retry_after_pacing,
                )
            except urllib.error.HTTPError:
                pass
    finally:
        root.removeHandler(cap)
    for msg in cap.messages:
        assert token not in msg
        assert "Authorization" not in msg
        assert "Bearer" not in msg


# --- retry_after_pacing (observability pattern) --------------------------


def test_pacing_retries_429_once_with_capped_retry_after():
    decision = retry_after_pacing(1, "GET", _http_error(429, {"Retry-After": "30"}))
    assert decision is not None
    assert decision.retry_after_s == 5.0  # capped


def test_pacing_fallback_and_garbage_header():
    assert retry_after_pacing(1, "GET", _http_error(429)).retry_after_s == 1.0
    assert (
        retry_after_pacing(
            1, "GET", _http_error(429, {"Retry-After": "soon"})
        ).retry_after_s
        == 1.0
    )
    small = retry_after_pacing(1, "GET", _http_error(429, {"Retry-After": "2"}))
    assert small.retry_after_s == 2.0  # below the cap: value as-is


def test_pacing_only_429_and_only_once():
    assert retry_after_pacing(1, "GET", _http_error(500)) is None
    assert retry_after_pacing(1, "GET", urllib.error.URLError(OSError("net"))) is None
    assert retry_after_pacing(2, "GET", _http_error(429)) is None


# --- idempotent_retry (get_with_retry / hub-DAV pattern) -----------------


def test_idempotent_retry_transient_5xx_and_network():
    d = idempotent_retry(1, "GET", _http_error(503))
    assert isinstance(d, RetryDecision) and d.retry_after_s == 0.0
    assert idempotent_retry(1, "GET", urllib.error.URLError(OSError("net"))) is not None


def test_idempotent_retry_never_429_and_never_non_idempotent():
    assert idempotent_retry(1, "GET", _http_error(429)) is None
    assert idempotent_retry(1, "PUT", _http_error(500)) is None


def test_idempotent_retry_bounded_and_jittered():
    assert idempotent_retry(2, "GET", _http_error(503), max_attempts=2) is None
    d = idempotent_retry(1, "GET", _http_error(503), backoff_s=1.0)
    assert 0.5 <= d.retry_after_s <= 1.5  # jitter 0.5x..1.5x


def test_idempotent_retry_extendable_for_dav():
    import functools

    hub_policy = functools.partial(
        idempotent_retry, idempotent_methods={"GET", "PROPFIND", "REPORT"}
    )
    assert hub_policy(1, "PROPFIND", _http_error(502)) is not None
    assert hub_policy(1, "PUT", _http_error(502)) is None


# --- consolidation gate: get_with_retry delegates to request -------------


def test_get_with_retry_delegates_to_request_core(monkeypatch):
    """Anti-duplication gate (issue #97): get_with_retry must go through
    request() — the package keeps exactly ONE retry implementation, and
    the wrapper adds no HTTP code of its own."""
    seen = {}

    def fake_request(method, url, *, timeout_s, headers=None, retry_policy=None, **kw):
        seen.update(
            method=method,
            url=url,
            timeout_s=timeout_s,
            headers=headers,
            policy=retry_policy,
        )
        return 200, {}, b"delegated"

    monkeypatch.setattr(http_mod, "request", fake_request)
    assert get_with_retry("https://api.example.com/x", 7, attempts=3) == b"delegated"
    assert seen["method"] == "GET"
    assert seen["url"] == "https://api.example.com/x"
    assert seen["timeout_s"] == 7
    assert seen["headers"] is None
    # the wired policy is idempotent_retry with the right bounds
    decision = seen["policy"](1, "GET", _http_error(503))
    assert decision is not None
    assert seen["policy"](3, "GET", _http_error(503)) is None  # max_attempts=3
    assert seen["policy"](1, "GET", _http_error(429)) is None  # never 429


# --- request_json (issue #97, PR 2) ----------------------------------------


def test_request_json_delegates_to_request_core(monkeypatch):
    """Anti-duplication gate: request_json goes through request() — no
    independent HTTP path in the wrapper."""
    seen = {}

    def fake_request(
        method,
        url,
        *,
        timeout_s,
        params=None,
        headers=None,
        retry_policy=None,
        error_mapper=None,
    ):
        seen.update(
            method=method,
            url=url,
            timeout_s=timeout_s,
            params=params,
            headers=headers,
            policy=retry_policy,
        )
        return 200, {"Content-Type": "application/json"}, b'{"rows": []}'

    monkeypatch.setattr(http_mod, "request", fake_request)
    result = request_json(
        "https://api.example.com/v1/query",
        timeout_s=9,
        params={"q": "up"},
        bearer_token="tok-123",
    )
    assert result == {"rows": []}
    assert seen["method"] == "GET"
    assert seen["url"] == "https://api.example.com/v1/query"
    assert seen["timeout_s"] == 9
    assert seen["params"] == {"q": "up"}
    assert seen["headers"]["Authorization"] == "Bearer tok-123"
    # default policy is the observability pacing
    assert seen["policy"] is retry_after_pacing


def test_request_json_bearer_token_optional_and_headers_preserved(monkeypatch):
    seen = {}

    def fake_request(method, url, **kw):
        seen["headers"] = kw.get("headers")
        return 200, {}, b'"ok"'

    monkeypatch.setattr(http_mod, "request", fake_request)
    # no bearer_token -> no Authorization header
    request_json("https://x/y", timeout_s=5)
    assert "Authorization" not in seen["headers"]
    # consumer headers survive; bearer_token never overrides an explicit
    # Authorization
    request_json(
        "https://x/y",
        timeout_s=5,
        headers={"X-Custom": "1", "Authorization": "Basic abc"},
        bearer_token="tok",
    )
    assert seen["headers"]["X-Custom"] == "1"
    assert seen["headers"]["Authorization"] == "Basic abc"


def test_request_json_non_json_body_raises_raw_decode_error(monkeypatch):
    """Issue #97 decision 4: a 200 HTML error page from the edge surfaces
    as the raw json.JSONDecodeError — a ValueError subclass (isError tool
    result with value_error_as_result=True, generic 500 otherwise);
    consumers may catch or map it themselves."""
    monkeypatch.setattr(
        http_mod, "request", lambda *a, **k: (200, {}, b"<html>oops</html>")
    )
    with pytest.raises(json.JSONDecodeError):
        request_json("https://x/y", timeout_s=5)


def test_request_json_error_mapper_passes_through(monkeypatch):
    class BackendGone(RuntimeError):
        pass

    def fake_request(method, url, **kw):
        raise kw["error_mapper"](_http_error(404))

    monkeypatch.setattr(http_mod, "request", fake_request)
    with pytest.raises(BackendGone):
        request_json(
            "https://x/y",
            timeout_s=5,
            error_mapper=lambda exc: BackendGone(f"gone ({exc.code})"),
        )
