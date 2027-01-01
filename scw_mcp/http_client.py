"""HTTP helpers: hardened opener (TLS 1.2+, same-origin + same-scheme redirect
protection),
simple URL fetch with retry, bounded retry for idempotent GETs (issue #41),
and a keep-alive session for multi-request flows (issue #35). stdlib only.

Scaleway API auth note (api.scaleway.com): send the IAM application secret
key as `X-Auth-Token: <secret-key>`, NOT as `Authorization: Bearer` — with an
application key the Bearer form is rejected (401 denied_authentication) while
X-Auth-Token works (observed 2026-12-17; SDK/preflight use X-Auth-Token)."""

from __future__ import annotations

import functools
import http.client
import io
import json
import secrets
import ssl
import typing
import time
import urllib.error
import urllib.parse
import urllib.request

from .validate import env_int

USER_AGENT = "scw-mcp/2.4.0"
# default cap for upstream response bodies (CWE-770): overridable per
# deployment via the MAX_RESPONSE_BYTES env var — see read_bounded
MAX_RESPONSE_BYTES = 5_500_000

# Transient HTTP statuses worth a retry (issue #41): 501 Not Implemented and
# 505 HTTP Version Not Supported are permanent; 429 is deliberately NOT
# retried — consumers run their own rate limits.
RETRYABLE_STATUSES = (500, 502, 503, 504)


class SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """urllib forwards the Authorization header (basic creds/bearer) to
    foreign hosts on redirects too - redirects to a different origin are
    therefore rejected."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> object:
        new = urllib.parse.urlsplit(newurl)
        old = urllib.parse.urlsplit(req.full_url)
        if new.netloc != old.netloc or new.scheme != old.scheme:
            # same host but https -> http is a plaintext downgrade - rejected
            raise RuntimeError("Redirect to foreign origin rejected")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# TLS hardened: min. TLS 1.2, certificate verification ON (default), no CERT_NONE.
TLS_CONTEXT: ssl.SSLContext = ssl.create_default_context()
TLS_CONTEXT.minimum_version = ssl.TLSVersion.TLSv1_2
TLS_CONTEXT.verify_mode = ssl.CERT_REQUIRED

OPENER: urllib.request.OpenerDirector = urllib.request.build_opener(
    SameOriginRedirectHandler(),
    urllib.request.HTTPSHandler(context=TLS_CONTEXT),
)
# The opener is used EXPLICITLY (http_open) instead of globally installed:
# install_opener on module import changed urlopen() behavior for the whole
# function process, including consumer code that never opted in. Consumers
# calling urllib.request.urlopen() themselves now get the stdlib default
# opener — they must use http_open (or OPENER.open) for the hardened path,
# or restore the global hardened behavior with install_hardened_opener().


def install_hardened_opener() -> urllib.request.OpenerDirector:
    """Explicit opt-in: make urllib.request.urlopen() use the hardened
    opener (TLS 1.2+, same-origin + same-scheme redirects) process-wide.
    Restores the pre-review-round-2 global behavior for consumers with
    direct urlopen() calls — deliberately one explicit call in the consumer
    handler instead of a hidden side effect at import. Returns the opener
    so callers can also wire it into their own machinery."""
    urllib.request.install_opener(OPENER)
    return OPENER


def read_bounded(resp, max_bytes=None):
    """Read one HTTP response without allocating beyond a fixed size.

    Checks Content-Length when available, then asks the response for at most
    one byte beyond the limit — the read() gate also catches lying
    Content-Lengths, chunked encoding and endless streams (CWE-770).
    The limit defaults to the MAX_RESPONSE_BYTES env var (fallback
    5_500_000) so consumers with legitimately larger upstream payloads
    can raise it; an explicit max_bytes argument always wins.
    """
    limit = (
        max_bytes
        if max_bytes is not None
        else env_int("MAX_RESPONSE_BYTES", MAX_RESPONSE_BYTES)
    )
    headers = getattr(resp, "headers", None)
    content_length = headers.get("Content-Length") if headers is not None else None
    if content_length is not None:
        try:
            length = int(content_length)
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid HTTP Content-Length") from exc
        if length > limit:
            raise ValueError(f"HTTP response exceeds the {limit}-byte response limit")

    data = resp.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"HTTP response exceeds the {limit}-byte response limit")
    return data


def http_open(url, timeout_s, data=None, headers=None, method=None):
    """One HTTP request via urllib with the shared User-Agent. Returns the open
    response object (caller closes it); `data` makes it a POST unless
    `method` says otherwise (PROPFIND, REPORT, ...; None = urllib default).

    Central scheme choke point (security review round 2): only http/https
    with a netloc are accepted — file://, ftp:// etc. are rejected here for
    http_open, fetch_urls, get_with_retry and request alike."""
    split = urllib.parse.urlsplit(str(url))
    if split.scheme not in ("http", "https") or not split.netloc:
        raise ValueError(f"only absolute http(s) URLs are supported: {url!r}")
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    return OPENER.open(req, timeout=timeout_s)


def fetch_urls(urls, timeout_s, attempts=1, backoff_s=0.0, decode=False):
    """Try each URL in order, `attempts` passes over the list; returns the first
    successful body (str if decode else bytes). Raises the last error otherwise."""
    last_err = None
    for attempt in range(attempts):
        for url in urls:
            try:
                with http_open(url, timeout_s) as resp:
                    data = read_bounded(resp)
                return data.decode("utf-8", "replace") if decode else data
            except Exception as exc:
                last_err = exc
        if attempt + 1 < attempts:
            time.sleep(backoff_s)
    raise last_err


# Connection-reuse: errors that mean the server closed an idle keep-alive
# connection between requests (idle timeout, serverless freeze). A stale
# connection is transparently retried once on a fresh connection.
_STALE_CONN_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    ConnectionResetError,
    BrokenPipeError,
)


def _session_request(conn, target, req_headers):
    """One GET on a keep-alive connection, retrying once on a stale
    connection. Same error semantics as http_open: non-2xx raises
    urllib.error.HTTPError."""
    for attempt in (0, 1):
        try:
            conn.request("GET", target, headers=req_headers)
            resp = conn.getresponse()
            data = read_bounded(resp)
            if not 200 <= resp.status < 300:
                raise urllib.error.HTTPError(
                    target, resp.status, resp.reason, resp.headers, io.BytesIO(data)
                )
            return data
        except _STALE_CONN_ERRORS:
            # Drop the dead socket; the next request() reconnects.
            conn.close()
            if attempt:
                raise
    raise AssertionError("unreachable")


def fetch_many(base_url, params_list, timeout_s, headers=None):
    """Sequential GETs over ONE keep-alive connection (issue #35): N requests
    pay a single TCP+TLS handshake instead of N. http.client never follows
    redirects, so the same-origin guarantee holds by construction.

    base_url: single http(s) origin (scheme://host[/path][?query]) — all
    requests go to this one host. params_list: one dict of query parameters
    per request ({} for none). Returns the response bodies as a list of bytes.
    Non-2xx raises urllib.error.HTTPError like http_open; a stale idle
    connection is retried once transparently.
    """
    split = urllib.parse.urlsplit(base_url)
    if split.scheme not in ("http", "https") or not split.netloc:
        raise ValueError(f"base_url must be an absolute http(s) URL: {base_url!r}")
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)

    if split.scheme == "https":
        conn = http.client.HTTPSConnection(
            split.netloc, timeout=timeout_s, context=TLS_CONTEXT
        )
    else:
        conn = http.client.HTTPConnection(split.netloc, timeout=timeout_s)

    bodies = []
    try:
        for params in params_list:
            query = split.query
            if params:
                extra = urllib.parse.urlencode(params)
                query = f"{query}&{extra}" if query else extra
            target = (split.path or "/") + (f"?{query}" if query else "")
            bodies.append(_session_request(conn, target, req_headers))
    finally:
        conn.close()
    return bodies


# --- request core + retry policies (issue #97, design comments on the issue) ---

IDEMPOTENT_METHODS = frozenset({"GET", "HEAD"})
PACING_FALLBACK_S = 1.0  # Retry-After missing/unparseable
PACING_CAP_S = 5.0  # Retry-After ceiling (observability cockpit pattern)


class RetryDecision(typing.NamedTuple):
    """Policy verdict: sleep retry_after_s, then retry. `exc` is the
    exception that WOULD be raised if the policy returns None instead —
    policies never swallow, the core raises the (mapped) exception when
    the policy declines (contract, issue #97)."""

    retry_after_s: float
    exc: BaseException


def retry_after_pacing(attempt, method, exc):
    """Shipped policy, observability pattern: transient = HTTP 429 ONLY,
    exactly one retry paced by the Retry-After header (capped at 5 s,
    1 s fallback when the header is missing or unparseable). A second 429
    is NOT retried — it propagates to the consumer (BackendUnavailable ->
    503 there; lesson from billing #49). Consumers run their own rate
    limits; this policy never sleeps longer than 5 s."""
    if attempt >= 2 or not (
        isinstance(exc, urllib.error.HTTPError) and exc.code == 429
    ):
        return None
    raw = None
    if getattr(exc, "headers", None) is not None:
        raw = exc.headers.get("Retry-After")
    try:
        wait_s = float(raw)
    except (TypeError, ValueError):
        wait_s = PACING_FALLBACK_S
    return RetryDecision(min(wait_s, PACING_CAP_S), exc)


def idempotent_retry(
    attempt,
    method,
    exc,
    *,
    idempotent_methods=IDEMPOTENT_METHODS,
    retriable_statuses=RETRYABLE_STATUSES,
    max_attempts=2,
    backoff_s=0.0,
):
    """Shipped policy, get_with_retry/hub-DAV pattern: transient = the
    retriable 5xx statuses (500/502/503/504) or a network error
    (URLError/OSError incl. socket timeouts) — but ONLY for idempotent
    methods (default GET/HEAD; the hub extends this with PROPFIND/REPORT
    via functools.partial). 429 is NEVER retried (consistent with
    get_with_retry: consumers run their own rate limits). Bounded to
    max_attempts total attempts; backoff_s > 0 adds jittered backoff
    (0.5x..1.5x) between attempts, 0 = retry immediately."""
    if str(method).upper() not in idempotent_methods:
        return None
    if isinstance(exc, urllib.error.HTTPError):
        transient = exc.code in retriable_statuses
    elif isinstance(exc, (urllib.error.URLError, OSError)):
        transient = True
    else:
        transient = False
    if not transient or attempt >= max_attempts:
        return None
    delay = backoff_s * (0.5 + secrets.randbelow(1001) / 1000) if backoff_s else 0.0
    return RetryDecision(delay, exc)


def request(
    method,
    url,
    *,
    timeout_s,
    params=None,
    body=None,
    content_type=None,
    headers=None,
    retry_policy=None,
    error_mapper=None,
):
    """Generic request over the hardened opener (issue #97) — the shared
    core under request_json (observability) and the hub's DAV clients.

    Contract:
    - method: uppercase HTTP verb, also non-standard ones (PROPFIND,
      REPORT) — forwarded to http_open, which enforces the scheme choke
      point and the TLS 1.2+ / same-origin+same-scheme opener.
    - params: dict, urlencoded and appended to the URL's query string.
    - body: bytes or str (utf-8); content_type sets the Content-Type
      header when a body is given. Auth headers stay consumer-side
      (Bearer via request_json's bearer_token, Basic/If-Match via headers).
    - error_mapper(exc): optional, maps a caught exception to the
      consumer's exception BEFORE the policy sees it (readable 4xx,
      PromQL/LogQL/Alertmanager semantics stay consumer-local).
    - retry_policy(attempt, method, mapped_exc) -> RetryDecision | None:
      decides sleep-and-retry vs. raise; None raises the mapped exception.
    Returns (status, headers, body_bytes). status/headers come from the
    response object — a bare fake without those attributes yields
    (None, {}, body) (the get_with_retry test seam relies on this).
    Secret hygiene (issue #97): this function and the shipped policies
    never log — status codes may travel, Authorization/Bearer/token
    values never."""
    split = urllib.parse.urlsplit(str(url))
    query = split.query
    if params:
        extra = urllib.parse.urlencode(params)
        query = f"{query}&{extra}" if query else extra
    target = urllib.parse.urlunsplit(
        (split.scheme, split.netloc, split.path, query, split.fragment)
    )
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    data = body.encode("utf-8") if isinstance(body, str) else body
    if data is not None and content_type:
        req_headers.setdefault("Content-Type", content_type)
    open_method = method.upper() if method and method.upper() != "GET" else None

    def _open():
        # `method` is only passed when set: the get_with_retry test seam
        # monkeypatches http_open with the historical 4-arg signature.
        if open_method is not None:
            return http_open(
                target, timeout_s, data=data, headers=req_headers, method=open_method
            )
        return http_open(target, timeout_s, data=data, headers=req_headers)

    attempt = 0
    while True:
        attempt += 1
        try:
            with _open() as resp:
                resp_headers = getattr(resp, "headers", None)
                return (
                    getattr(resp, "status", None),
                    dict(resp_headers.items()) if resp_headers is not None else {},
                    read_bounded(resp),
                )
        except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
            mapped = error_mapper(exc) if error_mapper else exc
            decision = retry_policy(attempt, method, mapped) if retry_policy else None
            if decision is None:
                # `from exc` even when mapped IS exc: the traceback module
                # suppresses self-referential causes, and a mapped exception
                # keeps its origin chain.
                raise mapped from exc
            time.sleep(decision.retry_after_s)


def request_json(
    url,
    *,
    timeout_s,
    params=None,
    bearer_token=None,
    headers=None,
    retry_policy=retry_after_pacing,
    error_mapper=None,
):
    """GET + query params + Bearer + JSON decode over request() — the thin
    wrapper for JSON backends (issue #97; observability #44 phase 2).

    Deliberately GET-only (YAGNI decision, issue #97): a POST need gets
    its own wrapper function later — additive, never a breaking change.
    `bearer_token` sets the Authorization header and is NEVER logged
    (secret hygiene: status may travel, token values never). A 200 body
    that is not valid JSON raises the raw json.JSONDecodeError (issue #97
    decision 4) — a ValueError subclass: with value_error_as_result=True
    it surfaces as an isError tool result, otherwise as a generic 500;
    consumers may catch or map it themselves. Default retry_policy is
    retry_after_pacing (one Retry-After-paced retry on 429, then the
    second 429 propagates to the consumer); error_mapper maps exceptions
    BEFORE the policy sees them."""
    req_headers = dict(headers) if headers else {}
    if bearer_token is not None:
        req_headers.setdefault("Authorization", f"Bearer {bearer_token}")
    _status, _headers, body = request(
        "GET",
        url,
        timeout_s=timeout_s,
        params=params,
        headers=req_headers,
        retry_policy=retry_policy,
        error_mapper=error_mapper,
    )
    return json.loads(body)


def get_with_retry(url, timeout_s, headers=None, attempts=2, backoff_s=0.5):
    """Idempotent GET with bounded retry (issue #41): a single transient
    blip (connection error, timeout, HTTP 500/502/503/504) no longer fails
    a whole multi-request flow. Only transient conditions are retried —
    4xx (incl. 429) raise immediately, like http_open. Jittered backoff
    between attempts; `attempts` is the TOTAL attempt count (>= 1).
    Returns the response body as bytes.

    Consolidated (issue #97, decision 5): thin wrapper over request() with
    the idempotent_retry policy — the package keeps exactly one retry
    implementation; the existing behavior is the equivalence gate."""
    n = max(1, attempts)
    policy = functools.partial(idempotent_retry, max_attempts=n, backoff_s=backoff_s)
    _status, _headers, body = request(
        "GET", url, timeout_s=timeout_s, headers=headers, retry_policy=policy
    )
    return body
