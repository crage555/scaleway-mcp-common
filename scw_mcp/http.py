"""HTTP helpers: hardened opener (TLS 1.2+, same-origin + same-scheme redirect
protection),
simple URL fetch with retry, bounded retry for idempotent GETs (issue #41),
and a keep-alive session for multi-request flows (issue #35). stdlib only.

Scaleway API auth note (api.scaleway.com): send the IAM application secret
key as `X-Auth-Token: <secret-key>`, NOT as `Authorization: Bearer` — with an
application key the Bearer form is rejected (401 denied_authentication) while
X-Auth-Token works (observed 2026-12-17; SDK/preflight use X-Auth-Token)."""

from __future__ import annotations

import http.client
import io
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "scw-mcp/2.2.1"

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
            raise RuntimeError("Redirect to foreign origin rejected: " + newurl)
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


def http_open(url, timeout_s, data=None, headers=None):
    """One HTTP request via urllib with the shared User-Agent. Returns the open
    response object (caller closes it); `data` makes it a POST.

    Central scheme choke point (security review round 2): only http/https
    with a netloc are accepted — file://, ftp:// etc. are rejected here for
    http_open, fetch_urls and get_with_retry alike."""
    split = urllib.parse.urlsplit(str(url))
    if split.scheme not in ("http", "https") or not split.netloc:
        raise ValueError(f"only absolute http(s) URLs are supported: {url!r}")
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers)
    return OPENER.open(req, timeout=timeout_s)


def fetch_urls(urls, timeout_s, attempts=1, backoff_s=0.0, decode=False):
    """Try each URL in order, `attempts` passes over the list; returns the first
    successful body (str if decode else bytes). Raises the last error otherwise."""
    last_err = None
    for attempt in range(attempts):
        for url in urls:
            try:
                with http_open(url, timeout_s) as resp:
                    data = resp.read()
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
            data = resp.read()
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


def get_with_retry(url, timeout_s, headers=None, attempts=2, backoff_s=0.5):
    """Idempotent GET with bounded retry (issue #41): a single transient
    blip (connection error, timeout, HTTP 500/502/503/504) no longer fails
    a whole multi-request flow. Only transient conditions are retried —
    4xx (incl. 429) raise immediately, like http_open. Jittered backoff
    between attempts; `attempts` is the TOTAL attempt count (>= 1).
    Returns the response body as bytes."""
    n = max(1, attempts)
    for attempt in range(n):
        try:
            with http_open(url, timeout_s, headers=headers) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            # HTTPError subclasses URLError — check the response status first
            if exc.code not in RETRYABLE_STATUSES or attempt + 1 >= n:
                raise
        except (urllib.error.URLError, OSError):
            # connection reset/refused, DNS, TLS handshake, socket timeout
            if attempt + 1 >= n:
                raise
        time.sleep(backoff_s * (0.5 + secrets.randbelow(1001) / 1000))
    raise AssertionError("unreachable")
