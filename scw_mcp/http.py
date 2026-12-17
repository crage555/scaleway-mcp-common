"""HTTP helpers: hardened opener (TLS 1.2+, same-origin redirect protection)
and simple URL fetch with retry. stdlib only.

Scaleway API auth note (api.scaleway.com): send the IAM application secret
key as `X-Auth-Token: <secret-key>`, NOT as `Authorization: Bearer` — with an
application key the Bearer form is rejected (401 denied_authentication) while
X-Auth-Token works (observed 2026-12-17; SDK/preflight use X-Auth-Token)."""

from __future__ import annotations

import ssl
import time
import urllib.parse
import urllib.request

USER_AGENT = "scw-mcp/1.0"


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
        if (
            urllib.parse.urlsplit(newurl).netloc
            != urllib.parse.urlsplit(req.full_url).netloc
        ):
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
# urlopen() should use the same-origin redirect protection (installed per function process)
urllib.request.install_opener(OPENER)


def http_open(url, timeout_s, data=None, headers=None):
    """One HTTP request via urllib with the shared User-Agent. Returns the open
    response object (caller closes it); `data` makes it a POST."""
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers)
    return urllib.request.urlopen(req, timeout=timeout_s)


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
