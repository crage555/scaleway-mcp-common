"""HTTP-Hilfen: gehärteter Opener (TLS 1.2+, Same-Origin-Redirect-Schutz) und
einfacher URL-Fetch mit Retry. stdlib only."""

from __future__ import annotations

import ssl
import time
import urllib.parse
import urllib.request

USER_AGENT = "scw-mcp/1.0"


class SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """urllib reicht den Authorization-Header (Basic-Creds/Bearer) bei
    Redirects auch an fremde Hosts weiter - Redirects auf eine andere
    Origin werden daher abgelehnt."""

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
            raise RuntimeError("Redirect auf fremde Origin abgelehnt: " + newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# TLS hart: min. TLS 1.2, Zertifikatspruefung AN (Default), kein CERT_NONE.
TLS_CONTEXT: ssl.SSLContext = ssl.create_default_context()
TLS_CONTEXT.minimum_version = ssl.TLSVersion.TLSv1_2
TLS_CONTEXT.verify_mode = ssl.CERT_REQUIRED

OPENER: urllib.request.OpenerDirector = urllib.request.build_opener(
    SameOriginRedirectHandler(),
    urllib.request.HTTPSHandler(context=TLS_CONTEXT),
)
# urlopen() soll den Same-Origin-Redirect-Schutz nutzen (pro Function-Prozess installiert)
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
