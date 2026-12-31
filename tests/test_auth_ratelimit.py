"""Tests for scw_mcp.auth + scw_mcp.ratelimit."""

import json
import logging

from scw_mcp import (
    check_auth,
    load_token,
    preauth_rate_limit_hit,
    rate_limit_hit,
    unauthorized,
)

TOKEN = "t" + "x" * 40


def _event(auth: str | None = None):
    headers = {}
    if auth is not None:
        headers["Authorization"] = auth
    return {"httpMethod": "POST", "headers": headers, "body": "{}"}


def test_check_auth_timing_safe_ok_and_fail():
    assert check_auth(_event(f"Bearer {TOKEN}"), TOKEN) is True
    # Scheme case-insensitiv (RFC 9110)
    assert check_auth(_event(f"bearer {TOKEN}"), TOKEN) is True
    assert check_auth(_event(f"Bearer {'x' * 41}"), TOKEN) is False
    assert check_auth(_event("Basic abc"), TOKEN) is False
    assert check_auth(_event(), TOKEN) is False
    # fail-closed: no token configured -> reject
    assert check_auth(_event(f"Bearer {TOKEN}"), "") is False


def test_unauthorized_shape():
    resp = unauthorized()
    assert resp["statusCode"] == 401
    assert resp["headers"]["WWW-Authenticate"] == 'Bearer realm="mcp"'
    assert json.loads(resp["body"])["error"]["code"] == -32000


def test_load_token_fallback_and_warnings(monkeypatch, caplog):
    caplog.set_level(logging.WARNING)
    monkeypatch.delenv("MCP_TOKEN_PRIMARY", raising=False)
    monkeypatch.setenv("MCP_TOKEN", "fallback-" + "x" * 40)
    assert load_token("MCP_TOKEN_PRIMARY") == "fallback-" + "x" * 40
    assert not caplog.records
    # zu kurzes Token -> Warnung
    monkeypatch.setenv("MCP_TOKEN_PRIMARY", "short")
    assert load_token("MCP_TOKEN_PRIMARY") == "short"
    assert any("is only 5 chars" in r.getMessage() for r in caplog.records)
    # non-ASCII -> warning
    caplog.clear()
    monkeypatch.setenv("MCP_TOKEN_PRIMARY", "tok€n" + "x" * 40)
    assert load_token("MCP_TOKEN_PRIMARY") == "tok€n" + "x" * 40
    assert any("non-ASCII" in r.getMessage() for r in caplog.records)


def test_rate_limit_hit_window_and_disable(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setattr("scw_mcp.ratelimit._RATE_BUCKETS", {})
    assert rate_limit_hit(TOKEN) is False
    assert rate_limit_hit(TOKEN) is False
    assert rate_limit_hit(TOKEN) is True  # limit reached
    assert rate_limit_hit("other-" + TOKEN) is False  # own bucket per token
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    assert rate_limit_hit(TOKEN) is False  # disabled


def test_preauth_rate_limit_hit_window_and_disable(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setattr("scw_mcp.ratelimit._PREAUTH_BUCKETS", {})
    assert preauth_rate_limit_hit("1.2.3.4") is False
    assert preauth_rate_limit_hit("1.2.3.4") is False
    assert preauth_rate_limit_hit("1.2.3.4") is True  # limit reached
    assert preauth_rate_limit_hit("5.6.7.8") is False  # own IP = own bucket
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    assert preauth_rate_limit_hit("1.2.3.4") is False  # disabled


def test_rate_limits_accept_an_atomic_cost(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "5")
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "5")
    monkeypatch.setattr("scw_mcp.ratelimit._RATE_BUCKETS", {})
    monkeypatch.setattr("scw_mcp.ratelimit._PREAUTH_BUCKETS", {})

    assert rate_limit_hit(TOKEN, cost=5) is False
    assert rate_limit_hit(TOKEN) is True
    assert preauth_rate_limit_hit("1.2.3.4", cost=5) is False
    assert preauth_rate_limit_hit("1.2.3.4") is True


def test_bucket_table_capped_inactive_swept_and_oldest_evicted(monkeypatch):
    """Issue #39: the bucket tables cannot grow unboundedly with unique keys
    (e.g. fake X-Forwarded-For). Inactive buckets are swept first, then the
    oldest-inserted ones are evicted down to RATE_LIMIT_MAX_BUCKETS."""
    import scw_mcp.ratelimit as rl

    monkeypatch.setenv("RATE_LIMIT_MAX_BUCKETS", "3")
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "10")
    monkeypatch.setattr(rl, "_PREAUTH_BUCKETS", {})

    # fill the table to the cap (3) with distinct IPs
    for i in range(3):
        assert preauth_rate_limit_hit(f"198.51.100.{i}") is False
    assert len(rl._PREAUTH_BUCKETS) == 3

    # a 4th key sweeps nothing (all active) -> evicts the oldest-inserted
    assert preauth_rate_limit_hit("198.51.100.3") is False
    assert len(rl._PREAUTH_BUCKETS) == 3
    assert rl._hashed_key("198.51.100.0") not in rl._PREAUTH_BUCKETS


def test_bucket_table_sweeps_inactive_buckets_first(monkeypatch):
    """Issue #39: when the cap is reached, inactive buckets (all entries
    outside the window) are reclaimed before active ones are evicted."""
    import time

    import scw_mcp.ratelimit as rl

    monkeypatch.setenv("RATE_LIMIT_MAX_BUCKETS", "2")
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "10")
    monkeypatch.setattr(rl, "_PREAUTH_BUCKETS", {})

    assert preauth_rate_limit_hit("198.51.100.1") is False
    assert preauth_rate_limit_hit("198.51.100.2") is False
    assert len(rl._PREAUTH_BUCKETS) == 2

    # both buckets go inactive; a new key reclaims one inactive slot ...
    old = time.time()
    monkeypatch.setattr(rl.time, "time", lambda: old + 120)  # window expired
    assert preauth_rate_limit_hit("203.0.113.7") is False
    assert len(rl._PREAUTH_BUCKETS) == 2
    # ... the next new key reclaims the other, both old keys are gone
    assert preauth_rate_limit_hit("203.0.113.8") is False
    assert len(rl._PREAUTH_BUCKETS) == 2
    for old_ip in ("198.51.100.1", "198.51.100.2"):
        assert rl._hashed_key(old_ip) not in rl._PREAUTH_BUCKETS
    for new_ip in ("203.0.113.7", "203.0.113.8"):
        assert rl._hashed_key(new_ip) in rl._PREAUTH_BUCKETS


def test_window_hit_caps_table_at_one_bucket_min(monkeypatch):
    import scw_mcp.ratelimit as rl

    monkeypatch.setenv("RATE_LIMIT_MAX_BUCKETS", "0")  # broken value -> >= 1
    monkeypatch.setattr(rl, "_PREAUTH_BUCKETS", {})
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "5")
    for i in range(5):
        assert preauth_rate_limit_hit(f"192.0.2.{i}") is False
    assert len(rl._PREAUTH_BUCKETS) == 1


def test_unauthorized_strips_structural_chars_from_resource_metadata():
    """Issue #50: the resource_metadata value can originate from the
    client-controlled Host header — quotes/backslashes must not break the
    quoted-string of the WWW-Authenticate challenge."""
    nasty = 'https://x.example"; foo="bar\\'
    resp = unauthorized(resource_metadata=nasty)
    challenge = resp["headers"]["WWW-Authenticate"]
    # only the two delimiter pairs survive — the attacker quotes are gone,
    # the quoted-string cannot be broken out of anymore
    assert challenge.count('"') == 4  # realm + resource_metadata delimiters
    assert '\\"' not in challenge
    assert challenge.startswith('Bearer realm="mcp"')
    assert challenge.endswith('resource_metadata="https://x.example; foo=bar"')
    # clean URLs pass through unchanged
    clean = unauthorized(
        resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"
    )
    assert clean["headers"]["WWW-Authenticate"].endswith(
        ', resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"'
    )


def test_check_auth_tolerates_ows_and_non_string_headers():
    """Security review round 2: the parser accepted exactly 'Bearer ' with
    one space (RFC 9110 allows any single whitespace run) and crashed with
    AttributeError -> raw 500 on a non-string header value."""
    from scw_mcp import check_auth

    token = "t" + "x" * 40
    # double space between scheme and token
    assert check_auth({"headers": {"Authorization": f"Bearer  {token}"}}, token) is True
    # lowercase scheme, surrounding whitespace
    assert check_auth({"headers": {"Authorization": f"bearer {token} "}}, token) is True
    # non-string header value: rejected, never a crash
    assert check_auth({"headers": {"Authorization": None}}, token) is False
    assert check_auth({"headers": {"Authorization": ["a"]}}, token) is False
    # tab separator
    assert check_auth({"headers": {"Authorization": f"Bearer\t{token}"}}, token) is True
