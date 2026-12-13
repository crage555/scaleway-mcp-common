"""Tests fuer scw_mcp.auth + scw_mcp.ratelimit."""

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
    # fail-closed: kein Token konfiguriert -> ablehnen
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
    assert any("nur 5 Zeichen" in r.getMessage() for r in caplog.records)
    # Nicht-ASCII -> Warnung
    caplog.clear()
    monkeypatch.setenv("MCP_TOKEN_PRIMARY", "tok€n" + "x" * 40)
    assert load_token("MCP_TOKEN_PRIMARY") == "tok€n" + "x" * 40
    assert any("Nicht-ASCII" in r.getMessage() for r in caplog.records)


def test_rate_limit_hit_window_and_disable(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setattr("scw_mcp.ratelimit._RATE_BUCKETS", {})
    assert rate_limit_hit(TOKEN) is False
    assert rate_limit_hit(TOKEN) is False
    assert rate_limit_hit(TOKEN) is True  # Limit erreicht
    assert rate_limit_hit("other-" + TOKEN) is False  # eigener Bucket pro Token
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    assert rate_limit_hit(TOKEN) is False  # deaktiviert


def test_preauth_rate_limit_hit_window_and_disable(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setattr("scw_mcp.ratelimit._PREAUTH_BUCKETS", {})
    assert preauth_rate_limit_hit("1.2.3.4") is False
    assert preauth_rate_limit_hit("1.2.3.4") is False
    assert preauth_rate_limit_hit("1.2.3.4") is True  # Limit erreicht
    assert preauth_rate_limit_hit("5.6.7.8") is False  # eigene IP = eigener Bucket
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    assert preauth_rate_limit_hit("1.2.3.4") is False  # deaktiviert
