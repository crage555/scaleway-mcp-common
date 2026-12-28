"""Tests for scw_mcp.validate — env, paging/caps, CVE, wrap_result, jsonrpc."""

import json
import logging

import pytest

from scw_mcp import (
    cors_preflight,
    env,
    env_int,
    jsonrpc_error,
    normalize_cve,
    parse_limit,
    validate_cap,
    validate_limit_offset,
    wrap_result,
)


def test_env_strips_whitespace_and_newline(monkeypatch):
    monkeypatch.setenv("X_TOKEN", "  abc123\n")
    assert env("X_TOKEN") == "abc123"
    monkeypatch.delenv("X_TOKEN")
    assert env("X_TOKEN", "def") == "def"


def test_env_int_valid_empty_invalid(monkeypatch, caplog):
    caplog.set_level(logging.WARNING)
    monkeypatch.setenv("N_INT", "993")
    assert env_int("N_INT", 1) == 993
    monkeypatch.setenv("N_INT", "abc")
    assert env_int("N_INT", 7) == 7  # Fallback statt ValueError-Crash
    assert any("N_INT='abc'" in r.getMessage() for r in caplog.records)
    monkeypatch.delenv("N_INT")
    assert env_int("N_INT", 5) == 5


def test_parse_limit(monkeypatch):
    assert parse_limit(None, 10) == 10
    assert parse_limit("", 10) == 10
    assert parse_limit("5", 10) == 5
    assert parse_limit(0, 10) == 10
    assert parse_limit(-3, 10) == 10
    # security review round 2: ValueError like validate_limit_offset /
    # validate_cap — one convention for client-input errors
    with pytest.raises(ValueError, match="must be an integer"):
        parse_limit("abc", 10)


def test_validate_limit_offset_clamps_and_checks():
    assert validate_limit_offset(None, 0, 10, 100) == (10, False, 0)
    assert validate_limit_offset(500, 3, 10, 100) == (100, True, 3)
    with pytest.raises(ValueError, match="limit"):
        validate_limit_offset(0, 0, 10, 100)
    with pytest.raises(ValueError, match="limit"):
        validate_limit_offset(True, 0, 10, 100)
    with pytest.raises(ValueError, match="offset"):
        validate_limit_offset(10, -1, 10, 100)


def test_validate_cap():
    assert validate_cap(None, 50, 100, "cap") == 50
    assert validate_cap(10, 50, 100, "cap") == 10
    with pytest.raises(ValueError, match="cap"):
        validate_cap(0, 50, 100, "cap")
    with pytest.raises(ValueError, match="cap"):
        validate_cap(101, 50, 100, "cap")
    with pytest.raises(ValueError, match="cap"):
        validate_cap(True, 50, 100, "cap")


def test_normalize_cve():
    assert normalize_cve("cve-2024-12345") == "CVE-2024-12345"
    assert normalize_cve(" CVE-2021-44228 ") == "CVE-2021-44228"
    assert normalize_cve("CVE-1998-0001") is None
    assert normalize_cve("CVE-2024-1") is None
    assert normalize_cve("not-a-cve") is None
    assert normalize_cve(12345) is None


def test_wrap_result_pagination_and_meta():
    out = json.loads(
        wrap_result([1, 2, 3, 4, 5], 2, offset=1, total=5, meta={"q": "x"})
    )
    assert out["total"] == 5
    assert out["offset"] == 1
    assert out["truncated"] is True
    assert out["results"] == [2, 3]
    assert out["filters"] == {"q": "x"}
    out2 = json.loads(wrap_result([1], 10))
    assert "offset" not in out2  # offset=None -> field omitted (DAV reader)
    assert out2["truncated"] is False


def test_jsonrpc_error_shape():
    resp = jsonrpc_error(7, -32601, "nope", status=400)
    assert resp["statusCode"] == 400
    body = json.loads(resp["body"])
    assert body == {
        "jsonrpc": "2.0",
        "id": 7,
        "error": {"code": -32601, "message": "nope"},
    }


def test_cors_preflight_has_no_acao():
    resp = cors_preflight()
    assert resp["statusCode"] == 200
    assert "Access-Control-Allow-Origin" not in resp["headers"]
    assert "POST" in resp["headers"]["Access-Control-Allow-Methods"]


def test_wrap_result_is_compact_single_line():
    """Security review round 2: the envelope travels as MCP text content to
    LLM clients — indent=2 was pure token overhead; the JSON stays
    semantically identical (a parsed dict is byte-equal after re-dump)."""
    import json as _json

    text = wrap_result(
        [{"id": 1, "name": "a"}, {"id": 2, "name": "b"}],
        limit=10,
        meta={"source": "x"},
        offset=0,
        total=2,
    )
    assert "\n" not in text
    parsed = _json.loads(text)
    assert parsed["total"] == 2
    assert parsed["results"][1]["name"] == "b"
    assert parsed["filters"] == {"source": "x"}
    assert parsed["truncated"] is False
