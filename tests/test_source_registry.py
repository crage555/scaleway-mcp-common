"""Issue #67: BackendUnavailable base + source registry — behavior identical
to the consumer implementations (hub mcp_common/errors.py, security-mcp
sources.py), now in scw_mcp.cache."""

import json

import pytest

from scw_mcp import (
    BackendUnavailable,
    BlobSource,
    SourceUnavailable,
    health_sources,
    mcp_handle,
    register_blob_source,
    unavailable_exceptions,
)
from scw_mcp.cache import _reset_registry

from test_gateway import SERVER_INFO, TOKEN, TOOLS, _event


class FeedUnavailable(BackendUnavailable):
    """consumer-style subclass, e.g. security-mcp's per-source classes"""


def teardown_function():
    _reset_registry()


def _register(key="kev", exc=SourceUnavailable, status=lambda: {"ok": True}):
    return register_blob_source(
        key,
        ttl_s=3600,
        fetch_fn=lambda: b'{"rows": []}',
        parse_fn=lambda raw: {"rows": json.loads(raw)["rows"]},
        label="KEV index",
        exc=exc,
        status_fn=status,
        blob_key=f"internal-{key}",
    )


def test_source_unavailable_is_a_backend_unavailable():
    """Design decision (issue #67 review): SourceUnavailable subclasses
    BackendUnavailable, so the registry can collect via the base class and
    consumers can catch either."""
    assert issubclass(SourceUnavailable, BackendUnavailable)
    assert issubclass(BackendUnavailable, RuntimeError)
    assert issubclass(FeedUnavailable, BackendUnavailable)


def test_register_blob_source_creates_and_registers():
    src = _register()
    assert isinstance(src, BlobSource)
    assert src.ensure() == ({"rows": []}, False)
    # blob_key is the internal cache key, decoupled from the /health name
    assert src.key == "internal-kev"


def test_register_blob_source_rejects_duplicate_key():
    _register()
    with pytest.raises(ValueError, match="duplicate blob source 'kev'"):
        _register()


def test_unavailable_exceptions_collects_registered_classes():
    _register("kev", exc=SourceUnavailable)
    _register("epss", exc=FeedUnavailable)
    assert unavailable_exceptions() == (SourceUnavailable, FeedUnavailable)


def test_health_sources_builds_status_map():
    _register("kev", status=lambda: {"ok": True})
    _register("epss", status=lambda: {"ok": False})
    assert health_sources() == {"kev": {"ok": True}, "epss": {"ok": False}}


def test_registry_wires_gateway_503_retry_after():
    """End to end: the registry's collected exceptions passed as
    unavailable_exceptions map tool failures to 503 + Retry-After."""
    _register("kev", exc=FeedUnavailable)

    def call_tool(name, args, event):
        raise FeedUnavailable("feed down, retry later")

    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "ping_tool"},
        }
    )
    resp = mcp_handle(
        _event(body=body),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=call_tool,
        health_info={},
        unavailable_exceptions=unavailable_exceptions(),
    )
    assert resp["statusCode"] == 503
    assert resp["headers"]["Retry-After"] == "30"
    assert json.loads(resp["body"])["error"]["code"] == -32000
