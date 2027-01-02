"""Tests for scw_mcp.gateway — mcp_handle/make_handle incl. batch, base64,
503/Retry-After, value_error_as_result, public /health, optional auth."""

import base64
import json
import threading
from concurrent.futures import ThreadPoolExecutor


import scw_mcp.gateway as gateway
from scw_mcp import SourceUnavailable, make_handle, mcp_handle
from scw_mcp.gateway import (
    DEFAULT_PROTOCOL_VERSION,
    MAX_JSON_DEPTH,
    SUPPORTED_PROTOCOL_VERSIONS,
)

TOKEN = "t" + "x" * 40
TOOLS = [{"name": "ping_tool", "description": "d", "inputSchema": {"type": "object"}}]
SERVER_INFO = {"name": "test", "version": "0.1"}


def _event(
    method="POST", body="{}", auth=True, path="/", b64=False, extra_headers=None
):
    headers = {}
    if method == "POST":
        headers["Content-Type"] = "application/json"
    if auth:
        headers["Authorization"] = f"Bearer {TOKEN}"
    if extra_headers:
        headers.update(extra_headers)
    return {
        "httpMethod": method,
        "path": path,
        "headers": headers,
        "body": base64.b64encode(body.encode()).decode() if b64 else body,
        **({"isBase64Encoded": True} if b64 else {}),
    }


def _call(body, **kw):
    def call_tool(name, args, event):
        if name == "ping_tool":
            return "pong"
        return None

    kw.setdefault("token", TOKEN)
    kw.setdefault("tools", TOOLS)
    kw.setdefault("server_info", SERVER_INFO)
    kw.setdefault("call_tool", call_tool)
    kw.setdefault("health_info", {"fn": "test"})
    return mcp_handle(_event(body=body), None, **kw)


def _rpc(resp):
    assert resp["statusCode"] == 200
    return json.loads(resp["body"])


def test_options_preflight():
    resp = mcp_handle(
        _event(method="OPTIONS"),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
    )
    assert resp["statusCode"] == 200
    assert "Access-Control-Allow-Origin" not in resp["headers"]


def test_payload_limit_413():
    resp = _call("x" * (6 * 1024 * 1024))
    assert resp["statusCode"] == 413
    assert json.loads(resp["body"])["error"]["code"] == -32602


def test_get_health_is_public():
    resp = mcp_handle(
        _event(method="GET", auth=False, path="/health"),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={"fn": "x"},
    )
    assert resp["statusCode"] == 200
    assert json.loads(resp["body"])["status"] == "healthy"


def test_get_without_health_path_requires_auth():
    resp = mcp_handle(
        _event(method="GET", auth=False, path="/"),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
    )
    assert resp["statusCode"] == 401


def test_auth_fail_closed_and_public_token_none():
    # token="" -> fail-closed 401
    resp = _call("{}", token="")
    assert resp["statusCode"] == 401
    # token=None -> public (no auth needed)
    resp = mcp_handle(
        _event(body="{}", auth=False),
        None,
        token=None,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
    )
    assert resp["statusCode"] in (200, 400, 500)  # no 401
    body = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    resp = mcp_handle(
        _event(body=json.dumps(body), auth=False),
        None,
        token=None,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
    )
    assert _rpc(resp)["result"] == {}


def test_wrong_token_401():
    resp = mcp_handle(
        _event(auth=False),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
    )
    assert resp["statusCode"] == 401


def test_initialize_negotiates_unsupported_version_to_default():
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2024-11-05"},  # not supported -> default
    }
    assert (
        _rpc(_call(json.dumps(body)))["result"]["protocolVersion"]
        == DEFAULT_PROTOCOL_VERSION
    )
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize"}
    assert (
        _rpc(_call(json.dumps(body)))["result"]["protocolVersion"]
        == DEFAULT_PROTOCOL_VERSION
    )


def test_ping_and_tools_list_and_call():
    assert (
        _rpc(_call(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"})))["result"]
        == {}
    )
    tools = _rpc(
        _call(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}))
    )["result"]["tools"]
    assert tools == TOOLS
    res = _rpc(
        _call(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "ping_tool", "arguments": {}},
                }
            )
        )
    )
    assert res["result"]["content"][0]["text"] == "pong"
    assert res["result"]["isError"] is False


def test_unknown_tool_and_method():
    res = _rpc(
        _call(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "nope"},
                }
            )
        )
    )
    assert res["error"]["code"] == -32601
    res = _rpc(_call(json.dumps({"jsonrpc": "2.0", "id": 6, "method": "bogus"})))
    assert res["error"]["code"] == -32601


def test_notification_returns_202():
    resp = _call(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}))
    assert resp["statusCode"] == 202
    assert resp["body"] == ""


def test_parse_error_and_invalid_request():
    assert _call("{not json")["statusCode"] == 400
    assert json.loads(_call("{not json")["body"])["error"]["code"] == -32700
    resp = _call(json.dumps("just a string"))
    assert resp["statusCode"] == 400
    assert json.loads(resp["body"])["error"]["code"] == -32600


def test_base64_body():
    body = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"})
    resp = _call(
        body,
    )  # normal
    assert _rpc(resp)["result"] == {}

    # base64-kodierter Body
    def call_tool(name, args, event):
        return "pong"

    resp = mcp_handle(
        _event(body=body, b64=True),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=call_tool,
        health_info={},
    )
    assert _rpc(resp)["result"] == {}


def test_batch_requests_and_notifications_omitted():
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "ping_tool", "arguments": {}},
        },
        "not-a-dict",
    ]
    resp = _call(json.dumps(batch))
    out = json.loads(resp["body"])
    assert isinstance(out, list)
    assert len(out) == 3  # notification without id is omitted from the response
    ids = [r.get("id") for r in out]
    assert 1 in ids and 2 in ids and None in ids
    # leere Batch-Liste -> 400
    assert _call("[]")["statusCode"] == 400


def test_batch_cap_and_no_initialize_in_batch(monkeypatch):
    from scw_mcp.gateway import MAX_BATCH_ITEMS

    # 200 requests in this test must not burn the per-token or pre-auth rate limits
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")

    big = [
        {"jsonrpc": "2.0", "id": i, "method": "ping"}
        for i in range(MAX_BATCH_ITEMS + 1)
    ]
    resp = _call(json.dumps(big))
    assert resp["statusCode"] == 400
    err = json.loads(resp["body"])["error"]
    assert err["code"] == -32600
    assert str(MAX_BATCH_ITEMS) in err["message"]
    # exactly at the cap is allowed
    ok = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(MAX_BATCH_ITEMS)]
    assert _call(json.dumps(ok))["statusCode"] == 200
    # initialize in batch -> error for exactly this item, rest of the batch ok
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
    ]
    out = json.loads(_call(json.dumps(batch))["body"])
    by_id = {r["id"]: r for r in out}
    assert by_id[1]["error"]["code"] == -32600
    assert "result" in by_id[2]


def test_oversized_batch_rejected_before_any_traversal(monkeypatch):
    from scw_mcp.gateway import MAX_BATCH_ITEMS

    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")

    big = [
        {"jsonrpc": "2.0", "id": i, "method": "ping"}
        for i in range(MAX_BATCH_ITEMS + 1)
    ]
    resp = _call(json.dumps(big))
    assert resp["statusCode"] == 400
    err = json.loads(resp["body"])["error"]
    assert err["code"] == -32600
    assert "Batch too large" in err["message"]


def test_tool_error_classes_map_to_32000_runtime_passthrough():
    def call_tool(name, args, event):
        raise RuntimeError("author-clean message")

    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "ping_tool"},
        }
    )
    res = _rpc(
        mcp_handle(
            _event(body=body),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=call_tool,
            health_info={},
        )
    )
    assert res["error"] == {"code": -32000, "message": "author-clean message"}

    def call_tool2(name, args, event):
        raise OSError("http://internal-host:8080/secret/path")

    res = _rpc(
        mcp_handle(
            _event(body=body),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=call_tool2,
            health_info={},
            tool_error_classes=(RuntimeError, OSError),
        )
    )
    assert res["error"]["code"] == -32000
    assert "internal-host" not in res["error"]["message"]  # SAS-10: no details


def test_unavailable_exceptions_map_to_503_retry_after():
    def call_tool(name, args, event):
        raise SourceUnavailable("kev not loaded yet")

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
        unavailable_exceptions=(SourceUnavailable,),
    )
    assert resp["statusCode"] == 503
    assert resp["headers"]["Retry-After"] == "30"
    assert json.loads(resp["body"])["error"]["code"] == -32000


def test_value_error_as_result_vs_500():
    def call_tool(name, args, event):
        raise ValueError("bad input")

    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "ping_tool"},
        }
    )
    # default: ValueError is undeclared -> generic 500
    resp = mcp_handle(
        _event(body=body),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=call_tool,
        health_info={},
    )
    assert resp["statusCode"] == 500
    assert "bad input" not in resp["body"]
    # value_error_as_result=True -> isError result with message
    resp = mcp_handle(
        _event(body=body),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=call_tool,
        health_info={},
        value_error_as_result=True,
    )
    res = _rpc(resp)["result"]
    assert res["isError"] is True
    assert res["content"][0]["text"] == "bad input"


def test_undeclared_exception_is_generic_500():
    def call_tool(name, args, event):
        raise KeyError("secret-detail")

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
    )
    assert resp["statusCode"] == 500
    assert json.loads(resp["body"])["error"]["code"] == -32603


def test_unhandled_exception_log_has_no_sensitive_message_or_traceback(caplog):
    import logging

    caplog.set_level(logging.ERROR, logger="scw_mcp.gateway")

    def call_tool(name, args, event):
        try:
            raise ValueError("invalid rejected value: secret-arg-2")
        except ValueError as exc:
            raise RuntimeError("outer callback failed") from exc

    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "ping_tool",
                "arguments": {"n": "secret-arg-2"},
            },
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
        tool_error_classes=(),
    )

    assert resp["statusCode"] == 500
    records = [r.getMessage() for r in caplog.records if r.name == "scw_mcp.gateway"]
    assert records == [
        "Unhandled exception in mcp_handle (type=RuntimeError)",
    ]
    assert "secret-arg-2" not in "\n".join(records)
    assert "Traceback" not in "\n".join(records)


def test_undeclared_exception_is_audited_without_argument_data(caplog):
    import logging

    caplog.set_level(logging.INFO, logger="scw_mcp.audit")
    caplog.handler.setLevel(logging.INFO)
    audit_logger = logging.getLogger("scw_mcp.audit")
    audit_logger.addHandler(caplog.handler)
    try:
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": "ping_tool", "arguments": {"q": "secret-value"}},
            }
        )
        resp = mcp_handle(
            _event(body=body),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: (_ for _ in ()).throw(KeyError("secret-detail")),
            health_info={},
        )
        assert resp["statusCode"] == 500
        records = [
            r.getMessage() for r in caplog.records if r.getMessage().startswith("AUDIT")
        ]
    finally:
        audit_logger.removeHandler(caplog.handler)
    assert records
    msg = records[0]
    assert "tool=ping_tool" in msg
    assert "ok=False" in msg
    assert "id=99" in msg
    assert "args_sha256=" not in msg
    assert "secret-value" not in msg
    assert r"Backend\x20error\x20(KeyError)" in msg


def test_resources_list_read_templates():
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
    res = _rpc(_call(body, list_resources=lambda: [{"uri": "x://1", "name": "n"}]))
    assert res["result"]["resources"] == [{"uri": "x://1", "name": "n"}]
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": {"uri": "x://1"},
        }
    )
    res = _rpc(_call(body, read_resource=lambda uri: {"uri": uri, "text": "hi"}))
    assert res["result"]["contents"][0]["text"] == "hi"
    body = json.dumps({"jsonrpc": "2.0", "id": 3, "method": "resources/templates/list"})
    res = _rpc(
        _call(body, list_resource_templates=lambda: [{"uriTemplate": "x://{id}"}])
    )
    assert res["result"]["resourceTemplates"] == [{"uriTemplate": "x://{id}"}]
    # unknown resource -> -32601; missing uri -> -32602
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/read",
            "params": {"uri": "x://404"},
        }
    )
    res = _rpc(_call(body, read_resource=lambda uri: None))
    assert res["error"]["code"] == -32601
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {}}
    )
    res = _rpc(_call(body, read_resource=lambda uri: {}))
    assert res["error"]["code"] == -32602


def test_rate_limit_429(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "1")
    monkeypatch.setattr("scw_mcp.ratelimit._RATE_BUCKETS", {})
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert _call(body)["statusCode"] == 200
    resp = _call(body)
    assert resp["statusCode"] == 429
    assert resp["headers"]["Retry-After"] == "60"


def test_preauth_ip_limit_429_before_auth_and_health(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setattr("scw_mcp.ratelimit._PREAUTH_BUCKETS", {})
    monkeypatch.setattr("scw_mcp.ratelimit._RATE_BUCKETS", {})

    def call(**kw):
        return mcp_handle(
            _event(**kw),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
        )

    body = '{"jsonrpc":"2.0","id":1,"method":"ping"}'
    # Without a token the pre-auth limit counts: after 2 requests 429 instead of 401
    assert call(auth=False, body=body)["statusCode"] == 401
    assert call(auth=False, body=body)["statusCode"] == 401
    resp = call(auth=False, body=body)
    assert resp["statusCode"] == 429
    assert resp["headers"]["Retry-After"] == "60"
    assert json.loads(resp["body"])["error"]["code"] == -32000
    # /health is also protected despite a full pre-auth bucket (public monitoring)
    assert call(method="GET", path="/health", auth=False)["statusCode"] == 429
    # .well-known metadata is public but NOT exempt from the pre-auth limit
    r = call(method="GET", path="/.well-known/oauth-protected-resource", auth=False)
    assert r["statusCode"] == 429
    r = call(method="GET", path="/.well-known/oauth-authorization-server", auth=False)
    assert r["statusCode"] == 429
    # A different X-Real-IP (Scaleway-overwritten, trustworthy) gets its own
    # bucket — but a spoofed X-Forwarded-For does NOT (client-controllable,
    # issue #40): same shared bucket -> still 429
    assert (
        call(
            auth=False,
            body=body,
            extra_headers={"X-Forwarded-For": "203.0.113.9, 10.0.0.1"},
        )["statusCode"]
        == 429
    )
    assert (
        call(auth=False, body=body, extra_headers={"X-Real-IP": "203.0.113.9"})[
            "statusCode"
        ]
        == 401
    )
    # TRUST_X_FORWARDED_FOR=1 (own trusted reverse proxy in front): XFF is
    # honored again
    monkeypatch.setenv("TRUST_X_FORWARDED_FOR", "1")
    assert (
        call(
            auth=False,
            body=body,
            extra_headers={"X-Forwarded-For": "203.0.113.10, 10.0.0.1"},
        )["statusCode"]
        == 401
    )


def test_health_readiness_callback_runs_only_after_both_limits(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "1")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "1")
    monkeypatch.setattr("scw_mcp.ratelimit._PREAUTH_BUCKETS", {})
    monkeypatch.setattr("scw_mcp.ratelimit._RATE_BUCKETS", {})
    monkeypatch.setenv("HEALTH_PROBE_MIN_INTERVAL_S", "0")
    calls = []

    def readiness():
        calls.append(1)
        return {"ready": True}

    def call(auth):
        return mcp_handle(
            _event(method="GET", path="/health", auth=auth),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
            readiness=readiness,
        )

    # Public health is limited before its callback.
    assert call(auth=False)["statusCode"] == 200
    assert call(auth=False)["statusCode"] == 429
    assert len(calls) == 1

    monkeypatch.setattr("scw_mcp.ratelimit._PREAUTH_BUCKETS", {})
    monkeypatch.setattr("scw_mcp.ratelimit._RATE_BUCKETS", {})
    # Valid-auth health is also limited by the per-token bucket before the callback.
    assert call(auth=True)["statusCode"] == 200
    assert call(auth=True)["statusCode"] == 429
    assert len(calls) == 2


def test_429_preauth_and_token_carry_data_retry_after(monkeypatch):
    monkeypatch.setattr("scw_mcp.ratelimit._PREAUTH_BUCKETS", {})
    monkeypatch.setattr("scw_mcp.ratelimit._RATE_BUCKETS", {})
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")

    def call(**kw):
        return mcp_handle(
            _event(**kw),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
        )

    body = '{"jsonrpc":"2.0","id":1,"method":"ping"}'
    # pre-auth path: limit 1 -> second request is 429 with structured retry_after
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "1")
    assert call(auth=False, body=body)["statusCode"] == 401
    resp = call(auth=False, body=body)
    assert resp["statusCode"] == 429
    err = json.loads(resp["body"])["error"]
    assert err["data"]["retry_after"] == 60
    # per-token path (after auth): limit 1 -> second request is 429 with data
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "1")
    assert call(auth=True, body=body)["statusCode"] == 200
    resp = call(auth=True, body=body)
    assert resp["statusCode"] == 429
    assert resp["headers"]["Retry-After"] == "60"
    assert json.loads(resp["body"])["error"]["data"]["retry_after"] == 60


def test_nosniff_header_on_all_json_responses(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setattr("scw_mcp.ratelimit._PREAUTH_BUCKETS", {})
    monkeypatch.setattr("scw_mcp.ratelimit._RATE_BUCKETS", {})
    assert (
        _call('{"jsonrpc":"2.0","id":1,"method":"ping"}')["headers"][
            "X-Content-Type-Options"
        ]
        == "nosniff"
    )  # 200 RPC
    assert _call("[]")["headers"]["X-Content-Type-Options"] == "nosniff"  # 400
    assert (
        _call("x" * (6 * 1024 * 1024))["headers"]["X-Content-Type-Options"] == "nosniff"
    )  # 413
    batch = _call('[{"jsonrpc":"2.0","id":1,"method":"ping"}]')
    assert batch["headers"]["X-Content-Type-Options"] == "nosniff"  # batch 200

    def call(**kw):
        return mcp_handle(
            _event(**kw),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
        )

    assert (
        call(method="GET", path="/health", auth=False)["headers"][
            "X-Content-Type-Options"
        ]
        == "nosniff"
    )  # public health
    assert (
        call(auth=False, body="{}")["headers"]["X-Content-Type-Options"] == "nosniff"
    )  # 401

    def boom(*a):
        raise Exception("internal")

    resp = mcp_handle(
        _event(
            body='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{}}}'
        ),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=boom,
        health_info={},
    )
    assert resp["statusCode"] == 500
    assert resp["headers"]["X-Content-Type-Options"] == "nosniff"  # generic 500


def test_other_methods_get_405_with_allow(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")

    def call(method):
        return mcp_handle(
            _event(method=method),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
        )

    for m in ("PUT", "DELETE", "PATCH"):
        resp = call(m)
        assert resp["statusCode"] == 405
        assert resp["headers"]["Allow"] == "GET, HEAD, POST, OPTIONS"
        assert resp["headers"]["X-Content-Type-Options"] == "nosniff"
        assert json.loads(resp["body"])["error"]["code"] == -32600
    # GET without /health path still returns health status (unchanged)
    assert call("GET")["statusCode"] == 200


def test_head_dispatches_like_get(monkeypatch):
    """Security review round 2 (product decision): HEAD fell into the 405
    path although many uptime monitors probe per HEAD — HEAD now answers
    like GET (the platform edge strips the response body)."""
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")

    def call(method, path="/", auth=True):
        return mcp_handle(
            _event(method=method, path=path, auth=auth),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={"fn": "test"},
        )

    # public health check per HEAD — the uptime-monitor scenario
    resp = call("HEAD", path="/some/path/health")
    assert resp["statusCode"] == 200
    assert json.loads(resp["body"])["status"] == "healthy"
    # HEAD needs auth like GET everywhere else (challenge, not 405)
    resp = call("HEAD", auth=False)
    assert resp["statusCode"] == 401
    # server card per HEAD
    monkeypatch.delenv("MCP_SERVER_CARD_NAME", raising=False)
    monkeypatch.delenv("MCP_SERVER_DESCRIPTION", raising=False)
    resp = mcp_handle(
        _event(
            method="HEAD",
            path="/server-card",
            auth=False,
            extra_headers={"Host": "fn-123.functions.example.com"},
        ),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info={"name": "billing-mcp", "version": "1.2.0"},
        call_tool=lambda *a: None,
        health_info={},
    )
    assert resp["statusCode"] == 200
    assert "remotes" in json.loads(resp["body"])


def test_audit_log_enriched_with_id_and_duration_without_arguments(caplog, monkeypatch):
    import logging

    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    # The audit logger does not propagate (issue #73 fix), so caplog must
    # listen on the audit logger itself, not on the root logger.
    caplog.set_level(logging.INFO, logger="scw_mcp.audit")
    caplog.handler.setLevel(logging.INFO)
    audit_logger = logging.getLogger("scw_mcp.audit")
    audit_logger.addHandler(caplog.handler)
    try:
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {"name": "ping_tool", "arguments": {"q": "secret-value"}},
            }
        )
        _call(body)
        records = [
            r.getMessage() for r in caplog.records if r.getMessage().startswith("AUDIT")
        ]
    finally:
        # caplog.handler is shared across tests — never leak it onto the
        # audit logger, or later tests see this capture as "propagated"
        audit_logger.removeHandler(caplog.handler)
    assert records
    msg = records[0]
    assert "id=42" in msg
    assert "dur_ms=" in msg
    assert "secret-value" not in msg  # arguments never in plaintext


def test_audit_log_error_field_has_no_exception_argument_text(caplog, monkeypatch):
    """CWE-532 (code scanning review): exception text, including RuntimeError
    text, must not enter the audit log because it may quote client arguments."""
    import logging

    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    caplog.set_level(logging.INFO, logger="scw_mcp.audit")
    caplog.handler.setLevel(logging.INFO)
    audit_logger = logging.getLogger("scw_mcp.audit")
    audit_logger.addHandler(caplog.handler)

    def call(call_tool, **kw):
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "ping_tool", "arguments": {"n": "secret-arg-1"}},
            }
        )
        kw.setdefault("token", TOKEN)
        kw.setdefault("tools", TOOLS)
        kw.setdefault("server_info", SERVER_INFO)
        kw.setdefault("health_info", {})
        return mcp_handle(_event(body=body), None, call_tool=call_tool, **kw)

    try:
        # ValueError quoting the argument (int() rejection) -> result path
        # with value_error_as_result=True; audit must keep the class only
        resp = call(
            lambda name, args, event: (_ for _ in ()).throw(
                ValueError("invalid literal for int() with base 10: 'secret-arg-1'")
            ),
            value_error_as_result=True,
        )
        assert resp["statusCode"] == 200
        # declared non-RuntimeError backend error -> -32000 path
        resp = call(
            lambda name, args, event: (_ for _ in ()).throw(
                OSError("connect failed for secret-arg-1 on internal-host")
            ),
            tool_error_classes=(OSError,),
        )
        assert resp["statusCode"] == 200
        # RuntimeError text is also excluded from the audit log
        resp = call(
            lambda name, args, event: (_ for _ in ()).throw(
                RuntimeError("author-written: quota exhausted")
            )
        )
        assert resp["statusCode"] == 200
        records = [
            r.getMessage() for r in caplog.records if r.getMessage().startswith("AUDIT")
        ]
    finally:
        audit_logger.removeHandler(caplog.handler)
    failures = [r for r in records if "ok=False" in r]
    assert len(failures) == 3
    assert "secret-arg-1" not in " ".join(records)
    assert "internal-host" not in " ".join(records)
    assert r"Backend\x20error\x20(ValueError)" in failures[0]
    assert r"Backend\x20error\x20(OSError)" in failures[1]
    assert r"Backend\x20error\x20(RuntimeError)" in failures[2]
    assert "quota exhausted" not in failures[2]


def test_rfc9728_well_known_metadata_and_www_authenticate(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://mcp.example.com")
    monkeypatch.setenv("MCP_AUTHORIZATION_SERVER", "https://auth.example.com")

    def call(**kw):
        return mcp_handle(
            _event(**kw),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
        )

    # public metadata document (no token)
    r = call(method="GET", path="/.well-known/oauth-protected-resource", auth=False)
    assert r["statusCode"] == 200
    meta = json.loads(r["body"])
    assert meta["resource"] == "https://mcp.example.com"
    assert meta["authorization_servers"] == ["https://auth.example.com"]
    assert meta["bearer_methods_supported"] == ["header"]
    assert r["headers"]["X-Content-Type-Options"] == "nosniff"
    # 401 challenge points at the metadata URL
    r = call(auth=False, body="{}")
    assert r["statusCode"] == 401
    assert (
        'resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"'
        in r["headers"]["WWW-Authenticate"]
    )
    # without env, static token (no AS): the 401 challenge deliberately omits
    # the RFC 9728 discovery link (issue #60) — there is nothing to discover
    monkeypatch.delenv("MCP_PUBLIC_BASE_URL")
    monkeypatch.delenv("MCP_AUTHORIZATION_SERVER")
    r = call(
        auth=False, body="{}", extra_headers={"Host": "fn-123.functions.example.com"}
    )
    assert r["headers"]["WWW-Authenticate"] == 'Bearer realm="mcp"'
    # with an AS configured the link returns, Host header as base fallback
    monkeypatch.setenv("MCP_AUTHORIZATION_SERVER", "https://auth.example.com")
    r = call(
        auth=False, body="{}", extra_headers={"Host": "fn-123.functions.example.com"}
    )
    assert (
        'resource_metadata="https://fn-123.functions.example.com/.well-known/oauth-protected-resource"'
        in r["headers"]["WWW-Authenticate"]
    )
    # static mode (no AS): the PRM is not served at all (issue #60, final
    # step) — the MCP spec requires a PRM to list >= 1 authorization_servers,
    # and one without the field sends authenticators into a doomed AS lookup
    monkeypatch.delenv("MCP_AUTHORIZATION_SERVER")
    r = call(
        method="GET",
        path="/.well-known/oauth-protected-resource",
        auth=False,
        extra_headers={"Host": "fn-123.functions.example.com"},
    )
    assert r["statusCode"] == 404
    # with an AS configured the document returns, Host header as base fallback
    monkeypatch.setenv("MCP_AUTHORIZATION_SERVER", "https://auth.example.com")
    r = call(
        method="GET",
        path="/.well-known/oauth-protected-resource",
        auth=False,
        extra_headers={"Host": "fn-123.functions.example.com"},
    )
    assert r["statusCode"] == 200
    assert json.loads(r["body"])["resource"] == "https://fn-123.functions.example.com"
    assert json.loads(r["body"])["authorization_servers"] == [
        "https://auth.example.com"
    ]


def test_initialize_negotiates_protocol_version(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")

    def init(version):
        params = {"protocolVersion": version} if version is not None else {}
        body = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params}
        )
        return json.loads(_call(body)["body"])["result"]["protocolVersion"]

    # both supported revisions are echoed (issue #51 step 1: 2025-11-25)
    assert init("2025-11-25") == "2025-11-25"
    assert init("2025-06-18") == "2025-06-18"
    # unsupported/missing -> newest supported (2025-11-25), never a blind echo
    assert init("2026-07-28") == "2025-11-25"  # future revision: negotiate down
    assert init("1999-01-01") == "2025-11-25"  # garbage -> newest supported
    assert init(None) == "2025-11-25"  # missing -> default


def test_mcp_protocol_version_header_check(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    body = '{"jsonrpc":"2.0","id":1,"method":"ping"}'

    def call(extra_headers=None):
        return mcp_handle(
            _event(body=body, extra_headers=extra_headers),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
        )

    # both supported versions -> 200
    assert call({"MCP-Protocol-Version": "2025-11-25"})["statusCode"] == 200
    assert call({"MCP-Protocol-Version": "2025-06-18"})["statusCode"] == 200
    # unsupported version -> 400 / -32020 (message lists the supported set)
    r = call({"MCP-Protocol-Version": "1999-01-01"})
    assert r["statusCode"] == 400
    assert json.loads(r["body"])["error"]["code"] == -32020
    assert "2025-11-25" in json.loads(r["body"])["error"]["message"]
    assert "2025-06-18" in json.loads(r["body"])["error"]["message"]
    assert r["headers"]["X-Content-Type-Options"] == "nosniff"
    # 2026-07-28 is NOT supported yet (issue #51: hold) -> 400, negotiate via initialize
    assert call({"MCP-Protocol-Version": "2026-07-28"})["statusCode"] == 400
    # header lookup case-insensitive; absent header allowed (backwards compat)
    assert call({"mcp-protocol-version": "2025-06-18"})["statusCode"] == 200
    assert call()["statusCode"] == 200


def test_cross_origin_post_rejected(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.delenv("MCP_ALLOWED_ORIGINS", raising=False)
    body = '{"jsonrpc":"2.0","id":1,"method":"ping"}'

    def call(extra_headers=None, token=TOKEN, auth=True):
        return mcp_handle(
            _event(body=body, extra_headers=extra_headers, auth=auth),
            None,
            token=token,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
        )

    # server-side MCP client: application/json, no Origin -> allowed
    assert call()["statusCode"] == 200
    # MISSING Content-Type is blocked too: no-cors browser POSTs send none,
    # and every simple-request shape (text/plain, form types) is rejected
    r = call({"Content-Type": None})
    assert r["statusCode"] == 403
    assert json.loads(r["body"])["error"]["code"] == -32600
    # browser cross-site request: Origin without allowlist -> 403
    r = call({"Origin": "https://evil.example"})
    assert r["statusCode"] == 403
    assert json.loads(r["body"])["error"]["code"] == -32600
    # simple-request content types are blocked even without Origin
    assert call({"Content-Type": "text/plain"})["statusCode"] == 403
    assert (
        call({"Content-Type": "application/x-www-form-urlencoded"})["statusCode"] == 403
    )
    # allowlisted Origin passes (case-insensitive), unknown stays blocked
    monkeypatch.setenv("MCP_ALLOWED_ORIGINS", "https://app.example")
    assert call({"Origin": "https://APP.example"})["statusCode"] == 200
    assert call({"Origin": "https://evil.example"})["statusCode"] == 403
    # +json suffix media types stay valid
    assert call({"Content-Type": "application/vnd.api+json"})["statusCode"] == 200
    # also enforced in public mode (token=None) — the CWE-346 scenario
    assert (
        call({"Origin": "https://evil.example"}, token=None, auth=False)["statusCode"]
        == 403
    )
    assert call(token=None, auth=False)["statusCode"] == 200


def _call_with_prompts(body, **kw):
    monkeypatch = kw.pop("monkeypatch")
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    return mcp_handle(
        _event(body=body, **kw),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
        list_prompts=lambda: [{"name": "greet", "description": "Greeting"}],
        get_prompt=lambda name, args: (
            {
                "description": "Greeting",
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": f"hi {args.get('who', '?')}",
                        },
                    }
                ],
            }
            if name == "greet"
            else None
        ),
    )


def test_prompts_list_and_get(monkeypatch):
    r = _call_with_prompts(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "prompts/list"}),
        monkeypatch=monkeypatch,
    )
    assert json.loads(r["body"])["result"]["prompts"][0]["name"] == "greet"
    # initialize advertises the prompts capability
    r = _call_with_prompts(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        monkeypatch=monkeypatch,
    )
    assert "prompts" in json.loads(r["body"])["result"]["capabilities"]
    # prompts/get ok
    r = _call_with_prompts(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "prompts/get",
                "params": {"name": "greet", "arguments": {"who": "ada"}},
            }
        ),
        monkeypatch=monkeypatch,
    )
    res = json.loads(r["body"])["result"]
    assert res["messages"][0]["content"]["text"] == "hi ada"
    # unknown prompt -> -32601
    r = _call_with_prompts(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "prompts/get",
                "params": {"name": "nope"},
            }
        ),
        monkeypatch=monkeypatch,
    )
    assert json.loads(r["body"])["error"]["code"] == -32601
    # missing name -> -32602
    r = _call_with_prompts(
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "prompts/get", "params": {}}),
        monkeypatch=monkeypatch,
    )
    assert json.loads(r["body"])["error"]["code"] == -32602


def test_prompts_not_advertised_without_callbacks(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    r = _call(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    )
    assert "prompts" not in json.loads(r["body"])["result"]["capabilities"]
    r = _call(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "prompts/list"}))
    assert json.loads(r["body"])["error"]["code"] == -32601  # method not found


def test_logging_setlevel_and_notifications_initialized(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    import logging

    root = logging.getLogger()
    gateway_logger = logging.getLogger("scw_mcp.gateway")
    root_previous = root.level
    gateway_previous = gateway_logger.level
    # logging capability advertised
    r = _call(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    )
    assert "logging" in json.loads(r["body"])["result"]["capabilities"]
    # valid level -> 200 {}
    r = _call(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "logging/setLevel",
                "params": {"level": "debug"},
            }
        )
    )
    assert r["statusCode"] == 200
    assert json.loads(r["body"])["result"] == {}
    assert root.level == root_previous
    assert gateway_logger.level == gateway_previous
    # invalid level -> -32602
    r = _call(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "logging/setLevel",
                "params": {"level": "verbose"},
            }
        )
    )
    assert json.loads(r["body"])["error"]["code"] == -32602
    # unhashable level (dict) must be -32602 too, not a TypeError -> 500
    r = _call(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "logging/setLevel",
                "params": {"level": {"a": 1}},
            }
        )
    )
    assert r["statusCode"] == 200
    assert json.loads(r["body"])["error"]["code"] == -32602
    # notifications/initialized -> 202 (correctly acknowledged, no result body)
    r = _call(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}))
    assert r["statusCode"] == 202
    assert r["body"] == ""


def test_health_readiness(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")

    def call(readiness=None):
        return mcp_handle(
            _event(method="GET", path="/health", auth=False),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={"fn": "test"},
            readiness=readiness,
        )

    # default: backwards compatible, ready
    r = call()
    assert r["statusCode"] == 200
    body = json.loads(r["body"])
    assert body["status"] == "healthy" and body["ready"] is True
    # readiness callback with extra fields (e.g. blob_loaded)
    r = call(readiness=lambda: {"ready": True, "blob_loaded": True})
    body = json.loads(r["body"])
    assert r["statusCode"] == 200
    assert body["status"] == "healthy" and body["blob_loaded"] is True
    # not ready -> 503 degraded
    r = call(readiness=lambda: {"ready": False, "blob_loaded": False})
    assert r["statusCode"] == 503
    body = json.loads(r["body"])
    assert body["status"] == "degraded" and body["ready"] is False
    assert r["headers"]["X-Content-Type-Options"] == "nosniff"


def test_health_readiness_raising_degrades_not_crashes(monkeypatch):
    """Issue #48: a raising readiness callback (backend ping down, consumer
    bug) must degrade /health to a JSON 503 — never a raw platform 500 on
    the monitoring endpoint."""
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")

    def call(readiness):
        return mcp_handle(
            _event(method="GET", path="/health", auth=False),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={"fn": "test"},
            readiness=readiness,
        )

    def boom():
        raise RuntimeError("backend down")

    for bad in (boom, lambda: (_ for _ in ()).throw(OSError("net")), lambda: None):
        r = call(bad)
        assert r["statusCode"] == 503, bad
        body = json.loads(r["body"])
        assert body["status"] == "degraded"
        assert body["ready"] is False
        assert r["headers"]["X-Content-Type-Options"] == "nosniff"

    # GET fallback path (any other GET, valid token) degrades the same way
    r = mcp_handle(
        _event(method="GET", path="/other"),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={"fn": "test"},
        readiness=boom,
    )
    assert r["statusCode"] == 503
    assert json.loads(r["body"])["ready"] is False


def test_health_readiness_probe_throttled(monkeypatch):
    """CWE-770 (code scanning review): /health is behind the pre-auth
    and post-auth limits, and the readiness callback — which may probe a
    backend — also gets its own per-callback throttle: at most one probe per
    HEALTH_PROBE_MIN_INTERVAL_S (default 10s), cached result in between;
    0 restores probe-every-call behavior."""
    from scw_mcp import gateway as gateway_mod

    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.delenv("HEALTH_PROBE_MIN_INTERVAL_S", raising=False)
    calls = []

    def readiness():
        calls.append(1)
        return {"ready": True, "probe": len(calls)}

    def call():
        r = mcp_handle(
            _event(method="GET", path="/health", auth=False),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={"fn": "test"},
            readiness=readiness,
        )
        assert r["statusCode"] == 200
        return json.loads(r["body"])

    try:
        # unauthenticated flood: 50 /health hits within the interval ->
        # exactly one backend probe, the rest served from the cache
        for _ in range(50):
            body = call()
        assert len(calls) == 1
        assert body["probe"] == 1
        # past the interval: probe runs again
        real_monotonic = gateway_mod.time.monotonic
        monkeypatch.setattr(
            gateway_mod.time, "monotonic", lambda: real_monotonic() + 11
        )
        body = call()
        assert len(calls) == 2
        assert body["probe"] == 2
        # HEALTH_PROBE_MIN_INTERVAL_S=0 -> probe on every call (opt-out)
        monkeypatch.setenv("HEALTH_PROBE_MIN_INTERVAL_S", "0")
        monkeypatch.setattr(gateway_mod.time, "monotonic", real_monotonic)
        call()
        call()
        assert len(calls) == 4
    finally:
        monkeypatch.setattr(gateway_mod.time, "monotonic", real_monotonic)
        with gateway_mod._READINESS_LOCK:
            gateway_mod._READINESS_STATE.clear()


def test_health_readiness_cold_cache_is_shared_by_concurrent_requests(monkeypatch):
    """The cold-cache window must not let concurrent public /health requests
    all run the same backend readiness callback."""
    from scw_mcp import gateway as gateway_mod

    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("HEALTH_PROBE_MIN_INTERVAL_S", "10")
    calls = []
    barrier = threading.Barrier(8)

    def readiness():
        calls.append(1)
        threading.Event().wait(0.05)
        return {"ready": True}

    def call():
        barrier.wait()
        return mcp_handle(
            _event(method="GET", path="/health", auth=False),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={"fn": "test"},
            readiness=readiness,
        )

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(pool.map(lambda _: call(), range(8)))
        assert len(calls) == 1
        assert all(r["statusCode"] == 200 for r in responses)
    finally:
        with gateway_mod._READINESS_LOCK:
            gateway_mod._READINESS_STATE.clear()


def test_pagination_tools_list(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    many = [{"name": f"t{i}"} for i in range(5)]

    def call(params):
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": params}
        return json.loads(
            mcp_handle(
                _event(body=json.dumps(body)),
                None,
                token=TOKEN,
                tools=many,
                server_info=SERVER_INFO,
                call_tool=lambda *a: None,
                health_info={},
            )["body"]
        )["result"]

    # no params -> full list, no nextCursor (backwards compatible)
    res = call({})
    assert len(res["tools"]) == 5 and "nextCursor" not in res
    # page 1: limit 2 -> 2 items + nextCursor "2"
    res = call({"limit": 2})
    assert len(res["tools"]) == 2 and res["nextCursor"] == "2"
    # page 2 via cursor
    res = call({"cursor": "2", "limit": 2})
    assert [t["name"] for t in res["tools"]] == ["t2", "t3"] and res[
        "nextCursor"
    ] == "4"
    # last page: no nextCursor
    res = call({"cursor": "4"})
    assert len(res["tools"]) == 1 and "nextCursor" not in res
    # invalid cursor / limit -> -32602
    for p in ({"cursor": "abc"}, {"limit": 0}, {"limit": "x"}):
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": p}
        r = mcp_handle(
            _event(body=json.dumps(body)),
            None,
            token=TOKEN,
            tools=many,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
        )
        assert json.loads(r["body"])["error"]["code"] == -32602


def test_oauth_authorization_server_metadata_static_token(monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://mcp.example.com")
    monkeypatch.delenv("MCP_AUTHORIZATION_SERVER", raising=False)

    def call(path):
        return mcp_handle(
            _event(method="GET", path=path, auth=False),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
        )

    # RFC 8414: always 404 (issue #60) — a static-token deployment has no
    # authorization server, and a pseudo-AS document derails platform
    # authenticators into a failed OAuth flow
    r = call("/.well-known/oauth-authorization-server")
    assert r["statusCode"] == 404
    assert r["headers"]["X-Content-Type-Options"] == "nosniff"
    # external AS configured -> still 404 (the referenced AS owns discovery)
    monkeypatch.setenv("MCP_AUTHORIZATION_SERVER", "https://auth.example.com")
    r = call("/.well-known/oauth-authorization-server")
    assert r["statusCode"] == 404


def test_make_handle_factory_wires_everything():
    handle = make_handle(
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda name, args, event: "pong" if name == "ping_tool" else None,
        health_info={"fn": "test"},
    )
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "ping_tool"},
        }
    )
    resp = handle(_event(body=body), None)
    assert _rpc(resp)["result"]["content"][0]["text"] == "pong"


def test_deeply_nested_json_is_400_not_500():
    # RecursionError while parsing is a client error (400), not a 500
    resp = _call("[" * 20000 + "]" * 20000)
    assert resp["statusCode"] == 400
    assert json.loads(resp["body"])["error"]["code"] == -32700


def test_deep_nesting_is_rejected_before_json_load(monkeypatch):
    original_loads = json.loads

    def fail_if_called(_text):
        raise AssertionError("json.loads called on excessively nested input")

    monkeypatch.setattr(gateway.json, "loads", fail_if_called)
    resp = _call("[" * (MAX_JSON_DEPTH + 1) + "]" * (MAX_JSON_DEPTH + 1))

    monkeypatch.setattr(gateway.json, "loads", original_loads)
    assert resp["statusCode"] == 400
    assert original_loads(resp["body"])["error"]["code"] == -32700


def test_json_depth_cap_is_interpreter_independent():
    """Python 3.14 removed the C-stack recursion limit of json.loads — a
    deeply nested body parses fine there and used to answer 200. The
    explicit MAX_JSON_DEPTH cap makes the 400 deterministic on every
    version; on < 3.14 the depth-250 body also parses (recursion limit
    ~1000), so this exercises the cap, not the RecursionError path."""
    assert MAX_JSON_DEPTH == 200
    # depth 250 (under the recursion limit of older interpreters) -> cap
    resp = _call("[" * 250 + "]" * 250)
    assert resp["statusCode"] == 400
    assert json.loads(resp["body"])["error"]["code"] == -32700
    # depth 100 stays valid
    resp = _call("[" * 100 + "]" * 100)
    assert resp["statusCode"] == 200
    # dict nesting counts too
    resp = _call('{"a":' * 250 + "1" + "}" * 250)
    assert resp["statusCode"] == 400


def test_raw_container_cap_rejects_empty_object_flood(monkeypatch):
    """CWE-400 (code scanning alert #14): the raw-text scan counts
    containers and rejects > MAX_JSON_NODES BEFORE parsing — a body below
    the byte limit can hold millions of empty objects, which json.loads
    would turn into hundreds of MB before any post-parse check."""
    from scw_mcp.gateway import MAX_BATCH_ITEMS, MAX_JSON_NODES

    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")

    # flood: MAX_JSON_NODES+1 empty objects, far below the 5.5 MB body cap
    flood = "[" + "{}," * MAX_JSON_NODES + "{}]"
    assert len(flood.encode()) < 5_500_000  # the point: bytes alone don't catch it
    resp = _call(flood)
    assert resp["statusCode"] == 400
    assert json.loads(resp["body"])["error"]["code"] == -32700

    # a batch over MAX_BATCH_ITEMS but under the container cap still gets
    # the specific -32600 "Batch too large" (pre-scan passes, parse runs)
    big = [
        {"jsonrpc": "2.0", "id": i, "method": "ping"}
        for i in range(MAX_BATCH_ITEMS + 1)
    ]
    resp = _call(json.dumps(big))
    assert resp["statusCode"] == 400
    assert json.loads(resp["body"])["error"]["code"] == -32600

    # container counting is string-aware: brackets inside string values
    # must not trip the cap
    resp = _call(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "ping_tool", "arguments": {"q": "[" * 500}},
            }
        )
    )
    assert resp["statusCode"] == 200


def test_scalar_flood_body_needs_no_post_parse_traversal(monkeypatch):
    """CWE-400 (alert #14, final step): a body with few containers but
    millions of scalars passes the container cap (only { and [ are
    counted) — the old post-parse _json_depth walker queued one tuple
    per element and could allocate unbounded memory for exactly such
    bodies. The walker is REMOVED (the raw pre-scan already proved the
    depth before parsing); a scalar-heavy but structurally valid request
    is simply dispatched without any traversal pass."""
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "ping_tool",
                "arguments": {"values": list(range(200_000))},
            },
        }
    )
    assert len(body) < 5_500_000
    assert body.count("[") + body.count("{") < 100  # few containers only
    resp = _call(body)
    assert resp["statusCode"] == 200
    import scw_mcp.gateway as gateway

    assert not hasattr(gateway, "_json_depth")  # the walker is gone


def test_tools_call_structured_content_and_iserror():
    def call_tool(name, args, event):
        return {
            "text": "summary",
            "structuredContent": {"in_kev": True},
            "isError": False,
        }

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
    )
    res = _rpc(resp)["result"]
    assert res["content"][0]["text"] == "summary"
    assert res["structuredContent"] == {"in_kev": True}
    assert res["isError"] is False


# --- JSON-RPC batches consume one rate-limit slot per batch item ----


def test_batch_counts_each_token_rate_slot(monkeypatch):
    """A batch must consume a per-token slot for every item."""
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setattr("scw_mcp.ratelimit._RATE_BUCKETS", {})

    batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(5)]
    assert _call(json.dumps(batch))["statusCode"] == 429


def test_batch_within_token_limit_succeeds(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "5")
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setattr("scw_mcp.ratelimit._RATE_BUCKETS", {})

    batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(5)]
    out = _rpc(_call(json.dumps(batch)))
    assert len(out) == 5
    assert _call('{"jsonrpc":"2.0","id":9,"method":"ping"}')["statusCode"] == 429


def test_batch_counts_each_preauth_slot(monkeypatch):
    """A batch must consume a pre-auth slot for every item."""
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setattr("scw_mcp.ratelimit._PREAUTH_BUCKETS", {})
    monkeypatch.setattr("scw_mcp.ratelimit._RATE_BUCKETS", {})

    def call(**kw):
        return mcp_handle(
            _event(**kw),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
        )

    batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(3)]
    resp = call(body=json.dumps(batch))
    assert resp["statusCode"] == 429
    assert "per IP, pre-auth" in json.loads(resp["body"])["error"]["message"]


def test_single_requests_still_limited_after_batch_fix(monkeypatch):
    """Regression flank: the fix must not disable the limits for plain
    single requests."""
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setattr("scw_mcp.ratelimit._RATE_BUCKETS", {})

    body = '{"jsonrpc":"2.0","id":1,"method":"ping"}'
    assert _call(body)["statusCode"] == 200
    assert _call(body)["statusCode"] == 200
    assert _call(body)["statusCode"] == 429


def test_nested_batch_item_is_invalid_request(monkeypatch):
    """A batch item that is itself a list must stay an invalid request —
    the item dispatch path must never treat it as a nested batch."""
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        [{"jsonrpc": "2.0", "id": 2, "method": "ping"}],
        {"jsonrpc": "2.0", "id": 3, "method": "ping"},
    ]
    out = _rpc(_call(json.dumps(batch)))
    assert len(out) == 3
    assert out[1]["error"]["code"] == -32600
    assert out[0].get("result") == {} and out[2].get("result") == {}


def test_client_ip_prefers_x_real_ip_and_ignores_spoofed_xff(monkeypatch):
    """Issue #40: X-Forwarded-For is client-controllable on Scaleway and must
    not key the pre-auth rate limit unless explicitly trusted; X-Real-IP is
    Scaleway-overwritten and wins."""
    from scw_mcp.gateway import _client_ip

    ev = {
        "headers": {"X-Real-IP": "198.51.100.7", "X-Forwarded-For": "1.2.3.4, 9.9.9.9"}
    }
    assert _client_ip(ev) == "198.51.100.7"
    # XFF alone is ignored by default -> shared 'unknown' bucket
    assert _client_ip({"headers": {"X-Forwarded-For": "1.2.3.4"}}) == "unknown"
    # requestContext fallback still works
    assert (
        _client_ip({"requestContext": {"http": {"sourceIp": "203.0.113.1"}}})
        == "203.0.113.1"
    )
    # whitespace-stripped X-Real-IP
    assert _client_ip({"headers": {"X-Real-IP": " 198.51.100.8 "}}) == "198.51.100.8"
    # explicit opt-in: XFF is honored again (own trusted proxy in front)
    monkeypatch.setenv("TRUST_X_FORWARDED_FOR", "1")
    assert _client_ip(ev) == "1.2.3.4"


def test_401_challenge_survives_hostile_host_header_end_to_end(monkeypatch):
    """Issue #50 end-to-end: the 401 challenge's resource_metadata derives
    from the client-controlled Host header — quotes/backslashes must not
    break the quoted-string on the real mcp_handle path (the unit test pins
    unauthorized(); this exercises _public_base_url -> unauthorized)."""
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.delenv("MCP_PUBLIC_BASE_URL", raising=False)
    # AS configured so the challenge carries resource_metadata (gate, issue #60)
    monkeypatch.setenv("MCP_AUTHORIZATION_SERVER", "https://auth.example.com")

    hostile = 'fn-123.functions.example.com"; foo="bar\\'
    r = mcp_handle(
        _event(auth=False, extra_headers={"Host": hostile}),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
    )
    assert r["statusCode"] == 401
    # security review round 3: the Host fails the hostname charset check,
    # so the base URL is empty — the challenge degrades to the plain realm
    # and never ships the attacker text at all (supersedes the byte-exact
    # survival design of issue #50: that protection now sits one layer
    # earlier, in _public_base_url).
    assert r["headers"]["WWW-Authenticate"] == 'Bearer realm="mcp"'
    # the PRM is unavailable with a broken-charset Host (like a missing one)
    r = mcp_handle(
        _event(
            method="GET",
            path="/.well-known/oauth-protected-resource",
            auth=False,
            extra_headers={"Host": hostile},
        ),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
    )
    assert r["statusCode"] == 404


def test_public_base_url_host_charset_validation(monkeypatch):
    """Security review round 3: the client-controlled Host header lands in
    publicly fetchable documents (PRM resource, server card remotes.url) —
    only hostname-grammar characters pass; anything else behaves like a
    missing Host. MCP_PUBLIC_BASE_URL stays the bypass (recommended)."""
    from scw_mcp.gateway import _public_base_url

    monkeypatch.delenv("MCP_PUBLIC_BASE_URL", raising=False)
    ok = ["fn-123.functions.example.com", "EXAMPLE.COM:8080", "[2001:db8::1]:443"]
    for host in ok:
        assert _public_base_url({"headers": {"Host": host}}) == f"https://{host}"
    bad = [
        'x"; foo="bar',
        "x\nEvil: 1",
        "evil host",
        "<script>",
        "",
    ]
    for host in bad:
        assert _public_base_url({"headers": {"Host": host}}) == ""
    # and the server card: hostile Host -> no remotes
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.delenv("MCP_SERVER_CARD_NAME", raising=False)
    monkeypatch.delenv("MCP_SERVER_DESCRIPTION", raising=False)
    r = mcp_handle(
        _event(
            method="GET",
            path="/server-card",
            auth=False,
            extra_headers={"Host": bad[0]},
        ),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info={"name": "billing-mcp", "version": "1.2.0"},
        call_tool=lambda *a: None,
        health_info={},
    )
    assert r["statusCode"] == 200
    assert "remotes" not in json.loads(r["body"])


def test_pagination_limit_is_capped(monkeypatch):
    """Security review round 3: params.limit is clamped to MAX_PAGE_LIMIT —
    a limit of 10**9 forced the full list (the validate_cap treatment for
    client-controlled output sizes, now on the gateway pagination too)."""
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    from scw_mcp.gateway import MAX_PAGE_LIMIT

    tools = [
        {"name": f"t{i}", "description": "d", "inputSchema": {"type": "object"}}
        for i in range(MAX_PAGE_LIMIT + 500)
    ]
    res = _call(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {"limit": 10**9},
            }
        ),
        tools=tools,
    )
    assert res["statusCode"] == 200
    page = json.loads(res["body"])["result"]
    assert len(page["tools"]) == MAX_PAGE_LIMIT
    assert page["nextCursor"] == str(MAX_PAGE_LIMIT)


def test_401_challenge_omits_resource_metadata_in_static_mode(monkeypatch):
    """Issue #60: without MCP_AUTHORIZATION_SERVER the 401 challenge must not
    advertise the RFC 9728 discovery link — it dead-ends (no
    authorization_servers entry) and can derail auth auto-detection."""
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://mcp.example.com")
    monkeypatch.delenv("MCP_AUTHORIZATION_SERVER", raising=False)

    def call():
        return mcp_handle(
            _event(auth=False, body="{}"),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
        )

    r = call()
    assert r["statusCode"] == 401
    assert r["headers"]["WWW-Authenticate"] == 'Bearer realm="mcp"'
    # the well-known document is not served in static mode (issue #60)
    r = mcp_handle(
        _event(method="GET", path="/.well-known/oauth-protected-resource", auth=False),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
    )
    assert r["statusCode"] == 404


def _card_call(path, monkeypatch):
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    return mcp_handle(
        _event(
            method="GET",
            path=path,
            auth=False,
            extra_headers={"Host": "fn-123.functions.example.com"},
        ),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info={"name": "billing-mcp", "version": "1.2.0"},
        call_tool=lambda *a: None,
        health_info={},
    )


def test_server_card_served_publicly_at_all_homes(monkeypatch):
    """SEP-2127: one generator, one body, several homes — the canonical
    /server-card plus the legacy well-known paths platform probes still
    fetch (Mistral connector setup hits /.well-known/mcp/server-card/,
    issue #60)."""
    monkeypatch.delenv("MCP_SERVER_CARD_NAME", raising=False)
    monkeypatch.delenv("MCP_SERVER_DESCRIPTION", raising=False)
    bodies = set()
    for path in (
        "/server-card",
        "/.well-known/mcp/server-card",
        "/.well-known/mcp/server-card/",
        "/.well-known/mcp/server-card.json",
    ):
        r = _card_call(path, monkeypatch)
        assert r["statusCode"] == 200, path
        assert r["headers"]["X-Content-Type-Options"] == "nosniff"
        bodies.add(r["body"])
    assert len(bodies) == 1  # identical body at every home


def test_server_card_schema_shape(monkeypatch):
    """Card validates against the SEP-2127 v1 schema contract: required
    $schema/name/version/description, reverse-DNS name, description 1-100,
    remotes with type/url/supportedProtocolVersions, no primitives."""
    import re

    r = _card_call("/server-card", monkeypatch)
    card = json.loads(r["body"])
    assert (
        card["$schema"]
        == "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json"
    )
    # reverse-DNS name pattern per schema: ^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$
    assert re.fullmatch(r"[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+", card["name"])
    assert card["name"] == "scw-mcp/billing-mcp"  # derived default
    assert card["version"] == "1.2.0"
    assert 1 <= len(card["description"]) <= 100
    assert card["title"] == "billing-mcp"
    assert card["remotes"][0]["type"] == "streamable-http"
    assert card["remotes"][0]["url"] == "https://fn-123.functions.example.com"
    assert card["remotes"][0]["supportedProtocolVersions"] == list(
        SUPPORTED_PROTOCOL_VERSIONS
    )
    # identity-only: no primitives, no credentials
    assert "tools" not in card and "resources" not in card
    assert not any("token" in k.lower() for k in card)


def test_server_card_env_overrides_and_sanitization(monkeypatch):
    """MCP_SERVER_CARD_NAME / MCP_SERVER_DESCRIPTION override identity;
    a hostile server name is sanitized into the reverse-DNS-safe charset."""
    r = _card_call("/server-card", monkeypatch)
    assert json.loads(r["body"])["name"] == "scw-mcp/billing-mcp"

    monkeypatch.setenv("MCP_SERVER_CARD_NAME", "com.example/billing")
    monkeypatch.setenv("MCP_SERVER_DESCRIPTION", "Scaleway billing over MCP")
    r = _card_call("/server-card", monkeypatch)
    card = json.loads(r["body"])
    assert card["name"] == "com.example/billing"
    assert card["description"] == "Scaleway billing over MCP"

    monkeypatch.delenv("MCP_SERVER_CARD_NAME")
    monkeypatch.delenv("MCP_SERVER_DESCRIPTION")
    import re

    r = mcp_handle(
        _event(method="GET", path="/server-card", auth=False),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info={"name": "Billing MCP! v2", "version": "1.0"},
        call_tool=lambda *a: None,
        health_info={},
    )
    card = json.loads(r["body"])
    assert card["name"] == "scw-mcp/Billing-MCP--v2"  # unsafe chars -> "-"
    assert re.fullmatch(r"[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+", card["name"])


def test_server_card_requires_get(monkeypatch):
    """POST to the card home is JSON-RPC territory (401 challenge), not card."""
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    r = mcp_handle(
        _event(body="{}", auth=False),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
    )
    assert r["statusCode"] == 401


def test_unknown_well_known_gets_answer_404_not_401(monkeypatch):
    """Issue #60: platform authenticators probe every AS-discovery variant
    (e.g. /.well-known/openid-configuration per OpenID Connect Discovery);
    an unknown .well-known GET must answer 404 — a 401 challenge there reads
    as "metadata exists but locked" and aborts the auth auto-detection."""
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")

    def call(path, method="GET"):
        return mcp_handle(
            _event(
                method=method,
                path=path,
                auth=False,
                extra_headers={"Host": "fn-123.functions.example.com"},
            ),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
        )

    # the OIDC discovery path the MCP spec's AS discovery lists
    r = call("/.well-known/openid-configuration")
    assert r["statusCode"] == 404
    assert r["headers"]["X-Content-Type-Options"] == "nosniff"
    # any other unknown well-known path
    assert call("/.well-known/oauth-authorization-server/billing")["statusCode"] == 404
    assert call("/.well-known/some-future-discovery")["statusCode"] == 404
    # served discovery paths: card 200; PRM and 8414 stay 404 (no AS configured)
    assert call("/server-card")["statusCode"] == 200
    assert call("/.well-known/oauth-protected-resource")["statusCode"] == 404
    assert call("/.well-known/oauth-authorization-server")["statusCode"] == 404
    # POST to an unknown well-known path stays JSON-RPC territory (401 challenge)
    r = mcp_handle(
        _event(body="{}", auth=False),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
    )
    assert r["statusCode"] == 401


def test_tools_call_params_null_is_jsonrpc_error_not_500():
    """Security review round 2: tools/call used body.get("params", {}) — an
    explicit "params": null slipped past the default and crashed with an
    AttributeError -> HTTP 500 instead of a JSON-RPC -32602 error."""
    resp = _call(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": None})
    )
    assert resp["statusCode"] == 200
    assert json.loads(resp["body"])["error"]["code"] == -32602


def test_unavailable_non_runtime_error_does_not_leak_details():
    """SAS-10 on the 503 path: RuntimeError subclasses (BackendUnavailable)
    keep their author-clean message; a declared OSError/ConnectionError in
    unavailable_exceptions must not leak hosts/paths via str(e)."""

    def call_tool(name, args, event):
        raise OSError("http://internal-host:8080/secret/path")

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
        unavailable_exceptions=(OSError,),
    )
    assert resp["statusCode"] == 503
    message = json.loads(resp["body"])["error"]["message"]
    assert "internal-host" not in message
    assert "OSError" in message


def test_public_base_url_accepts_lowercase_host_header(monkeypatch):
    """Security review round 2: _public_base_url read headers case-sensitively
    ("Host") — a lowercase "host" header (the package convention everywhere
    else) left the base URL empty: server card without remotes, PRM 404,
    challenge without resource_metadata."""
    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.delenv("MCP_PUBLIC_BASE_URL", raising=False)
    monkeypatch.delenv("MCP_SERVER_CARD_NAME", raising=False)
    monkeypatch.delenv("MCP_SERVER_DESCRIPTION", raising=False)
    r = mcp_handle(
        _event(
            method="GET",
            path="/server-card",
            auth=False,
            extra_headers={"host": "fn-123.functions.example.com"},
        ),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info={"name": "billing-mcp", "version": "1.2.0"},
        call_tool=lambda *a: None,
        health_info={},
    )
    assert r["statusCode"] == 200
    card = json.loads(r["body"])
    assert card["remotes"][0]["url"] == "https://fn-123.functions.example.com"


def test_401_challenge_strips_crlf_from_resource_metadata(monkeypatch):
    """Security review round 2 (defense in depth for issue #50): CR/LF in the
    client-controlled Host must not forge header lines in the challenge."""
    from scw_mcp import unauthorized as _unauthorized

    r = _unauthorized(resource_metadata="https://h.example.com/x\r\nEvil-Header: 1\n")
    challenge = r["headers"]["WWW-Authenticate"]
    assert "\r" not in challenge and "\n" not in challenge
    assert "Evil-Header" in challenge  # survives as harmless text


def test_batch_of_pure_notifications_returns_202_empty(monkeypatch):
    """JSON-RPC 2.0: the server MUST NOT return an empty array — a batch of
    only notifications is acknowledged like a single notification: 202
    with an empty body (previously 200 with [])."""
    body = json.dumps(
        [
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {"requestId": 1},
            },
        ]
    )
    resp = _call(body)
    assert resp["statusCode"] == 202
    assert resp["body"] == ""


def test_list_callbacks_share_the_call_failure_discipline():
    """Security review round 2: list_resources/templates/list_prompts ran
    without try — a backend outage meant a generic 500 without an audit
    entry. They now map like tools/call: unavailable -> 503 + Retry-After,
    backend errors -> -32000 with the SAS-10 public message."""

    def list_resources():
        raise SourceUnavailable("index not loaded yet")

    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
    resp = mcp_handle(
        _event(body=body),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
        list_resources=list_resources,
        unavailable_exceptions=(SourceUnavailable,),
    )
    assert resp["statusCode"] == 503
    assert resp["headers"]["Retry-After"] == "30"

    def list_prompts():
        raise OSError("http://internal-host:8080/secret/path")

    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "prompts/list"})
    resp = mcp_handle(
        _event(body=body),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
        list_prompts=list_prompts,
        tool_error_classes=(OSError,),
    )
    assert resp["statusCode"] == 200
    message = json.loads(resp["body"])["error"]["message"]
    assert "internal-host" not in message and "OSError" in message

    def list_templates():
        raise SourceUnavailable("templates backend down")

    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "resources/templates/list"})
    resp = mcp_handle(
        _event(body=body),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={},
        list_resource_templates=list_templates,
        unavailable_exceptions=(SourceUnavailable,),
    )
    assert resp["statusCode"] == 503


def test_logging_setlevel_does_not_change_process_logging():
    """A client request must not change logging for warm-server callers."""
    import logging

    root = logging.getLogger()
    previous = root.level
    try:
        for level in ("error", "critical", "alert", "emergency"):
            _call(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "logging/setLevel",
                        "params": {"level": level},
                    }
                )
            )
            assert root.level == previous, level
    finally:
        root.setLevel(previous)


def test_supported_protocol_versions_is_exported():
    """Security review round 2: consumers need the tuple for their own
    client version checks — it was defined in gateway but not exported."""
    import scw_mcp

    assert scw_mcp.SUPPORTED_PROTOCOL_VERSIONS == (
        "2025-11-25",
        "2025-06-18",
    )
    assert "SUPPORTED_PROTOCOL_VERSIONS" in scw_mcp.__all__


def test_health_readiness_non_serializable_value_never_500s():
    """Security review round 3: a readiness callback returning a non-JSON
    value (datetime, Decimal from a backend ping) made json.dumps raise
    TypeError OUTSIDE the try block — the raw platform 500 on the public
    monitoring endpoint that the docstring explicitly excludes. Values are
    now stringified, like cached_readiness already sanitizes its payload."""
    import datetime
    import decimal

    def readiness():
        return {
            "ready": True,
            "blob_loaded": True,
            "checked_at": datetime.datetime(2026, 12, 28, 3, 43, 0),
            "ratio": decimal.Decimal("1.5"),
            "nested": {"ts": [datetime.timedelta(hours=1)], "ok": True},
        }

    resp = mcp_handle(
        _event(method="GET", path="/health", auth=False),
        None,
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda *a: None,
        health_info={"fn": "test"},
        readiness=readiness,
    )
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["ready"] is True
    assert body["checked_at"] == "2026-12-28 03:43:00"
    assert body["ratio"] == "1.5"
    assert body["nested"]["ok"] is True
    assert isinstance(body["nested"]["ts"][0], str)


def test_notification_with_id_still_202():
    """Documented deviation (security review round 3): JSON-RPC 2.0 says a
    request with an id MUST be answered — but real-world MCP clients send
    ids on notifications, so a notifications/* method with an id is
    deliberately treated as a notification: 202, no response."""
    resp = _call(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "notifications/initialized",
            }
        )
    )
    assert resp["statusCode"] == 202
    assert resp["body"] == ""


def test_list_success_is_audited_with_duration():
    """Security review round 3: the list callbacks now audit successes too
    (with dur_ms), like tools/call — the audit trail covers the cheapest
    endpoints uniformly, not only their failures."""
    import logging

    from scw_mcp.audit import _log

    class _Capture(logging.Handler):
        def __init__(self):
            super().__init__(level=logging.INFO)
            self.messages = []

        def emit(self, record):
            self.messages.append(record.getMessage())

    cap = _Capture()
    _log.addHandler(cap)
    try:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
        resp = mcp_handle(
            _event(body=body),
            None,
            token=TOKEN,
            tools=TOOLS,
            server_info=SERVER_INFO,
            call_tool=lambda *a: None,
            health_info={},
            list_resources=lambda: [{"uri": "test://x"}],
        )
        assert resp["statusCode"] == 200
        audited = [m for m in cap.messages if "resources/list" in m]
        assert len(audited) == 1
        assert "ok=True" in audited[0]
        assert "dur_ms=" in audited[0]
    finally:
        _log.removeHandler(cap)


def test_resource_read_audit_label_does_not_include_uri():
    import logging

    from scw_mcp.audit import _log

    class _Capture(logging.Handler):
        def __init__(self):
            super().__init__(level=logging.INFO)
            self.messages = []

        def emit(self, record):
            self.messages.append(record.getMessage())

    secret_uri = "secret://tenant/private-token?account=hidden"
    cap = _Capture()
    _log.addHandler(cap)
    try:
        success_body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "resources/read",
                "params": {"uri": secret_uri},
            }
        )
        success = _rpc(
            _call(
                success_body,
                read_resource=lambda uri: {"uri": uri, "text": "hi"},
            )
        )
        assert success["result"]["contents"][0]["text"] == "hi"

        failure_body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": secret_uri},
            }
        )

        def fail_read(uri):
            raise RuntimeError("author-controlled failure")

        _rpc(_call(failure_body, read_resource=fail_read))
        audited = [m for m in cap.messages if "resources/read" in m]
        assert len(audited) == 2
        assert all(secret_uri not in message for message in audited)
        assert all("private-token" not in message for message in audited)
        assert "ok=True" in audited[0]
        assert "ok=False" in audited[1]
    finally:
        _log.removeHandler(cap)


def _lazy_event(body):
    return _event(body=json.dumps(body))


def test_lazy_handle_builds_gateway_once(monkeypatch):
    """Issue #133 acceptance: repeated handle() calls construct the
    gateway exactly once per closure; reset_gateway_cache() forces one
    rebuild with the SAME frozen kwargs."""
    from scw_mcp import lazy_handle, reset_gateway_cache
    import scw_mcp.gateway as gateway

    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    builds = []
    real_make_handle = gateway.make_handle

    def counting_make_handle(**kwargs):
        builds.append(kwargs)
        return real_make_handle(**kwargs)

    monkeypatch.setattr(gateway, "make_handle", counting_make_handle)
    handle = lazy_handle(
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda name, args, event: "pong",
        health_info={"fn": "test"},
    )
    event = _lazy_event({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    for _ in range(3):
        assert handle(event, None)["statusCode"] == 200
    assert len(builds) == 1  # one construction, three calls
    # reset hook: the next call rebuilds with the same frozen kwargs
    reset_gateway_cache()
    assert handle(event, None)["statusCode"] == 200
    assert len(builds) == 2
    assert builds[0] == builds[1]  # identical kwargs, no re-evaluation


def test_lazy_handle_concurrent_first_call_builds_once(monkeypatch):
    """Issue #133 acceptance: the issue #49 check-then-act lesson —
    concurrent cold-start requests on one warm process must still
    construct the gateway exactly once (lock + double-checked)."""
    import scw_mcp.gateway as gateway
    from scw_mcp import lazy_handle

    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    builds = []
    real_make_handle = gateway.make_handle

    def counting_make_handle(**kwargs):
        builds.append(1)
        return real_make_handle(**kwargs)

    monkeypatch.setattr(gateway, "make_handle", counting_make_handle)
    handle = lazy_handle(
        token=TOKEN,
        tools=TOOLS,
        server_info=SERVER_INFO,
        call_tool=lambda name, args, event: "pong",
        health_info={"fn": "test"},
    )
    barrier = threading.Barrier(8)
    event = _lazy_event({"jsonrpc": "2.0", "id": 1, "method": "ping"})

    def call():
        barrier.wait()
        return handle(event, None)

    with ThreadPoolExecutor(max_workers=8) as pool:
        responses = list(pool.map(lambda _: call(), range(8)))
    assert all(r["statusCode"] == 200 for r in responses)
    assert len(builds) == 1


def test_lazy_handle_closures_are_isolated(monkeypatch):
    """Issue #133 design decision: the cache is PER CLOSURE, not a module
    global — two lazy_handle() wirings (different tools, one process) stay
    isolated, and a fresh closure after importlib.reload of a consumer
    module naturally starts empty instead of inheriting a stale handler
    built from pre-reload code."""
    from scw_mcp import lazy_handle

    monkeypatch.setenv("PREAUTH_RATE_LIMIT_PER_MINUTE", "0")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    tools_a = [
        {"name": "tool_a", "description": "d", "inputSchema": {"type": "object"}}
    ]
    tools_b = [
        {"name": "tool_b", "description": "d", "inputSchema": {"type": "object"}}
    ]

    def call_tool_a(name, args, event):
        return "alpha"

    def call_tool_b(name, args, event):
        return "beta"

    handle_a = lazy_handle(
        token=TOKEN,
        tools=tools_a,
        server_info=SERVER_INFO,
        call_tool=call_tool_a,
        health_info={},
    )
    handle_b = lazy_handle(
        token=TOKEN,
        tools=tools_b,
        server_info=SERVER_INFO,
        call_tool=call_tool_b,
        health_info={},
    )
    body_a = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "tool_a"},
        }
    )
    body_b = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "tool_b"},
        }
    )
    # each closure answers with its OWN wiring — no cross-talk
    assert "alpha" in handle_a(_event(body=body_a), None)["body"]
    assert "beta" in handle_b(_event(body=body_b), None)["body"]
    # a fresh closure (the post-importlib.reload situation) starts empty
    handle_c = lazy_handle(
        token=TOKEN,
        tools=tools_a,
        server_info=SERVER_INFO,
        call_tool=call_tool_a,
        health_info={},
    )
    assert "alpha" in handle_c(_event(body=body_a), None)["body"]
