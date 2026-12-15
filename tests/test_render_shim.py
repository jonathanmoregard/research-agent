"""Tests for the render-shim MCP tools (render_page, intercept_page).

Stubs `broker_client.post` so the tests don't need a broker or a scraper
microvm. Exercises input validation + payload shape + formatted output
for both tools.

Use:
    uv run python3 tests/test_render_shim.py
"""
from __future__ import annotations

import os
import sys

import pytest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


from agent.shims import broker_client, render_shim  # noqa: E402


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        print(f"FAIL: {msg}", file=sys.stderr)
        sys.exit(1)


# Each test resets this and stubs broker_client.post (the shim's only way
# out) to capture what reached it.
_captured: dict = {}
_REAL_BROKER_POST = broker_client.post


@pytest.fixture(autouse=True)
def _restore_broker_post():
    yield
    broker_client.post = _REAL_BROKER_POST


def _stub_broker_post(path, payload, timeout_s, max_bytes=broker_client.MAX_REPLY_BYTES):
    _captured["path"] = path
    _captured["payload"] = payload
    _captured["timeout_s"] = timeout_s
    _captured["max_bytes"] = max_bytes
    return _captured["return_value"]


def _reset(return_value: dict) -> None:
    _captured.clear()
    _captured["return_value"] = return_value
    broker_client.post = _stub_broker_post


# ----- intercept_page validation ---------------------------------------

def test_intercept_missing_url():
    _reset({"status": "ok"})
    try:
        render_shim._tool_intercept_page({})
    except RuntimeError as e:
        _assert("url is required" in str(e), f"wrong error: {e}")
        return
    _assert(False, "missing url did not raise")


def test_intercept_non_string_url():
    _reset({"status": "ok"})
    try:
        render_shim._tool_intercept_page({"url": 42})
    except RuntimeError as e:
        _assert("url is required" in str(e), f"wrong error: {e}")
        return
    _assert(False, "non-string url did not raise")


def test_intercept_actions_not_list():
    _reset({"status": "ok"})
    try:
        render_shim._tool_intercept_page({"url": "https://x", "actions": "click"})
    except RuntimeError as e:
        _assert("actions must be a list" in str(e), f"wrong error: {e}")
        return
    _assert(False, "non-list actions did not raise")


def test_intercept_capture_patterns_not_list():
    _reset({"status": "ok"})
    try:
        render_shim._tool_intercept_page(
            {"url": "https://x", "capture_patterns": "/api/.*"}
        )
    except RuntimeError as e:
        _assert(
            "capture_patterns must be a list" in str(e),
            f"wrong error: {e}",
        )
        return
    _assert(False, "non-list capture_patterns did not raise")


def test_intercept_defaults_applied():
    _reset({
        "status": "ok",
        "requested_url": "https://x.com",
        "final_url": "https://x.com",
        "captured": [],
    })
    out = render_shim._tool_intercept_page({"url": "https://x.com"})
    _assert(_captured["path"] == "/v1/scraper/intercept",
            f"wrong route: {_captured['path']}")
    _assert(_captured["timeout_s"] == broker_client.SCRAPER_TIMEOUT_S["intercept"],
            f"wrong wait: {_captured['timeout_s']}")
    p = _captured["payload"]
    _assert(p["url"] == "https://x.com", f"url not forwarded: {p}")
    _assert(p["actions"] == [], f"actions default wrong: {p}")
    _assert(p["capture_patterns"] == [], f"patterns default wrong: {p}")
    _assert(p["timeout_ms"] == 30000, f"timeout default wrong: {p}")
    _assert("Captured: 0 response" in out, f"format wrong: {out!r}")


def test_intercept_formats_capture():
    _reset({
        "status": "ok",
        "requested_url": "https://www.tmdn.org/tmview/",
        "final_url": "https://www.tmdn.org/tmview/",
        "captured": [
            {
                "request": {
                    "method": "POST",
                    "url": "https://www.tmdn.org/tmview/api/search",
                    "headers": {"Content-Type": "application/json"},
                    "body": '{"q":"kablong"}',
                    "body_truncated": False,
                },
                "response": {
                    "status": 200,
                    "url": "https://www.tmdn.org/tmview/api/search",
                    "headers": {"Content-Type": "application/json"},
                    "body": '{"results":[]}',
                    "body_truncated": False,
                },
            }
        ],
    })
    out = render_shim._tool_intercept_page(
        {
            "url": "https://www.tmdn.org/tmview/",
            "actions": [
                {"type": "fill", "selector": "#q", "text": "kablong"},
                {"type": "click", "selector": "button"},
            ],
            "capture_patterns": ["/tmview/api/.*"],
        }
    )
    _assert("Captured: 1 response" in out, f"count missing: {out!r}")
    _assert("POST https://www.tmdn.org/tmview/api/search" in out,
            f"request line missing: {out!r}")
    _assert('Req-Body: {"q":"kablong"}' in out, f"req body missing: {out!r}")
    _assert("HTTP 200" in out, f"http status missing: {out!r}")
    _assert('{"results":[]}' in out, f"response body missing: {out!r}")


def test_intercept_propagates_scraper_error():
    def _fail(_path, _p, _t, max_bytes=None):
        raise broker_client.BrokerError("scraper HTTP 500", 502)
    broker_client.post = _fail
    try:
        render_shim._tool_intercept_page({"url": "https://x.com"})
    except RuntimeError as e:
        _assert("scraper HTTP 500" in str(e), f"error not propagated: {e}")
        return
    _assert(False, "scraper failure was swallowed")


# ----- render_page sanity ----------------------------------------------

def test_render_page_payload_shape():
    _reset({
        "status": "ok",
        "requested_url": "https://x.com",
        "final_url": "https://x.com",
        "http_status": 200,
        "title": "OK",
        "html": "<p>hi</p>",
        "truncated": False,
    })
    out = render_shim._tool_render_page({"url": "https://x.com"})
    _assert(_captured["path"] == "/v1/scraper/render",
            f"render_page hit wrong route: {_captured['path']}")
    p = _captured["payload"]
    _assert(p == {"url": "https://x.com", "timeout_ms": 30000},
            f"render_page payload wrong: {p}")
    _assert("<p>hi</p>" in out, f"render output wrong: {out!r}")


# ----- render_page transport cap (real HTTP, no stub) -----------------

def _serve_once(envelope: bytes):
    """Local stand-in for the broker's render route: replies with `envelope`."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(envelope)))
            self.end_headers()
            self.wfile.write(envelope)

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _restore_env(saved: dict) -> None:
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def _scraper_envelope(html: str, truncated: bool) -> bytes:
    # Same encoding the scraper uses (the broker relays it as is).
    import json
    return json.dumps({
        "status": "ok",
        "requested_url": "https://shop.example/s?k=x",
        "final_url": "https://shop.example/s?k=x",
        "http_status": 200,
        "title": "Results",
        "html": html,
        "truncated": truncated,
    }).encode("utf-8")


def test_render_page_accepts_scraper_truncated_page():
    """A page the scraper truncated to its own HTML ceiling must reach the
    agent. The JSON envelope is always larger than the HTML it carries
    (escaping + fields), so a transport cap equal to the HTML cap rejects
    every heavy page — which is what shop search pages are."""
    # Quotes double under JSON escaping: worst realistic case for markup.
    html = '"' * render_shim.MAX_BODY_BYTES
    srv = _serve_once(_scraper_envelope(html, truncated=True))
    broker_client.post = _REAL_BROKER_POST
    saved = {k: os.environ.get(k) for k in ("RESEARCH_BROKER_URL", "RESEARCH_BROKER_TOKEN")}
    os.environ["RESEARCH_BROKER_URL"] = f"http://127.0.0.1:{srv.server_address[1]}"
    os.environ["RESEARCH_BROKER_TOKEN"] = "t" * 64
    try:
        out = render_shim._tool_render_page({"url": "https://shop.example/s?k=x"})
    finally:
        _restore_env(saved)
        srv.shutdown()
    _assert("HTTP-Status: 200" in out, "truncated page did not reach the agent")
    _assert("[scraper-truncated]" in out, "truncation marker missing")
    _assert(html[:render_shim.AGENT_OUTPUT_BYTES] in out,
            "first slice of the page body was not forwarded intact")
    _assert("offset=" in out, "no offset given for the rest of the page")


def test_render_page_still_rejects_runaway_response():
    """The transport cap still bounds what the shim will buffer."""
    html = "a" * (render_shim.MAX_RENDER_TRANSPORT_BYTES + 1)
    srv = _serve_once(_scraper_envelope(html, truncated=False))
    broker_client.post = _REAL_BROKER_POST
    saved = {k: os.environ.get(k) for k in ("RESEARCH_BROKER_URL", "RESEARCH_BROKER_TOKEN")}
    os.environ["RESEARCH_BROKER_URL"] = f"http://127.0.0.1:{srv.server_address[1]}"
    os.environ["RESEARCH_BROKER_TOKEN"] = "t" * 64
    try:
        try:
            render_shim._tool_render_page({"url": "https://shop.example/s?k=x"})
            _assert(False, "runaway response was accepted")
        except RuntimeError as e:
            _assert("too large" in str(e), f"wrong error: {e}")
    finally:
        _restore_env(saved)
        srv.shutdown()


def main() -> int:
    tests = [
        test_intercept_missing_url,
        test_intercept_non_string_url,
        test_intercept_actions_not_list,
        test_intercept_capture_patterns_not_list,
        test_intercept_defaults_applied,
        test_intercept_formats_capture,
        test_intercept_propagates_scraper_error,
        test_render_page_payload_shape,
        test_render_page_accepts_scraper_truncated_page,
        test_render_page_still_rejects_runaway_response,
    ]
    for t in tests:
        t()
        print(f"ok  {t.__name__}")
    print(f"\n{len(tests)} tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
