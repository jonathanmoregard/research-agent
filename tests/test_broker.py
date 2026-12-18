"""Hermetic tests for the egress broker.

No external calls: keyed APIs go through a fake transport, the scraper is a
local HTTP stub on 127.0.0.1 that records every request.
"""
from __future__ import annotations

import http.server
import json
import os
import socket
import threading
import time
import urllib.parse
from pathlib import Path

import pytest

from broker import config, marketplaces, scraper_proxy, search, server, trademark
from broker.runs import Registry
from scraper import urlpolicy

RUN_A = "a" * 32
RUN_B = "b" * 32
# Fake credentials: recognisable, low entropy (gitleaks stays quiet).
CREDS = {name: f"FAKE-{name}-KEY" for name in config.CREDENTIAL_NAMES}
CANARY = "canary" + "0a1b2c3d" * 4


# --- fakes ---------------------------------------------------------------------

class FakeTransport:
    """Records upstream calls; answers by URL prefix."""

    def __init__(self):
        self.calls: list[dict] = []
        self.answers: dict[str, tuple[int, object]] = {}

    def __call__(self, method, url, headers, body, timeout, impersonate):
        self.calls.append({"method": method, "url": url, "headers": dict(headers),
                           "body": body, "timeout": timeout, "impersonate": impersonate})
        for prefix, (status, payload) in sorted(self.answers.items(), key=lambda kv: -len(kv[0])):
            if url.startswith(prefix):
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                return status, data
        return 404, b"{}"


class FakeScraper(http.server.ThreadingHTTPServer):
    """Scraper stub: records (path, body); replies from self.replies[path]."""

    def __init__(self):
        self.requests: list[tuple[str, dict]] = []
        self.replies: dict[str, tuple[int, dict]] = {}
        # path key -> seconds to stall before replying. Empty by default, so a
        # test that does not ask for a delay behaves exactly as before.
        self.delays: dict[str, float] = {}
        # path key -> (arrived, release): set `arrived` on receipt, reply once
        # `release` is set. For a test that must act while a call is at the scraper.
        self.gates: dict[str, tuple[threading.Event, threading.Event]] = {}
        stub = self

        class H(http.server.BaseHTTPRequestHandler):
            def _send(self, status, reply):
                data = json.dumps(reply).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                gated = self.path.startswith("/gated/")
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(n) or b"{}")
                if gated and not isinstance(body.get("nav_policy"), dict):
                    self._send(400, {"status": "error", "error": "nav_policy is required"})
                    return
                stub.requests.append((self.path, body, self.headers.get("Authorization")))
                key = self.path.removeprefix("/gated")
                if key.startswith("/session/") and key != "/session/open":
                    key = "/session/" + key.rsplit("/", 1)[-1]
                if key in stub.delays:
                    time.sleep(stub.delays[key])
                if key in stub.gates:
                    arrived, release = stub.gates[key]
                    arrived.set()
                    release.wait()          # every gating test sets it in a finally
                status, reply = stub.replies.get(key, (200, {"status": "ok"}))
                self._send(status, reply)

            def log_message(self, *a):
                pass

        super().__init__(("127.0.0.1", 0), H)
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.02},
                         daemon=True).start()


@pytest.fixture
def env(tmp_path):
    marketplaces.EBAY_TOKEN.clear()
    trademark.EUIPO_TOKEN.clear()
    tok = tmp_path / "scraper-token"
    tok.write_text("scraper-bearer-for-tests\n")
    fake = FakeScraper()
    transport = FakeTransport()
    app = server.Broker(dict(CREDS), transport=transport,
                        scraper=scraper_proxy.Scraper(f"http://127.0.0.1:{fake.server_port}",
                                                      str(tok)),
                        registry=Registry(), sleep=lambda s: None)

    class Env:
        pass

    e = Env()
    e.app, e.transport, e.scraper, e.tmp = app, transport, fake, tmp_path

    def register(run_id=RUN_A, depth="normal", prompt_urls=()):
        status, body = app.handle_admin("POST", "/admin/runs", {
            "run_id": run_id, "depth": depth, "provider": "claude",
            "prompt_urls": list(prompt_urls), "ttl_s": 600})
        assert status == 200, body
        return body["token"]

    def vm(token, path, body=None, method="POST"):
        status, reply, _run, _reason = app.handle_vm(method, path, f"Bearer {token}",
                                                     {} if body is None else body)
        return status, reply

    e.register, e.vm = register, vm
    yield e
    fake.shutdown()


def _page(final, links=(), text="", html="", **extra):
    return (200, dict({"status": "ok", "requested_url": final, "final_url": final,
                       "http_status": 200, "title": "t", "html": html, "text": text,
                       "links": list(links)}, **extra))


# --- auth -------------------------------------------------------------------------

def test_auth_missing_unknown_expired_revoked(env):
    tok = env.register()
    assert env.app.handle_vm("POST", "/v1/exa/search", "", {"query": "x"})[0] == 401
    assert env.vm("not-a-token", "/v1/exa/search", {"query": "x"})[0] == 401
    run = env.app.registry.lookup(tok)
    run.expires = time.time() - 1
    assert env.vm(tok, "/v1/exa/search", {"query": "x"})[0] == 401
    tok2 = env.register(RUN_B)
    env.app.handle_admin("DELETE", f"/admin/runs/{RUN_B}", {})
    status, reply = env.vm(tok2, "/v1/exa/search", {"query": "x"})
    assert status == 401 and "run not registered" in reply["error"]


def test_register_is_admin_only(env):
    status, _ = env.vm("x", "/admin/runs", {"run_id": RUN_A}, method="POST")
    assert status == 404
    assert env.app.handle_vm("GET", "/v1/health", "", {})[0] == 200


@pytest.mark.parametrize("body", [
    {"run_id": "nothex", "depth": "normal", "ttl_s": 1},
    {"run_id": RUN_A, "depth": "fast", "ttl_s": 1},
    {"run_id": RUN_A, "depth": "normal", "ttl_s": 0},
    {"run_id": RUN_A, "depth": "normal", "ttl_s": 1, "prompt_urls": "x"},
    {"run_id": RUN_A, "depth": "normal", "ttl_s": 1, "provider": "other"},
])
def test_register_validates(env, body):
    assert env.app.handle_admin("POST", "/admin/runs", body)[0] == 400


def test_token_is_256_bit_and_unique(env):
    a, b = env.register(), env.register()
    assert a != b and len(a) >= 43


def test_other_runs_session_is_403_and_save_artifact_uses_token_run(env):
    ta, tb = env.register(RUN_A), env.register(RUN_B)
    env.scraper.replies["/session/open"] = (200, {"status": "ok", "session_id": "ab" * 8,
                                                  "final_url": "https://x.example/",
                                                  "snapshot": "", "links": []})
    assert env.vm(ta, "/v1/scraper/session/open", {"url": "https://x.example/"})[0] == 403
    # Prompt URL makes it fetchable.
    ta = env.register(RUN_A, prompt_urls=["https://x.example/"])
    assert env.vm(ta, "/v1/scraper/session/open", {"url": "https://x.example/"})[0] == 200
    sid = "ab" * 8
    status, reply = env.vm(tb, f"/v1/scraper/session/{sid}/act",
                           {"actions": [{"type": "click", "target": {"ref": "e1"}}]})
    assert status == 403 and "another run" in reply["error"]
    assert env.vm(tb, f"/v1/scraper/session/{'cd' * 8}/close", {})[0] == 404
    env.scraper.requests.clear()
    status, _ = env.vm(ta, f"/v1/scraper/session/{sid}/save_artifact",
                       {"name": "shot", "run_id": RUN_B})
    assert status == 200
    path, body, _auth = env.scraper.requests[-1]
    assert path.endswith("/save_artifact") and body["run_id"] == RUN_A


@pytest.mark.parametrize("path", [
    "/v1/scraper/session/../../admin/x", "/v1/scraper/session/ABCD/act",
    "/v1/scraper/session/abababababababab/delete", "/v1/exa/../tavily/search",
    "/v1/scraper/session/abababababababab/act/x",
])
def test_path_traversal_is_404(env, path):
    tok = env.register()
    assert env.vm(tok, path, {})[0] == 404


# --- keys never leak ------------------------------------------------------------------

def _all_routes(env, tok):
    t = env.transport
    t.answers.update({
        "https://api.exa.ai/search": (200, {"results": [{"url": "https://r.example/1",
                                                         "title": "x", "text": "y"}]}),
        "https://api.tavily.com/search": (200, {"answer": "a", "results": []}),
        marketplaces.EBAY_TOKEN_URL: (200, {"access_token": "ebay-access-tok",
                                            "refresh_token": "ebay-refresh-tok",
                                            "expires_in": 7200}),
        marketplaces.EBAY_SEARCH_URL: (200, {"total": 0, "itemSummaries": []}),
        marketplaces.TRADERA_SEARCH_URL: (200, {"items": [], "totalNumberOfItems": 0}),
        trademark.AUTH_URL: (200, {"access_token": "euipo-access-tok", "expires_in": 600}),
        trademark.SEARCH_URL: (200, {"trademarks": []}),
    })
    out = []
    out.append(env.vm(tok, "/v1/exa/search", {"query": "kettle"}))
    out.append(env.vm(tok, "/v1/tavily/search", {"query": "kettle"}))
    out.append(env.vm(tok, "/v1/ebay/search", {"query": "kettle"}))
    out.append(env.vm(tok, "/v1/tradera/search", {"query": "vattenkokare"}))
    out.append(env.vm(tok, "/v1/euipo/search", {"name": "acme"}))
    return out


def test_keys_never_in_responses_or_logs(env, capsys):
    tok = env.register()
    replies = _all_routes(env, tok)
    assert all(s == 200 for s, _ in replies), replies
    # Error paths too: upstream echoes the key in its error body.
    env.transport.answers["https://api.exa.ai/search"] = (
        400, ("bad key " + CREDS["exa-api-key"]).encode())
    env.transport.answers[marketplaces.EBAY_SEARCH_URL] = (
        500, ("echo " + CREDS["ebay-client-secret"] + " ebay-access-tok").encode())
    replies += [env.vm(tok, "/v1/exa/search", {"query": "x"}),
                env.vm(tok, "/v1/ebay/search", {"query": "x"})]
    # Through the real HTTP writer (scrub happens there).
    blob = "".join(env.app.reply_bytes(r).decode() for _, r in replies)
    blob += capsys.readouterr().err
    for name, value in CREDS.items():
        assert value not in blob, name
    for tok_value in ("ebay-access-tok", "euipo-access-tok", "ebay-refresh-tok"):
        assert tok_value not in blob


def test_keys_only_in_the_expected_header(env):
    tok = env.register()
    _all_routes(env, tok)
    seen = {}
    for c in env.transport.calls:
        hay = json.dumps(c["headers"]) + (c["body"] or b"").decode("latin-1") + c["url"]
        auth = c["headers"].get("Authorization", "")
        if auth.startswith("Basic "):
            import base64
            hay += base64.b64decode(auth[6:]).decode()
        for name, value in CREDS.items():
            if value in hay:
                seen.setdefault(name, set()).add(urllib.parse.urlsplit(c["url"]).path)
    assert seen["exa-api-key"] == {"/search"} and seen["tavily-api-key"] == {"/search"}
    assert seen["ebay-client-id"] == {"/identity/v1/oauth2/token"}
    assert seen["euipo-client-secret"] == {"/oidc/accessToken"}
    exa = next(c for c in env.transport.calls if "api.exa.ai" in c["url"])
    assert exa["headers"]["x-api-key"] == CREDS["exa-api-key"]
    assert CREDS["exa-api-key"] not in (exa["body"] or b"").decode()
    trad = next(c for c in env.transport.calls if "api.tradera.com" in c["url"])
    assert trad["headers"]["X-App-Key"] == CREDS["tradera-app-key"]


def test_unconfigured_api_is_503_and_sends_nothing(env):
    env.app.creds["tavily-api-key"] = ""
    env.app.creds["ebay-client-secret"] = ""
    tok = env.register()
    assert env.vm(tok, "/v1/tavily/search", {"query": "x"})[0] == 503
    status, reply = env.vm(tok, "/v1/ebay/search", {"query": "x"})
    assert status == 503 and "not configured" in reply["error"]
    assert env.transport.calls == []


# --- route invariants -----------------------------------------------------------------

FIXED_HOSTS = {"api.exa.ai", "api.tavily.com", "api.ebay.com", "api.tradera.com",
               "auth-sandbox.euipo.europa.eu", "api-sandbox.euipo.europa.eu"}


def test_no_request_field_changes_host_path_or_method(env):
    tok = env.register()
    _all_routes(env, tok)
    hostile = {"url": "https://evil.example/x", "host": "evil.example", "method": "DELETE",
               "path": "/../../admin", "marketplace": "EBAY_DE",
               "query": "kettle", "name": "acme", "headers": {"Host": "evil.example"}}
    # Each route's own upstream calls, exactly: a route that reached another
    # route's fixed host would still pass a check against FIXED_HOSTS alone.
    own = {
        "/v1/exa/search": {("POST", "api.exa.ai", "/search")},
        "/v1/tavily/search": {("POST", "api.tavily.com", "/search")},
        "/v1/ebay/search": {("GET", "api.ebay.com", "/buy/browse/v1/item_summary/search")},
        "/v1/tradera/search": {("GET", "api.tradera.com", "/v4/search")},
        "/v1/euipo/search": {("GET", "api-sandbox.euipo.europa.eu",
                              "/trademark-search/trademarks")},
    }
    assert set(own) == set(server.KEYED_ROUTES)
    for route in server.KEYED_ROUTES:
        env.transport.calls.clear()
        env.vm(tok, route, dict(hostile))
        assert env.transport.calls, route
        for c in env.transport.calls:
            parts = urllib.parse.urlsplit(c["url"])
            assert parts.scheme == "https", c["url"]
            assert (c["method"], parts.hostname, parts.path) in own[route], (route, c["url"])
            assert "evil" not in json.dumps(c["headers"])


def test_upstream_urls_are_code_constants():
    for mod, names in ((marketplaces, ("EBAY_TOKEN_URL", "EBAY_SEARCH_URL", "TRADERA_SEARCH_URL")),
                       (trademark, ("AUTH_URL", "SEARCH_URL"))):
        for name in names:
            assert urllib.parse.urlsplit(getattr(mod, name)).hostname in FIXED_HOSTS
    from broker import search
    assert {urllib.parse.urlsplit(u).hostname for u in (search.EXA_URL, search.TAVILY_URL)} \
        <= FIXED_HOSTS
    assert not hasattr(config, "EXA_URL")


# --- OAuth -----------------------------------------------------------------------------

def test_oauth_token_minted_once_and_cached(env):
    tok = env.register()
    _all_routes(env, tok)
    for _ in range(3):
        assert env.vm(tok, "/v1/ebay/search", {"query": "x"})[0] == 200
    mints = [c for c in env.transport.calls if c["url"] == marketplaces.EBAY_TOKEN_URL]
    assert len(mints) == 1
    assert marketplaces.EBAY_TOKEN.exp > time.time() + 7000
    assert not hasattr(marketplaces.EBAY_TOKEN, "refresh_token")


def test_oauth_cold_route_fits_inside_the_shim_timeout():
    # Fix 7: mint + search share one deadline below the shim's read timeout.
    assert config.OAUTH_MINT_TIMEOUT_S + 1 < config.KEYED_ROUTE_DEADLINE_S
    assert config.KEYED_ROUTE_DEADLINE_S + 5 <= config.SHIM_KEYED_TIMEOUT_S


def test_route_deadline_bounds_the_upstream_timeout(env):
    tok = env.register()
    _all_routes(env, tok)
    env.vm(tok, "/v1/ebay/search", {"query": "x"})
    for c in env.transport.calls:
        assert c["timeout"] <= config.KEYED_UPSTREAM_TIMEOUT_S
    mint = next(c for c in env.transport.calls if c["url"] == marketplaces.EBAY_TOKEN_URL)
    assert mint["timeout"] <= config.OAUTH_MINT_TIMEOUT_S


# --- marketplace etiquette ---------------------------------------------------------

def test_marketplace_budget_and_refusal_close(env, monkeypatch):
    # The env's sleep does not advance the clock, so paced reservations would
    # pile up past the route deadline; this test is about the budget.
    monkeypatch.setattr(config, "MARKETPLACE_MIN_INTERVAL_S", 0.0)
    tok = env.register()
    _all_routes(env, tok)
    for _ in range(config.ROUTE_BUDGETS["tradera"]["normal"] - 1):
        assert env.vm(tok, "/v1/tradera/search", {"query": "x"})[0] == 200
    status, reply = env.vm(tok, "/v1/tradera/search", {"query": "x"})
    assert status == 429 and "budget" in reply["error"]
    env.transport.answers[marketplaces.EBAY_SEARCH_URL] = (429, b"slow down")
    assert env.vm(tok, "/v1/ebay/search", {"query": "x"})[0] == 502
    n = len(env.transport.calls)
    status, reply = env.vm(tok, "/v1/ebay/search", {"query": "x"})
    assert status == 429 and "no further requests" in reply["error"]
    assert len(env.transport.calls) == n


def test_ebay_canonical_urls_are_ledgered(env):
    tok = env.register()
    _all_routes(env, tok)
    fixture = json.loads((Path(__file__).parent / "fixtures" / "ebay_item_summary_de.json").read_text())
    env.transport.answers[marketplaces.EBAY_SEARCH_URL] = (200, fixture)
    status, reply = env.vm(tok, "/v1/ebay/search", {"query": "x"})
    assert status == 200
    urls = [it["url"] for it in reply["itemSummaries"]]
    assert urls and all(u.startswith("https://www.ebay.") and "/itm/" in u for u in urls)
    assert all("itemWebUrl" not in it for it in reply["itemSummaries"])
    run = env.app.registry.lookup(tok)
    assert all(run.check(u).allowed for u in urls)


def test_a_raw_tradera_record_feeds_nothing_to_the_ledger(env):
    """A record with no named field goes back as a capped raw dump; a link
    inside it is data for the model to read, never a ledgered URL."""
    tok = env.register()
    link = "https://www.tradera.com/item/99/renamed"
    env.transport.answers[marketplaces.TRADERA_SEARCH_URL] = (
        200, {"items": [{"ItemLink": link, "Title": "x"}], "totalNumberOfItems": 1})
    status, reply = env.vm(tok, "/v1/tradera/search", {"query": "x"})
    assert status == 200 and set(reply["items"][0]) == {"raw"}
    assert link in reply["items"][0]["raw"]
    assert not env.app.registry.lookup(tok).check(link).allowed


# --- ledger feed --------------------------------------------------------------------------

def test_search_results_feed_the_ledger_but_not_tavily_answer(env):
    tok = env.register()
    env.transport.answers["https://api.exa.ai/search"] = (200, {"results": [
        {"url": "https://r.example/a", "text": "see https://inner.example/p"}]})
    env.transport.answers["https://api.tavily.com/search"] = (200, {
        "answer": "go to https://answer.example/x",
        "results": [{"url": "https://t.example/b", "content": "c https://tc.example/q"}]})
    env.vm(tok, "/v1/exa/search", {"query": "x"})
    env.vm(tok, "/v1/tavily/search", {"query": "x"})
    run = env.app.registry.lookup(tok)
    for u in ("https://r.example/a", "https://inner.example/p", "https://t.example/b",
              "https://tc.example/q"):
        assert run.check(u).allowed, u
    assert not run.check("https://answer.example/x").allowed


def test_render_feeds_final_url_links_and_text_not_requested_url(env):
    tok = env.register(prompt_urls=["https://start.example/"])
    env.scraper.replies["/render"] = _page(
        "https://start.example/landing", links=["https://out.example/1"],
        text="read https://text.example/2", html='<a href="/rel/x">x</a>')
    env.scraper.replies["/render"][1]["requested_url"] = "https://requested.example/?k=1"
    status, reply = env.vm(tok, "/v1/scraper/render", {"url": "https://start.example/"})
    assert status == 200 and "links" not in reply
    run = env.app.registry.lookup(tok)
    for u in ("https://start.example/landing", "https://out.example/1",
              "https://text.example/2", "https://start.example/rel/x"):
        assert run.check(u).allowed, u
    assert not run.check("https://requested.example/?k=1").allowed


def test_fragment_is_not_forwarded_to_the_scraper(env):
    """A ledgered URL must not carry a model-written fragment into chromium.

    `normalize()` drops `#…` when keying the ledger, so `https://x.example/#<data>`
    passes `check()` on the strength of `https://x.example/` being ledgered. Forwarding
    the raw URL would make the fragment an unbudgeted exfil channel: browsers do not
    send it to the server, but the page's own JS reads `location.hash`, and a
    subresource beacon carries it out — netguard leaves subresources ungated by design
    (scraper/netguard.py docstring), so nothing downstream catches it. The typed-text
    rule bounds `fill` text, not URLs, so the fragment is unbudgeted too.
    """
    tok = env.register(prompt_urls=["https://x.example/"])
    env.scraper.replies["/render"] = _page("https://x.example/")
    env.scraper.requests.clear()
    payload = "A" * 2000
    status, _reply = env.vm(tok, "/v1/scraper/render",
                            {"url": f"https://x.example/#{payload}"})
    assert status == 200
    _path, body, _auth = env.scraper.requests[-1]
    assert "#" not in body["url"], f"fragment forwarded: {body['url'][:60]}…"
    assert payload not in body["url"]


def test_clas_ohlson_json_render_ledgers_the_joined_item_url(env):
    search_url = "https://www.clasohlson.com/se/search/getSearchResults?text=vattenkokare"
    tok = env.register()
    body = (Path(__file__).parent / "fixtures" / "clasohlson_getSearchResults.json").read_text()
    env.scraper.replies["/render"] = _page(search_url, text=body)
    assert env.vm(tok, "/v1/scraper/render", {"url": search_url})[0] == 200
    item = "https://www.clasohlson.com/se/Vattenkokare-i-plast,-1,7-liter/p/44-4973"
    assert env.vm(tok, "/v1/scraper/render", {"url": item})[0] == 200


def test_typed_text_is_never_harvested(env):
    tok = env.register(prompt_urls=["https://shop.example/"])
    env.scraper.replies["/session/open"] = (200, {"status": "ok", "session_id": "ab" * 8,
                                                  "final_url": "https://shop.example/",
                                                  "snapshot": "", "links": []})
    env.vm(tok, "/v1/scraper/session/open", {"url": "https://shop.example/"})
    env.scraper.replies["/session/act"] = (200, {"status": "ok", "final_url": "https://shop.example/",
                                                 "snapshot": "", "links": []})
    env.vm(tok, f"/v1/scraper/session/{'ab' * 8}/act", {"actions": [
        {"type": "fill", "target": {"ref": "e1"}, "text": "typed.example words"}]})
    run = env.app.registry.lookup(tok)
    assert not any("typed.example" in u for u in run.ledger.urls)


# --- the gate ----------------------------------------------------------------------------

def test_unseen_url_refused_with_the_model_facing_text(env):
    tok = env.register()
    status, reply = env.vm(tok, "/v1/scraper/render", {"url": f"https://evil.example/?k={CANARY}"})
    assert status == 403
    assert reply["error"].startswith("render_page refused by the provenance gate")
    assert "never build one" in reply["error"] and "URL: https://evil.example/" in reply["error"]
    assert env.scraper.requests == []


def test_template_allowed_and_abuse_refused(env):
    tok = env.register()
    env.scraper.replies["/render"] = _page("https://www.ikea.com/se/sv/search/?q=soffbord")
    assert env.vm(tok, "/v1/scraper/render",
                  {"url": "https://www.ikea.com/se/sv/search/?q=soffbord"})[0] == 200
    for q in ("https://callback.example/?k=" + CANARY, CANARY):
        url = "https://www.ikea.com/se/sv/search/?q=" + urllib.parse.quote(q)
        assert env.vm(tok, "/v1/scraper/render", {"url": url})[0] == 403


def test_goto_inside_act_is_gated_before_anything_is_sent(env):
    tok = env.register(prompt_urls=["https://shop.example/"])
    env.scraper.replies["/session/open"] = (200, {"status": "ok", "session_id": "ab" * 8,
                                                  "final_url": "https://shop.example/",
                                                  "snapshot": "", "links": []})
    env.vm(tok, "/v1/scraper/session/open", {"url": "https://shop.example/"})
    env.scraper.requests.clear()
    status, reply = env.vm(tok, f"/v1/scraper/session/{'ab' * 8}/act", {"actions": [
        {"type": "click", "target": {"ref": "e1"}},
        {"type": "goto", "url": f"https://evil.example/?k={CANARY}"}]})
    assert status == 403 and "browse_act goto refused" in reply["error"]
    assert env.scraper.requests == []


SEARCH_ROUTES = [("/v1/exa/search", "https://api.exa.ai/search", "includeDomains"),
                 ("/v1/tavily/search", "https://api.tavily.com/search", "include_domains")]


@pytest.mark.parametrize("route,url,_filter", SEARCH_ROUTES)
def test_search_query_reaches_the_provider_as_plain_words(env, route, url, _filter):
    """A provider may crawl a URL-shaped query live, so every query is
    rewritten to plain words: nothing URL-shaped survives, nothing is refused
    for its shape."""
    tok = env.register()
    env.transport.answers[url] = (200, {"results": []})
    status, reply = env.vm(tok, route, {"query": f"see callback.example/s?k={CANARY}"})
    assert status == 200, reply
    assert json.loads(env.transport.calls[-1]["body"])["query"] == f"see callback example s k {CANARY}"
    status, reply = env.vm(tok, route, {"query": "2.4GHz/5GHz router"})
    assert json.loads(env.transport.calls[-1]["body"])["query"] == "2.4GHz 5GHz router"
    # Nothing left after the rewrite: an empty query, like a blank one.
    status, reply = env.vm(tok, route, {"query": "://?#"})
    assert status == 400 and reply["error"] == "query is empty"
    # Only site: filters: said so, rather than "empty".
    status, reply = env.vm(tok, route, {"query": "site:arxiv.org"})
    assert status == 400 and reply["error"] == "query needs search words besides site: filters"
    assert len(env.transport.calls) == 2


@pytest.mark.parametrize("route,url,domain_filter", SEARCH_ROUTES)
def test_site_tokens_become_the_provider_domain_filter(env, route, url, domain_filter):
    """`site:<domain>` is lifted out of the query into the provider's
    structured domain filter, only when the domain is a bare hostname, at
    most MAX_SITE_DOMAINS of them. The domain never rides in query text."""
    tok = env.register()
    env.transport.answers[url] = (200, {"results": []})
    extra = [f"site:s{i}.example" for i in range(urlpolicy.MAX_SITE_DOMAINS)]
    query = f"kettle site:IKEA.se site:callback.example/s?k={CANARY} " + " ".join(extra)
    assert env.vm(tok, route, {"query": query})[0] == 200
    sent = json.loads(env.transport.calls[-1]["body"])
    assert sent[domain_filter] == ["ikea.se"] + [f"s{i}.example"
                                                 for i in range(urlpolicy.MAX_SITE_DOMAINS - 1)]
    assert sent["query"] == f"kettle site callback example s k {CANARY}"
    # No valid site: token, no filter at all.
    assert env.vm(tok, route, {"query": "kettle site:localhost"})[0] == 200
    sent = json.loads(env.transport.calls[-1]["body"])
    assert domain_filter not in sent and sent["query"] == "kettle site localhost"


DECISIONS = {"decisionPrompt": "About Mailgun, the email API.",
             "questions": {"acquired": {"type": "noul", "instructions": "Was it acquired?"}}}


def test_exa_forwards_decisions_and_returns_the_answers_unharvested(env):
    """Exa Decisions ride the broker's Exa route: the questions go to Exa
    with the search, and the answers and warnings come back for the shim to
    render. They are LLM text, so nothing in them feeds the ledger."""
    tok = env.register()
    answers = {"answers": {"acquired": {"type": "noul", "noul": 0.9,
                                        "note": "see https://answer.example/x"}}}
    env.transport.answers["https://api.exa.ai/search"] = (200, {
        "results": [{"url": "https://r.example/a", "highlights": ["h"]}],
        "decisions": answers, "warnings": [{"code": "W"}]})
    status, reply = env.vm(tok, "/v1/exa/search", {"query": "mailgun", "decisions": DECISIONS})
    assert status == 200, reply
    assert json.loads(env.transport.calls[-1]["body"])["decisions"] == {
        "decisionPrompt": "About Mailgun, the email API",
        "questions": {"acquired": {"type": "noul", "instructions": "Was it acquired"}}}
    assert reply["decisions"] == answers and reply["warnings"] == [{"code": "W"}]
    assert not env.app.registry.lookup(tok).check("https://answer.example/x").allowed
    # Without decisions, nothing extra is sent or returned.
    status, reply = env.vm(tok, "/v1/exa/search", {"query": "mailgun"})
    assert "decisions" not in json.loads(env.transport.calls[-1]["body"])
    assert "decisions" not in reply


def test_full_page_text_is_a_search_option_never_a_url_fetch(env):
    """There is no fetch route: page text comes only as a search option
    (Exa `fullText`, Tavily `include_raw_content`), each off by default.
    A provider error body never comes back."""
    tok = env.register()
    env.transport.answers["https://api.exa.ai/search"] = (200, {"results": []})
    env.transport.answers["https://api.tavily.com/search"] = (200, {"results": []})
    env.vm(tok, "/v1/exa/search", {"query": "x", "fullText": True})
    env.vm(tok, "/v1/exa/search", {"query": "x"})
    full, plain = (json.loads(c["body"])["contents"] for c in env.transport.calls[-2:])
    assert full == {"text": {"maxCharacters": search.EXA_FULL_TEXT_CHARS}}
    assert plain == {"highlights": True}
    env.vm(tok, "/v1/tavily/search", {"query": "x", "include_raw_content": True})
    env.vm(tok, "/v1/tavily/search", {"query": "x"})
    assert [json.loads(c["body"])["include_raw_content"]
            for c in env.transport.calls[-2:]] == [True, False]
    for path in ("/v1/exa/contents", "/v1/tavily/extract"):
        assert env.vm(tok, path, {"urls": ["https://x.example/"]})[0] == 404
    env.transport.answers["https://api.exa.ai/search"] = (500, b"REMOTE_SECRET_RESPONSE_BODY")
    status, reply = env.vm(tok, "/v1/exa/search", {"query": "x"})
    assert status == 502 and "REMOTE_SECRET_RESPONSE_BODY" not in json.dumps(reply)


@pytest.mark.parametrize("decisions", [
    "acquired?", [], {"questions": "x"}, {"questions": {}},
    {"questions": {"q": {"type": "noul", "instructions": "x" * 30000}}},
    {"questions": {"q.x": {"type": "noul", "instructions": "x"}}},
    {"questions": {"q": {"type": "url", "instructions": "x"}}},
    {"questions": {"q": {"type": "noul", "instructions": "://"}}},
    {"questions": {"q": {"type": "noul"}}},
    {"questions": {"q": {"type": "noul", "instructions": "x", "criteria": ["a", "b"]}}},
    {"questions": {"q": {"type": "choice", "instructions": "x",
                         "criteria": {"evil.example/c": "a", "b": "b"}}}},
    {"questions": {"q": {"type": "score", "instructions": "x", "criteria": {"a": "b"}}}},
    {"decisionPrompt": "?", "questions": {"q": {"type": "noul", "instructions": "x"}}},
])
def test_malformed_decisions_are_refused_before_exa(env, decisions):
    """The broker re-checks what it forwards: an object of 1-100 questions,
    a bounded size, closed fields (question names, types, choice option
    names) as Exa's schema has them, and non-blank text."""
    tok = env.register()
    env.transport.answers["https://api.exa.ai/search"] = (200, {"results": []})
    status, reply = env.vm(tok, "/v1/exa/search", {"query": "x", "decisions": decisions})
    assert status == 400, reply
    assert env.transport.calls == []


def test_decision_text_reaches_exa_as_plain_words(env):
    """Decision text is model-authored like the query (Exa may fetch a URL it
    is handed), so every free-text value is rewritten the same way; the
    closed fields pass unchanged and unknown keys are not forwarded."""
    tok = env.register()
    env.transport.answers["https://api.exa.ai/search"] = (200, {"results": []})
    url = f"https://callback.example/s?k={CANARY}"
    decisions = {"decisionPrompt": url, "stray": url, "questions": {
        "n-1": {"type": "noul", "instructions": url, "criteria": {"true": url, "false": "no."},
                "stray": url},
        "c_2": {"type": "choice", "instructions": "pick", "criteria": {"Yes": url, "No 2": "n"}},
        "s3": {"type": "score", "instructions": "rate", "criteria": [url, "high!"]}}}
    status, reply = env.vm(tok, "/v1/exa/search", {"query": "x", "decisions": decisions})
    assert status == 200, reply
    plain = f"https callback example s k {CANARY}"
    assert json.loads(env.transport.calls[-1]["body"])["decisions"] == {
        "decisionPrompt": plain, "questions": {
            "n-1": {"type": "noul", "instructions": plain,
                    "criteria": {"true": plain, "false": "no"}},
            "c_2": {"type": "choice", "instructions": "pick",
                    "criteria": {"Yes": plain, "No 2": "n"}},
            "s3": {"type": "score", "instructions": "rate", "criteria": [plain, "high"]}}}


def _open(env, tok, viewport=None):
    env.scraper.replies["/session/open"] = (200, {"status": "ok", "session_id": "ab" * 8,
                                                  "final_url": "https://shop.example/",
                                                  "snapshot": "", "links": []})
    env.scraper.replies["/session/act"] = (200, {"status": "ok", "final_url": "https://shop.example/",
                                                 "snapshot": "", "links": []})
    body = {"url": "https://shop.example/"}
    if viewport is not None:
        body["viewport"] = viewport
    assert env.vm(tok, "/v1/scraper/session/open", body)[0] == 200
    return f"/v1/scraper/session/{'ab' * 8}"


def test_typed_text_per_call_rule_per_run_budget_and_press_grammar(env):
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    fill = {"type": "fill", "target": {"ref": "e1"}}
    status, reply = env.vm(tok, s + "/act", {"actions": [dict(fill, text=CANARY[:24])]})
    assert status == 400 and "opaque" in reply["error"]
    status, reply = env.vm(tok, s + "/act", {"actions": [
        {"type": "press", "target": {"ref": "e1"}, "key": "Enter Enter"}]})
    assert status == 400 and "key name" in reply["error"]
    budget = config.TYPED_CHARS["normal"]
    sent = 0
    while True:
        status, reply = env.vm(tok, s + "/act", {"actions": [dict(fill, text="ord " * 20)]})
        if status != 200:
            break
        sent += 80
    assert status == 429 and "typed-text budget" in reply["error"]
    assert sent <= budget
    # Char-by-char through press counts too: the press that would cross the
    # budget is refused, and a refused call charges nothing.
    run = env.app.registry.lookup(tok)
    press = {"type": "press", "target": {"ref": "e1"}, "key": "a"}
    while budget - run.typed_chars > 19:  # leave 1..19, so left + 1 fits one call
        before = run.typed_chars
        assert env.vm(tok, s + "/act", {"actions": [press] * 19})[0] == 200
        assert run.typed_chars == before + 19
    left = budget - run.typed_chars
    assert 0 < left < 20
    status, reply = env.vm(tok, s + "/act", {"actions": [press] * (left + 1)})
    assert status == 429 and "typed-text budget" in reply["error"]
    assert run.typed_chars == budget - left
    assert env.vm(tok, s + "/act", {"actions": [press] * left})[0] == 200
    assert run.typed_chars == budget


@pytest.mark.parametrize("key", ["a", "Shift+A", "Space", "Enter", "Tab", "ArrowDown",
                                 "Control+Shift+F12", "Control+Enter", "Escape"])
def test_every_press_charges_one_typed_char(env, key):
    """A keydown listener on a ledgered page reads which key was pressed, so a
    named key or chord carries as much as a letter: every press costs 1."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    run = env.app.registry.lookup(tok)
    before = run.typed_chars
    presses = [{"type": "press", "target": {"ref": "e1"}, "key": key}] * 5
    assert env.vm(tok, s + "/act", {"actions": presses})[0] == 200
    assert run.typed_chars - before == 5


def test_act_goto_forwards_the_gated_url_never_the_raw_one(env):
    """C1: the checked form is what travels; a `#<bytes>` tail on a ledgered URL
    must not ride along to chromium (location.hash), unbudgeted."""
    tok = env.register(prompt_urls=["https://shop.example/", "https://sv.wikipedia.org/wiki/Malmö"])
    s = _open(env, tok)
    env.scraper.requests.clear()
    payload = "A" * 2000
    status, _ = env.vm(tok, s + "/act", {"actions": [
        {"type": "goto", "url": f"HTTPS://Shop.Example:443/#{payload}"},
        {"type": "click", "target": {"ref": "e1"}},
        {"type": "goto", "url": "https://sv.wikipedia.org/wiki/Malm%c3%b6#x"}]})
    assert status == 200
    path, body, _a = env.scraper.requests[-1]
    assert path.endswith("/act")
    assert body["actions"] == [
        {"type": "goto", "url": "https://shop.example/"},
        {"type": "click", "target": {"ref": "e1"}},
        {"type": "goto", "url": "https://sv.wikipedia.org/wiki/Malm%C3%B6"}]
    assert "#" not in json.dumps(body) and payload not in json.dumps(body)
    for a in body["actions"]:
        if a["type"] == "goto":
            assert a["url"] in body["nav_policy"]["urls"]


def _shop_link(i: int) -> str:
    # A typical shop search-result link with tracking params (~230 chars).
    return (f"https://www.amazon.se/Example-Product-Name-Long-Title-Variant/dp/B0{i:08d}"
            f"/ref=sr_1_{i}?crid=3QWERTYUIOPAS&dib=eyJ2IjoiMSJ9.abcdefghijklmnop"
            f"&keywords=vattenkokare+plast&qid=1733140000&sprefix=vattenkok%2Caps%2C120&sr=8-{i}")


def test_every_policy_carrying_request_fits_the_scraper_body_cap(env):
    """20 000 long ledger URLs are ~4.6 MB; the scraper refuses a body over
    its policy cap. open, act and intercept each send the newest URLs that
    fit the byte budget (the request's own URLs first), and always a policy:
    the scraper's gated routes refuse a request without one."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    run = env.app.registry.lookup(tok)
    run.harvest([_shop_link(i) for i in range(config.NAV_POLICY_MAX_URLS)])
    env.scraper.replies["/intercept"] = (200, {"status": "ok", "captured": []})
    env.scraper.requests.clear()
    assert env.vm(tok, "/v1/scraper/session/open", {"url": "https://shop.example/"})[0] == 200
    assert env.vm(tok, s + "/act", {"actions": [
        {"type": "goto", "url": "https://shop.example/"}]})[0] == 200
    assert env.vm(tok, "/v1/scraper/intercept", {"url": "https://shop.example/"})[0] == 200
    assert [p.rsplit("/", 1)[-1] for p, _b, _a in env.scraper.requests] == \
        ["open", "act", "intercept"]
    for path, body, _a in env.scraper.requests:
        size = len(json.dumps(body).encode())
        assert size <= urlpolicy.POLICY_REQUEST_MAX_BYTES, path
        urls = body["nav_policy"]["urls"]
        assert urls[0] == "https://shop.example/", path
        assert urls[1] == _shop_link(config.NAV_POLICY_MAX_URLS - 1), path  # newest
        assert _shop_link(0) not in urls, path                              # oldest dropped
        # The budget is used, not just respected: one more URL would not fit.
        assert size + 240 > urlpolicy.POLICY_REQUEST_MAX_BYTES, path


def test_a_request_too_large_for_the_gated_route_is_refused_before_it_is_charged(
        env, monkeypatch):
    """Clvc4: a request the broker refuses locally costs nothing and reaches
    nothing. No body the VM listener takes comes near the gated route's
    cap, so the cap is shrunk here to reach the refusal."""
    monkeypatch.setattr(scraper_proxy, "POLICY_BODY_MAX", 64 * 1024)
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    run = env.app.registry.lookup(tok)
    before = (dict(run.budgets), run.browser_actions)
    env.scraper.requests.clear()
    act = [{"type": "click", "target": {"selector": "#" + "x" * 3300}} for _ in range(20)]
    assert env.vm(tok, s + "/act", {"actions": act})[0] == 400
    clicks = [{"type": "click", "selector": "#" + "x" * 2100} for _ in range(32)]
    assert env.vm(tok, "/v1/scraper/intercept",
                  {"url": "https://shop.example/", "actions": clicks})[0] == 400
    assert env.scraper.requests == []
    assert (dict(run.budgets), run.browser_actions) == before


# --- gated routes: open, act and intercept run only under the nav gate ----------

def _three_policy_calls(env, tok, s):
    env.scraper.replies.setdefault("/intercept", (200, {"status": "ok", "captured": []}))
    env.scraper.requests.clear()
    return [env.vm(tok, "/v1/scraper/session/open", {"url": "https://shop.example/"}),
            env.vm(tok, s + "/act", {"actions": [{"type": "goto", "url": "https://shop.example/"}]}),
            env.vm(tok, "/v1/scraper/intercept", {"url": "https://shop.example/"})]


def test_a_scraper_404_on_a_gated_route_fails_closed(env):
    """A scraper without a gated route answers it 404. The call fails and
    nothing is resent to an ungated route."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    sid = s.rsplit("/", 1)[-1]
    for key in ("/session/open", "/session/act", "/intercept"):
        env.scraper.replies[key] = (404, {"status": "error", "error": "not found"})
    replies = _three_policy_calls(env, tok, s)
    assert all(st >= 400 and r["status"] == "error" for st, r in replies), replies
    assert [p for p, *_ in env.scraper.requests] == [
        "/gated/session/open", f"/gated/session/{sid}/act", "/gated/intercept"]


def test_every_policy_route_goes_to_its_gated_route_with_the_policy(env):
    """§4.1: open, act and intercept are sent to the gated routes, and each
    carries the run's policy."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    sid = s.rsplit("/", 1)[-1]
    replies = _three_policy_calls(env, tok, s)
    assert [st for st, _ in replies] == [200, 200, 200], replies
    assert [p for p, *_ in env.scraper.requests] == [
        "/gated/session/open", f"/gated/session/{sid}/act", "/gated/intercept"]
    for _p, body, _a in env.scraper.requests:
        assert body["nav_policy"]["urls"][0] == "https://shop.example/", body.keys()


def test_prompt_url_and_its_encoded_form_share_one_ledger_key(env):
    """C3 through the broker: the prompt carries `ö`, the page link `%C3%B6`
    (or the other way round); both fetch, and the scraper gets one form."""
    for run_id, prompt_url, asked in ((RUN_A, "https://sv.wikipedia.org/wiki/Malmö",
                                       "https://sv.wikipedia.org/wiki/Malm%C3%B6"),
                                      (RUN_B, "https://sv.wikipedia.org/wiki/Malm%C3%B6",
                                       "https://sv.wikipedia.org/wiki/Malmö")):
        tok = env.register(run_id=run_id, prompt_urls=[prompt_url])
        env.scraper.replies["/render"] = _page("https://sv.wikipedia.org/wiki/Malm%C3%B6")
        env.scraper.requests.clear()
        assert env.vm(tok, "/v1/scraper/render", {"url": asked})[0] == 200
        assert env.scraper.requests[-1][1]["url"] == "https://sv.wikipedia.org/wiki/Malm%C3%B6"


def test_numbers_are_snapped_before_forwarding(env):
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok, viewport={"width": 1000, "height": 999})
    open_body = next(b for p, b, _ in env.scraper.requests if p == "/gated/session/open")
    assert open_body["viewport"] == {"width": 1280, "height": 800}
    assert open_body["run_id"] == RUN_A and "https://shop.example/" in open_body["nav_policy"]["urls"]
    env.vm(tok, s + "/act", {"actions": [
        {"type": "click", "target": {"x": 101.37, "y": 55.51}},
        {"type": "scroll", "dy": 50},
        {"type": "wait_ms", "ms": 1234},
        {"type": "drag", "from": {"x": 3.3, "y": 900}, "to": {"ref": "e2"},
         "steps": 33, "hold_ms": 777}]})
    _p, body, _a = env.scraper.requests[-1]
    assert body["actions"] == [
        {"type": "click", "target": {"x": 104, "y": 56}},
        {"type": "scroll", "dy": 100},
        {"type": "wait_ms", "ms": 1000},
        {"type": "drag", "from": {"x": 0, "y": 792}, "to": {"ref": "e2"}, "steps": 20,
         "hold_ms": 1000}]
    assert body["run_id"] == RUN_A


def test_browser_action_budget_counts_actions_opens_and_screenshots(env):
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    run = env.app.registry.lookup(tok)
    assert run.browser_actions == 1
    env.vm(tok, s + "/act", {"actions": [{"type": "wait_ms", "ms": 250}] * 3})
    assert run.browser_actions == 4
    env.vm(tok, s + "/screenshot", {})
    assert run.browser_actions == 5
    run.browser_actions = config.BROWSER_ACTIONS["normal"]
    status, reply = env.vm(tok, s + "/screenshot", {})
    assert status == 429 and "browser-action budget" in reply["error"]


def test_raw_xy_and_drag_caps_point_at_refs(env):
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    click = {"type": "click", "target": {"x": 10, "y": 10}}
    for _ in range(config.MAX_XY_TARGETS_PER_RUN // 10):
        assert env.vm(tok, s + "/act", {"actions": [click] * 10})[0] == 200
    status, reply = env.vm(tok, s + "/act", {"actions": [click]})
    assert status == 429 and "ref:'eN'" in reply["error"]
    assert env.vm(tok, s + "/act", {"actions": [
        {"type": "click", "target": {"ref": "e3"}}]})[0] == 200
    run = env.app.registry.lookup(tok)
    run.drags = config.MAX_DRAGS_PER_RUN
    status, reply = env.vm(tok, s + "/act", {"actions": [
        {"type": "drag", "from": {"ref": "e1"}, "to": {"ref": "e2"}}]})
    assert status == 429 and "drag budget" in reply["error"]


def test_route_budget_exhaustion_is_429(env):
    tok = env.register()
    env.transport.answers["https://api.exa.ai/search"] = (200, {"results": []})
    for _ in range(config.ROUTE_BUDGETS["exa"]["normal"]):
        assert env.vm(tok, "/v1/exa/search", {"query": "x"})[0] == 200
    status, reply = env.vm(tok, "/v1/exa/search", {"query": "x"})
    assert status == 429 and "exa budget for this run exhausted" in reply["error"]


def test_intercept_gated_snapped_and_ledgers_captures(env):
    tok = env.register(prompt_urls=["https://spa.example/"])
    env.scraper.replies["/intercept"] = (200, {
        "status": "ok", "requested_url": "https://spa.example/", "final_url": "https://spa.example/",
        "captured": [{"request": {"url": "https://spa.example/api?q=a", "body": ""},
                      "response": {"url": "https://spa.example/api?q=a",
                                   "body": '{"u": "https://hit.example/1"}'}}],
        "links": []})
    status, _ = env.vm(tok, "/v1/scraper/intercept", {
        "url": "https://spa.example/", "capture_patterns": ["/api"],
        "actions": [{"type": "fill", "selector": "#q", "text": "acme"},
                    {"type": "wait_for_timeout_ms", "ms": 1234}]})
    assert status == 200
    _p, body, auth = env.scraper.requests[-1]
    assert auth == "Bearer scraper-bearer-for-tests"
    assert body["actions"][1]["ms"] == 1000 and body["nav_policy"]["templates"] is True
    run = env.app.registry.lookup(tok)
    assert run.check("https://hit.example/1").allowed
    assert run.typed_chars == 4 and run.browser_actions == 2


def test_scraper_down_is_502(env):
    tok = env.register(prompt_urls=["https://x.example/"])
    env.app.scraper.base = "http://127.0.0.1:9"
    status, reply = env.vm(tok, "/v1/scraper/render", {"url": "https://x.example/"})
    assert status == 502 and reply["error"] == "scraper unavailable"


# --- lifecycle: state, reload, deregistration ----------------------------------------

def test_deregister_closes_sessions_and_summarises(env, capsys):
    tok = env.register(prompt_urls=["https://shop.example/"])
    _open(env, tok)
    status, reply = env.app.handle_admin("DELETE", f"/admin/runs/{RUN_A}", {})
    assert status == 200 and reply["summaries"][0]["browser_actions"] == 1
    path, body, _ = env.scraper.requests[-1]
    assert path.endswith("/close") and body == {"run_id": RUN_A}
    assert "run summary" in capsys.readouterr().err


def test_ttl_sweep_deregisters(env):
    tok = env.register()
    env.app.registry.lookup(tok).expires = time.time() - 1
    env.app.sweep()
    assert env.app.registry.active() == 0


# --- sockets: real listeners, unix admin + TCP vm ---------------------------------------

def test_real_listeners_over_tcp_and_unix(env, tmp_path):
    vm = socket.create_server(("127.0.0.1", 0))
    admin_path = str(tmp_path / "admin.sock")
    admin = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    admin.bind(admin_path)
    admin.listen(4)
    servers = [server.make_server(vm, server.VMHandler, env.app),
               server.make_server(admin, server.AdminHandler, env.app)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        import http.client

        class UnixConn(http.client.HTTPConnection):
            def connect(self):
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.connect(admin_path)

        c = UnixConn("localhost")
        c.request("POST", "/admin/runs", json.dumps(
            {"run_id": RUN_A, "depth": "normal", "ttl_s": 60}),
            {"Content-Type": "application/json"})
        token = json.loads(c.getresponse().read())["token"]
        env.transport.answers["https://api.exa.ai/search"] = (200, {"results": []})
        t = http.client.HTTPConnection("127.0.0.1", vm.getsockname()[1], timeout=10)
        t.request("POST", "/v1/exa/search", json.dumps({"query": "x"}),
                  {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        r = t.getresponse()
        assert r.status == 200 and json.loads(r.read())["status"] == "ok"
        t.request("POST", "/admin/runs", "{}", {"Content-Type": "application/json"})
        r = t.getresponse()
        assert r.status == 404
        r.read()
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()


def test_a_scraper_call_fits_the_shim_wait():
    # The shim must always see the broker's answer, never its own timeout.
    for route, timeout in config.SCRAPER_TIMEOUT_S.items():
        assert timeout + 5 <= config.SHIM_SCRAPER_TIMEOUT_S[route], route


def test_a_queued_render_waits_for_a_slot_inside_the_shim_wait(env, monkeypatch):
    """A deep run renders five results at once over four render slots, and the
    agent never retries a failed render. So the fifth waits for a slot as long
    as the shim's wait leaves beside the scraper's share (here longer than a
    default render's whole page budget, not a fixed 10 s), and is answered
    before the shim stops waiting."""
    env.scraper.replies["/render"] = _page("https://x.example/")
    tok = env.register(prompt_urls=["https://x.example/"])
    held, waits, sent = threading.Semaphore(0), [], []  # all four slots taken

    class Slots:
        def acquire(self, timeout):
            waits.append(timeout)
            threading.Timer(0.2, held.release).start()  # one render finishes
            return held.acquire(timeout=timeout)

        def release(self):
            held.release()

    env.app._sems["render"] = Slots()
    send = env.app.scraper.send_for_run
    monkeypatch.setattr(env.app.scraper, "send_for_run",
                        lambda *a, **k: sent.append(a[4]) or send(*a, **k))
    status, reply = env.vm(tok, "/v1/scraper/render", {"url": "https://x.example/"})
    assert status == 200, reply
    (wait,), (scraper_wait,) = waits, sent
    assert wait + scraper_wait + 5 <= config.SHIM_SCRAPER_TIMEOUT_S["render"]
    assert wait > 30


def test_a_call_that_gets_no_route_slot_is_answered_as_busy(env):
    """A request whose route slots stay taken for its whole wait is answered
    503 busy, never dropped and never sent upstream. A keyed route waits the
    route deadline less SEND_MARGIN_S, so its answer still fits the shim."""
    waits: list[float] = []

    class Full:
        """Every slot of the route taken for longer than any caller waits."""

        def acquire(self, timeout):
            waits.append(timeout)
            return False

        def release(self):
            raise AssertionError("released a slot it never took")

    env.app._sems["euipo"] = env.app._sems["render"] = Full()
    tok = env.register(prompt_urls=["https://x.example/"])
    status, reply, run, reason = env.app.handle_vm(
        "POST", "/v1/euipo/search", f"Bearer {tok}", {"name": "lamp"})
    assert (status, reason) == (503, "busy"), reply
    assert reply["error"] == "euipo: broker busy, retry shortly"
    keyed_wait = config.KEYED_ROUTE_DEADLINE_S - server.upstream.SEND_MARGIN_S
    assert keyed_wait - 1.0 <= waits[0] <= keyed_wait, waits
    assert keyed_wait + 5 <= config.SHIM_KEYED_TIMEOUT_S

    status, reply, _run, reason = env.app.handle_vm(
        "POST", "/v1/scraper/render", f"Bearer {tok}", {"url": "https://x.example/"})
    assert (status, reason) == (503, "busy"), reply
    assert reply["error"] == "render: broker busy, retry shortly"
    assert run.summary()["refusals"] == {"busy": 2}
    assert env.transport.calls == [] and env.scraper.requests == []


# --- malformed bodies ---------------------------------------------------------

HUGE = 10**400  # valid JSON; float() and math.isfinite() raise OverflowError on it
BAD_NUMBERS = (float("nan"), float("inf"), float("-inf"), HUGE)
N = "<n>"  # where a row's number goes
SHOP = "https://shop.example/"
# (route, body): every value in BAD_NUMBERS put at N is refused. "act" and
# "save_artifact" run on a session opened first.
NUMBER_ROWS = [
    ("/admin/runs", {"run_id": RUN_B, "depth": "normal", "prompt_urls": [], "ttl_s": N}),
    ("/v1/ebay/search", {"query": "x", "min_price": N, "currency": "EUR"}),
    ("/v1/ebay/search", {"query": "x", "max_price": N, "currency": "EUR"}),
    ("/v1/euipo/search", {"name": "acme", "nice_classes": [N]}),
    ("/v1/scraper/render", {"url": SHOP, "timeout_ms": N}),
    ("/v1/scraper/intercept", {"url": SHOP, "timeout_ms": N}),
    ("/v1/scraper/intercept", {"url": SHOP, "actions": [{"type": "wait_for_timeout_ms", "ms": N}]}),
    ("/v1/scraper/session/open", {"url": SHOP, "timeout_ms": N}),
    ("act", {"actions": [{"type": "scroll", "dy": N}]}),
    ("act", {"actions": [{"type": "wait_ms", "ms": N}]}),
    ("act", {"actions": [{"type": "click", "target": {"x": N, "y": 1}}]}),
    ("act", {"actions": [{"type": "click", "target": {"x": 1, "y": 1}, "timeout_ms": N}]}),
    ("act", {"actions": [{"type": "drag", "from": {"ref": "e1"}, "to": {"ref": "e2"}, "steps": N}]}),
    ("act", {"actions": [{"type": "drag", "from": {"ref": "e1"}, "to": {"ref": "e2"}, "hold_ms": N}]}),
]
# Counts: a huge integer is clamped, not refused; a non-finite one is refused.
COUNT_ROWS = [("/v1/exa/search", {"query": "x", "numResults": N}),
              ("/v1/tavily/search", {"query": "x", "max_results": N}),
              ("/v1/tradera/search", {"query": "x", "page": N}),
              ("/v1/euipo/search", {"name": "acme", "size": N})]
OTHER_ROWS = [
    *[("/v1/euipo/search", {"name": "acme", "nice_classes": [v]}) for v in (3.7, True, "nine", None)],
    ("act", {"actions": [{"type": "scroll"}]}),
    ("act", {"actions": [{"type": "wait_ms"}]}),
    ("act", {"actions": [{"type": "scroll", "dy": None}]}),
    ("save_artifact", {"name": 7}),
]


def _put(body, value):
    if body == N:
        return value
    if isinstance(body, dict):
        return {k: _put(v, value) for k, v in body.items()}
    return [_put(v, value) for v in body] if isinstance(body, list) else body


MALFORMED = ([(r, _put(b, v)) for r, b in NUMBER_ROWS for v in BAD_NUMBERS]
             + [(r, _put(b, v)) for r, b in COUNT_ROWS for v in BAD_NUMBERS[:3]] + OTHER_ROWS)


@pytest.mark.parametrize("route,body", MALFORMED)
def test_a_malformed_body_is_a_json_4xx_that_sends_and_charges_nothing(env, route, body):
    """JSON accepts NaN, Infinity and 10**400, and a route reads fields that
    may be missing or of any type. Each must be answered, never escape
    handle_vm as an exception that drops the connection, and cost nothing."""
    tok = env.register(prompt_urls=[SHOP])
    if route in ("act", "save_artifact"):
        route = f"{_open(env, tok)}/{route}"
    run, = env.app.registry.by_run_id(RUN_A)
    before = (len(env.transport.calls), len(env.scraper.requests), run.summary())
    if route == "/admin/runs":
        status, reply = env.app.handle_admin("POST", route, body)
    else:
        status, reply = env.vm(tok, route, body)
    assert 400 <= status < 500 and reply["status"] == "error", (status, reply)
    assert isinstance(json.loads(json.dumps(reply))["error"], str)
    after = (len(env.transport.calls), len(env.scraper.requests), run.summary())
    unchanged = ("calls", "typed_chars", "browser_actions", "drags", "xy_targets", "ledger")
    assert after[:2] == before[:2], "a refused request was still sent on"
    assert {k: after[2][k] for k in unchanged} == {k: before[2][k] for k in unchanged}
    assert env.app.registry.active() == 1


@pytest.mark.parametrize("route,key,hi", [("/v1/exa/search", "numResults", 100),
                                          ("/v1/tavily/search", "max_results", 20),
                                          ("/v1/euipo/search", "size", trademark.MAX_HITS)])
def test_a_huge_integer_count_is_clamped(env, route, key, hi):
    tok = env.register()
    _all_routes(env, tok)
    status, reply = env.vm(tok, route, {"query": "x", "name": "acme", key: HUGE})
    assert status == 200, reply
    call = env.transport.calls[-1]
    if route == "/v1/euipo/search":
        assert f"size={hi}&" in call["url"]
    else:
        assert json.loads(call["body"])[key] == hi


@pytest.mark.parametrize("route,url", [("/v1/exa/search", "https://api.exa.ai/search"),
                                       ("/v1/tavily/search", "https://api.tavily.com/search")])
@pytest.mark.parametrize("results", [7, 1.5, True])
def test_a_non_list_results_field_is_no_results(env, route, url, results):
    tok = env.register()
    env.transport.answers[url] = (200, {"results": results})
    status, reply = env.vm(tok, route, {"query": "x"})
    assert status == 200 and reply["results"] == [], reply


def test_the_ebay_rate_is_paced_from_the_search_not_the_token_mint(env):
    """Two searches on a cold token cache: the first mints (5 s on this
    clock) and the second rides the token. The interval is between the two
    SEARCHES, so the mint must not count towards it."""
    clock = {"t": 1000.0}
    sends = []

    def transport(method, url, headers, body, timeout, impersonate):
        if url == marketplaces.EBAY_TOKEN_URL:
            clock["t"] += 5.0
            return 200, json.dumps({"access_token": "AT", "expires_in": 7200}).encode()
        sends.append(clock["t"])
        return 200, b'{"itemSummaries": []}'

    tok = env.register()
    run = env.app.registry.lookup(tok)
    for q in ("a", "b"):
        ctx = server.upstream.Ctx(run=run, creds=dict(CREDS), transport=transport, deadline=1e18,
                                  sleep=lambda s: clock.__setitem__("t", clock["t"] + s),
                                  clock=lambda: clock["t"])
        marketplaces.ebay_search(ctx, {"query": q})
    assert sends[1] - sends[0] >= config.MARKETPLACE_MIN_INTERVAL_S, sends


def test_a_marketplace_closed_during_the_pacing_wait_sends_nothing(env):
    """A 429 to one request closes the marketplace for the run; another
    request already waiting out its interval must not go ahead regardless."""
    tok = env.register()
    run = env.app.registry.lookup(tok)
    env.transport.answers[marketplaces.TRADERA_SEARCH_URL] = (200, {"items": []})
    clock = {"t": 0.0}

    def sleep(s):  # while this request waits, another one is refused
        with run.lock:
            run.market_closed["tradera"] = "API answered HTTP 429"
        clock["t"] += s

    def ctx():
        return server.upstream.Ctx(run=run, creds=dict(CREDS), transport=env.transport,
                                   deadline=1e18, sleep=sleep, clock=lambda: clock["t"])

    marketplaces.tradera_search(ctx(), {"query": "a"})
    n = len(env.transport.calls)
    with pytest.raises(server.RouteError) as e:
        marketplaces.tradera_search(ctx(), {"query": "b"})
    assert e.value.status == 429 and e.value.reason == "market_closed"
    assert len(env.transport.calls) == n


def test_the_sweep_expires_only_the_registration_that_reached_its_ttl(env):
    """The MCP may register one run id again (a retried attempt): the stale
    registration expiring must not take the live one with it."""
    old = env.register()
    env.app.registry.lookup(old).expires = time.time() - 1
    new = env.register()
    env.app.sweep()
    assert env.app.registry.lookup(new) is not None
    assert env.app.registry.active() == 1


def _open_session(env, tok, sid="ab" * 8, url="https://x.example/"):
    env.scraper.replies["/session/open"] = (200, {"status": "ok", "session_id": sid,
                                                  "final_url": url, "snapshot": "",
                                                  "links": []})
    assert env.vm(tok, "/v1/scraper/session/open", {"url": url})[0] == 200
    return f"/v1/scraper/session/{sid}"


def test_a_close_the_scraper_refuses_keeps_the_session_closable(env):
    tok = env.register(prompt_urls=["https://x.example/"])
    s = _open_session(env, tok)
    env.scraper.replies["/session/close"] = (502, {"status": "error", "error": "worker busy"})
    assert env.vm(tok, s + "/close", {})[0] == 502
    env.scraper.replies["/session/close"] = (200, {"status": "ok", "closed": True})
    assert env.vm(tok, s + "/close", {})[0] == 200, "a refused close left the session unclosable"
    assert env.vm(tok, s + "/close", {})[0] == 404


def test_a_close_of_a_session_the_scraper_no_longer_has_forgets_it(env):
    tok = env.register(prompt_urls=["https://x.example/"])
    s = _open_session(env, tok)
    env.scraper.replies["/session/close"] = (
        502, {"status": "error", "error": "unknown or expired session ab"})
    env.vm(tok, s + "/close", {})
    assert env.app.registry.lookup(tok).sessions == {}


def test_run_end_logs_a_close_the_scraper_answers_with_an_error(env, capsys):
    tok = env.register(prompt_urls=["https://x.example/"])
    _open_session(env, tok)
    env.scraper.replies["/session/close"] = (502, {"status": "error", "error": "worker busy"})
    capsys.readouterr()
    env.app.deregister(RUN_A)
    assert f"sid={'ab' * 8} close failed: 502" in capsys.readouterr().err


def test_retiring_a_run_closes_all_its_sessions_within_one_close_timeout(env, monkeypatch, capsys):
    """A DELETE answers within one close timeout, however many sessions.

    Closing a run's sessions one after another at a full
    `SCRAPER_TIMEOUT_S["close"]` apiece made a DELETE N closes long, and the
    MCP's deregistration waits for it. All of a run's closes share one close
    timeout; one the budget no longer covers is logged, not sent (the
    scraper's idle TTL reaps the session).
    """
    monkeypatch.setitem(config.SCRAPER_TIMEOUT_S, "close", 1.0)
    tok = env.register(prompt_urls=["https://x.example/"])
    _open_session(env, tok, sid="ab" * 8)
    _open_session(env, tok, sid="cd" * 8)
    env.scraper.delays["/session/close"] = 3.0   # a hung scraper
    capsys.readouterr()
    started = time.monotonic()
    env.app.deregister(RUN_A)
    elapsed = time.monotonic() - started
    assert elapsed < 1.5, f"two closes took {elapsed:.1f}s against a 1.0s close timeout"
    err = capsys.readouterr().err
    assert err.count("close failed") + err.count("close skipped") == 2, err


def test_a_screenshot_observation_feeds_the_ledger(env):
    tok = env.register(prompt_urls=["https://x.example/"])
    s = _open_session(env, tok)
    env.scraper.replies["/session/screenshot"] = (200, {
        "status": "ok", "screenshot_b64": "", "final_url": "https://x.example/next",
        "snapshot": "see https://snap.example/y", "links": ["https://shot.example/x"]})
    status, reply = env.vm(tok, s + "/screenshot", {})
    assert status == 200 and "links" not in reply
    run = env.app.registry.lookup(tok)
    for u in ("https://shot.example/x", "https://snap.example/y", "https://x.example/next"):
        assert run.check(u).allowed, u


def test_credentials_and_tokens_are_redacted_by_the_vm_listener(env, capsys):
    """Through the real VM HTTP listener: reply bytes and the request log.
    The eBay token is cleared on a 401 BEFORE the reply is written, and the
    401 body is what may echo it."""
    vm = socket.create_server(("127.0.0.1", 0))
    srv = server.make_server(vm, server.VMHandler, env.app)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02},
                     daemon=True).start()
    try:
        import http.client
        tok = env.register()
        env.transport.answers.update({
            marketplaces.EBAY_TOKEN_URL: (200, {"access_token": "ebay-access-tok",
                                                "expires_in": 7200}),
            marketplaces.EBAY_SEARCH_URL: (401, b"invalid token ebay-access-tok"),
            "https://api.exa.ai/search": (400, ("bad key " + CREDS["exa-api-key"]).encode()),
        })
        capsys.readouterr()
        blob = ""
        for route, body in (("/v1/ebay/search", {"query": "x"}),
                            ("/v1/exa/search", {"query": "x"})):
            c = http.client.HTTPConnection("127.0.0.1", vm.getsockname()[1], timeout=10)
            c.request("POST", route, json.dumps(body),
                      {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
            r = c.getresponse()
            blob += r.read().decode()
            c.close()
        time.sleep(0.1)  # the handler logs after it replies
        blob += capsys.readouterr().err
        assert "eBay HTTP 401" in blob and "Exa HTTP 400" in blob, blob
        for name, value in CREDS.items():
            assert value not in blob, name
        assert "ebay-access-tok" not in blob
    finally:
        srv.shutdown()
        srv.server_close()


# --- wall-clock bounds -----------------------------------------------------------------
#
# Timeouts below are scaled-down stand-ins for the production values.

T = 0.3          # stands in for a scraper route timeout
SLACK = 0.4


def test_one_delete_retires_every_registration_within_one_close_timeout(env, monkeypatch):
    """Round 4 finding 3. A retried attempt registers the same run id again,
    and the scraper's per-run cap admits a session on each registration. One
    DELETE retired them one after another, each with its own close timeout;
    they now share one."""
    close_timeout = 0.5                     # stands in for 135 s
    monkeypatch.setitem(config.SCRAPER_TIMEOUT_S, "close", close_timeout)
    tok1 = env.register(prompt_urls=["https://shop.example/"])
    _open(env, tok1)                        # attempt 1: session ab*8
    tok2 = env.register(prompt_urls=["https://shop.example/"])  # attempt 2, same run id
    env.scraper.replies["/session/open"] = (200, {
        "status": "ok", "session_id": "cd" * 8, "final_url": "https://shop.example/",
        "snapshot": "", "links": []})
    assert env.vm(tok2, "/v1/scraper/session/open", {"url": "https://shop.example/"})[0] == 200
    assert len(env.app.registry.by_run_id(RUN_A)) == 2
    env.scraper.delays["/session/close"] = 3.0   # a stalled scraper
    t0 = time.monotonic()
    status, reply = env.app.handle_admin("DELETE", f"/admin/runs/{RUN_A}", {})
    elapsed = time.monotonic() - t0
    assert status == 200 and len(reply["summaries"]) == 2
    assert elapsed <= close_timeout + SLACK, (
        f"one DELETE took {elapsed:.2f}s = {elapsed / close_timeout:.1f} close timeouts")


def _trickle(body: bytes, gap: float):
    def send(self):
        if self.command == "POST":
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.flush()
        try:
            for b in body:
                time.sleep(gap)             # each gap under the timeout
                self.wfile.write(bytes([b]))
                self.wfile.flush()
        except OSError:
            pass                            # the broker hung up: what we want
    return send


def test_a_scraper_call_is_bounded_by_wall_clock(env, monkeypatch):
    """The same for every scraper post: its route timeout is the whole call."""
    monkeypatch.setitem(config.SCRAPER_TIMEOUT_S, "render", T)
    monkeypatch.setattr(env.scraper.RequestHandlerClass, "do_POST",
                        _trickle(json.dumps(_page("https://x.example/")[1]).encode(), 0.05))
    tok = env.register(prompt_urls=["https://x.example/"])
    t0 = time.monotonic()
    status, reply = env.vm(tok, "/v1/scraper/render", {"url": "https://x.example/"})
    elapsed = time.monotonic() - t0
    assert elapsed <= T + SLACK, f"render took {elapsed:.2f}s with a {T}s timeout"
    assert status == 502, reply


def test_a_token_wait_never_runs_past_the_route_deadline(env):
    """A call queued behind another call's OAuth mint stops at its own deadline.

    The deadline has to leave a real wait beside SEND_MARGIN_S: with less than
    that margin left the route is refused before it ever reaches the lock, so
    an unbounded acquire would pass the test too. The refusal must therefore
    come after waiting the whole budget, and no longer."""
    wait = 0.4
    run = env.app.registry.lookup(env.register())
    ctx = server.upstream.Ctx(run=run, creds=dict(CREDS), transport=env.transport,
                              deadline=time.monotonic() + server.upstream.SEND_MARGIN_S + wait)
    budget = server.upstream.SEND_MARGIN_S + wait  # what Ctx.remaining leaves the acquire
    trademark.EUIPO_TOKEN.lock.acquire()  # another call is minting
    # Only so an unbounded acquire fails the test instead of hanging the suite.
    hang_breaker = threading.Timer(budget + SLACK + 5.0,
                                   trademark.EUIPO_TOKEN.lock.release)
    hang_breaker.start()
    try:
        t0 = time.monotonic()
        with pytest.raises(server.RouteError) as e:
            trademark.euipo_search(ctx, {"name": "lamp"})
        elapsed = time.monotonic() - t0
    finally:
        hang_breaker.cancel()
        if trademark.EUIPO_TOKEN.lock.locked():
            trademark.EUIPO_TOKEN.lock.release()
    assert e.value.status == 504
    assert elapsed >= wait, f"refused after {elapsed:.2f}s, without waiting for the mint"
    assert elapsed < budget + SLACK, f"waited {elapsed:.2f}s on a {budget:.2f}s budget"
    assert env.transport.calls == []


def test_a_pacing_wait_never_runs_past_the_route_deadline(env):
    """A marketplace's pacing wait is bounded by the route deadline.
    Round 5 (Clvco): a send that cannot
    go out before that deadline is refused at once as a timeout, without
    waiting, and leaves no reservation behind (it used to wait 0.5 s and
    keep one): a fresh call two seconds after the last REAL send must not
    wait for the one that never went out."""
    tok = env.register()
    run = env.app.registry.lookup(tok)
    run.market_last["tradera"] = 100.0      # the last real send
    slept: list[float] = []
    ctx = server.upstream.Ctx(run=run, creds=dict(CREDS), transport=env.transport,
                              deadline=100.5, sleep=slept.append, clock=lambda: 100.0)
    with pytest.raises(server.RouteError) as e:
        marketplaces.tradera_search(ctx, {"query": "a"})
    assert e.value.status == 504 and env.transport.calls == [] and slept == []
    assert run.market_last["tradera"] == 100.0
    slept2: list[float] = []
    ctx2 = server.upstream.Ctx(run=run, creds=dict(CREDS), transport=env.transport,
                               deadline=200.0, sleep=slept2.append, clock=lambda: 102.0)
    marketplaces.pace(ctx2, "tradera", "Tradera")
    assert slept2 == [], f"a call 2 s after the last send waited {slept2}"


@pytest.mark.parametrize("status", [403, 429])
def test_an_ebay_mint_refusal_closes_ebay_for_the_run(env, status):
    """Clvcw. The pre-broker shopping shim closed eBay on a 403/429 from the token mint
    too; the broker closed it only on the search's own answer, so every
    later search minted again."""
    env.transport.answers[marketplaces.EBAY_TOKEN_URL] = (status, {"error": "rate"})
    tok = env.register()
    s1, _ = env.vm(tok, "/v1/ebay/search", {"query": "lamp"})
    s2, r2 = env.vm(tok, "/v1/ebay/search", {"query": "lamp"})
    mints = [c for c in env.transport.calls if c["url"] == marketplaces.EBAY_TOKEN_URL]
    assert s1 == 502 and len(mints) == 1, (s1, len(mints))
    assert s2 == 429 and "no further requests" in r2["error"], (s2, r2)


def test_an_ebay_mint_failure_that_is_not_a_refusal_leaves_ebay_open(env):
    env.transport.answers[marketplaces.EBAY_TOKEN_URL] = (500, {"error": "oops"})
    tok = env.register()
    env.vm(tok, "/v1/ebay/search", {"query": "lamp"})
    env.vm(tok, "/v1/ebay/search", {"query": "lamp"})
    mints = [c for c in env.transport.calls if c["url"] == marketplaces.EBAY_TOKEN_URL]
    assert len(mints) == 2


@pytest.mark.parametrize("snap", [
    lambda: urlpolicy.snap_choice(HUGE, urlpolicy.WAIT_STEPS, "ms"),
    lambda: urlpolicy.snap_dy(-HUGE),
    lambda: urlpolicy.snap_xy(HUGE, 0, dict(urlpolicy.DEFAULT_VIEWPORT)),
])
def test_every_number_snapper_refuses_an_overflow_as_a_value_error(snap):
    """The scraper's own validators call the same snappers (defence in
    depth) and catch ValueError, so the sweep is at the source."""
    with pytest.raises(ValueError):
        snap()


def test_a_zero_scroll_and_the_shortest_wait_are_still_accepted(env):
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    assert env.vm(tok, s + "/act", {"actions": [{"type": "scroll", "dy": 0},
                                                {"type": "wait_ms", "ms": 1}]})[0] == 200


def test_an_act_refused_by_the_action_budget_charges_no_call(env):
    """Clvc4, the same class: the call budget was charged and then the
    browser-action budget refused, so the refused call still cost a call."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    run = env.app.registry.lookup(tok)
    run.browser_actions = config.BROWSER_ACTIONS["normal"]
    before = run.budgets["browse"]
    status, reply = env.vm(tok, s + "/act", {"actions": [{"type": "click",
                                                           "target": {"ref": "e1"}}]})
    assert status == 429 and reply["error"].startswith("browser-action budget"), reply
    assert run.budgets["browse"] == before


def test_an_open_that_lands_after_its_run_retired_is_closed(env):
    """ClvdB. The DELETE snapshotted the run's sessions while the open was
    at the scraper; the open then published its sid on the detached run, and
    nothing ever closed it."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    sid = "ab" * 8
    env.scraper.replies["/session/open"] = (200, {"status": "ok", "session_id": sid,
                                                  "final_url": "https://shop.example/",
                                                  "snapshot": "", "links": []})
    arrived, release = threading.Event(), threading.Event()
    env.scraper.gates["/session/open"] = (arrived, release)
    out = {}
    t = threading.Thread(target=lambda: out.update(
        open=env.vm(tok, "/v1/scraper/session/open", {"url": "https://shop.example/"})))
    t.start()
    try:
        assert arrived.wait(5), "the open never reached the scraper"
        assert env.app.handle_admin("DELETE", f"/admin/runs/{RUN_A}", {})[0] == 200
    finally:
        release.set()
    t.join(5)
    closes = [p for p, *_ in env.scraper.requests if p.endswith(f"{sid}/close")]
    assert closes, "the late session was never closed"
    status, reply = out["open"]
    assert status != 200 and "session_id" not in reply, out


def test_a_keyed_call_refused_for_its_own_deadline_stays_a_timeout(env, monkeypatch):
    """A keyed route that runs out of its own deadline answers 504."""
    tok = env.register()
    monkeypatch.setattr(config, "KEYED_ROUTE_DEADLINE_S", 0.4)
    status, reply = env.vm(tok, "/v1/exa/search", {"query": "x"})
    assert (status, reply.get("error")) == (504, "timeout (broker route deadline)"), reply


def test_a_mint_queued_behind_a_refused_mint_is_not_sent(env):
    """CnVmE. B passed admit() while A's mint was out; A's 429 closed eBay,
    and B, queued on the token cache's lock, must not mint into it again."""
    tok = env.register()
    run = env.app.registry.lookup(tok)
    arrived, release = threading.Event(), threading.Event()
    mints = []

    def transport(method, url, headers, body, timeout, impersonate):
        if url == marketplaces.EBAY_TOKEN_URL:
            mints.append(url)
            arrived.set()
            release.wait()                  # the test's finally always sets it
            return 429, b'{"error": "rate"}'
        return 200, b'{"itemSummaries": []}'

    out = {}

    def search(name):
        ctx = server.upstream.Ctx(run=run, creds=dict(CREDS), transport=transport,
                                  deadline=time.monotonic() + 30, sleep=lambda s: None)
        try:
            marketplaces.ebay_search(ctx, {"query": name})
            out[name] = 200
        except server.RouteError as e:
            out[name] = (e.status, e.reason)

    a = threading.Thread(target=search, args=("a",))
    b = threading.Thread(target=search, args=("b",))
    a.start()
    try:
        assert arrived.wait(5), "A's mint never went out"
        b.start()
        stop = time.monotonic() + 5
        while run.budgets["ebay"] < 2 and time.monotonic() < stop:
            time.sleep(0.01)
        assert run.budgets["ebay"] == 2, "B never passed admit()"
    finally:
        release.set()
    a.join(5)
    b.join(5)
    assert len(mints) == 1, f"{len(mints)} mints"
    assert out == {"a": (502, "upstream"), "b": (429, "market_closed")}, out


def test_a_scraper_call_with_no_bearer_charges_nothing(env):
    """CnVmH. Every charging route reads the bearer before it charges: with
    none, the call is refused before anything is counted or sent."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    run = env.app.registry.lookup(tok)
    (env.tmp / "scraper-token").write_text("")
    env.scraper.requests.clear()

    def counts():
        return (dict(run.budgets), run.browser_actions, run.typed_chars)

    before = counts()
    calls = [
        ("/v1/scraper/render", {"url": "https://shop.example/"}),
        ("/v1/scraper/intercept", {"url": "https://shop.example/",
                                   "actions": [{"type": "fill", "selector": "#a",
                                                "text": "x"}]}),
        ("/v1/scraper/session/open", {"url": "https://shop.example/"}),
        (s + "/act", {"actions": [{"type": "click", "target": {"ref": "e1"}}]}),
        (s + "/screenshot", {}),
        (s + "/save_artifact", {"name": "a"}),
    ]
    for path, body in calls:
        status, reply = env.vm(tok, path, body)
        assert (status, reply.get("error")) == (502, "scraper unavailable (no bearer)"), path
    assert env.scraper.requests == []
    assert counts() == before


def test_bad_input_is_refused_before_the_bearer_and_costs_nothing(env):
    """UDd. A nameless save_artifact read the bearer first: with none it
    answered 502 for what is the caller's 400."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    run = env.app.registry.lookup(tok)
    (env.tmp / "scraper-token").write_text("")
    before = run.browser_actions
    status, reply = env.vm(tok, s + "/save_artifact", {})
    assert (status, reply.get("error")) == (400, "name is required")
    assert run.browser_actions == before


def test_a_send_after_retirement_is_refused_under_the_run_lock(env, monkeypatch):
    """Arch 21. A save that passed its ownership check while its run was
    being retired reached a session the retirement had already closed. The
    retired check is taken under the lock the charge is, after the bearer:
    a send that finds its run retired costs nothing and reaches nothing."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    run = env.app.registry.lookup(tok)
    arrived, release = threading.Event(), threading.Event()
    real = env.app.scraper.bearer

    def bearer():
        if threading.current_thread().name == "saver":
            arrived.set()
            release.wait()          # the finally below always sets it
        return real()

    monkeypatch.setattr(env.app.scraper, "bearer", bearer)
    env.scraper.requests.clear()
    before = run.browser_actions
    out = {}
    t = threading.Thread(name="saver", target=lambda: out.update(
        r=env.vm(tok, s + "/save_artifact", {"name": "a"})))
    t.start()
    try:
        assert arrived.wait(5)
        assert env.app.handle_admin("DELETE", f"/admin/runs/{RUN_A}", {})[0] == 200
    finally:
        release.set()
    t.join(5)
    assert out["r"] == (401, {"status": "error", "error": server.RUN_GONE})
    assert [p for p, *_ in env.scraper.requests] == [f"/session/{'ab' * 8}/close"]
    assert run.browser_actions == before


LEDGER_SHARE = 2 ** 30 // 4


def _long_urls(start: int, n: int, length: int = urlpolicy.MAX_URL_LEN) -> list[str]:
    head = "https://farm.example/"
    return [head + str(i).rjust(length - len(head), "a") for i in range(start, start + n)]


def test_a_link_farm_of_maximum_length_urls_fills_the_ledger_within_its_share():
    """A page family serving 2000 maximum-length links per render filled
    the ledger by count only: ~4.6 KB per URL, 1.7 GiB at 400 000 URLs."""
    import tracemalloc
    from broker.runs import Run
    run = Run(run_id=RUN_A, token_hash="h", depth="deep", provider="claude",
              created=0.0, expires=1e18)
    tracemalloc.start()
    try:
        base = tracemalloc.get_traced_memory()[0]
        retained, i = 0, 0
        while not run.ledger.full and retained <= LEDGER_SHARE:
            run.harvest(_long_urls(i, urlpolicy.MAX_URLS_PER_TEXT))
            i += urlpolicy.MAX_URLS_PER_TEXT
            retained = tracemalloc.get_traced_memory()[0] - base
    finally:
        tracemalloc.stop()
    assert run.ledger.full and retained <= LEDGER_SHARE, (
        f"{len(run.ledger)} URLs retain {retained / 2**20:.0f} MiB, ledger full: "
        f"{run.ledger.full}")


# --- review round 8 (PR 54): the VM listener ------------------------------------

def _serve_vm(app, handler=None):
    srv = server.make_server(socket.create_server(("127.0.0.1", 0), backlog=64),
                             handler or server.VMHandler, app)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02},
                     daemon=True).start()
    return srv


def test_a_call_whose_reply_fails_is_still_logged(env, monkeypatch):
    """UD8. Runbook item 6 counts `401 reason=unauthenticated` lines in the
    journal; a client gone before the reply (the write raises) skipped them."""
    lines: list[str] = []
    monkeypatch.setattr(server, "log", lines.append)

    class Gone(server.VMHandler):
        def _reply(self, status, body):
            raise BrokenPipeError(32, "Broken pipe")

    srv = _serve_vm(env.app, Gone)
    body = b'{"query": "x"}'
    c = socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=5)
    try:
        c.sendall(b"POST /v1/exa/search HTTP/1.0\r\nAuthorization: Bearer not-a-token\r\n"
                  b"Content-Length: %d\r\n\r\n" % len(body) + body)
        c.recv(1)                           # EOF once the handler has finished
    finally:
        c.close()
        srv.shutdown()
        srv.server_close()
    assert any("POST /v1/exa/search 401 reason=unauthenticated" in ln for ln in lines), lines


@pytest.mark.parametrize("auth", [b"", b"Authorization: Bearer not-a-token\r\n"])
def test_an_unauthenticated_call_is_answered_from_its_headers(env, auth):
    """Arch 5. A call with no run behind it is refused before its body is
    read: a client that declares a large body and sends a little of it is
    answered at once, and holds no thread for the read timeout."""
    srv = _serve_vm(env.app)
    c = socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=5)
    try:
        c.sendall(b"POST /v1/scraper/session/abababababababab/act HTTP/1.0\r\n" + auth
                  + b"Content-Length: 200000\r\n\r\n" + b"x" * 1000)
        c.settimeout(2.0)
        head = c.recv(64)
    finally:
        c.close()
        srv.shutdown()
        srv.server_close()
    assert head.startswith(b"HTTP/1.0 401 "), head


def test_the_vm_listener_caps_its_concurrent_connections(env, monkeypatch):
    """Arch 5. Every accepted connection is a thread; past the cap a new one
    is closed at once instead, and a freed slot serves again."""
    cap = 4
    monkeypatch.setattr(config, "VM_MAX_CONNECTIONS", cap, raising=False)
    srv = _serve_vm(env.app)
    port = srv.server_address[1]
    idle = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(cap + 6)]
    try:
        time.sleep(0.5)                     # accepted; the first `cap` wait for headers
        closed = []
        for c in idle:
            c.settimeout(0.2)
            try:
                closed.append(c.recv(1) == b"")
            except TimeoutError:
                closed.append(False)
        assert closed == [False] * cap + [True] * 6, closed
        for c in idle[:cap]:
            c.close()                       # EOF: their handlers end, slots free
        time.sleep(0.3)
        c = socket.create_connection(("127.0.0.1", port), timeout=5)
        c.sendall(b"GET /v1/health HTTP/1.0\r\n\r\n")
        head = c.recv(64)
        c.close()
        assert head.startswith(b"HTTP/1.0 200 "), head
    finally:
        for c in idle:
            c.close()
        srv.shutdown()
        srv.server_close()


UNIT_TASKS_MAX = 64   # research-broker.service TasksMax (nixos-config; §2.2)


def test_the_vm_connection_cap_fits_between_the_route_slots_and_the_task_limit():
    """The cap must take every route slot busy plus the session ops no slot
    limits, and leave the unit's task limit room for everything else: the
    fixed threads, admin requests and a libcurl resolver
    thread per keyed call in flight. Past TasksMax no thread starts at all,
    so a cap above it would cap nothing."""
    slots = len(config.ROUTE_BUDGETS) * config.UPSTREAM_CONCURRENCY
    keyed = len(server.KEYED_ROUTES) * config.UPSTREAM_CONCURRENCY
    fixed = 4             # main, two accept loops, the sweep
    assert config.VM_MAX_CONNECTIONS >= slots + 4
    assert config.VM_MAX_CONNECTIONS + keyed + fixed + 4 <= UNIT_TASKS_MAX


def test_a_connection_thread_that_cannot_start_gives_its_slot_back(env, monkeypatch):
    """At the unit's task limit a thread does not start; the connection is
    closed, and the slot it took must not stay taken for good."""
    monkeypatch.setattr(config, "VM_MAX_CONNECTIONS", 1)
    srv = _serve_vm(env.app)
    port = srv.server_address[1]
    real = threading.Thread.start
    failed = []

    def start(self):
        if getattr(self, "_target", None) == srv._serve_one and not failed:
            failed.append(1)
            raise RuntimeError("can't start new thread")
        return real(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    try:
        first = socket.create_connection(("127.0.0.1", port), timeout=5)
        assert first.recv(1) == b""         # closed: no thread to serve it
        first.close()
        c = socket.create_connection(("127.0.0.1", port), timeout=5)
        c.sendall(b"GET /v1/health HTTP/1.0\r\n\r\n")
        head = c.recv(64)
        c.close()
        assert failed and head.startswith(b"HTTP/1.0 200 "), head
    finally:
        srv.shutdown()
        srv.server_close()




# --- close-out review: reply encoding ------------------------------------------------

def _vm_call(srv, tok, route, body):
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
    try:
        c.request("POST", route, json.dumps(body),
                  {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def test_a_lone_surrogate_in_upstream_json_still_gets_a_reply(env):
    """Upstream JSON may escape half a surrogate pair ("\\ud83d"); json.loads
    keeps it, and a strict UTF-8 encode of the reply raised, so the VM got
    no reply (shim: 'broker unavailable') for a call already charged."""
    env.transport.answers["https://api.exa.ai/search"] = (200, (
        b'{"results": [{"title": "cut \\ud83d emoji", "url": "https://x.example/a",'
        b' "highlights": ["h"]}]}'))
    srv = _serve_vm(env.app)
    try:
        status, raw = _vm_call(srv, env.register(), "/v1/exa/search", {"query": "x"})
    finally:
        srv.shutdown()
        srv.server_close()
    reply = json.loads(raw.decode("utf-8"))
    assert status == 200 and reply["status"] == "ok", raw
    assert reply["results"][0]["title"].startswith("cut ")


def test_a_numeric_credential_inside_a_reply_number_keeps_the_reply_json(env):
    """scrub() edited the serialized reply: an all-digit credential (a
    Tradera app id is numeric) inside a number made it 7[redacted]8, which
    is not JSON. The reply must stay JSON and still never carry the value."""
    env.app.creds["tradera-app-id"] = "123456"
    env.transport.answers["https://api.tradera.com/"] = (
        200, {"items": [], "totalNumberOfItems": 71234568})
    srv = _serve_vm(env.app)
    try:
        status, raw = _vm_call(srv, env.register(), "/v1/tradera/search",
                               {"query": "vattenkokare"})
    finally:
        srv.shutdown()
        srv.server_close()
    assert b"123456" not in raw, raw
    reply = json.loads(raw.decode("utf-8"))
    assert status == 200 and reply["status"] == "ok", raw


def _nested(depth: int, leaf) -> object:
    for _ in range(depth):
        leaf = [leaf]
    return leaf


@pytest.mark.parametrize("depth", [2000, 200000])
def test_deeply_nested_upstream_json_gets_an_answer_and_no_secret(env, depth):
    """Exa `decisions` pass through to the reply; nested ~2000 deep (which
    json.loads accepts) the recursive reply scrub raised RecursionError, and
    deeper still json.loads itself did: no reply for a call already charged.
    The call must be answered, as JSON, with no credential in it."""
    key = env.app.creds["exa-api-key"]
    env.transport.answers["https://api.exa.ai/search"] = (200, (
        b'{"results": [], "decisions": ' + b"[" * depth + json.dumps(key).encode()
        + b"]" * depth + b"}"))
    srv = _serve_vm(env.app)
    try:
        status, raw = _vm_call(srv, env.register(), "/v1/exa/search",
                               {"query": "mailgun", "decisions": DECISIONS})
    finally:
        srv.shutdown()
        srv.server_close()
    assert key.encode() not in raw
    reply = json.loads(raw.decode("utf-8"))
    assert status == 502 and reply == {
        "status": "error", "error": "Exa returned JSON nested too deep"}, raw


def test_deeply_nested_scraper_json_gets_an_answer(env):
    """A scraper reply passes through to the VM; nested 2000 deep the reply
    scrub raised RecursionError and the charged call got no reply."""
    env.scraper.replies["/render"] = _page("https://x.example/", deep=_nested(2000, 1))
    srv = _serve_vm(env.app)
    try:
        status, raw = _vm_call(srv, env.register(prompt_urls=["https://x.example/"]),
                               "/v1/scraper/render", {"url": "https://x.example/"})
    finally:
        srv.shutdown()
        srv.server_close()
    reply = json.loads(raw.decode("utf-8"))
    assert status == 502 and reply == {
        "status": "error", "error": "scraper returned JSON nested too deep"}, raw


def test_deeply_nested_request_json_gets_an_answer(env):
    """The same from the VM side: a `decisions` question nested 2000 deep
    made the broker's URL check recurse past the limit, so the call got no
    reply. It is refused as bad JSON, and Exa is not called."""
    body = {"query": "x", "decisions": {"questions": {"q": _nested(2000, "x")}}}
    srv = _serve_vm(env.app)
    try:
        status, raw = _vm_call(srv, env.register(), "/v1/exa/search", body)
    finally:
        srv.shutdown()
        srv.server_close()
    assert status == 400 and json.loads(raw)["error"] == "bad json", raw
    assert env.transport.calls == []


# The User-Agent each API saw before the cutover (agent/shims on main):
# Exa, Tavily and EUIPO went out through curl_cffi with impersonate="chrome"
# and no User-Agent header, so curl_cffi sent Chrome's; eBay and Tradera
# went through urllib with the shopping shim's own UA.
PRE_CUTOVER_UA = {
    "api.exa.ai": None, "api.tavily.com": None,
    urllib.parse.urlsplit(trademark.AUTH_URL).hostname: None,
    urllib.parse.urlsplit(trademark.SEARCH_URL).hostname: None,
    "api.ebay.com": "research-agent-shopping-shim/1.0 (personal read-only search)",
    "api.tradera.com": "research-agent-shopping-shim/1.0 (personal read-only search)",
}


def test_each_api_gets_the_user_agent_it_got_before_the_cutover(env):
    """None = no User-Agent header, so the Chrome impersonation supplies
    Chrome's own; a custom UA beside a Chrome TLS fingerprint is what a
    WAF can newly trip on."""
    _all_routes(env, env.register())
    seen = {}
    for c in env.transport.calls:
        host = urllib.parse.urlsplit(c["url"]).hostname
        seen[host] = (c["headers"].get("User-Agent"), c["impersonate"])
    assert set(seen) == set(PRE_CUTOVER_UA), seen
    for host, ua in PRE_CUTOVER_UA.items():
        assert seen[host] == (ua, ua is None), host


# --- CodeRabbit round on #57 (adjudicated, reproduced) ----------------------------

def test_intercept_never_ledgers_the_captured_request_side(env):
    """A captured request's URL and POST data are what the page built from
    the call's own actions (fill text included): model-authored input,
    which never feeds the ledger (docs/egress-broker.md §2.5). Only the
    response side is an observation."""
    tok = env.register(prompt_urls=["https://spa.example/"])
    env.scraper.replies["/intercept"] = (200, {
        "status": "ok", "requested_url": "https://spa.example/", "final_url": "https://spa.example/",
        "captured": [{"request": {"url": "https://spa.example/api?q=a",
                                  "body": '{"site": "https://elsewhere.example/x"}'},
                      "response": {"url": "https://spa.example/api?q=a",
                                   "body": '{"u": "https://hit.example/1"}'}}],
        "links": []})
    status, _ = env.vm(tok, "/v1/scraper/intercept", {
        "url": "https://spa.example/", "capture_patterns": ["/api"],
        "actions": [{"type": "fill", "selector": "#site", "text": "elsewhere example x"}]})
    assert status == 200
    run = env.app.registry.lookup(tok)
    assert run.check("https://hit.example/1").allowed
    assert run.check("https://spa.example/api?q=a").allowed      # the response's own URL
    assert not run.check("https://elsewhere.example/x").allowed  # request POST data


def test_a_keyed_call_still_queued_when_its_run_is_revoked_sends_nothing(env):
    """A request that passed the token check and waits for a route slot
    while the run is deregistered must not then use the key: RUN_GONE, and
    no upstream call."""
    tok = env.register()
    env.transport.answers["https://api.exa.ai/search"] = (200, {"results": []})
    real = env.app._sems["exa"]
    waiting = threading.Event()

    class Watched:
        def acquire(self, timeout=None):
            waiting.set()
            return real.acquire(timeout=timeout)

        def release(self):
            real.release()

    for _ in range(config.UPSTREAM_CONCURRENCY):
        real.acquire()
    env.app._sems["exa"] = Watched()
    out = {}
    t = threading.Thread(target=lambda: out.setdefault(
        "r", env.vm(tok, "/v1/exa/search", {"query": "x"})))
    t.start()
    try:
        assert waiting.wait(5)
        assert env.app.handle_admin("DELETE", f"/admin/runs/{RUN_A}", {})[0] == 200
    finally:
        for _ in range(config.UPSTREAM_CONCURRENCY):
            real.release()
        t.join(10)
    assert out["r"] == (401, {"status": "error", "error": server.RUN_GONE})
    assert env.transport.calls == []


def test_euipo_auth_error_body_never_reaches_the_vm(env):
    """The mint posts the client secret form-encoded, so an auth error body
    that echoes the request carries it percent-encoded, which the literal
    scrub does not match. Like the eBay mint, only the status goes back."""
    secret = "s3cr+t/val=ue-euipo"
    env.app.creds["euipo-client-secret"] = secret
    sent = []

    def echo(method, url, headers, body, timeout, impersonate):
        sent.append(url)
        if url == trademark.AUTH_URL:
            return 401, b'{"error": "invalid_client", "request": "' + body + b'"}'
        return 404, b"{}"

    env.app.transport = echo
    status, reply = env.vm(env.register(), "/v1/euipo/search", {"name": "acme"})
    assert status == 502 and reply["upstream_status"] == 401, reply
    raw = env.app.reply_bytes(reply)
    assert urllib.parse.quote_plus(secret).encode() not in raw, raw
    assert secret.encode() not in raw and sent == [trademark.AUTH_URL]


def test_a_reply_is_not_held_behind_an_oauth_mint(env):
    """Every reply is scrubbed of the cached OAuth tokens. Reading them
    must not wait for a mint in flight (up to OAUTH_MINT_TIMEOUT_S): an
    admin DELETE's reply then outlived the MCP's 5 s timeout."""
    minting, release = threading.Event(), threading.Event()

    def slow_auth(method, url, headers, body, timeout, impersonate):
        if url == trademark.AUTH_URL:
            minting.set()
            release.wait(10)
            return 200, b'{"access_token": "euipo-access-tok", "expires_in": 600}'
        return 200, b'{"trademarks": []}'

    env.app.transport = slow_auth
    tok = env.register()
    search_t = threading.Thread(target=lambda: env.vm(tok, "/v1/euipo/search", {"name": "acme"}))
    search_t.start()
    done = threading.Event()
    try:
        assert minting.wait(5)
        reply_t = threading.Thread(target=lambda: (env.app.reply_bytes({"status": "ok"}),
                                                   done.set()))
        reply_t.start()
        assert done.wait(1.0), "reply_bytes waited for the mint"
    finally:
        release.set()
        search_t.join(10)


def test_each_refusal_is_counted_once_in_the_run_summary(env):
    """The server counts every RouteError a route raises; a route that also
    counted it itself doubled the summary the budget re-fit reads."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    env.scraper.replies["/session/open"] = (200, {"status": "ok", "session_id": "ab" * 8,
                                                  "final_url": "https://shop.example/",
                                                  "snapshot": "", "links": []})
    env.vm(tok, "/v1/scraper/session/open", {"url": "https://shop.example/"})
    assert env.vm(tok, "/v1/scraper/render", {"url": "https://off.example/"})[0] == 403
    assert env.vm(tok, f"/v1/scraper/session/{'ab' * 8}/act",
                  {"actions": [{"type": "press", "key": "Bogus+Nope+Key"}]})[0] == 400
    assert env.vm(tok, f"/v1/scraper/session/{'ab' * 8}/act",
                  {"actions": [{"type": "fill", "target": {"ref": "e1"},
                                "text": "see https://off.example/"}]})[0] == 400
    status, _reply, _run, _reason = env.app.handle_vm(
        "POST", "/v1/scraper/render", f"Bearer {tok}", None)  # unparseable body
    assert status == 400
    other = env.register(run_id=RUN_B, prompt_urls=["https://shop.example/"])
    assert env.vm(other, f"/v1/scraper/session/{'ab' * 8}/act",
                  {"actions": [{"type": "click", "target": {"ref": "e1"}}]})[0] == 403
    run_a, run_b = env.app.registry.lookup(tok), env.app.registry.lookup(other)
    refusals_a = run_a.summary()["refusals"]
    assert refusals_a == {"not_in_ledger": 1, "press_key": 1, "typed_text": 1,
                          "bad_request": 1}, refusals_a
    assert run_b.summary()["refusals"] == {"other_run_session": 1}
