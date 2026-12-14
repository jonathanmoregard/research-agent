"""Hermetic tests for the egress broker (docs/egress-broker.md §8.1).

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

from broker import config, marketplaces, scraper_proxy, server, trademark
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
                           "body": body, "timeout": timeout})
        for prefix, (status, payload) in sorted(self.answers.items(), key=lambda kv: -len(kv[0])):
            if url.startswith(prefix):
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                return status, data
        return 404, b"{}"


def new_scraper_health(boot: str, policy_max: int = urlpolicy.POLICY_REQUEST_MAX_BYTES) -> dict:
    """This branch's scraper /health (scraper/server.py), capability fields."""
    return {"status": "ok", "boot_id": boot, "nav_gate": True,
            "policy_body_max_bytes": policy_max}


# origin/main's scraper, as the broker meets it during the skew window
# (§12.4): /health is {"status": "ok"} with no capability, no boot header,
# and every body over 64 KiB is 400 "bad length" (main scraper/server.py
# MAX_REQUEST_BYTES and _read_body). A faithful stand-in, not main's Handler:
# the suite cannot import another commit's scraper hermetically.
MAIN_SCRAPER_BODY_MAX = 64 * 1024


def as_main_scraper(fake) -> None:
    fake.boot, fake.health, fake.body_max = None, {"status": "ok"}, MAIN_SCRAPER_BODY_MAX


def register_then_main(env, **kw) -> str:
    """A run the broker admitted, then main's scraper under it: the broker
    refuses new runs on a pre-broker scraper (§12.4), so a run meets one
    only when the scraper went back to main's code after it registered
    (a roll-back). The broker has learned it, as main's boot-less reply
    would teach it."""
    tok = env.register(**kw)
    as_main_scraper(env.scraper)
    env.app.scraper.forget_capability()
    return tok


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
        # The scraper generation it plays. Default: this branch's scraper
        # (nav gate, 4 MiB policy cap). as_main_scraper() makes it origin/main's.
        self.boot: str | None = "b007" * 8
        self.health: dict | None = new_scraper_health(self.boot)
        self.body_max: int | None = None   # main: 400 "bad length" above it
        self.health_gets = 0
        stub = self

        class H(http.server.BaseHTTPRequestHandler):
            def _send(self, status, reply):
                data = json.dumps(reply).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                if stub.boot is not None:
                    self.send_header("X-Scraper-Boot", stub.boot)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                stub.health_gets += 1
                if self.path != "/health" or stub.health is None:
                    self._send(404, {"status": "error", "error": "not found"})
                    return
                self._send(200, stub.health)

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                if stub.body_max is not None and n > stub.body_max:
                    # main's _read_body: refused on the header, body unread.
                    self.close_connection = True
                    self._send(400, {"status": "error", "error": "bad length"})
                    return
                body = json.loads(self.rfile.read(n) or b"{}")
                stub.requests.append((self.path, body, self.headers.get("Authorization")))
                key = self.path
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
                        registry=Registry(), state_dir=str(tmp_path), sleep=lambda s: None)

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
    blob = "".join(env.app.scrub(json.dumps(r)) for _, r in replies)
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


def test_a_hung_session_close_cannot_block_the_registry_save(env):
    """A sweep stuck closing sessions must not be able to delay `save_state()`.

    `sweep()` deregisters every expired run, and each deregister closes that
    run's scraper sessions in up to `SCRAPER_TIMEOUT_S["close"]` = 135 s per run
    against a hung scraper. §12.2's drain saves the registry after its join,
    and a sweep still in flight must not hold that write up — which is
    only true because `Registry` and `Run` carry their own locks and the sweep
    runs on its own thread (`broker/server.py` `_sweep_loop`). That assumption is
    load-bearing: if it were false, moving the sweep off the signal loop would
    have been worse than leaving it there.

    What this does NOT cover, deliberately stated: signal latency end to end.
    That needs the subprocess harness in `test_broker_lifecycle.py` plus a sweep
    cadence shorter than `SWEEP_INTERVAL_S`, and `broker/config.py` exposes no
    env overrides at all — adding one only so a test could run faster would be a
    seam this config does not otherwise have.
    """
    tok = env.register(RUN_A, prompt_urls=["https://x.example/"])
    sid = "ab" * 8
    env.scraper.replies["/session/open"] = (200, {"status": "ok", "session_id": sid,
                                                  "final_url": "https://x.example/",
                                                  "snapshot": "", "links": []})
    assert env.vm(tok, "/v1/scraper/session/open", {"url": "https://x.example/"})[0] == 200
    # The close now stalls far longer than the save may take.
    env.scraper.delays["/session/close"] = 5.0
    run = env.app.registry.lookup(tok)
    run.expires = time.time() - 1

    sweeper = threading.Thread(target=env.app.sweep, daemon=True)
    sweeper.start()
    deadline = time.monotonic() + 5.0
    while not any(p.endswith("/close") for p, _b, _a in env.scraper.requests):
        assert time.monotonic() < deadline, "the hung close never started"
        time.sleep(0.01)

    started = time.monotonic()
    env.app.save_state()
    elapsed = time.monotonic() - started
    assert elapsed < 2.0, f"save_state waited {elapsed:.1f}s on a hung close"
    assert (env.tmp / "runs.json").exists()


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


def test_search_query_url_refused_and_bare_domain_allowed(env):
    tok = env.register()
    env.transport.answers["https://api.exa.ai/search"] = (200, {"results": []})
    env.transport.answers["https://api.tavily.com/search"] = (200, {"results": []})
    for route in ("/v1/exa/search", "/v1/tavily/search"):
        status, reply = env.vm(tok, route, {"query": f"callback.example/s?k={CANARY}"})
        assert status == 400 and reply["error"] == urlpolicy.SEARCH_QUERY_REFUSAL
        assert env.vm(tok, route, {"query": "vattenkokare ikea.se"})[0] == 200
    assert all("callback" not in (c["body"] or b"").decode() for c in env.transport.calls)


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
    its presence is what marks a request as the broker's (§12.4)."""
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


def test_a_maximal_act_body_plus_a_full_ledger_fits_the_scraper_cap(env):
    """The policy gets what the forwarded body leaves, measured, not a fixed
    reserve: the broker accepts act bodies up to MAX_BROWSER_BODY_BYTES, and
    re-serializing them (ensure_ascii) can triple non-ASCII text."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    run = env.app.registry.lookup(tok)
    run.harvest([_shop_link(i) for i in range(config.NAV_POLICY_MAX_URLS)])
    req = {"actions": [{"type": "click", "target": {"selector": "ö" * 130_000}}]}
    accepted = len(json.dumps(req, ensure_ascii=False).encode())
    assert accepted <= config.MAX_BROWSER_BODY_BYTES  # the VM handler takes this body
    env.scraper.requests.clear()
    assert env.vm(tok, s + "/act", req)[0] == 200
    _p, body, _a = env.scraper.requests[-1]
    assert body["actions"][0]["target"]["selector"] == "ö" * 130_000
    assert len(json.dumps(body).encode()) <= urlpolicy.POLICY_REQUEST_MAX_BYTES
    assert len(body["nav_policy"]["urls"]) > 1  # still a useful snapshot


@pytest.mark.parametrize("cap", [urlpolicy.POLICY_REQUEST_MAX_BYTES, 1024 * 1024])
@pytest.mark.parametrize("payload", [
    {"run_id": RUN_A},
    {"actions": [{"type": "click", "target": {"selector": "ö" * 130_000}}], "run_id": RUN_A},
])
def test_a_policy_that_uses_its_whole_room_still_fits(payload, cap):
    """By construction: a policy exactly as large as the room it is given,
    added under its key, still leaves the body within the cap the scraper
    ADVERTISES (not the broker's own constant)."""
    payload = json.loads(json.dumps(payload))  # the parameter is shared across cases
    class _Run:
        def nav_policy(self, extra, max_bytes):
            empty = len(json.dumps({"urls": [""], "templates": True}).encode())
            return {"urls": ["x" * (max_bytes - empty)], "templates": True}

    class _Scraper:
        def capability(self):
            return scraper_proxy.Capability(nav_gate=True, body_max=cap, boot_id="b" * 32)

    scraper_proxy._with_nav_policy(_Scraper(), _Run(), payload, [])
    assert len(json.dumps(payload["nav_policy"]).encode()) > 0
    assert len(json.dumps(payload).encode()) <= cap


# --- the skew window (§12.4): broker on new code, scraper not yet rolled ---------

def _three_policy_calls(env, tok, s):
    env.scraper.replies["/intercept"] = (200, {"status": "ok", "captured": []})
    env.scraper.requests.clear()
    return [env.vm(tok, "/v1/scraper/session/open", {"url": "https://shop.example/"}),
            env.vm(tok, s + "/act", {"actions": [{"type": "goto", "url": "https://shop.example/"}]}),
            env.vm(tok, "/v1/scraper/intercept", {"url": "https://shop.example/"})]


def test_a_main_scraper_gets_bodies_within_its_64k_cap(env, capsys):
    """H: main's scraper 400s every body over 64 KiB, so a run past ~300
    ledger URLs lost every open/act/intercept until the scraper rolled.
    Against main the policy is trimmed so the whole body fits 64 KiB; main
    ignores the key, and the key is still there (see the stale-cache tests)."""
    tok = register_then_main(env, prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    env.app.registry.lookup(tok).harvest([_shop_link(i) for i in range(config.NAV_POLICY_MAX_URLS)])
    replies = _three_policy_calls(env, tok, s)
    assert [st for st, _ in replies] == [200, 200, 200], replies
    assert [p.rsplit("/", 1)[-1] for p, _b, _a in env.scraper.requests] == \
        ["open", "act", "intercept"]
    for path, body, _a in env.scraper.requests:
        size = len(json.dumps(body).encode())
        assert size <= MAIN_SCRAPER_BODY_MAX < size + 240, (path, size)
        assert body["nav_policy"]["urls"][0] == "https://shop.example/", path
    assert "scraper nav-gate=absent" in capsys.readouterr().err


def test_a_body_too_large_for_a_main_scraper_is_refused_before_sending(env):
    tok = register_then_main(env, prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    env.scraper.requests.clear()
    status, reply = env.vm(tok, s + "/act", {"actions": [
        {"type": "click", "target": {"selector": "x" * 70_000}}]})
    assert status == 400 and "too large" in reply["error"], reply
    assert env.scraper.requests == []


def test_a_new_scraper_is_sized_to_the_cap_it_advertises(env, capsys):
    """LOW: sized against the deployed scraper's cap, not the broker's constant."""
    advertised = 1024 * 1024
    env.scraper.health = new_scraper_health(env.scraper.boot, advertised)
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    env.app.registry.lookup(tok).harvest([_shop_link(i) for i in range(config.NAV_POLICY_MAX_URLS)])
    replies = _three_policy_calls(env, tok, s)
    assert [st for st, _ in replies] == [200, 200, 200], replies
    for path, body, _a in env.scraper.requests:
        size = len(json.dumps(body).encode())
        assert size <= advertised < size + 240, (path, size)
        assert body["nav_policy"]["urls"][0] == "https://shop.example/", path
    assert f"scraper nav-gate=present policy-body-max={advertised}" in capsys.readouterr().err


@pytest.mark.parametrize("health", [
    None,                                                     # /health 404
    {"status": "ok", "nav_gate": "yes", "policy_body_max_bytes": 4194304, "boot_id": "b" * 32},
    {"status": "ok", "nav_gate": True, "policy_body_max_bytes": True, "boot_id": "b" * 32},
    {"status": "ok", "nav_gate": True, "policy_body_max_bytes": 10 ** 12, "boot_id": "b" * 32},
    {"status": "ok", "nav_gate": True, "policy_body_max_bytes": 4194304},
    {"status": "starting"},
    ["not", "a", "dict"],
])
def test_an_unknown_scraper_capability_fails_closed(env, capsys, health):
    """Never guess "new" and send 4 MiB, never guess "main" and drop the gate
    of a scraper that might have one: an unreadable capability refuses."""
    env.scraper.health = health
    tok = env.register(prompt_urls=["https://shop.example/"])
    env.scraper.requests.clear()
    status, reply = env.vm(tok, "/v1/scraper/session/open", {"url": "https://shop.example/"})
    assert status == 502 and reply["error"] == "scraper unavailable", reply
    assert env.scraper.requests == []
    assert "scraper capability=unknown" in capsys.readouterr().err


def _register_body(run_id=RUN_A):
    return {"run_id": run_id, "depth": "normal", "provider": "claude",
            "prompt_urls": [], "ttl_s": 600}


def test_a_registration_is_refused_while_the_scraper_has_no_nav_gate(env):
    """§12.4 skew: a pre-broker scraper (main's: no nav gate) must not get a
    broker-mode run. The refusal is one closed token, like `stopping`, so the
    MCP's not-serving fallback takes legacy in the transition era."""
    as_main_scraper(env.scraper)
    status, reply = env.app.handle_admin("POST", "/admin/runs", _register_body())
    assert (status, reply) == (503, {"status": "error", "error": "scraper-pre-broker"})
    assert env.app.registry.active() == 0


def test_a_registration_rereads_a_cached_pre_broker_capability(env):
    """Refused runs make no scraper calls through the broker, so no reply
    would ever drop a cached "main": the refusal reads /health afresh, and
    the first registration after the scraper's roll is admitted."""
    as_main_scraper(env.scraper)
    assert env.app.handle_admin("POST", "/admin/runs", _register_body())[0] == 503
    env.scraper.boot = "c0de" * 8          # the roll, with no call in between
    env.scraper.health, env.scraper.body_max = new_scraper_health(env.scraper.boot), None
    status, reply = env.app.handle_admin("POST", "/admin/runs", _register_body())
    assert status == 200, reply


def test_a_registration_is_admitted_while_the_scraper_capability_is_unknown(env):
    """Unknown is not "pre-broker": the routes that need the gate already
    refuse per call (502), and refusing the run would turn a scraper outage
    into a search outage in `broker-only`."""
    env.scraper.health = None               # /health 404
    status, reply = env.app.handle_admin("POST", "/admin/runs", _register_body())
    assert status == 200, reply


def _health_capability(env) -> str:
    status, reply = env.app.handle_admin("GET", "/admin/health", None)
    assert status == 200, reply
    return reply["scraper_capability"]


def test_health_reports_a_nav_gated_scraper_as_broker(env):
    """G3 (nixos-config #444) asks the broker live: `broker` means the
    scraper behind it gates navigations, so broker-mode runs are admitted."""
    assert _health_capability(env) == "broker"


def test_health_reports_a_pre_broker_scraper_as_legacy(env):
    """The switchover lane expects `legacy` before the scraper VM rolls."""
    as_main_scraper(env.scraper)
    assert _health_capability(env) == "legacy"


def test_health_reports_an_unreadable_scraper_as_unknown(env):
    env.scraper.health = None               # /health 404
    assert _health_capability(env) == "unknown"


def test_health_rereads_a_cached_pre_broker_capability(env):
    """A cached "legacy" is not trusted: once the scraper has rolled, health
    says so on its next read, with no scraper call in between."""
    as_main_scraper(env.scraper)
    assert _health_capability(env) == "legacy"
    env.scraper.boot = "c0de" * 8
    env.scraper.health, env.scraper.body_max = new_scraper_health(env.scraper.boot), None
    assert _health_capability(env) == "broker"


def test_health_names_the_capability_and_never_passes_it_through(env, monkeypatch):
    """Only the named values cross: a capability value outside True/False
    (truthy or not) is `unknown`, never `broker` and never echoed."""
    for odd in ("yes", 1, None):
        cap = scraper_proxy.Capability(nav_gate=odd, body_max=64 * 1024, boot_id="")
        monkeypatch.setattr(env.app.scraper, "capability", lambda cap=cap: cap)
        assert _health_capability(env) == "unknown", odd


def test_health_does_not_block_on_a_stalled_scraper(env, monkeypatch):
    """A scraper that accepts and never answers costs health one bounded
    capability read, the one registration already makes."""
    monkeypatch.setattr(config, "SCRAPER_HEALTH_TIMEOUT_S", T)
    handler = env.scraper.RequestHandlerClass
    monkeypatch.setattr(handler, "do_GET", lambda self: time.sleep(3.0))
    env.app.scraper.forget_capability()
    t0 = time.monotonic()
    assert _health_capability(env) == "unknown"
    assert time.monotonic() - t0 <= T + SLACK


def _click(env, tok, s):
    assert env.vm(tok, s + "/act", {"actions": [{"type": "click", "target": {"ref": "e1"}}]})[0] == 200
    return env.scraper.requests[-1][1]


def test_the_capability_is_read_once_per_scraper_incarnation(env):
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    env.app.registry.lookup(tok).harvest([_shop_link(i) for i in range(2000)])
    for _ in range(3):
        _click(env, tok, s)
    assert env.scraper.health_gets == 1
    # The scraper rolls back to main, with no call in between: the first call
    # still goes out sized for the new scraper (one 400 at most), and its
    # reply, naming no boot, drops the cache.
    as_main_scraper(env.scraper)
    env.vm(tok, s + "/act", {"actions": [{"type": "click", "target": {"ref": "e1"}}]})
    body = _click(env, tok, s)
    assert env.scraper.health_gets == 2
    assert len(json.dumps(body).encode()) <= MAIN_SCRAPER_BODY_MAX and "nav_policy" in body


def test_a_roll_forward_with_a_stale_cache_still_sends_the_policy(env):
    """HIGH (R11): cached "main", scraper rolled to new, NO call in between.
    The first open/intercept/act reaches the new scraper with the stale cache.
    It must still carry nav_policy, or the new scraper reads it as legacy and
    the session is ungated for life. Stale means a trimmed policy (fails
    closed); the reply's boot drops the cache, and the next call is full."""
    tok = register_then_main(env, prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    env.app.registry.lookup(tok).harvest([_shop_link(i) for i in range(2000)])
    env.scraper.replies["/intercept"] = (200, {"status": "ok", "captured": []})
    for route, call in (
            ("open", lambda: env.vm(tok, "/v1/scraper/session/open", {"url": "https://shop.example/"})),
            ("intercept", lambda: env.vm(tok, "/v1/scraper/intercept", {"url": "https://shop.example/"})),
            ("act", lambda: env.vm(tok, s + "/act", {"actions": [
                {"type": "click", "target": {"ref": "e1"}}]}))):
        as_main_scraper(env.scraper)
        # Sized for the new scraper, this one may 400 on main; its reply,
        # naming no boot, drops the cache, so the next call caches main.
        env.vm(tok, s + "/act", {"actions": [{"type": "click", "target": {"ref": "e1"}}]})
        _click(env, tok, s)                   # the cache now says main
        gets = env.scraper.health_gets
        env.scraper.boot = "c0de" * 8         # the roll: no render, no call
        env.scraper.health, env.scraper.body_max = new_scraper_health(env.scraper.boot), None
        env.scraper.requests.clear()
        assert call()[0] == 200, route
        body = env.scraper.requests[-1][1]
        assert env.scraper.health_gets == gets, route   # stale: not re-read yet
        assert body["nav_policy"]["urls"], route        # gated, against a trimmed snapshot
        assert len(json.dumps(body).encode()) <= MAIN_SCRAPER_BODY_MAX, route
        full = _click(env, tok, s)                      # the reply dropped it
        assert env.scraper.health_gets == gets + 1, route
        assert len(json.dumps(full).encode()) > MAIN_SCRAPER_BODY_MAX, route


@pytest.mark.parametrize("state", ["new", "main", "stale-main-cache", "stale-new-cache"])
def test_every_policy_route_sends_the_nav_policy_key_in_every_capability_state(env, state):
    """The key's presence is what marks a broker request (§4.1): no cached
    capability may produce a body the scraper would read as legacy."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    if state == "main":
        as_main_scraper(env.scraper)
    s = _open(env, tok)
    if state == "stale-main-cache":       # cached main, running new
        env.app.scraper._cap = scraper_proxy.Capability(False, MAIN_SCRAPER_BODY_MAX, "")
    if state == "stale-new-cache":        # cached new, running main
        as_main_scraper(env.scraper)
    replies = _three_policy_calls(env, tok, s)
    assert all(st in (200, 400) for st, _ in replies), replies
    sent = [b for _p, b, _a in env.scraper.requests]
    assert len(sent) == 3
    for body in sent:
        assert isinstance(body.get("nav_policy"), dict) and body["nav_policy"]["urls"], body.keys()


def test_a_connection_failure_drops_the_cached_capability(env):
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    assert env.scraper.health_gets == 1
    client = env.app.scraper
    live = client.base
    with socket.socket() as sock:   # a port nobody listens on
        sock.bind(("127.0.0.1", 0))
        client.base = f"http://127.0.0.1:{sock.getsockname()[1]}"
        assert env.vm(tok, "/v1/scraper/render", {"url": "https://shop.example/"})[0] == 502
    client.base = live
    assert env.vm(tok, s + "/act", {"actions": [{"type": "click", "target": {"ref": "e1"}}]})[0] == 200
    assert env.scraper.health_gets == 2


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
    open_body = next(b for p, b, _ in env.scraper.requests if p == "/session/open")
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

def test_state_survives_a_restart(env):
    tok = env.register(prompt_urls=["https://keep.example/"])
    run = env.app.registry.lookup(tok)
    run.typed_chars = 42
    run.sessions["ab" * 8] = {"width": 1280, "height": 800}
    env.app.save_state()
    assert oct(os.stat(env.tmp / server.STATE_FILE).st_mode & 0o777) == "0o600"
    fresh = server.Broker(dict(CREDS), transport=env.transport, scraper=env.app.scraper,
                          registry=Registry(), state_dir=str(env.tmp))
    fresh.load_state()
    again = fresh.registry.lookup(tok)
    assert again is not None and again.typed_chars == 42
    assert again.check("https://keep.example/").allowed and "ab" * 8 in again.sessions
    assert not (env.tmp / server.STATE_FILE).exists()


def _saved_run(state_dir) -> str:
    a = server.Broker(dict(CREDS), registry=Registry(), state_dir=str(state_dir))
    token, _run = a.registry.register(RUN_A, "normal", "claude", [], 600.0)
    a.save_state()
    return token


def test_an_unclaimable_snapshot_is_never_adopted(tmp_path):
    """Arch 19. A snapshot that could be read but not removed was adopted,
    so the next start replayed it over this process's revocations. A start
    adopts only what it claimed by rename; one that cannot claim starts
    empty, and so does every later one."""
    token = _saved_run(tmp_path)
    os.chmod(tmp_path, 0o500)          # readable, not writable: no rename
    try:
        for _start in range(2):
            b = server.Broker(dict(CREDS), registry=Registry(), state_dir=str(tmp_path))
            b.load_state()
            assert b.registry.lookup(token) is None
        assert (tmp_path / server.STATE_FILE).exists()
    finally:
        os.chmod(tmp_path, 0o700)


def test_a_start_that_fails_on_its_listeners_leaves_the_snapshot(tmp_path, monkeypatch):
    """Group B (arch 3). The snapshot was consumed before the listeners
    were checked; a start that then failed lost the runs for the next one."""
    token = _saved_run(tmp_path)
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(server.upstream, "load_credentials", lambda: dict(CREDS))
    vm_only = {config.FD_NAME_VM: socket.create_server(("127.0.0.1", 0))}
    monkeypatch.setattr(server, "inherited_sockets", lambda: vm_only)
    try:
        assert server.main() == 2
    finally:
        vm_only[config.FD_NAME_VM].close()
    nxt = server.Broker(dict(CREDS), registry=Registry(), state_dir=str(tmp_path))
    nxt.load_state()
    assert nxt.registry.lookup(token) is not None


def test_stale_code_never_refuses_a_registration(env, tmp_path):
    """§2.2/§12.2: reload is driven from outside (code-watch oneshot →
    SIGHUP), never by refusing a registration. The old exit-when-idle path
    answered 503 "restarting", which every MCP client had to absorb."""
    root = tmp_path / "code"
    (root / "broker").mkdir(parents=True)
    (root / "scraper").mkdir()
    (root / "broker" / "x.py").write_text("a = 1\n")
    (root / "scraper" / "urlpolicy.py").write_text("")
    app = server.Broker(dict(CREDS), transport=env.transport, registry=Registry(),
                        code_root=str(root))
    loaded = app.handle_admin("GET", "/admin/health", None)[1]["code"]
    (root / "broker" / "x.py").write_text("a = 2\n")
    reg = {"run_id": RUN_A, "depth": "normal", "ttl_s": 60}
    assert app.handle_admin("POST", "/admin/runs", reg)[0] == 200
    # Health keeps reporting the code this process LOADED, so the oneshot
    # sees the difference and reloads.
    status, reply = app.handle_admin("GET", "/admin/health", None)
    assert reply["code"] == loaded != server.code_digest(str(root))
    assert app.code_changed()  # what SIGHUP asks (§12.2 step 4)


def test_code_changed_is_false_for_the_loaded_tree_and_true_when_gone(env, tmp_path):
    root = tmp_path / "code"
    (root / "broker").mkdir(parents=True)
    (root / "scraper").mkdir()
    (root / "broker" / "x.py").write_text("a = 1\n")
    app = server.Broker(dict(CREDS), transport=env.transport, registry=Registry(),
                        code_root=str(root))
    assert not app.code_changed()
    (root / "broker" / "x.py").unlink()
    (root / "broker").rmdir()
    assert app.code_changed()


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


def test_the_capability_read_fits_the_shim_margin():
    # A cold capability read precedes the scraper call; the shim must still
    # see the broker's answer, never its own timeout.
    for route in ("open", "act", "intercept"):
        assert config.SCRAPER_TIMEOUT_S[route] + config.SCRAPER_HEALTH_TIMEOUT_S \
            < config.SHIM_SCRAPER_TIMEOUT_S[route], route


# --- review round 1 (PR 54): numbers, upstream shapes, pacing, run lifecycle -----

NON_FINITE = (float("inf"), float("-inf"), float("nan"))


@pytest.mark.parametrize("value", NON_FINITE)
def test_a_non_finite_number_is_a_400_on_every_keyed_route(env, value):
    """JSON accepts NaN and Infinity (and 1e400 parses to inf). Each must be
    refused as a bad request, never reach a filter as `nan`/`inf`, and never
    escape the route as an OverflowError/ValueError the handler cannot answer."""
    tok = env.register()
    _all_routes(env, tok)
    n = len(env.transport.calls)
    for route, body in (
            ("/v1/ebay/search", {"query": "x", "min_price": value, "currency": "EUR"}),
            ("/v1/ebay/search", {"query": "x", "max_price": value, "currency": "EUR"}),
            ("/v1/exa/search", {"query": "x", "numResults": value}),
            ("/v1/tavily/search", {"query": "x", "max_results": value}),
            ("/v1/euipo/search", {"name": "acme", "size": value}),
            ("/v1/euipo/search", {"name": "acme", "nice_classes": [value]})):
        status, reply = env.vm(tok, route, body)
        assert status == 400, (route, body, reply)
    assert len(env.transport.calls) == n, "a refused request still went upstream"


HUGE = 10**400  # a JSON integer beyond float range: math.isfinite() raises on it


@pytest.mark.parametrize("route,key,url,hi", [
    ("/v1/exa/search", "numResults", "https://api.exa.ai/search", 100),
    ("/v1/tavily/search", "max_results", "https://api.tavily.com/search", 20)])
def test_a_huge_integer_count_is_clamped(env, route, key, url, hi):
    tok = env.register()
    _all_routes(env, tok)
    status, reply = env.vm(tok, route, {"query": "x", key: HUGE})
    assert status == 200, reply
    assert json.loads(env.transport.calls[-1]["body"])[key] == hi


def test_a_huge_integer_page_size_is_clamped(env):
    tok = env.register()
    _all_routes(env, tok)
    status, reply = env.vm(tok, "/v1/euipo/search", {"name": "acme", "size": HUGE})
    assert status == 200, reply
    assert f"size={trademark.MAX_HITS}&" in env.transport.calls[-1]["url"]


@pytest.mark.parametrize("key", ["min_price", "max_price"])
def test_a_price_beyond_float_range_is_a_400(env, key):
    tok = env.register()
    _all_routes(env, tok)
    n = len(env.transport.calls)
    status, reply = env.vm(tok, "/v1/ebay/search", {"query": "x", key: HUGE, "currency": "EUR"})
    assert status == 400, reply
    assert len(env.transport.calls) == n


def test_a_ttl_beyond_float_range_publishes_no_run(env):
    status, reply = env.app.handle_admin("POST", "/admin/runs", {
        "run_id": RUN_A, "depth": "normal", "prompt_urls": [], "ttl_s": HUGE})
    assert status == 400 and reply["error"] == "bad ttl_s"
    assert env.app.registry.active() == 0


@pytest.mark.parametrize("value", [3.7, True, "nine", None])
def test_a_nice_class_must_be_an_integer(env, value):
    tok = env.register()
    status, reply = env.vm(tok, "/v1/euipo/search", {"name": "acme", "nice_classes": [value]})
    assert status == 400, reply


@pytest.mark.parametrize("value", NON_FINITE)
def test_a_non_finite_ttl_publishes_no_run(env, value):
    status, reply = env.app.handle_admin("POST", "/admin/runs", {
        "run_id": RUN_A, "depth": "normal", "prompt_urls": [], "ttl_s": value})
    assert status == 400 and reply["error"] == "bad ttl_s"
    assert env.app.registry.active() == 0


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


def test_a_ledger_replayed_past_a_smaller_cap_stays_full(env, monkeypatch):
    """CnVmP: a successor with a smaller ledger cap (a broker update) fills
    the ledger while replaying the saved URLs. The saved `ledger_full`
    (false: the old cap was never reached) must not clear that."""
    tok = env.register()
    env.app.registry.lookup(tok).harvest([f"https://x.example/{i}" for i in range(5)])
    env.app.save_state()
    monkeypatch.setattr(config, "LEDGER_MAX_URLS", 3)
    fresh = server.Broker(dict(CREDS), transport=env.transport, scraper=env.app.scraper,
                          registry=Registry(), state_dir=str(env.tmp))
    fresh.load_state()
    assert fresh.registry.lookup(tok).ledger.full


def test_marketplace_pacing_survives_a_handover(env):
    tok = env.register()
    run = env.app.registry.lookup(tok)
    run.market_last["ebay"] = time.monotonic() + 1.0  # a reservation one second out
    env.app.save_state()
    fresh = server.Broker(dict(CREDS), transport=env.transport, scraper=env.app.scraper,
                          registry=Registry(), state_dir=str(env.tmp))
    fresh.load_state()
    last = fresh.registry.lookup(tok).market_last.get("ebay")
    assert last is not None and last >= time.monotonic() + 0.5, last


def test_the_sweep_expires_only_the_registration_that_reached_its_ttl(env):
    """The MCP may register one run id again (a retried attempt): the stale
    registration expiring must not take the live one with it."""
    old = env.register()
    env.app.registry.lookup(old).expires = time.time() - 1
    new = env.register()
    env.app.sweep()
    assert env.app.registry.lookup(new) is not None
    assert env.app.registry.active() == 1


def test_save_state_snapshots_run_state_under_the_run_lock(env, monkeypatch):
    """The state file is written after `run.lock` is released; a request
    thread opening a session meanwhile must not break the write, which runs
    on the signal loop where an exception ends the drain."""
    tok = env.register()
    run = env.app.registry.lookup(tok)
    for i in range(3):
        run.sessions[f"{i:016x}"] = {"width": 1280, "height": 800}
    run.market_closed["ebay"] = "API answered HTTP 429"
    real_fdopen = os.fdopen

    def fdopen(fd, *a, **kw):
        f = real_fdopen(fd, *a, **kw)
        write = f.write

        def racing_write(s):
            with run.lock:
                run.sessions[f"{len(run.sessions) + 100:016x}"] = {"width": 1, "height": 1}
                run.market_closed[f"m{len(run.market_closed)}"] = "x"
            return write(s)
        f.write = racing_write
        return f

    monkeypatch.setattr(server.os, "fdopen", fdopen)
    env.app.save_state()
    saved = json.loads((env.tmp / server.STATE_FILE).read_text())["runs"][0]
    assert len(saved["sessions"]) == 3 and saved["market_closed"] == {"ebay": "API answered HTTP 429"}


def test_a_registration_cannot_land_after_the_terminal_drain_saw_none(env, monkeypatch):
    """A registration that passed the `stopping` check must be counted by
    the serve-out, or it is handed a token by a broker about to exit."""
    entered, release = threading.Event(), threading.Event()
    real = env.app.registry.register

    def slow_register(*a, **kw):
        entered.set()
        release.wait()                      # set below, in a finally
        return real(*a, **kw)

    monkeypatch.setattr(env.app.registry, "register", slow_register)
    monkeypatch.setattr(config, "DRAIN_RUNS_BUDGET_S", 0.5)
    lines: list[str] = []
    monkeypatch.setattr(server, "log", lines.append)
    out = {}
    t = threading.Thread(target=lambda: out.update(reg=env.app.handle_admin(
        "POST", "/admin/runs", {"run_id": RUN_A, "depth": "normal", "prompt_urls": [],
                                "ttl_s": 600})))
    t.start()
    try:
        assert entered.wait(5)

        def terminal_stop():
            env.app.stop_admitting()        # what `serve` does as the drain begins
            server._serve_runs_out(env.app)

        drain = threading.Thread(target=terminal_stop)
        drain.start()
        time.sleep(0.2)
    finally:
        release.set()
    t.join(5)
    drain.join(5)
    end = [line for line in lines if line.startswith("terminal stop: ")][-1]
    assert out["reg"][0] == 503 or "DROPPING 1 run(s)" in end, (out["reg"], end)


# --- review round 1 (PR 54): scraper proxy ------------------------------------------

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
    """A retirement's tail must fit the terminal stop's one-route term.

    A DELETE that empties the registry ends the serve-out, and `server_close()`
    then joins it while `close_all` runs. Closing a run's sessions one after
    another at a full `SCRAPER_TIMEOUT_S["close"]` apiece made that tail N
    closes long (2 x 135 s at MAX_SESSIONS_PER_RUN), past `TimeoutStopSec`.
    All of a run's closes share one close timeout; one the budget no longer
    covers is logged, not sent (the scraper's idle TTL reaps the session).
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


def test_a_request_refused_on_a_stale_body_cap_rereads_the_capability(env):
    """The cap is cached per scraper incarnation and refreshed when a reply
    names another boot. A request refused locally never gets a reply, so
    after a roll to a scraper with a larger cap the stale one must not keep
    refusing it."""
    tok = env.register(prompt_urls=["https://x.example/"])
    as_main_scraper(env.scraper)
    s = _open_session(env, tok)            # caches main's 64 KiB cap
    env.scraper.boot = "c0de" * 8          # the roll: this branch's scraper
    env.scraper.health = new_scraper_health(env.scraper.boot)
    env.scraper.body_max = None
    # Over main's 64 KiB, well under the broker's own act cap.
    big = [{"type": "click", "target": {"selector": f"#q{i}" + "s" * 4000}}
           for i in range(20)]
    status, reply = env.vm(tok, s + "/act", {"actions": big})
    assert status == 200, reply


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


# --- review round 4 (PR 54): one enforced stop deadline -------------------------------
#
# The terminal stop used to be bounded by a hand-kept sum of per-step socket
# timeouts, and every review round found a term it missed. Now SIGTERM fixes
# one deadline and every wait in the drain is clamped to it (§12.2 step 4).
# Timeouts below are scaled-down stand-ins for the production values.

T = 0.3          # stands in for SCRAPER_HEALTH_TIMEOUT_S (3 s)
SLACK = 0.4


def test_requests_queued_on_a_capability_read_share_it(env, monkeypatch):
    """Round 4 finding 1. `capability()` read /health while holding the lock
    every open/act/intercept queues on, and cached no failure, so 4 intercepts
    and 3 opens ahead of an act made the act wait out 8 stalled reads. One read
    is in flight at a time and every waiter takes its answer."""
    monkeypatch.setattr(config, "SCRAPER_HEALTH_TIMEOUT_S", T)
    tok = env.register(prompt_urls=["https://shop.example/", "https://spa.example/"])
    s = _open(env, tok)                     # healthy read, capability cached
    env.scraper.replies["/intercept"] = (200, {
        "status": "ok", "requested_url": "https://spa.example/",
        "final_url": "https://spa.example/", "captured": [], "links": []})
    handler = env.scraper.RequestHandlerClass
    orig_get = handler.do_GET
    seen = {"n": 0}
    count_lock = threading.Lock()

    def do_get(self):
        with count_lock:
            seen["n"] += 1
            k = seen["n"]
        if k <= 7:
            time.sleep(1.0)                 # the broker gives up at T: no answer
            return
        orig_get(self)

    monkeypatch.setattr(handler, "do_GET", do_get)
    env.app.scraper.forget_capability()     # what a failed post or a new boot does
    results: dict[str, tuple[int, float]] = {}

    def call(name, path, body):
        t0 = time.monotonic()
        status, _reply = env.vm(tok, path, body)
        results[name] = (status, time.monotonic() - t0)

    jobs = [(f"intercept{i}", "/v1/scraper/intercept",
             {"url": "https://spa.example/", "capture_patterns": ["/api"]}) for i in range(4)]
    jobs += [(f"open{i}", "/v1/scraper/session/open", {"url": "https://shop.example/"})
             for i in range(3)]
    jobs.append(("act", s + "/act", {"actions": [{"type": "click", "target": {"ref": "e1"}}]}))
    threads = []
    for name, path, body in jobs:
        t = threading.Thread(target=call, args=(name, path, body))
        t.start()
        threads.append(t)
        time.sleep(0.02)                    # all eight queued before the first read ends
    for t in threads:
        t.join(30)
    _status, elapsed = results["act"]
    assert elapsed <= T + SLACK, (
        f"act spent {elapsed:.2f}s in capability(), one read is {T}s ({results})")
    assert seen["n"] == 1, f"{seen['n']} /health reads for one stalled scraper"


def test_a_failed_capability_read_is_remembered_briefly(env, monkeypatch):
    """The failure is cached for SCRAPER_HEALTH_FAILURE_TTL_S, so requests
    arriving just after a stalled read fail at once instead of each starting
    a read of their own; after it, the next request reads again."""
    monkeypatch.setattr(config, "SCRAPER_HEALTH_TIMEOUT_S", T)
    monkeypatch.setattr(config, "SCRAPER_HEALTH_FAILURE_TTL_S", 0.5)
    env.scraper.health = None               # /health 404: unknown
    client = env.app.scraper
    with pytest.raises(server.RouteError):
        client.capability()
    assert env.scraper.health_gets == 1
    t0 = time.monotonic()
    with pytest.raises(server.RouteError):
        client.capability()
    assert time.monotonic() - t0 < 0.1 and env.scraper.health_gets == 1
    time.sleep(0.6)
    env.scraper.health = new_scraper_health(env.scraper.boot)
    assert client.capability().nav_gate and env.scraper.health_gets == 2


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


def test_the_capability_read_is_bounded_by_wall_clock(env, monkeypatch):
    """urllib's timeout bounds each socket operation, not the read: a /health
    trickling its 16 bytes 0.15 s apart held capability() for 2.4 s against
    a 0.3 s timeout."""
    monkeypatch.setattr(config, "SCRAPER_HEALTH_TIMEOUT_S", T)
    monkeypatch.setattr(env.scraper.RequestHandlerClass, "do_GET",
                        _trickle(b'{"status": "ok"}', 0.15))
    env.app.scraper.forget_capability()
    t0 = time.monotonic()
    try:
        outcome = env.app.scraper.capability()
    except server.RouteError as e:
        outcome = e
    elapsed = time.monotonic() - t0
    assert elapsed <= T + SLACK, f"capability() took {elapsed:.2f}s with a {T}s timeout"
    # It missed its deadline, so the capability is unknown: refused, never a guess.
    assert isinstance(outcome, server.RouteError) and outcome.status == 502, outcome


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


def _stop_soon(env, monkeypatch, budget=1.0, grace=0.2):
    monkeypatch.setattr(config, "STOP_BUDGET_S", budget)
    monkeypatch.setattr(config, "STOP_REPLY_GRACE_S", grace)
    env.app.begin_stop()
    return time.monotonic() + budget - grace   # where every request wait ends


def test_every_request_wait_ends_at_the_stop_cut(env, monkeypatch):
    """Once a stop has begun, no wait a request makes outlives the stop
    deadline less the reply grace: the slot wait, the capability read, a
    scraper call, a keyed route, a DELETE's closes. Each is stalled far past
    the deadline here, and each answers by the cut with a clean error (503
    `stopping` where the stop is what ended it), never a SIGKILL."""
    for name in ("SCRAPER_HEALTH_TIMEOUT_S", "ROUTE_SLOT_WAIT_S"):
        monkeypatch.setattr(config, name, 30.0)
    for route in ("render", "close", "act", "screenshot"):
        monkeypatch.setitem(config.SCRAPER_TIMEOUT_S, route, 30.0)
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    other = env.register(run_id=RUN_B, prompt_urls=["https://shop.example/"])
    _open(env, other)                       # a session for the DELETE to close
    env.scraper.delays.update({"/session/screenshot": 30.0, "/session/close": 30.0})
    monkeypatch.setattr(env.scraper.RequestHandlerClass, "do_GET",
                        lambda self: time.sleep(30.0))
    env.app.scraper.forget_capability()
    for _ in range(config.UPSTREAM_CONCURRENCY):   # every render slot is taken
        env.app._sems["render"].acquire()
    seen_timeouts = []

    def keyed(method, url, headers, body, timeout, impersonate):
        seen_timeouts.append(timeout)
        time.sleep(timeout)                 # an upstream that answers nothing
        raise server.upstream.TransportError(server.upstream.Failure.TIMEOUT)

    env.app.transport = keyed
    budget, grace = 1.0, 0.2
    _stop_soon(env, monkeypatch, budget, grace)
    results: dict[str, tuple] = {}

    def call(name, fn):
        t0 = time.monotonic()
        out = fn()
        results[name] = (out, time.monotonic() - t0)

    calls = {
        "slot": lambda: env.vm(tok, "/v1/scraper/render", {"url": "https://shop.example/"}),
        "capability": lambda: env.vm(tok, s + "/act", {"actions": [
            {"type": "click", "target": {"ref": "e1"}}]}),
        "post": lambda: env.vm(tok, s + "/screenshot", {}),
        "keyed": lambda: env.vm(tok, "/v1/exa/search", {"query": "x"}),
        "delete": lambda: env.app.handle_admin("DELETE", f"/admin/runs/{RUN_B}", {}),
    }
    threads = [threading.Thread(target=call, args=item) for item in calls.items()]
    try:
        for t in threads:
            t.start()
        for t in threads:
            t.join(40)
    finally:
        for _ in range(config.UPSTREAM_CONCURRENCY):
            env.app._sems["render"].release()
    for name, (_out, elapsed) in results.items():
        assert elapsed <= budget - grace + SLACK, (name, f"{elapsed:.2f}s", results)
    assert set(results) == set(calls), results
    # Round 5 (ClvdO): the keyed route too, which used to answer `502 Exa
    # timeout` here although the stop's cut was what ended it.
    for name in ("slot", "capability", "post", "keyed"):
        (status, reply), _ = results[name]
        assert (status, reply.get("error", "")[:15]) == (503, "broker stopping"), (name, reply)
    assert max(seen_timeouts) <= budget - grace, seen_timeouts
    assert results["delete"][0][0] == 200


def test_the_join_gives_up_at_the_deadline(env):
    """`server_close()` joined every request thread with no bound. The join
    now ends at the stop deadline whatever a handler is doing, and reports
    the requests it abandoned; their threads are daemons, so the process
    can still exit and the final state write still runs."""
    release = threading.Event()

    class Stuck(server.VMHandler):
        def _handle(self):
            if not self._received():
                return
            release.wait(30)
            self._reply(200, {"status": "ok"})

        do_GET = do_POST = _handle

    vm = socket.create_server(("127.0.0.1", 0))
    srv = server.make_server(vm, Stuck, env.app)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02},
                     daemon=True).start()
    c = socket.create_connection(("127.0.0.1", vm.getsockname()[1]), timeout=5)
    try:
        c.sendall(b"GET /v1/health HTTP/1.0\r\n\r\n")
        time.sleep(0.2)                     # received: the handler is now blocked
        srv.shutdown()
        t0 = time.monotonic()
        left = srv.join_requests(t0 + 0.3)
        assert time.monotonic() - t0 < 0.3 + SLACK
        assert left == 1
    finally:
        release.set()
        c.close()
        srv.server_close()


def test_the_serve_out_ends_before_the_stop_deadline():
    """The serve-out and the read grace are spent before requests are cut,
    with room left for a reply; TimeoutStopSec covers STOP_BUDGET_S plus
    STOP_RESERVE_S (nixos-config asserts that sum)."""
    assert config.DRAIN_RUNS_BUDGET_S + config.DRAIN_READ_GRACE_S + config.STOP_REPLY_GRACE_S \
        < config.STOP_BUDGET_S
    assert config.STOP_RESERVE_S > 0 and config.STOP_REPLY_GRACE_S > 0


def test_a_wait_begun_before_the_signal_ends_before_the_cut():
    """The stop clamps every wait a request starts once the drain has begun;
    one already running at the signal ends by its own timeout. Each single
    timeout must therefore be shorter than the cut. One term each, never a
    sum: a request's later waits start after the signal and are clamped."""
    cut = config.STOP_BUDGET_S - config.STOP_REPLY_GRACE_S
    waits = {"ROUTE_SLOT_WAIT_S": config.ROUTE_SLOT_WAIT_S,
             "KEYED_ROUTE_DEADLINE_S": config.KEYED_ROUTE_DEADLINE_S,
             "SCRAPER_HEALTH_TIMEOUT_S": config.SCRAPER_HEALTH_TIMEOUT_S,
             "MARKETPLACE_MIN_INTERVAL_S x slots": (
                 config.MARKETPLACE_MIN_INTERVAL_S * config.UPSTREAM_CONCURRENCY),
             **{f"SCRAPER_TIMEOUT_S[{k}]": v for k, v in config.SCRAPER_TIMEOUT_S.items()}}
    for name, wait in waits.items():
        assert wait < cut, (name, wait, cut)


# --- review round 5 (PR 54, CodeRabbit on b2b2b26) ----------------------------------

def test_a_pacing_wait_never_runs_past_the_route_deadline(env):
    """A marketplace's pacing wait is one of the waits the stop deadline
    clamps (through the route deadline). Round 5 (Clvco): a send that cannot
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


def test_a_pace_refused_by_a_close_during_its_wait_gives_its_slot_back(env):
    """Clvco, the same class: the wait ended in a refusal (the marketplace
    closed meanwhile), so nothing was sent and the slot is released."""
    tok = env.register()
    run = env.app.registry.lookup(tok)
    run.market_last["tradera"] = 100.0

    def sleep(s):
        with run.lock:
            run.market_closed["tradera"] = "API answered HTTP 429"

    ctx = server.upstream.Ctx(run=run, creds=dict(CREDS), transport=env.transport,
                              deadline=200.0, sleep=sleep, clock=lambda: 100.0)
    with pytest.raises(server.RouteError):
        marketplaces.pace(ctx, "tradera", "Tradera")
    assert run.market_last["tradera"] == 100.0


@pytest.mark.parametrize("status", [403, 429])
def test_an_ebay_mint_refusal_closes_ebay_for_the_run(env, status):
    """Clvcw. The legacy shim closed eBay on a 403/429 from the token mint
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


HUGE = 10 ** 400                            # valid JSON; beyond float range


@pytest.mark.parametrize("route,body", [
    ("/v1/scraper/render", {"url": "https://shop.example/", "timeout_ms": HUGE}),
    ("/v1/scraper/intercept", {"url": "https://shop.example/", "timeout_ms": HUGE}),
    ("/v1/scraper/intercept", {"url": "https://shop.example/", "actions": [
        {"type": "wait_for_timeout_ms", "ms": HUGE}]}),
    ("/v1/scraper/session/open", {"url": "https://shop.example/", "timeout_ms": HUGE}),
])
def test_a_number_beyond_float_range_is_a_json_400(env, route, body):
    """Clvcy. `urlpolicy._number` let OverflowError out of math.isfinite
    and float(); handle_vm catches RouteError only, so no reply was sent."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    status, reply = env.vm(tok, route, body)
    assert status == 400 and reply["status"] == "error", reply


@pytest.mark.parametrize("action", [
    {"type": "scroll", "dy": HUGE},
    {"type": "wait_ms", "ms": HUGE},
    {"type": "click", "target": {"x": HUGE, "y": 1}},
    {"type": "click", "target": {"x": 1, "y": 1}, "timeout_ms": HUGE},
    {"type": "drag", "from": {"ref": "e1"}, "to": {"ref": "e2"}, "steps": HUGE},
    {"type": "drag", "from": {"ref": "e1"}, "to": {"ref": "e2"}, "hold_ms": HUGE},
])
def test_an_act_number_beyond_float_range_is_a_json_400(env, action):
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    status, reply = env.vm(tok, s + "/act", {"actions": [action]})
    assert status == 400 and reply["status"] == "error", reply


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


@pytest.mark.parametrize("action", [{"type": "scroll"}, {"type": "wait_ms"},
                                    {"type": "scroll", "dy": None}])
def test_an_action_missing_its_number_is_a_json_400(env, action):
    """ClvdG. normalize_session_actions indexed `dy` / `ms` and a KeyError
    escaped handle_vm."""
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    env.scraper.requests.clear()
    status, reply = env.vm(tok, s + "/act", {"actions": [action]})
    assert status == 400 and reply["status"] == "error", reply
    assert not [p for p, *_ in env.scraper.requests if p.endswith("/act")]


def test_a_zero_scroll_and_the_shortest_wait_are_still_accepted(env):
    tok = env.register(prompt_urls=["https://shop.example/"])
    s = _open(env, tok)
    assert env.vm(tok, s + "/act", {"actions": [{"type": "scroll", "dy": 0},
                                                {"type": "wait_ms", "ms": 1}]})[0] == 200


def _act_too_big_for_main(env):
    tok = register_then_main(env, prompt_urls=["https://shop.example/"])  # 64 KiB body cap
    s = _open(env, tok)
    big = [{"type": "click", "target": {"selector": "#" + "x" * 3300}} for _ in range(20)]
    return tok, s, big


def test_an_act_the_broker_refuses_locally_is_not_charged(env):
    """Clvc4. The act was charged (1 call, 20 actions) before the body-cap
    check refused it, so a few refused acts spent most of a run's budget."""
    tok, s, big = _act_too_big_for_main(env)
    run = env.app.registry.lookup(tok)
    before = (run.budgets["browse"], run.browser_actions)
    env.scraper.requests.clear()
    status, _ = env.vm(tok, s + "/act", {"actions": big})
    assert status == 400 and not [p for p, *_ in env.scraper.requests if p.endswith("/act")]
    assert (run.budgets["browse"], run.browser_actions) == before


def test_an_intercept_the_broker_refuses_locally_is_not_charged(env):
    tok = register_then_main(env, prompt_urls=["https://shop.example/"])
    run = env.app.registry.lookup(tok)
    actions = [{"type": "click", "selector": "#" + "x" * 2100} for _ in range(32)]
    status, _ = env.vm(tok, "/v1/scraper/intercept",
                       {"url": "https://shop.example/", "actions": actions})
    assert status == 400
    assert (run.budgets["render"], run.browser_actions) == (0, 0)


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


def test_a_keyed_call_cut_by_the_stop_answers_broker_stopping(env, monkeypatch):
    """ClvdO. The drain clamps a keyed route's deadline to the cut; a call
    ended there is the stop's doing and says so, like every scraper route."""
    tok = env.register()

    def silent(method, url, headers, body, timeout, impersonate):
        time.sleep(timeout)
        raise server.upstream.TransportError(server.upstream.Failure.TIMEOUT)

    env.app.transport = silent
    _stop_soon(env, monkeypatch, budget=1.0, grace=0.2)
    status, reply = env.vm(tok, "/v1/exa/search", {"query": "x"})
    assert (status, reply.get("error", "")[:15]) == (503, "broker stopping"), reply


@pytest.mark.parametrize("reason,cut,relabelled", [
    ("timeout", True, True), ("busy", True, True), ("scraper_down", True, True),
    ("busy", False, False), ("upstream", True, False), ("scraper_error", True, False),
    ("budget", True, False)])
def test_only_a_wait_reason_at_the_cut_is_answered_broker_stopping(env, monkeypatch, reason,
                                                                   cut, relabelled):
    """The one place the stop is named: a reply whose reason says a wait
    ran out (timeout, busy, scraper_down) is `503 broker stopping` when the
    cut has come by the time it is answered; every other reply keeps its
    own status and reason."""
    tok = env.register()

    def fails(run, path, body):
        raise server.RouteError(502, "own failure", reason)

    monkeypatch.setattr(env.app, "_dispatch", fails)
    if cut:
        _stop_soon(env, monkeypatch, budget=0.2, grace=0.2)
    status, reply, _run, why = env.app.handle_vm("POST", "/v1/exa/search", f"Bearer {tok}", {})
    if relabelled:
        assert (status, why, reply["error"][:15]) == (503, "stopping", "broker stopping")
    else:
        assert (status, why, reply["error"]) == (502, reason, "own failure")


def test_a_keyed_timeout_on_its_own_deadline_stays_an_upstream_error(env, monkeypatch):
    """The other side of ClvdO: outside a drain a timeout is the API's."""
    tok = env.register()
    monkeypatch.setattr(config, "KEYED_ROUTE_DEADLINE_S", 0.8)

    def silent(method, url, headers, body, timeout, impersonate):
        time.sleep(timeout)
        raise server.upstream.TransportError(server.upstream.Failure.TIMEOUT)

    env.app.transport = silent
    status, reply = env.vm(tok, "/v1/exa/search", {"query": "x"})
    assert (status, reply["error"]) == (502, "Exa timeout"), reply


# --- review round 7 (PR 54, CodeRabbit) ----------------------------------------------

@pytest.mark.parametrize("why", ["response too large", "network error"])
def test_a_failure_near_the_cut_that_is_not_a_timeout_stays_the_apis(env, monkeypatch, why):
    """CnVmf. Only a timeout the cut clamped is the stop's doing; an answer
    too large, or a reset, that lands just before the cut is the API's."""
    tok = env.register()

    def fails_near_the_cut(method, url, headers, body, timeout, impersonate):
        time.sleep(max(0.0, timeout - 0.4))
        raise server.upstream.TransportError(server.upstream.Failure(why))

    env.app.transport = fails_near_the_cut
    _stop_soon(env, monkeypatch, budget=1.6, grace=0.2)
    status, reply = env.vm(tok, "/v1/exa/search", {"query": "x"})
    assert (status, reply.get("error")) == (502, f"Exa {why}"), reply


def test_a_late_wake_past_the_send_margin_gives_its_pacing_slot_back(env):
    """CnVl-. The wait woke 0.2 s late, too close to the deadline to send:
    the refusal now comes inside pace's rollback, so the next real call is
    not held behind a send that never happened."""
    tok = env.register()
    run = env.app.registry.lookup(tok)
    run.market_last["tradera"] = 100.0      # the last real send
    clock = {"t": 100.0}

    def late_sleep(s):
        clock["t"] += s + 0.2

    ctx = server.upstream.Ctx(run=run, creds=dict(CREDS), transport=env.transport,
                              deadline=102.6, sleep=late_sleep, clock=lambda: clock["t"])
    with pytest.raises(server.RouteError) as e:
        marketplaces.tradera_search(ctx, {"query": "a"})
    assert e.value.status == 504 and env.transport.calls == []
    assert run.market_last["tradera"] == 100.0
    slept: list[float] = []
    ctx2 = server.upstream.Ctx(run=run, creds=dict(CREDS), transport=env.transport,
                               deadline=200.0, sleep=slept.append, clock=lambda: 102.2)
    marketplaces.pace(ctx2, "tradera", "Tradera")
    assert slept == [], f"a call 2.2 s after the last send waited {slept}"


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


def test_a_bounded_save_returns_by_its_deadline(env, monkeypatch):
    real_fdopen = os.fdopen
    release = threading.Event()

    def stalled_fdopen(fd, *a, **kw):
        release.wait(10)
        return real_fdopen(fd, *a, **kw)

    monkeypatch.setattr(server.os, "fdopen", stalled_fdopen)
    env.register()
    t0 = time.monotonic()
    try:
        assert server._save(env.app, time.monotonic() + 0.3) is False
        assert time.monotonic() - t0 < 0.3 + SLACK
    finally:
        release.set()


# Ledger memory (Clvcm). MemoryMax=1G covers two VM slots (docs §2.5); the
# two runs' ledgers may take at most half of it, the rest is request
# buffers and the interpreter.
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


def test_the_ledger_bound_covers_two_slots_inside_the_share():
    """The documented worst case: every URL's text up to LEDGER_MAX_BYTES
    plus LEDGER_URL_OVERHEAD_B for each of LEDGER_MAX_URLS, per run."""
    per_run = config.LEDGER_MAX_BYTES + config.LEDGER_MAX_URLS * config.LEDGER_URL_OVERHEAD_B
    assert 2 * per_run <= 2 * LEDGER_SHARE


@pytest.mark.parametrize("length", [40, 250, urlpolicy.MAX_URL_LEN])
def test_the_per_url_overhead_the_bound_assumes_holds(length):
    """Per URL, beyond its text. urlsplit's lru_cache holds a constant ~128
    recent results (1.5 MB at maximum length), not a per-URL cost, so it is
    filled before measuring."""
    import tracemalloc
    urlpolicy.Ledger().add_urls(_long_urls(10 ** 6, 512, length))
    led = urlpolicy.Ledger()
    urls = _long_urls(0, 20_000 if length < 1000 else 4000, length)
    tracemalloc.start()
    try:
        base = tracemalloc.get_traced_memory()[0]
        led.add_urls(urls)
        retained = tracemalloc.get_traced_memory()[0] - base
    finally:
        tracemalloc.stop()
    overhead = (retained - led.text_bytes) / len(led)
    assert overhead <= config.LEDGER_URL_OVERHEAD_B, overhead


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
    fixed threads, the drain's save, admin requests and a libcurl resolver
    thread per keyed call in flight. Past TasksMax no thread starts at all,
    so a cap above it would cap nothing."""
    slots = len(config.ROUTE_BUDGETS) * config.UPSTREAM_CONCURRENCY
    keyed = len(server.KEYED_ROUTES) * config.UPSTREAM_CONCURRENCY
    fixed = 5             # main, two accept loops, the sweep, the state save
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
