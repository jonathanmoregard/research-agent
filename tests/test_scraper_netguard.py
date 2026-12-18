"""Regression tests for the scraper's SSRF gate (scraper/netguard.py).

The scraper VM sits behind QEMU SLIRP, where 10.0.2.2 is the HOST's
loopback: before this gate, render_page("http://10.0.2.2:<port>/") returned
the body of whatever listened on the host's 127.0.0.1. These tests pin the
invariant "only public unicast destinations", including the indirect
routes: a hostname that resolves to a private address, a redirect chain
that ends (or passes) there, and subresource requests a page makes.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import sys
import time
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "scraper") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scraper"))

# server.py imports playwright at module level; stub it (same pattern as
# test_scraper_intercept.py) so these tests run without a browser.
_pw_sync = types.ModuleType("playwright.sync_api")


class _StubError(Exception):
    pass


_pw_sync.Error = _StubError
_pw_sync.sync_playwright = lambda: (_ for _ in ()).throw(NotImplementedError())
sys.modules.setdefault("playwright", types.ModuleType("playwright"))
sys.modules.setdefault("playwright.sync_api", _pw_sync)
_TOKEN_FILE = REPO_ROOT / "tests" / "_scraper_token_stub"
_TOKEN_FILE.write_text("stub-token-for-tests\n")
os.environ["SCRAPER_TOKEN_FILE"] = str(_TOKEN_FILE)

import netguard  # noqa: E402
import server  # noqa: E402

PUBLIC = "93.184.216.34"


@pytest.mark.parametrize("host", [
    "10.0.2.2",            # SLIRP host gateway == host loopback
    "10.0.2.3",            # SLIRP DNS
    "10.1.2.3",
    "172.16.0.1", "172.31.255.255",
    "192.168.1.1",
    "100.64.0.1",          # CGNAT / tailnet
    "169.254.169.254",     # IMDS
    "127.0.0.1", "127.1", "0x7f000001", "2130706433",
    "0x0a000202",          # 10.0.2.2, hex form chromium accepts
    "012.0.2.2",           # 10.0.2.2, octal first octet
    "0.0.0.0",
    "224.0.0.1",
    "::1", "[::1]",
    "::ffff:10.0.2.2",     # IPv4-mapped
    "::ffff:127.0.0.1",
    "2002:0a00:0202::1",   # 6to4 wrapping 10.0.2.2
    "fc00::1", "fd12:3456::1", "fe80::1", "fec0::2",
    "",
])
def test_private_literals_blocked(host):
    assert netguard.is_blocked_host(host)


@pytest.mark.parametrize("host", [PUBLIC, "1.1.1.1", "2606:4700:4700::1111"])
def test_public_literals_allowed(host):
    assert not netguard.is_blocked_host(host)


def _fake_dns(monkeypatch, answers):
    def fake(host, *a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in answers]
    monkeypatch.setattr(netguard.socket, "getaddrinfo", fake)


def test_hostname_resolving_to_slirp_gateway_blocked(monkeypatch):
    _fake_dns(monkeypatch, ["10.0.2.2"])
    assert netguard.is_blocked_host("innocent.example")


def test_hostname_with_any_private_answer_blocked(monkeypatch):
    _fake_dns(monkeypatch, [PUBLIC, "192.168.0.10"])
    assert netguard.is_blocked_host("mixed.example")


def test_hostname_with_public_answers_allowed(monkeypatch):
    _fake_dns(monkeypatch, [PUBLIC])
    assert not netguard.is_blocked_host("public.example")


def test_unresolvable_hostname_left_to_chromium(monkeypatch):
    def fail(*a, **kw):
        raise socket.gaierror("nx")
    monkeypatch.setattr(netguard.socket, "getaddrinfo", fail)
    assert not netguard.is_blocked_host("nx.example")


@pytest.mark.parametrize("url", [
    "http://10.0.2.2:18777/",
    "https://192.168.0.1/admin",
    "http://[::ffff:10.0.2.2]:8000/",
    "file:///etc/passwd",
    "ftp://example.com/",
    "javascript:alert(1)",
])
def test_url_gate_refuses(url):
    assert netguard.is_blocked_url(url)


def test_http_api_gate_refuses_host_loopback_url():
    # The exact URL shape the live oracle used against the scraper API.
    h = server.Handler.__new__(server.Handler)
    assert h._check_url_host("http://10.0.2.2:18777/") == "host not allowed"
    assert h._check_url_host(f"http://{PUBLIC}/") is None


# --- redirect chains (Playwright does not route redirect hops) -------------

class _Req:
    def __init__(self, url, redirected_from=None):
        self.url, self.redirected_from = url, redirected_from


class _Resp:
    def __init__(self, *chain):
        # chain is first-hop ... final
        req = None
        for u in chain:
            req = _Req(u, req)
        self.request = req


def test_redirect_to_private_detected():
    resp = _Resp(f"http://{PUBLIC}/r", "http://10.0.2.2:18777/")
    assert netguard.blocked_hop(resp, "http://10.0.2.2:18777/") == "http://10.0.2.2:18777/"


def test_redirect_through_private_hop_detected():
    resp = _Resp(f"http://{PUBLIC}/a", "http://127.0.0.1:9091/x", f"http://{PUBLIC}/b")
    assert netguard.blocked_hop(resp, f"http://{PUBLIC}/b") == "http://127.0.0.1:9091/x"


def test_public_redirect_chain_passes():
    resp = _Resp(f"http://{PUBLIC}/a", "https://1.1.1.1/b")
    assert netguard.blocked_hop(resp, "https://1.1.1.1/b") is None
    assert netguard.blocked_hop(None, "about:blank") is None


def test_render_withholds_page_redirected_to_private(monkeypatch):
    """render() end to end on a fake browser: a public URL that 302s to the
    host gateway must raise, not return the gateway's body."""
    final = "http://10.0.2.2:18777/"

    class Page:
        url = final
        def goto(self, url, **kw):
            return _Resp(url, final)
        def wait_for_load_state(self, *a, **kw):
            pass
        def content(self):
            return "CANARY-HOSTLOOP"
        def title(self):
            return ""
        def evaluate(self, *a):
            return "CANARY-HOSTLOOP"

    class Ctx:
        routed = None
        def route(self, pattern, handler):
            Ctx.routed = pattern
        def new_page(self):
            return Page()
        def close(self):
            pass

    class Browser:
        def new_context(self, **kw):
            return Ctx()
        def close(self):
            pass

    class PW:
        chromium = types.SimpleNamespace(launch=lambda **kw: Browser())
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    monkeypatch.setattr(server, "sync_playwright", lambda: PW())
    with pytest.raises(server.BlockedDestination):
        server.render(f"http://{PUBLIC}/redirect", 5000)
    assert Ctx.routed == "**/*", "request guard must be installed on the context"


def test_render_never_hands_a_fragment_to_page_goto(monkeypatch):
    """C1 defence in depth: chromium never sends a fragment, but the page's
    own script reads location.hash, so the scraper strips it itself."""
    seen = []

    class Page:
        url = f"https://{PUBLIC}/p"
        def goto(self, url, **kw):
            seen.append(url)
            resp = _Resp(url)
            resp.status = 200
            return resp
        def wait_for_load_state(self, *a, **kw):
            pass
        def content(self):
            return ""
        def title(self):
            return ""
        def evaluate(self, *a):
            return ""

    class Ctx:
        def route(self, pattern, handler):
            pass
        def new_page(self):
            return Page()
        def close(self):
            pass

    class Browser:
        def new_context(self, **kw):
            return Ctx()
        def close(self):
            pass

    class PW:
        chromium = types.SimpleNamespace(launch=lambda **kw: Browser())
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    monkeypatch.setattr(server, "sync_playwright", lambda: PW())
    monkeypatch.setattr(server, "page_links", lambda page: [])
    server.render(f"https://{PUBLIC}/p?x=1#{'A' * 2000}", 5000)
    assert seen == [f"https://{PUBLIC}/p?x=1"]


def _intercept_nav_gate(monkeypatch, nav_policy):
    """The nav_allowed that intercept() installs for this policy argument."""
    class Browser:
        def new_context(self, **kw):
            return types.SimpleNamespace(new_page=lambda: types.SimpleNamespace(
                                             url="", on=lambda event, cb: None),
                                         close=lambda: None)
        def close(self):
            pass

    class PW:
        chromium = types.SimpleNamespace(launch=lambda **kw: Browser())
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    class _Stop(Exception):
        pass

    seen = {}

    def spy(ctx, **kw):
        seen.update(kw)
        raise _Stop

    monkeypatch.setattr(server, "sync_playwright", lambda: PW())
    monkeypatch.setattr(server, "install_request_guard", spy)
    with pytest.raises(_Stop):
        server.intercept("https://shop.test/p", [], [".*"], 1000, nav_policy)
    return seen["nav_allowed"]


def test_an_intercept_without_a_policy_is_gated_empty(monkeypatch):
    # There is no ungated intercept: a missing policy is an empty one.
    pred = _intercept_nav_gate(monkeypatch, None)
    assert pred is not None and not pred("https://other-site.test/a")


def test_broker_intercept_with_an_empty_policy_fails_closed(monkeypatch):
    pred = _intercept_nav_gate(monkeypatch, {})
    assert pred is not None and not pred("https://other-site.test/a")
    pred = _intercept_nav_gate(monkeypatch, {"urls": ["https://other-site.test/a"]})
    assert pred("https://other-site.test/a")


# --- per-request guard ------------------------------------------------------

class _Route:
    def __init__(self, url):
        self.request = types.SimpleNamespace(url=url)
        self.outcome = None
    def abort(self, reason=None):
        # A refused navigation is aborted as ERR_ABORTED: chromium keeps the
        # current page and Playwright learns the navigation ended. A blocked
        # destination is ERR_BLOCKED_BY_CLIENT.
        self.outcome = "refused" if reason == "aborted" else "abort"
    def continue_(self):
        self.outcome = "continue"
    def fulfill(self, status=200, body=""):
        # A local 204 kept the page too, but chromium drops that navigation
        # without telling Playwright: the click that caused it hung.
        self.outcome = "fulfill"


@pytest.fixture
def guard():
    holder = {}
    ctx = types.SimpleNamespace(route=lambda pattern, h: holder.update(h=h, p=pattern))
    netguard.install_request_guard(ctx)
    assert holder["p"] == "**/*"
    return holder["h"]


@pytest.mark.parametrize("url,outcome", [
    ("http://10.0.2.2:8762/api", "abort"),        # page JS -> host service
    ("ws://10.0.2.2:9091/", "abort"),
    ("http://192.168.1.1/", "abort"),
    ("file:///etc/scraper/token", "abort"),
    (f"https://{PUBLIC}/img.png", "continue"),
    ("data:image/png;base64,AAAA", "continue"),
    ("blob:https://x.example/uuid", "continue"),
])
def test_request_guard(guard, url, outcome):
    r = _Route(url)
    guard(r)
    assert r.outcome == outcome


class _NavRequest:
    """Shaped like playwright's Request (1.64): `.frame` raises for a service
    worker request AND for a navigation issued before its frame's page
    exists — a popup's first navigation (window.open, target=_blank)."""

    def __init__(self, url, *, nav=True, main=True, method="GET", frameless=False,
                 service_worker=False, page=None):
        self.url = url
        self.method = method
        self._nav = nav
        self._frameless = frameless
        self._parent = None if main else object()
        self.service_worker = object() if service_worker else None
        self._page = page

    def is_navigation_request(self):
        return self._nav

    @property
    def frame(self):
        if self._frameless:
            raise RuntimeError("Frame for this navigation request is not available")
        return types.SimpleNamespace(parent_frame=self._parent, page=self._page)


def _nav_guard(allowed):
    holder = {}
    ctx = types.SimpleNamespace(route=lambda pattern, h: holder.update(h=h))
    netguard.install_request_guard(ctx, nav_allowed=lambda u: u in allowed)
    return holder["h"]


SEEN = f"https://{PUBLIC}/seen"


@pytest.mark.parametrize("request_,outcome", [
    (_NavRequest(SEEN), "continue"),
    (_NavRequest(f"https://{PUBLIC}/?k=leak"), "refused"),        # click/JS nav to unseen URL
    (_NavRequest(SEEN, method="POST"), "refused"),                # form POST carries typed data
    (_NavRequest(f"https://{PUBLIC}/?k=leak", main=False), "continue"),  # iframe: author's choice
    (_NavRequest(f"https://{PUBLIC}/x.js", nav=False), "continue"),      # subresource
    # A popup's first navigation has no frame yet: it is a top-level
    # navigation, gated like any other (real chromium: window.open, noopener,
    # <a target=_blank>, <form method=POST target=_blank>).
    (_NavRequest(f"https://{PUBLIC}/?k=leak", frameless=True), "refused"),
    (_NavRequest(SEEN, frameless=True), "continue"),
    (_NavRequest(SEEN, frameless=True, method="POST"), "refused"),
    (_NavRequest(f"https://{PUBLIC}/?k=leak", frameless=True, method="POST"), "refused"),
    # Frameless and not a navigation (a service worker's own fetch): not gated.
    (_NavRequest(f"https://{PUBLIC}/sw", frameless=True, nav=False, service_worker=True),
     "continue"),
    (_NavRequest(f"https://{PUBLIC}/sw", frameless=True, service_worker=True), "continue"),
    (_NavRequest("http://10.0.2.2:8762/"), "abort"),              # SSRF guard still applies
])
def test_navigation_gate(request_, outcome):
    allowed = {SEEN, "http://10.0.2.2:8762/"}
    r = _Route(request_.url)
    r.request = request_
    _nav_guard(allowed)(r)
    assert r.outcome == outcome


def test_a_blocked_destination_is_not_mistaken_for_a_refused_navigation():
    # The SSRF abort keeps its own error; only the nav gate's refusal is ERR_ABORTED.
    reasons = []
    r = _Route("http://10.0.2.2:8762/")
    r.abort = reasons.append
    r.request = _NavRequest(r.request.url)
    _nav_guard({"http://10.0.2.2:8762/"})(r)
    assert reasons == ["blockedbyclient"]


# --- a refused navigation must not stall the wait for a load state ----------
# Real chromium-1248, raw CDP: a navigation refused while the document is
# still parsing (an inline script setting location) leaves that document
# with no DOMContentLoaded or load event at all; page.goto(wait_until=
# "domcontentloaded") ran to its timeout. Before the nav gate that
# navigation was simply followed. The guard's own decisions say which
# document is stalled (netguard.LoadWatch); the document is never read.

# Playwright's TimeoutError, which netguard matches by name.
_PWTimeoutError = type("TimeoutError", (Exception,), {})
LEDGERED = f"https://{PUBLIC}/ledgered"
LEDGERED_Y = f"https://{PUBLIC}/y"
OFF = "https://1.1.1.1/?k=ONLOAD"      # another site, never ledgered


class _GatedPage:
    """A page behind the real guard. Navigations go through the installed
    route handler; a permitted goto commits (framenavigated). The load-state
    wait resolves on call number `lifecycle_after`, or never (None);
    `during_wait[n]` runs inside wait call n (an event the page dispatches
    while the wait blocks)."""

    def __init__(self, lifecycle_after=None):
        self.url = "about:blank"
        self.main_frame = types.SimpleNamespace(parent_frame=None, page=self)
        self.lifecycle_after = lifecycle_after
        self.listeners = []
        self.waits = []
        self.during_wait = {}
        self.gotos = []
        self.handler = None
        self.after_commit = None   # the new document's inline script

    def on(self, event, cb):
        if event == "framenavigated":
            self.listeners.append(cb)

    def commit(self, url, frame=None):
        """framenavigated, as Playwright fires it: for a new document AND
        for a same-document navigation (pushState, replaceState, #hash)."""
        self.url = url
        for cb in self.listeners:
            cb(frame or self.main_frame)

    def navigate(self, url, method="GET", frameless=False, page=None):
        """A top-level navigation request reaching the guard; its outcome."""
        r = _Route(url)
        r.request = _NavRequest(url, method=method, frameless=frameless, page=page or self)
        self.handler(r)
        return r.outcome

    def goto(self, url, **kw):
        self.gotos.append((url, kw))
        if self.navigate(url) == "continue":
            self.commit(url)
            if self.after_commit:
                self.after_commit(self)
        return "RESP"

    def wait_for_load_state(self, state, timeout):
        self.waits.append((state, timeout))
        if len(self.waits) in self.during_wait:
            self.during_wait[len(self.waits)](self)
        if self.lifecycle_after is not None and len(self.waits) >= self.lifecycle_after:
            return
        time.sleep(timeout / 1000)
        raise _PWTimeoutError(f"Timeout {timeout}ms exceeded.")

    def evaluate(self, js, *a):
        if js == "document.readyState":
            # readyState is no witness: a same-document navigation or a
            # hanging subresource made it lie both ways (R15 review).
            raise AssertionError("the load wait read the document")
        return []


def _gate(page, allowed=(LEDGERED, LEDGERED_Y)):
    holder = {}
    ctx = types.SimpleNamespace(route=lambda pattern, h: holder.update(h=h))
    watch = netguard.LoadWatch(page)
    netguard.install_request_guard(ctx, nav_allowed=lambda u: u in allowed, watch=watch)
    page.handler = holder["h"]
    return watch


def _stalled_page(**kw):
    """On LEDGERED, whose inline script navigated off-ledger while parsing."""
    page = _GatedPage(**kw)
    watch = _gate(page)
    page.goto(LEDGERED)
    assert page.navigate(OFF) == "refused" and watch.stalled
    page.waits.clear()
    return page, watch


def test_only_a_permitted_navigation_at_the_guard_ends_a_stall():
    page = _GatedPage()
    watch = _gate(page)
    page.goto(LEDGERED)
    assert not watch.stalled
    assert page.navigate(OFF) == "refused"
    assert watch.stalled
    page.commit(LEDGERED, frame=types.SimpleNamespace(parent_frame=object()))   # an iframe
    assert watch.stalled
    page.commit(LEDGERED + "/x")      # history.replaceState: same document, still stalled
    assert watch.stalled
    assert page.navigate(LEDGERED_Y) == "continue"                              # a new document
    assert not watch.stalled


def test_a_permitted_navigation_that_starts_ends_the_stall():
    page, watch = _stalled_page()
    assert page.navigate(LEDGERED) == "continue"     # requested, not committed yet
    assert not watch.stalled


@pytest.mark.parametrize("kw", [{"frameless": True}, {"page": object()}])
def test_another_pages_refusal_does_not_stall_this_one(kw):
    # A popup's first navigation (frameless) or any other page's.
    page = _GatedPage()
    watch = _gate(page)
    page.goto(LEDGERED)
    assert page.navigate(OFF, **kw) == "refused"
    assert not watch.stalled


@pytest.mark.parametrize("state", ["domcontentloaded", "load"])
def test_a_stalled_document_ends_the_wait_at_once(state):
    # The refusal may land before the wait starts: a click returns ~2 ms
    # after the self-refusal of the page it opened (real chromium-1248), so
    # [click, wait_for_load_state] must not wait for an event that never comes.
    page, watch = _stalled_page()
    t0 = time.monotonic()
    netguard.wait_for_load(page, state, 30000, watch)
    assert time.monotonic() - t0 < 0.05
    assert page.waits == []


def test_a_refusal_during_the_wait_ends_it_within_a_slice():
    page = _GatedPage()
    watch = _gate(page)
    page.goto(LEDGERED)
    page.during_wait[1] = lambda p: p.navigate(OFF)
    t0 = time.monotonic()
    netguard.wait_for_load(page, "domcontentloaded", 30000, watch)
    assert len(page.waits) == 1
    assert time.monotonic() - t0 < 0.5


@pytest.mark.parametrize("timeout_ms", [80, 150])
def test_a_refusal_during_the_last_slice_ends_the_wait_not_a_timeout(timeout_ms):
    """The refusal lands while the final slice runs (one slice for 80 ms,
    the second of two for 150 ms): the wait ends as a stall, never as a
    timeout the stall rule exists to prevent."""
    page = _GatedPage()
    watch = _gate(page)
    page.goto(LEDGERED)
    last = 1 if timeout_ms <= netguard._LOAD_SLICE_MS else 2
    page.during_wait[last] = lambda p: p.navigate(OFF)
    netguard.wait_for_load(page, "domcontentloaded", timeout_ms, watch)
    assert len(page.waits) == last


def test_a_same_document_navigation_does_not_unstall_the_wait():
    # R15 HIGH: location.href = off-ledger (refused), then replaceState 50 ms
    # later. Playwright fires framenavigated for it; the document is the same
    # stalled one, and the open ran to its timeout.
    page, watch = _stalled_page()
    page.commit(LEDGERED + "/x")
    t0 = time.monotonic()
    netguard.wait_for_load(page, "domcontentloaded", 30000, watch)
    assert time.monotonic() - t0 < 0.5


def test_goto_commits_then_waits_without_stalling_on_a_refusal():
    page = _GatedPage()
    watch = _gate(page)
    page.after_commit = lambda p: p.navigate(OFF)    # inline script, refused
    t0 = time.monotonic()
    assert netguard.goto(page, LEDGERED, "domcontentloaded", 30000, watch) == "RESP"
    assert time.monotonic() - t0 < 0.5
    assert page.gotos == [(LEDGERED, {"wait_until": "commit", "timeout": 30000})]


def test_an_earlier_refusal_does_not_vouch_for_the_next_document():
    # M1: act = [a refused click, goto Y]; Y loads slowly (deferred scripts).
    # The goto must wait for Y's DOMContentLoaded.
    page, watch = _stalled_page(lifecycle_after=3)
    netguard.goto(page, LEDGERED_Y, "domcontentloaded", 30000, watch)
    assert page.url == LEDGERED_Y and not watch.stalled
    assert len(page.waits) == 3


def test_a_permitted_navigation_in_flight_is_waited_for():
    # M2: refusal on A, then a permitted navigation to B starts (slow first
    # byte); the wait must follow B's lifecycle.
    page, watch = _stalled_page(lifecycle_after=3)
    assert page.navigate(LEDGERED_Y) == "continue"   # B requested, not committed
    netguard.wait_for_load(page, "load", 30000, watch)
    assert len(page.waits) == 3


def test_without_a_refusal_the_lifecycle_alone_decides():
    page = _GatedPage()
    watch = _gate(page)
    page.goto(LEDGERED)
    with pytest.raises(_PWTimeoutError):
        netguard.wait_for_load(page, "domcontentloaded", 600, watch)


def test_a_refusal_does_not_cut_a_networkidle_wait():
    # chromium still reports networkidle for a stalled document (plain
    # wait_for_load_state("networkidle") returned at 0.51 s, chromium-1248);
    # cutting it would end an intercept's wait for the page's XHRs.
    page, watch = _stalled_page(lifecycle_after=3)
    netguard.wait_for_load(page, "networkidle", 30000, watch)
    assert len(page.waits) == 3


def test_a_wait_failure_that_is_not_a_timeout_is_raised_at_once():
    page = _GatedPage()
    watch = _gate(page)
    page.goto(LEDGERED)
    page.wait_for_load_state = lambda state, timeout: (_ for _ in ()).throw(
        RuntimeError("Target page, context or browser has been closed"))
    t0 = time.monotonic()
    with pytest.raises(RuntimeError):
        netguard.wait_for_load(page, "domcontentloaded", 30000, watch)
    assert time.monotonic() - t0 < 0.5


def test_a_navigation_refused_during_load_does_not_stall_intercept(monkeypatch):
    """intercept() end to end on a fake browser: the page's inline script
    navigates off-ledger while parsing, the gate refuses it, and chromium
    never reports DOMContentLoaded. Both the goto and a later
    wait_for_load_state action used to run to their timeouts."""
    start = LEDGERED
    holder = {}

    class Page(_GatedPage):
        def goto(self, url, **kw):
            super().goto(url, **kw)
            return _Resp(url)

    class Ctx:
        def route(self, pattern, handler):
            holder["page"].handler = handler
        def new_page(self):
            holder["page"] = Page()
            holder["page"].after_commit = lambda p: holder.update(outcome=p.navigate(OFF))
            return holder["page"]
        def close(self):
            pass

    class Browser:
        def new_context(self, **kw):
            return Ctx()
        def close(self):
            pass

    class PW:
        chromium = types.SimpleNamespace(launch=lambda **kw: Browser())
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    monkeypatch.setattr(server, "sync_playwright", lambda: PW())
    t0 = time.monotonic()
    out = server.intercept(start, [{"type": "wait_for_load_state"}], [".*"], 20000,
                           {"urls": []})
    assert time.monotonic() - t0 < 2
    assert holder["outcome"] == "refused"
    assert out["blocked_navigation"] == OFF


def test_no_predicate_keeps_navigation_ungated(guard):
    r = _Route(f"https://{PUBLIC}/?k=anything")
    r.request = _NavRequest(r.request.url)
    guard(r)
    assert r.outcome == "continue"


def test_every_blocked_net_is_actually_rejected():
    # Guard against a typo'd or dead entry: the first address of every
    # listed net is refused.
    for net in netguard.BLOCKED_NETS:
        assert netguard.is_blocked_ip(net.network_address), net
    assert not netguard.is_blocked_ip(ipaddress.ip_address(PUBLIC))


# --- typed text bound -------------------------------------------------------

CANARY = "canary" + "0a1b2c3d" * 4


@pytest.mark.parametrize("texts,ok", [
    (["usb-c kabel"], True),
    (["Pippi Långstrump", "Stockholm"], True),
    ([CANARY], False),
    (["x" * 33], False),
    (["word " * 21], False),                 # >100 chars in one fill
    (["a" * 60, "b" * 30 + " " + "c" * 20], False),  # split across fills
])
def test_typed_text_bound(texts, ok):
    import urlpolicy
    assert (urlpolicy.typed_text_error(texts) is None) is ok


def test_session_actions_refuse_key_shaped_fill():
    import sessions
    fill = {"type": "fill", "target": {"ref": "e1"}, "text": CANARY}
    assert sessions.validate_actions([fill]) is not None
    fill["text"] = "solkräm"
    assert sessions.validate_actions([fill]) is None
    press = {"type": "press", "target": {"ref": "e1"}, "key": "x" * 40}
    assert "key name" in sessions.validate_actions([press])


def test_intercept_actions_refuse_key_shaped_fill():
    err = server._validate_intercept_inputs(
        "https://x.example/",
        [{"type": "fill", "selector": "#q", "text": CANARY}],
        [], 30000,
    )
    assert err is not None and "typed" in err
    ok = server._validate_intercept_inputs(
        "https://x.example/",
        [{"type": "fill", "selector": "#q", "text": "acme"},
         {"type": "press", "selector": "#q", "key": "Enter"}],
        [], 30000,
    )
    assert ok is None


def test_every_browser_context_blocks_service_workers():
    # G6: context.route does not see requests a service worker serves.
    # Real-chromium check (allow vs block) lives in the local probe; this
    # pins that no new_context call forgets the flag.
    for name in ("server.py", "sessions.py"):
        src = (REPO_ROOT / "scraper" / name).read_text()
        chunks = src.split("new_context(")[1:]
        assert chunks, name
        for body in chunks:
            call = body[:body.index("new_page()")]
            assert 'service_workers="block"' in call, (name, call[:200])


def test_render_has_no_nav_gate_but_intercept_and_sessions_do():
    src = (REPO_ROOT / "scraper" / "server.py").read_text()
    render_src = src[src.index("def render("):src.index("class Handler")]
    intercept_src = src[src.index("def intercept("):src.index("def render(")]
    assert "install_request_guard(ctx)" in render_src
    assert "nav_allowed=" in intercept_src
    assert "nav_allowed=" in (REPO_ROOT / "scraper" / "sessions.py").read_text()
