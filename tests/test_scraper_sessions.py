"""Tests for scraper/sessions.py — session lifecycle, caps, TTL, artifacts.

Playwright is never imported: BrowserWorker takes an injectable
browser_factory; tests pass _FakeBrowser recording calls.

Use:
    uv run python3 tests/test_scraper_sessions.py
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "scraper") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scraper"))

from sessions import (  # noqa: E402
    ArtifactStore,
    BrowserWorker,
    MAX_ARTIFACTS_PER_RUN,
    MAX_SESSIONS,
    MAX_SESSIONS_PER_RUN,
    validate_actions,
    validate_artifact_name,
    validate_run_id,
)


RUN = "a" * 32
OTHER_RUN = "b" * 32


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        print(f"FAIL: {msg}", file=sys.stderr)
        sys.exit(1)


class _FakePage:
    def __init__(self):
        self.calls = []
        self.url = "https://x.test/"
    def goto(self, url, **kw): self.calls.append(("goto", url)); self.url = url
    def wait_for_load_state(self, state, **kw): pass
    def on(self, event, cb): pass
    def title(self): return "fake title"
    def screenshot(self, **kw): self.calls.append(("screenshot", kw)); return b"\x89PNG-fake"
    def click(self, sel, **kw): self.calls.append(("click", sel))
    def fill(self, sel, text, **kw): self.calls.append(("fill", sel, text))
    def press(self, sel, key, **kw): self.calls.append(("press", sel, key))
    def hover(self, sel, **kw): self.calls.append(("hover", sel))
    def wait_for_selector(self, sel, **kw): self.calls.append(("wait_for_selector", sel))
    def wait_for_timeout(self, ms): self.calls.append(("wait_ms", ms))
    def locator(self, sel): return _FakeLocator(self, sel)
    class _Mouse:
        def __init__(self, page): self.page = page
        def down(self): self.page.calls.append(("mouse.down",))
        def up(self): self.page.calls.append(("mouse.up",))
        def move(self, x, y, steps=1): self.page.calls.append(("mouse.move", x, y, steps))
        def wheel(self, dx, dy): self.page.calls.append(("wheel", dx, dy))
        def click(self, x, y): self.page.calls.append(("mouse.click", x, y))
    @property
    def mouse(self): return _FakePage._Mouse(self)


class _FakeLocator:
    def __init__(self, page, sel): self.page, self.sel = page, sel
    def bounding_box(self): return {"x": 10, "y": 20, "width": 100, "height": 50}
    def aria_snapshot(self, **kw): return "- button \"Go\" [ref=e2]"
    def click(self, **kw): self.page.calls.append(("click", self.sel))
    def fill(self, text, **kw): self.page.calls.append(("fill", self.sel, text))
    def press(self, key, **kw): self.page.calls.append(("press", self.sel, key))
    def hover(self, **kw): self.page.calls.append(("hover", self.sel))


class _FakeContext:
    def new_page(self): return _FakePage()
    def route(self, pattern, handler): self.routed = (pattern, handler)
    def close(self): pass


class _FakeBrowser:
    def __init__(self): self.closed = False
    def new_context(self, **kw): return _FakeContext()
    def close(self): self.closed = True


_made = []
def _fake_factory():
    b = _FakeBrowser(); _made.append(b); return b


def _worker():
    w = BrowserWorker(browser_factory=_fake_factory, idle_ttl_s=9999)
    w.start()
    return w


# ----- validation -----

def test_validate_actions_ok():
    acts = [
        {"type": "goto", "url": "https://a.test/"},
        {"type": "click", "target": {"selector": "#b"}},
        {"type": "fill", "target": {"selector": "#q"}, "text": "hi"},
        {"type": "drag", "from": {"x": 1, "y": 2}, "to": {"x": 9, "y": 9},
         "steps": 5, "hold_ms": 100},
        {"type": "scroll", "dy": 300},
        {"type": "wait_ms", "ms": 50},
    ]
    _assert(validate_actions(acts) is None, f"valid actions rejected: {validate_actions(acts)}")

def test_validate_actions_unknown_type():
    _assert(validate_actions([{"type": "explode"}]) is not None, "unknown type accepted")

def test_validate_actions_too_many():
    _assert(validate_actions([{"type": "wait_ms", "ms": 1}] * 21) is not None,
            "21 actions accepted (cap is 20)")

def test_validate_actions_drag_missing_to():
    _assert(validate_actions([{"type": "drag", "from": {"x": 1, "y": 1}}]) is not None,
            "drag without 'to' accepted")

def test_validate_names():
    _assert(validate_artifact_name("login-page_1"), "good name rejected")
    _assert(not validate_artifact_name("../etc/passwd"), "traversal name accepted")
    _assert(not validate_artifact_name(""), "empty name accepted")
    _assert(not validate_artifact_name("x" * 65), "long name accepted")
    _assert(validate_run_id("a" * 32), "good run_id rejected")
    _assert(not validate_run_id("A" * 32), "uppercase run_id accepted")
    _assert(not validate_run_id("short"), "short run_id accepted")


# ----- session lifecycle -----

def test_open_act_screenshot_close():
    w = _worker()
    try:
        out = w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN})
        _assert(out["session_id"], "no session_id")
        _assert(out["screenshot_b64"], "no screenshot")
        _assert("ref=e2" in out["snapshot"], "no snapshot")
        sid = out["session_id"]
        out2 = w.submit({"op": "act", "session_id": sid, "run_id": RUN, "actions": [
            {"type": "click", "target": {"selector": "#b"}},
            {"type": "drag", "from": {"x": 1, "y": 1}, "to": {"x": 5, "y": 5}},
        ]})
        _assert(out2["screenshot_b64"], "act returned no screenshot")
        out3 = w.submit({"op": "screenshot", "session_id": sid, "run_id": RUN})
        _assert(out3["screenshot_b64"], "screenshot op failed")
        w.submit({"op": "close", "session_id": sid, "run_id": RUN})
        try:
            w.submit({"op": "act", "session_id": sid, "run_id": RUN, "actions": []})
            _assert(False, "closed session still usable")
        except RuntimeError as e:
            _assert("unknown or expired session" in str(e), f"wrong error: {e}")
    finally:
        w.shutdown()

def test_session_cap():
    w = _worker()
    try:
        sids = [w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN})["session_id"]
                for _ in range(MAX_SESSIONS_PER_RUN)]
        try:
            w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN})
            _assert(False, "per-run cap not enforced")
        except RuntimeError as e:
            _assert("per run" in str(e), f"wrong error: {e}")
        # Another run still gets its own slots, up to the global cap.
        others = []
        for i in range(MAX_SESSIONS - MAX_SESSIONS_PER_RUN):
            run = f"{i:x}" * 32
            others.append((run, w.submit({"op": "open", "url": "https://x.test/",
                                          "run_id": run[:32]})["session_id"]))
        try:
            w.submit({"op": "open", "url": "https://x.test/", "run_id": "f" * 32})
            _assert(False, "global cap not enforced")
        except RuntimeError as e:
            _assert("session limit" in str(e), f"wrong error: {e}")
        for s in sids:
            w.submit({"op": "close", "session_id": s, "run_id": RUN})
        for run, s in others:
            w.submit({"op": "close", "session_id": s, "run_id": run[:32]})
    finally:
        w.shutdown()

def test_idle_ttl_sweep():
    w = BrowserWorker(browser_factory=_fake_factory, idle_ttl_s=0.05)
    w.start()
    try:
        sid = w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN})["session_id"]
        time.sleep(0.15)
        w.submit({"op": "sweep"})
        try:
            w.submit({"op": "act", "session_id": sid, "run_id": RUN, "actions": []})
            _assert(False, "expired session survived sweep")
        except RuntimeError:
            pass
    finally:
        w.shutdown()


# ----- artifact store -----

def test_artifact_caps():
    st = ArtifactStore()
    run = "a" * 32
    for i in range(MAX_ARTIFACTS_PER_RUN):
        st.add(run, f"s{i}", b"png-bytes", "image/png")
    try:
        st.add(run, "one-too-many", b"x", "image/png")
        _assert(False, "artifact count cap not enforced")
    except RuntimeError as e:
        _assert("artifact limit" in str(e), f"wrong error: {e}")
    got = st.take(run)
    _assert(len(got) == MAX_ARTIFACTS_PER_RUN, "take returned wrong count")
    _assert(got[0]["name"].endswith(".png"), "extension not appended")
    _assert(st.take(run) == [], "take did not clear")

def test_artifact_dedup_name():
    st = ArtifactStore()
    run = "b" * 32
    st.add(run, "shot", b"1", "image/png")
    try:
        st.add(run, "shot", b"2", "image/png")
        _assert(False, "duplicate name accepted")
    except RuntimeError:
        pass


# ----- regression: browser leak on failed open -----

class _FailingPage(_FakePage):
    """Page whose goto always raises."""
    def goto(self, url, **kw):
        raise RuntimeError("simulated goto failure")


class _FailingContext:
    def new_page(self): return _FailingPage()
    def route(self, pattern, handler): pass
    def close(self): pass


class _FailingBrowser(_FakeBrowser):
    def new_context(self, **kw): return _FailingContext()


_failing_made = []
_ok_made = []

def _mixed_factory():
    """First call returns a failing browser; subsequent calls return normal ones."""
    if not _failing_made:
        b = _FailingBrowser(); _failing_made.append(b); return b
    b = _FakeBrowser(); _ok_made.append(b); return b


def test_browser_leak_on_failed_open():
    """goto failure must not leak the session slot or the browser."""
    w = BrowserWorker(browser_factory=_mixed_factory, idle_ttl_s=9999)
    _failing_made.clear(); _ok_made.clear()
    w.start()
    try:
        # First open must raise
        raised = False
        try:
            w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN})
        except RuntimeError as e:
            raised = True
            _assert("simulated goto failure" in str(e), f"unexpected error: {e}")
        _assert(raised, "_open did not raise on goto failure")

        # The failing browser must have been closed
        _assert(len(_failing_made) == 1, "failing browser not created")
        _assert(_failing_made[0].closed, "failing browser not closed after error")

        # Both session slots must be free: open the per-run maximum again
        sids = []
        for _ in range(MAX_SESSIONS_PER_RUN):
            out = w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN})
            sids.append(out["session_id"])
        _assert(len(sids) == MAX_SESSIONS_PER_RUN, "could not open sessions after failed open")
        for sid in sids:
            w.submit({"op": "close", "session_id": sid, "run_id": RUN})
    finally:
        w.shutdown()


# ----- act budget (review fix: bounded per-call execution) -----

def test_act_budget_exceeded():
    """An exhausted act budget must fail before running the action."""
    w = BrowserWorker(browser_factory=_fake_factory, idle_ttl_s=9999,
                      act_budget_ms=0)
    w.start()
    try:
        sid = w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN})["session_id"]
        try:
            w.submit({"op": "act", "session_id": sid, "run_id": RUN, "actions": [
                {"type": "click", "target": {"selector": "#b"}},
            ]})
            _assert(False, "act with exhausted budget did not raise")
        except RuntimeError as e:
            _assert("act budget exceeded" in str(e), f"wrong error: {e}")
    finally:
        w.shutdown()


def test_act_timeout_clamped_to_remaining_budget():
    """Per-action timeout passed to _do never exceeds the remaining budget,
    and wait_ms sleeps are clamped to it too."""
    budget_ms = 5000
    w = BrowserWorker(browser_factory=_fake_factory, idle_ttl_s=9999,
                      act_budget_ms=budget_ms)
    calls = []
    orig_do = w._do
    def _spy_do(s, a, timeout):
        calls.append((a["type"], a.get("ms"), timeout))
        orig_do(s, a, timeout)
    w._do = _spy_do
    w.start()
    try:
        sid = w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN})["session_id"]
        out = w.submit({"op": "act", "session_id": sid, "run_id": RUN, "actions": [
            {"type": "click", "target": {"selector": "#b"}},
            {"type": "wait_ms", "ms": 30000},
        ], "timeout_ms": 30000})
        _assert(out["screenshot_b64"], "act returned no screenshot")
        _assert(len(calls) == 2, f"expected 2 _do calls, got {calls}")
        for typ, _ms, timeout in calls:
            _assert(0 < timeout <= budget_ms,
                    f"{typ}: per-action timeout {timeout} exceeds "
                    f"remaining budget ({budget_ms}ms cap)")
        wait_ms = calls[1][1]
        _assert(wait_ms is not None and wait_ms <= budget_ms,
                f"wait_ms sleep {wait_ms} not clamped to remaining budget")
    finally:
        w.shutdown()


# ----- run binding, nav gate, snapping (docs/egress-broker.md §4) -----

def test_session_ops_refuse_another_run():
    w = _worker()
    try:
        sid = w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN})["session_id"]
        for op in ("act", "screenshot", "save_artifact", "close"):
            cmd = {"op": op, "session_id": sid, "run_id": OTHER_RUN,
                   "actions": [], "name": "n"}
            try:
                w.submit(cmd)
                _assert(False, f"{op} accepted another run")
            except RuntimeError as e:
                _assert(str(e).startswith("SessionForbidden"), f"{op}: wrong error {e}")
        w.submit({"op": "close", "session_id": sid, "run_id": RUN})
    finally:
        w.shutdown()


def test_unbound_session_serves_a_caller_that_names_no_run():
    """A legacy-path session opened with no run (§12.4): main's semantics,
    no run check. This is what keeps an in-flight legacy browse alive across
    the scraper roll, and PR 4 deletes it with the :8123 route."""
    w = _worker()
    try:
        sid = w.submit({"op": "open", "url": "https://x.test/"})["session_id"]
        for op in ("act", "screenshot", "close"):
            w.submit({"op": op, "session_id": sid, "actions": []})
    finally:
        w.shutdown()


def test_bound_session_refuses_a_caller_that_names_no_run():
    """The flip side, and the security half: tolerating unbound sessions must
    not let an unnamed caller drive a BOUND (broker) session."""
    w = _worker()
    try:
        sid = w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN})["session_id"]
        for op in ("act", "screenshot", "save_artifact", "close"):
            try:
                w.submit({"op": op, "session_id": sid, "actions": [], "name": "n"})
                _assert(False, f"{op} accepted a caller naming no run")
            except RuntimeError as e:
                _assert(str(e).startswith("SessionForbidden"), f"{op}: wrong error {e}")
        w.submit({"op": "close", "session_id": sid, "run_id": RUN})
    finally:
        w.shutdown()


def test_unbound_session_artifact_is_bucketed_under_the_request_run():
    """An unbound session has no run of its own, so the request names the
    bucket — otherwise a legacy save_screenshot would store under "" and the
    /artifacts/<32 hex> pull could never reach it (silent artifact loss at
    the roll, which a 200 would hide)."""
    store = ArtifactStore()
    w = BrowserWorker(browser_factory=_fake_factory, idle_ttl_s=9999, artifacts=store)
    w.start()
    try:
        sid = w.submit({"op": "open", "url": "https://x.test/"})["session_id"]
        w.submit({"op": "save_artifact", "session_id": sid,
                  "run_id": OTHER_RUN, "name": "shot"})
        _assert(len(store.take(OTHER_RUN)) == 1,
                "legacy artifact not stored under the requesting run")
    finally:
        w.shutdown()


def test_save_artifact_keys_by_session_run():
    store = ArtifactStore()
    w = BrowserWorker(browser_factory=_fake_factory, idle_ttl_s=9999, artifacts=store)
    w.start()
    try:
        sid = w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN})["session_id"]
        w.submit({"op": "save_artifact", "session_id": sid, "run_id": RUN, "name": "shot"})
        # The other run's bucket first: a take that drained every bucket
        # would empty it before it was read.
        _assert(store.take(OTHER_RUN) == [], "artifact leaked to another run")
        _assert(len(store.take(RUN)) == 1, "artifact not stored under the session's run")
    finally:
        w.shutdown()


class _RecordingContext(_FakeContext):
    def __init__(self, kw): self.kw = kw


class _RecordingBrowser(_FakeBrowser):
    contexts = []
    def new_context(self, **kw):
        c = _RecordingContext(kw); _RecordingBrowser.contexts.append(c); return c


def test_open_blocks_service_workers_and_installs_nav_gate():
    _RecordingBrowser.contexts.clear()
    w = BrowserWorker(browser_factory=_RecordingBrowser, idle_ttl_s=9999)
    w.start()
    try:
        out = w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN,
                        "viewport": {"width": 333, "height": 333},
                        "nav_policy": {"urls": ["https://seen.test/a"]}})
        ctx = _RecordingBrowser.contexts[-1]
        _assert(ctx.kw.get("service_workers") == "block", f"kwargs {ctx.kw}")
        _assert(ctx.kw.get("viewport") == {"width": 1280, "height": 800},
                f"viewport not snapped: {ctx.kw}")
        _assert(ctx.routed[0] == "**/*", "request guard not installed")
        _assert("links" in out, "open observation lacks links[]")
    finally:
        w.shutdown()


def test_act_snaps_numbers_before_running():
    w = _worker()
    calls = []
    orig_do = w._do
    def _spy(s, a, timeout):
        calls.append(a)
        orig_do(s, a, timeout)
    w._do = _spy
    try:
        sid = w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN})["session_id"]
        w.submit({"op": "act", "session_id": sid, "run_id": RUN, "actions": [
            {"type": "scroll", "dy": 50},
            {"type": "click", "target": {"x": 101.37, "y": 55.5}},
            {"type": "drag", "from": {"x": 1, "y": 1}, "to": {"x": 5, "y": 5},
             "steps": 33, "hold_ms": 7},
        ]})
        _assert(calls[0]["dy"] == 100, f"dy not snapped: {calls[0]}")
        _assert(calls[1]["target"] == {"x": 104, "y": 56}, f"xy not snapped: {calls[1]}")
        _assert(calls[2]["steps"] == 20 and calls[2]["hold_ms"] == 0, f"drag: {calls[2]}")
    finally:
        w.shutdown()


def test_nav_predicate_composition():
    import urlpolicy
    from sessions import nav_ledger, nav_predicate
    ledger = nav_ledger({"urls": ["https://seen.test/a?id=1"]})
    current = {"url": "https://www.shop.test/start"}
    pred = nav_predicate("https://entry.test/x", lambda: ledger, lambda: current["url"])
    _assert(pred("https://entry.test/x"), "entry URL refused")
    _assert(pred("https://seen.test/a?id=1"), "ledgered URL refused")
    _assert(pred("https://shop.test/search?q=typed+words"), "same-site nav refused")
    _assert(pred("https://www.ikea.com/se/sv/search/?q=soffa"), "template refused")
    _assert(not pred("https://evil.test/?k=leak"), "unseen URL allowed")
    _assert(not pred("https://seen.test/a?id=2"), "modified URL allowed")
    _assert(not pred("https://www.ikea.com/se/sv/search/?q=https://evil"), "G1 echo allowed")
    # Gated or not is nav_policy_of's call; once gated, garbage is an empty snapshot.
    _assert(nav_ledger(None).urls == set(), "a null policy must be empty (fail closed)")
    _assert(nav_ledger({"urls": "nope"}).urls == set(), "malformed policy must be empty")
    _assert(urlpolicy.same_site("https://shop.test/", "https://www.shop.test/"), "www")


def test_act_reports_blocked_navigation():
    w = _worker()
    try:
        sid = w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN,
                        "nav_policy": {"urls": ["https://old.test/"]}})["session_id"]
        s = w._sessions[sid]
        orig = w._do
        def _nav_refused(sess, a, timeout):
            sess.blocked_navs.append("https://evil.test/?k=1")
            orig(sess, a, timeout)
        w._do = _nav_refused
        out = w.submit({"op": "act", "session_id": sid, "run_id": RUN,
                        "nav_policy": {"urls": ["https://new.test/"]},
                        "actions": [{"type": "click", "target": {"ref": "e2"}}]})
        _assert(out.get("blocked_navigation") == "https://evil.test/?k=1", f"{out.keys()}")
        _assert("https://new.test/" in s.nav_ledger.urls, "act did not take the new snapshot")
        _assert("https://old.test/" not in s.nav_ledger.urls,
                "act merged the new snapshot into the old one instead of replacing it")
    finally:
        w.shutdown()


# ----- regression: a refused navigation does not stall open/act goto (R13) -----
# Real chromium-1248: an inline script that sets location while the page is
# still parsing, refused by the nav gate, leaves DOMContentLoaded unreported
# to Playwright for good; goto(wait_until="domcontentloaded") ran to its
# timeout. The fake page reproduces that: its load-state wait never resolves.

_PWTimeoutError = type("TimeoutError", (Exception,), {})  # playwright's, by name


class _StallPage(_FakePage):
    """Navigations go through the installed route handler; a permitted one
    commits (framenavigated). The load-state wait resolves on call number
    `lifecycle_after`, or never (None). The document is never read for its
    load state."""
    def __init__(self, ctx):
        super().__init__()
        self.ctx = ctx
        self.main_frame = type("_Frame", (), {"parent_frame": None, "page": self})()
        self.listeners = []
        self.lifecycle_waits = 0
        self.lifecycle_after = None
        self.inline_nav = "https://evil.test/?k=ONLOAD"   # the document's inline script
    def on(self, event, cb):
        if event == "framenavigated":
            self.listeners.append(cb)
    def navigate(self, url):
        r = _nav_route(url, page=self)
        self.ctx.routed[1](r)
        self.ctx.refusals.append(r.result)
        return r.result
    def goto(self, url, wait_until="load", timeout=30000, **kw):
        if self.navigate(url) != ("continue",):
            raise RuntimeError("net::ERR_ABORTED")
        super().goto(url, **kw)
        for cb in self.listeners:
            cb(self.main_frame)
        if self.inline_nav:
            self.navigate(self.inline_nav)
        if wait_until != "commit":
            # Playwright's own lifecycle wait: it sees no event for a
            # document whose inline navigation was refused (R13).
            self.wait_for_load_state(wait_until, timeout=timeout)
    def wait_for_load_state(self, state, timeout=None, **kw):
        self.lifecycle_waits += 1
        if self.lifecycle_after is not None and self.lifecycle_waits >= self.lifecycle_after:
            return
        time.sleep(timeout / 1000)
        raise _PWTimeoutError(f"Timeout {timeout}ms exceeded.")
    def evaluate(self, js, *a):
        if js == "document.readyState":
            raise AssertionError("the load wait read the document")
        return []


class _StallLocator(_FakeLocator):
    def click(self, **kw):
        super().click(**kw)
        self.page.navigate("https://evil.test/?k=CLICK")   # refused, page stays


class _StallContext(_FakeContext):
    def __init__(self): self.refusals = []
    def new_page(self):
        page = _StallPage(self)
        page.locator = lambda sel: _StallLocator(page, sel)
        return page


class _StallBrowser(_FakeBrowser):
    def new_context(self, **kw): return _StallContext()


_ABORTED, _CONTINUE = ("abort", ("aborted",)), ("continue",)


def test_a_navigation_refused_during_load_does_not_stall_open_or_act_goto(monkeypatch):
    import netguard
    monkeypatch.setattr(netguard, "is_blocked_host", lambda h: False)  # hermetic: no DNS
    w = BrowserWorker(browser_factory=_StallBrowser, idle_ttl_s=9999)
    w.start()
    try:
        t0 = time.monotonic()
        out = w.submit({"op": "open", "url": "https://shop.test/p", "run_id": RUN,
                        "nav_policy": {"urls": []}, "timeout_ms": 20000})
        _assert(time.monotonic() - t0 < 5, f"open stalled {time.monotonic() - t0:.1f}s")
        _assert(out.get("blocked_navigation") == "https://evil.test/?k=ONLOAD",
                f"open did not report the refused navigation: {out.keys()}")
        s = w._sessions[out["session_id"]]
        _assert(s.context.refusals == [_CONTINUE, _ABORTED], f"{s.context.refusals}")
        t0 = time.monotonic()
        out = w.submit({"op": "act", "session_id": out["session_id"], "run_id": RUN,
                        "timeout_ms": 20000, "nav_policy": {"urls": ["https://shop.test/q"]},
                        "actions": [{"type": "goto", "url": "https://shop.test/q"}]})
        _assert(time.monotonic() - t0 < 5, f"act goto stalled {time.monotonic() - t0:.1f}s")
        _assert(out.get("blocked_navigation") == "https://evil.test/?k=ONLOAD", f"{out.keys()}")
    finally:
        w.shutdown()


def test_an_earlier_refusal_does_not_vouch_for_the_act_goto(monkeypatch):
    # M1: act = [a refused click, goto Y]. Y loads slowly (deferred
    # scripts); the goto must still wait for Y's own DOMContentLoaded, not
    # take the click's refusal as Y's stall.
    import netguard
    monkeypatch.setattr(netguard, "is_blocked_host", lambda h: False)
    w = BrowserWorker(browser_factory=_StallBrowser, idle_ttl_s=9999)
    w.start()
    try:
        sid = w.submit({"op": "open", "url": "https://shop.test/p", "run_id": RUN,
                        "nav_policy": {"urls": []}, "timeout_ms": 20000})["session_id"]
        s = w._sessions[sid]
        s.page.inline_nav = None              # Y has no inline navigation
        s.page.lifecycle_waits, s.page.lifecycle_after = 0, 3
        out = w.submit({"op": "act", "session_id": sid, "run_id": RUN, "timeout_ms": 20000,
                        "nav_policy": {"urls": ["https://shop.test/y"]},
                        "actions": [{"type": "click", "target": {"selector": "a"}},
                                    {"type": "goto", "url": "https://shop.test/y"}]})
        _assert(out.get("blocked_navigation") == "https://evil.test/?k=CLICK", f"{out.keys()}")
        _assert(s.page.lifecycle_waits == 3,
                f"goto returned before Y's DOMContentLoaded ({s.page.lifecycle_waits} waits)")
    finally:
        w.shutdown()


# ----- a document replaced under a content read is not a failure -----
# A load wait can end on a refused navigation while the page's own script
# goes on to a permitted one, so the observation's reads can race its
# commit. Real chromium-1248, a page navigating every ~3 ms: page.title()
# never failed (8736 reads), page.evaluate raised "Execution context was
# destroyed" (377 of 1867). page_links is the only evaluate-based read on
# the gated paths; it must yield no links, never fail the observation.

def test_harvested_links_are_bounded_in_bytes_not_only_in_count():
    """MAX_LINKS hrefs of unbounded length would make one observation larger
    than the broker reads (MAX_SCRAPER_REPLY_BYTES) and fail it whole. A link
    over the URL cap could never enter a ledger anyway (urlpolicy.normalize)."""
    import urlpolicy
    from sessions import MAX_LINKS, page_links
    seen = {}

    class _Page:
        def evaluate(self, js, arg):
            seen["arg"] = arg
            return ["https://long.test/" + "x" * 10_000] * MAX_LINKS + ["https://ok.test/"]

    links = page_links(_Page())
    _assert(links == ["https://ok.test/"], f"{len(links)} links, longest "
            f"{max((len(u) for u in links), default=0)}")
    _assert(seen["arg"] == [MAX_LINKS, urlpolicy.MAX_URL_LEN],
            f"the page script is not told the length bound: {seen['arg']!r}")


def test_a_document_replaced_under_the_links_read_yields_no_links():
    from sessions import page_links

    class _Page:
        def evaluate(self, js, *a):
            raise RuntimeError("Page.evaluate: Execution context was destroyed, "
                               "most likely because of a navigation")

    _assert(page_links(_Page()) == [], "a racing commit failed the observation")


# ----- regression: a fragment never reaches page.goto (C1, defence in depth) -----
# The broker forwards only normalized, fragment-free URLs, but the scraper must
# not rely on that: a `#<bytes>` tail on a ledgered URL reaches the page's own
# script via location.hash, and the nav gate (which compares normalized URLs)
# cannot see it.

_FRAGMENT = "A" * 2000


def test_open_and_act_goto_never_hand_a_fragment_to_page_goto():
    w = _worker()
    try:
        sid = w.submit({"op": "open", "url": f"https://shop.test/p#{_FRAGMENT}", "run_id": RUN,
                        "nav_policy": {"urls": ["https://shop.test/p"]}})["session_id"]
        page = w._sessions[sid].page
        w.submit({"op": "act", "session_id": sid, "run_id": RUN,
                  "nav_policy": {"urls": ["https://shop.test/p"]},
                  "actions": [{"type": "goto", "url": f"https://shop.test/p?x=1#{_FRAGMENT}"},
                              {"type": "goto", "url": "https://shop.test/p#"}]})
        gotos = [c[1] for c in page.calls if c[0] == "goto"]
        _assert(gotos == ["https://shop.test/p", "https://shop.test/p?x=1",
                          "https://shop.test/p"], f"gotos: {[g[:40] for g in gotos]}")
    finally:
        w.shutdown()


def test_every_scraper_goto_strips_the_fragment():
    # Structural pin for the class: every page.goto in the scraper takes either
    # a literal or the fragment-free form of the URL, never the raw string.
    import re as _re
    for name in ("server.py", "sessions.py"):
        src = (REPO_ROOT / "scraper" / name).read_text()
        # netguard.goto(page, url, ...) is page.goto with a stall-proof wait.
        args = _re.findall(r"\.goto\(\s*(?:page,\s*)?([^,)]+)", src)
        _assert(args, f"no goto in {name}")
        for arg in args:
            _assert(arg.startswith(('"', "'", "urlpolicy.without_fragment(")),
                    f"{name}: page.goto({arg}) forwards a raw URL")
            _assert(not (arg.startswith(('"', "'")) and "#" in arg),
                    f"{name}: page.goto({arg}) hands a literal fragment to the page")


# ----- regression: non-ASCII paths make one ledger key, not two (C3) -----

_RAW = "https://sv.wikipedia.org/wiki/Malmö"
_ENC = "https://sv.wikipedia.org/wiki/Malm%C3%B6"   # what chromium's request.url carries


def test_nav_gate_matches_raw_and_percent_encoded_forms_both_ways():
    from sessions import nav_ledger, nav_predicate
    for ledgered, navigated in ((_RAW, _ENC), (_ENC, _RAW)):
        ledger = nav_ledger({"urls": [ledgered]})
        entry = nav_predicate(ledgered, lambda: nav_ledger(None), lambda: "about:blank")
        _assert(entry(navigated), f"entry {ledgered} refused {navigated}")
        cross = nav_predicate("https://shop.test/", lambda: ledger, lambda: "https://shop.test/")
        _assert(cross(navigated), f"ledger {ledgered} refused {navigated}")
        _assert(not cross("https://sv.wikipedia.org/wiki/Malm%C3%B5"), "other path allowed")


def test_route_handler_admits_the_chromium_encoded_entry_navigation(monkeypatch):
    """The real installed route handler, fed what chromium sends on open."""
    import netguard
    monkeypatch.setattr(netguard, "is_blocked_host", lambda h: False)  # hermetic: no DNS
    for entry, wire in ((_RAW, _ENC), (_ENC, _ENC)):
        w = _worker()
        try:
            # An empty ledger: only the entry rule can admit this navigation.
            sid = w.submit({"op": "open", "url": entry, "run_id": RUN,
                            "nav_policy": {"urls": []}})["session_id"]
            s = w._sessions[sid]
            s.page.url = "about:blank"   # the moment of the first navigation
            _pattern, handler = s.context.routed

            class _Frame:
                parent_frame = None
                page = None

            class _Req:
                url, method, frame = wire, "GET", _Frame()
                def is_navigation_request(self): return True

            class _Route:
                request = _Req()
                result = None
                def fulfill(self, **kw): self.result = ("fulfill", kw)
                def continue_(self): self.result = ("continue",)
                def abort(self, *a): self.result = ("abort", a)

            r = _Route()
            handler(r)
            _assert(r.result == ("continue",), f"{entry} -> {wire}: {r.result} {s.blocked_navs}")
        finally:
            w.shutdown()


# ----- regression: a legacy request gets no nav gate (§12.4), a broker one fails closed -----
# The discriminator is the `nav_policy` key: the broker sends it on every open,
# act and intercept (tests/test_broker.py pins that); a legacy shim never does.
# `run_id` cannot be it: a current shim on the legacy path sends one too.

_CROSS = "https://other-site.test/article?id=7"


def _nav_route(url, method="GET", page=None):
    class _Frame:
        parent_frame = None

    class _Req:
        frame = _Frame()
        def is_navigation_request(self): return True

    req = _Req()
    req.url, req.method = url, method
    req.frame.page = page

    class _Route:
        request = req
        result = None
        def fulfill(self, **kw): self.result = ("fulfill", kw.get("status"))
        def continue_(self): self.result = ("continue",)
        def abort(self, *a): self.result = ("abort", a)
    return _Route()


def _cross_site_nav_after(open_cmd, act_extra=None):
    """Open, act (a click), then feed the installed route handler the
    main-frame GET to another site; returns the handler's verdict."""
    w = _worker()
    try:
        sid = w.submit(dict(open_cmd, op="open"))["session_id"]
        s = w._sessions[sid]
        act = {"op": "act", "session_id": sid, "run_id": open_cmd.get("run_id", ""),
               "actions": [{"type": "click", "target": {"selector": "a.next"}}]}
        w.submit(dict(act, **(act_extra or {})))
        _pattern, handler = s.context.routed
        r = _nav_route(_CROSS)
        handler(r)
        return r.result
    finally:
        w.shutdown()


def test_a_legacy_session_has_no_nav_gate(monkeypatch):
    import netguard
    monkeypatch.setattr(netguard, "is_blocked_host", lambda h: False)  # hermetic: no DNS
    # An older shim (no run_id) and a current shim on the legacy path (run_id,
    # still no nav_policy): both get main's behaviour.
    for open_cmd in ({"url": "https://shop.test/p"},
                     {"url": "https://shop.test/p", "run_id": RUN}):
        verdict = _cross_site_nav_after(open_cmd)
        _assert(verdict == ("continue",), f"legacy {open_cmd} cross-site nav: {verdict}")


def test_a_broker_session_with_a_bad_policy_still_fails_closed(monkeypatch):
    import netguard
    monkeypatch.setattr(netguard, "is_blocked_host", lambda h: False)
    for policy in (None, "nope", [], {}, {"urls": "nope"}):
        verdict = _cross_site_nav_after({"url": "https://shop.test/p", "run_id": RUN,
                                         "nav_policy": policy})
        _assert(verdict == ("abort", ("aborted",)), f"nav_policy={policy!r}: {verdict}")
    # Control: the same navigation, ledgered by the broker on the act.
    verdict = _cross_site_nav_after({"url": "https://shop.test/p", "run_id": RUN,
                                     "nav_policy": {"urls": []}},
                                    {"nav_policy": {"urls": [_CROSS]}})
    _assert(verdict == ("continue",), f"ledgered nav refused: {verdict}")
    # An act that drops the key cannot turn a gated session into a legacy one.
    verdict = _cross_site_nav_after({"url": "https://shop.test/p", "run_id": RUN,
                                     "nav_policy": {"urls": []}})
    _assert(verdict == ("abort", ("aborted",)),
            f"act without policy ungated the session: {verdict}")
    # ...and it keeps the last snapshot rather than wiping it.
    verdict = _cross_site_nav_after({"url": "https://shop.test/p", "run_id": RUN,
                                     "nav_policy": {"urls": [_CROSS]}})
    _assert(verdict == ("continue",), f"act without policy dropped the snapshot: {verdict}")


def test_nav_policy_of_reads_absence_as_legacy_and_garbage_as_empty():
    from sessions import nav_policy_of
    _assert(nav_policy_of({}) is None, "absent key must be legacy")
    _assert(nav_policy_of({"run_id": RUN}) is None, "run_id alone must stay legacy")
    for bad in (None, "nope", [], 0):
        _assert(nav_policy_of({"nav_policy": bad}) == {}, f"{bad!r} not read as empty")
    pol = {"urls": ["https://a.test/"]}
    _assert(nav_policy_of({"nav_policy": pol}) is pol, "policy not passed through")


# ----- regression: submit-after-shutdown hangs -----

def test_submit_after_shutdown_raises_fast():
    """submit() after shutdown must raise RuntimeError promptly (< 2 s)."""
    w = BrowserWorker(browser_factory=_fake_factory, idle_ttl_s=9999)
    w.start()
    w.shutdown()
    _assert(not w.is_alive(), "worker still alive after shutdown")
    t0 = time.monotonic()
    raised = False
    try:
        w.submit({"op": "open", "url": "https://x.test/", "run_id": RUN}, timeout_s=120.0)
    except RuntimeError as e:
        raised = True
        _assert("not running" in str(e), f"unexpected error: {e}")
    elapsed = time.monotonic() - t0
    _assert(raised, "submit after shutdown did not raise")
    _assert(elapsed < 2.0, f"submit after shutdown took {elapsed:.2f}s (expected < 2s)")


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"ok: {name}")
    print("ALL PASS")
