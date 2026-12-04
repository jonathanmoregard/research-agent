"""Browser session manager + artifact store for the scraper microvm.

Sync-Playwright objects have thread affinity, so a single BrowserWorker
thread owns the Playwright instance and every browser/context/page.
HTTP handler threads never touch Playwright: they submit command dicts
via a queue and block on a per-command Event. Max-2 concurrent sessions
means serializing all browser work through one thread costs nothing —
the research agent is single-threaded anyway.

Artifacts live in memory (<= 10 x 2 MiB per run, 64 MiB global) so the
guest filesystem stays untouched; the host pulls and clears them after
each run.
"""
from __future__ import annotations

import base64
import queue
import re
import threading
import time
import uuid

import urlpolicy
import netguard
from netguard import blocked_hop, install_request_guard
from urlpolicy import press_key_error, typed_text_error

# Per research run, and for the whole scraper (two runs can overlap: two
# agent slots in the research VM). Per-run so one run cannot starve another.
MAX_SESSIONS_PER_RUN = 2
MAX_SESSIONS = 4
SESSION_IDLE_TTL_S = 300.0
MAX_ACTIONS_PER_CALL = 20
# Worker-side ceiling for one act call. Timeout hierarchy — each layer must
# outlast the one below it, so a client never gives up while the worker is
# still executing (an orphaned command would serialize every later command
# behind this single thread):
#   shim read timeout (180 s, render_shim.py)
#   > HTTP submit wait (150 s, server.py act route)
#   > this budget (+ at most one action's overrun)
ACT_BUDGET_MS = 120_000
MAX_SNAPSHOT_BYTES = 64 * 1024
MAX_SCREENSHOT_BYTES = 1 * 1024 * 1024
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024
MAX_ARTIFACTS_PER_RUN = 10
MAX_ARTIFACT_TOTAL_BYTES = 64 * 1024 * 1024
ARTIFACT_TTL_S = 30 * 60.0
DEFAULT_VIEWPORT = dict(urlpolicy.DEFAULT_VIEWPORT)
# Cap on harvested outlinks per observation; the broker feeds them to the
# run's URL ledger and does not show them to the model. Bounded in length
# too (urlpolicy.MAX_URL_LEN, which no longer URL could enter a ledger
# under anyway), so MAX_LINKS of them stay well inside the reply the broker
# reads.
MAX_LINKS = urlpolicy.MAX_URLS_PER_TEXT
# Exact DOM-resolved hrefs of navigable links (docs/egress-broker.md §3.4).
LINKS_JS = r"""
([max, maxLen]) => {
  const out = [];
  const seen = new Set();
  const sel = 'a[href], area[href], link[rel~="canonical"][href], ' +
    'link[rel~="alternate"][href], link[rel~="next"][href], link[rel~="prev"][href]';
  for (const el of document.querySelectorAll(sel)) {
    let h = el.href;
    if (h && typeof h === "object" && typeof h.baseVal === "string") {
      // SVG <a>: href is an SVGAnimatedString.
      try { h = new URL(h.baseVal, document.baseURI).href; } catch (e) { continue; }
    }
    if (typeof h !== "string" || h.length > maxLen || !/^https?:/i.test(h) || seen.has(h)) continue;
    seen.add(h);
    out.push(h);
    if (out.length >= max) break;
  }
  return out;
}
"""
_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
_RUN_ID_RE = re.compile(r"^[a-f0-9]{32}$")
_SESSION_ACTIONS = {
    "goto", "click", "fill", "press", "hover", "scroll", "drag",
    "wait_for_selector", "wait_ms",
}


def validate_artifact_name(name) -> bool:
    return isinstance(name, str) and bool(_NAME_RE.match(name))


def validate_run_id(run_id) -> bool:
    return isinstance(run_id, str) and bool(_RUN_ID_RE.match(run_id))


def _valid_target(t) -> bool:
    if not isinstance(t, dict):
        return False
    if isinstance(t.get("selector"), str) and t["selector"]:
        return True
    if isinstance(t.get("ref"), str) and re.match(r"^e\d{1,5}$", t["ref"]):
        return True
    return isinstance(t.get("x"), (int, float)) and isinstance(t.get("y"), (int, float))


def validate_actions(actions) -> str | None:
    """None if valid, else error string. Mirrors _validate_intercept_inputs style."""
    if not isinstance(actions, list):
        return "actions must be a list"
    if len(actions) > MAX_ACTIONS_PER_CALL:
        return f"too many actions (max {MAX_ACTIONS_PER_CALL})"
    for i, a in enumerate(actions):
        if not isinstance(a, dict):
            return f"action {i} is not an object"
        t = a.get("type")
        if t not in _SESSION_ACTIONS:
            return f"action {i} has unknown type {t!r}"
        if t == "goto" and not (isinstance(a.get("url"), str) and a["url"]):
            return f"action {i}: goto needs url"
        if t in ("click", "hover") and not _valid_target(a.get("target")):
            return f"action {i}: {t} needs target (selector/ref/x,y)"
        if t == "fill" and (not _valid_target(a.get("target"))
                            or not isinstance(a.get("text"), str)):
            return f"action {i}: fill needs target + text"
        if t == "press" and (not _valid_target(a.get("target"))
                             or not isinstance(a.get("key"), str)):
            return f"action {i}: press needs target + key"
        if t == "press" and press_key_error(a["key"]):
            return f"action {i}: {press_key_error(a['key'])}"
        if t == "scroll" and not isinstance(a.get("dy"), (int, float)):
            return f"action {i}: scroll needs dy"
        if t == "drag":
            if not _valid_target(a.get("from")) or not _valid_target(a.get("to")):
                return f"action {i}: drag needs from + to"
            if "steps" in a and not (isinstance(a["steps"], int) and 1 <= a["steps"] <= 100):
                return f"action {i}: drag steps 1..100"
            if "hold_ms" in a and not (isinstance(a["hold_ms"], int) and 0 <= a["hold_ms"] <= 5000):
                return f"action {i}: drag hold_ms 0..5000"
        if t == "wait_for_selector" and not isinstance(a.get("selector"), str):
            return f"action {i}: wait_for_selector needs selector"
        if t == "wait_ms" and not (isinstance(a.get("ms"), int) and 0 < a["ms"] <= 30000):
            return f"action {i}: wait_ms needs ms 1..30000"
    try:
        # Malformed numbers (NaN, inf, strings) are refused here; the
        # worker snaps the valid ones against the session viewport.
        urlpolicy.normalize_session_actions(actions, DEFAULT_VIEWPORT)
    except ValueError as e:
        return f"bad action number: {e}"
    return typed_text_error([a["text"] for a in actions if a["type"] == "fill"])


def nav_policy_of(req: dict) -> dict | None:
    """The request's `nav_policy`, or None for a legacy request.

    The key's presence is what marks a broker request: the broker sends it
    on every open, act and intercept, and a legacy shim never does. A
    legacy request gets no nav gate, exactly main's behaviour, so in-flight
    runs survive the scraper roll (docs/egress-broker.md §12.4). `run_id`
    cannot be the marker: a current shim on the legacy path sends one too.
    A present but malformed value is an empty policy (fail closed), never
    legacy. Which callers can omit the key at all is a network property:
    only a holder of the scraper bearer reaches this port, which in the
    `broker-only` era is the broker alone (§12.4, §4.1).
    """
    if "nav_policy" not in req:
        return None
    policy = req["nav_policy"]
    return policy if isinstance(policy, dict) else {}


def nav_ledger(policy) -> urlpolicy.Ledger:
    """The run's allowed-URL snapshot the broker sends as `nav_policy`.

    Malformed means empty (fail closed: only the entry URL, the current
    site and the shop templates stay reachable). Whether a request is gated
    at all is `nav_policy_of`'s decision, made before this is called.
    """
    ledger = urlpolicy.Ledger()
    urls = policy.get("urls") if isinstance(policy, dict) else None
    if isinstance(urls, list):
        ledger.add_urls(u for u in urls[:NAV_POLICY_MAX_URLS] if isinstance(u, str))
    return ledger


NAV_POLICY_MAX_URLS = 20_000


def nav_predicate(entry_url: str, ledger_ref, current_url):
    """URL -> bool for main-frame navigations (docs/egress-broker.md §4.1).

    Allowed: the session's own entry URL; the same site as the page being
    navigated away from (a site search via fill + Enter lands on
    /search?q=<typed> on that host, whose script already had the text); or
    whatever the provenance check allows against the run's snapshot.
    `ledger_ref()` and `current_url()` are read at navigation time.
    """
    entry = urlpolicy.normalize(entry_url)

    def allowed(url: str) -> bool:
        if entry is not None and urlpolicy.normalize(url) == entry:
            return True
        try:
            cur = current_url() or ""
        except Exception:
            cur = ""
        if urlpolicy.same_site(url, cur):
            return True
        return urlpolicy.check(url, ledger_ref()).allowed

    return allowed


def page_links(page) -> list[str]:
    try:
        links = page.evaluate(LINKS_JS, [MAX_LINKS, urlpolicy.MAX_URL_LEN])
    except Exception:
        return []
    if not isinstance(links, list):
        return []
    return [u for u in links
            if isinstance(u, str) and len(u) <= urlpolicy.MAX_URL_LEN][:MAX_LINKS]


class ArtifactStore:
    """In-memory per-run screenshot store. Thread-safe."""

    def __init__(self):
        self._lock = threading.Lock()
        self._runs: dict[str, dict] = {}  # run_id -> {"ts": float, "items": [..]}
        self._total = 0

    def add(self, run_id: str, name: str, data: bytes, mime: str) -> str:
        ext = ".png" if mime == "image/png" else ".jpg"
        fname = name + ext
        if len(data) > MAX_ARTIFACT_BYTES:
            raise RuntimeError(f"artifact too large ({len(data)} bytes)")
        with self._lock:
            run = self._runs.setdefault(run_id, {"ts": time.monotonic(), "items": []})
            if len(run["items"]) >= MAX_ARTIFACTS_PER_RUN:
                raise RuntimeError(f"artifact limit reached ({MAX_ARTIFACTS_PER_RUN}/run)")
            if any(i["name"] == fname for i in run["items"]):
                raise RuntimeError(f"artifact name already used: {fname}")
            if self._total + len(data) > MAX_ARTIFACT_TOTAL_BYTES:
                raise RuntimeError("artifact store full")
            run["items"].append({"name": fname, "mime": mime, "data": data})
            run["ts"] = time.monotonic()
            self._total += len(data)
        return fname

    def take(self, run_id: str) -> list[dict]:
        """Return-and-clear. Items carry b64 for JSON transport."""
        with self._lock:
            run = self._runs.pop(run_id, None)
            if run is None:
                return []
            out = []
            for i in run["items"]:
                self._total -= len(i["data"])
                out.append({
                    "name": i["name"], "mime": i["mime"],
                    "data_b64": base64.b64encode(i["data"]).decode("ascii"),
                })
            return out

    def pending(self) -> int:
        """Un-pulled artifacts (expired ones are not pending: sweep first)."""
        self.sweep()
        with self._lock:
            return sum(len(v["items"]) for v in self._runs.values())

    def sweep(self) -> None:
        now = time.monotonic()
        with self._lock:
            for rid in [r for r, v in self._runs.items()
                        if now - v["ts"] > ARTIFACT_TTL_S]:
                for i in self._runs[rid]["items"]:
                    self._total -= len(i["data"])
                del self._runs[rid]


# Module-level singleton: artifact pulls (GET/DELETE /artifacts) go straight
# to the store — they must never lazily boot the browser worker.
_artifact_store = ArtifactStore()


def get_artifact_store() -> ArtifactStore:
    return _artifact_store


class SessionForbidden(RuntimeError):
    """A session op named a run other than the one that opened the session."""


class _Session:
    __slots__ = ("browser", "context", "page", "last_used", "snapshot_refs_ok",
                 "run_id", "viewport", "nav_ledger", "blocked_navs", "load_watch")

    def __init__(self, browser, context, page, run_id: str = "",
                 viewport: dict | None = None):
        self.browser, self.context, self.page = browser, context, page
        self.last_used = time.monotonic()
        self.snapshot_refs_ok = True
        self.run_id = run_id
        self.viewport = viewport or dict(DEFAULT_VIEWPORT)
        self.nav_ledger = urlpolicy.Ledger()
        self.blocked_navs: list[str] = []
        self.load_watch: netguard.LoadWatch | None = None


def _refuse_blocked(page, resp) -> None:
    """Never observe (screenshot/snapshot) a page on a blocked host."""
    if blocked_hop(resp, page.url) is not None:
        try:
            page.goto("about:blank")
        except Exception:
            pass
        raise RuntimeError("host not allowed (navigation reached a blocked host)")


class BrowserWorker(threading.Thread):
    """Single thread owning all Playwright state. submit() is thread-safe."""

    def __init__(self, browser_factory=None, idle_ttl_s: float = SESSION_IDLE_TTL_S,
                 act_budget_ms: int = ACT_BUDGET_MS,
                 artifacts: ArtifactStore | None = None):
        super().__init__(daemon=True, name="browser-worker")
        self._factory = browser_factory
        self._ttl = idle_ttl_s
        self._act_budget_ms = act_budget_ms
        self._q: queue.Queue = queue.Queue()
        self._sessions: dict[str, _Session] = {}
        self._pw = None
        # Shared singleton by default so artifact pulls work without the
        # worker; injectable for tests.
        self.artifacts = artifacts if artifacts is not None else get_artifact_store()

    # ---- public API (any thread) ----
    def submit(self, cmd: dict, timeout_s: float = 120.0) -> dict:
        if not self.is_alive():
            raise RuntimeError("browser worker not running")
        done = threading.Event()
        slot: dict = {}
        self._q.put((cmd, slot, done))
        if not done.wait(timeout_s):
            raise RuntimeError("browser worker timeout")
        if "error" in slot:
            raise RuntimeError(slot["error"])
        return slot["result"]

    def session_count(self) -> int:
        return len(self._sessions)  # one atomic read of a worker-owned dict

    def shutdown(self) -> None:
        self._q.put((None, None, None))
        self.join(timeout=10)

    # ---- worker thread ----
    def run(self) -> None:
        if self._factory is None:
            from playwright.sync_api import sync_playwright
            self._pw = sync_playwright().start()
            pw = self._pw

            def factory():
                return pw.chromium.launch(
                    headless=True, args=["--disable-dev-shm-usage"]
                )
            self._factory = factory
        try:
            while True:
                try:
                    item = self._q.get(timeout=30.0)
                except queue.Empty:
                    self._sweep()
                    self.artifacts.sweep()
                    continue
                cmd, slot, done = item
                if cmd is None:
                    break
                try:
                    slot["result"] = self._dispatch(cmd)
                except Exception as e:  # normalized for the HTTP layer
                    slot["error"] = f"{type(e).__name__}: {e}"
                finally:
                    done.set()
        finally:
            for sid in list(self._sessions):
                self._close(sid)
            if self._pw is not None:
                self._pw.stop()
            # Drain any items that raced past the is_alive() check in submit()
            while True:
                try:
                    item = self._q.get_nowait()
                except queue.Empty:
                    break
                _, slot, done = item
                if slot is not None and done is not None:
                    slot["error"] = "browser worker shut down"
                    done.set()

    def _dispatch(self, cmd: dict) -> dict:
        op = cmd["op"]
        if op == "sweep":
            self._sweep()
            self.artifacts.sweep()
            return {"swept": True}
        if op == "open":
            return self._open(cmd)
        sid = cmd.get("session_id") or ""
        if op in ("act", "screenshot", "save_artifact", "close"):
            s = self._sessions.get(sid)
            if s is None:
                raise RuntimeError(
                    "unknown or expired session — call browse_open again"
                )
            # A bound session serves only the run that opened it, and
            # refuses an unnamed caller too. An unbound session (legacy
            # :8123 path only, until PR 4 — see server._do_session_open) has
            # no run to check against, which is main's behaviour: any holder
            # of the scraper bearer and the 64-bit session id could already
            # drive it today. Bound sessions are the ones this gate protects.
            if s.run_id and (cmd.get("run_id") or "") != s.run_id:
                raise SessionForbidden("session belongs to another run")
            s.last_used = time.monotonic()
            if op == "act":
                return self._act(s, cmd)
            if op == "screenshot":
                return self._observe(s, full_page=bool(cmd.get("full_page")))
            if op == "save_artifact":
                data, mime = self._shoot(s.page, full_page=False,
                                         cap=MAX_ARTIFACT_BYTES, artifact=True)
                # A bound session's artifacts go to its own run, whatever
                # the request named. An unbound session has no run of its
                # own, so the request's run names the bucket — main's
                # behaviour; the HTTP layer requires one on this op.
                bucket = s.run_id or (cmd.get("run_id") or "")
                if not bucket:
                    raise RuntimeError("save_artifact needs a run_id")
                fname = self.artifacts.add(bucket, cmd["name"], data, mime)
                return {"stored": True, "name": fname}
            if op == "close":
                self._close(sid)
                return {"closed": True}
        raise RuntimeError(f"unknown op {op!r}")

    def _open(self, cmd: dict) -> dict:
        self._sweep()
        run_id = cmd.get("run_id") or ""
        mine = sum(1 for v in self._sessions.values() if v.run_id == run_id)
        if mine >= MAX_SESSIONS_PER_RUN:
            raise RuntimeError(
                f"session limit ({MAX_SESSIONS_PER_RUN} per run) reached — "
                "browse_close one first"
            )
        if len(self._sessions) >= MAX_SESSIONS:
            raise RuntimeError(
                f"scraper session limit ({MAX_SESSIONS}) reached — retry shortly"
            )
        viewport = urlpolicy.snap_viewport(cmd.get("viewport"))
        browser = self._factory()
        context = browser.new_context(
            user_agent=_UA,
            viewport=viewport,
            accept_downloads=False,
            # context.route does not see requests a service worker serves,
            # navigations in its scope included (G6).
            service_workers="block",
        )
        page = context.new_page()
        s = _Session(browser, context, page, run_id=run_id, viewport=viewport)
        policy = nav_policy_of(cmd)
        s.nav_ledger = nav_ledger(policy)
        sid = uuid.uuid4().hex[:16]
        self._sessions[sid] = s
        try:
            # Inside the try so a failure here still closes the browser.
            # Gated or not is fixed here, for the session's life: an act
            # without a policy keeps the last snapshot, it cannot ungate.
            s.load_watch = netguard.LoadWatch(page)
            install_request_guard(
                context,
                nav_allowed=None if policy is None else nav_predicate(
                    cmd["url"], lambda: s.nav_ledger, lambda: s.page.url),
                on_blocked_nav=s.blocked_navs.append,
                watch=s.load_watch,
            )
            resp = netguard.goto(page, urlpolicy.without_fragment(cmd["url"]), "domcontentloaded",
                                 int(cmd.get("timeout_ms") or 30000), s.load_watch)
            _refuse_blocked(page, resp)
            out = self._observe(s)
        except Exception:
            self._close(sid)
            raise
        out["session_id"] = sid
        if s.blocked_navs:  # as act and intercept report it
            out["blocked_navigation"] = s.blocked_navs[0][:300]
        return out

    def _act(self, s: _Session, cmd: dict) -> dict:
        # Bound the whole call to the act budget: per-action timeouts and
        # wait_ms sleeps are clamped to the remaining budget, so worker-side
        # execution never exceeds ~budget + one action's overrun. Without
        # this, 20 actions x 60 s each could run long after the HTTP client
        # gave up, serializing later commands behind the orphan.
        deadline = time.monotonic() + self._act_budget_ms / 1000.0
        req_timeout = int(cmd.get("timeout_ms") or 30000)
        # The broker's latest snapshot: links seen on the previous
        # observation become clickable now.
        policy = nav_policy_of(cmd)
        if policy is not None:
            s.nav_ledger = nav_ledger(policy)
        s.blocked_navs.clear()
        # Defence in depth: the broker already snapped every number.
        actions = urlpolicy.normalize_session_actions(cmd.get("actions") or [], s.viewport)
        for a in actions:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                raise RuntimeError(
                    "act budget exceeded — split actions across browse_act calls"
                )
            if a["type"] == "wait_ms":
                a = dict(a, ms=min(int(a["ms"]), remaining_ms))
            self._do(s, a, min(req_timeout, remaining_ms))
        # goto / click / submit may have navigated, and redirect hops are
        # not seen by the request guard.
        _refuse_blocked(s.page, None)
        out = self._observe(s)
        if s.blocked_navs:
            out["blocked_navigation"] = s.blocked_navs[0][:300]
        return out

    def _locator(self, s: _Session, target: dict):
        if target.get("selector"):
            return s.page.locator(target["selector"])
        if target.get("ref"):
            return s.page.locator(f"aria-ref={target['ref']}")
        return None

    def _point(self, s: _Session, target: dict) -> tuple[float, float]:
        if "x" in target and "y" in target:
            return float(target["x"]), float(target["y"])
        box = self._locator(s, target).bounding_box()
        if box is None:
            raise RuntimeError("drag target has no bounding box")
        return box["x"] + box["width"] / 2, box["y"] + box["height"] / 2

    def _do(self, s: _Session, a: dict, timeout: int) -> None:
        t = a["type"]
        page = s.page
        if t == "goto":
            netguard.goto(page, urlpolicy.without_fragment(a["url"]), "domcontentloaded",
                          timeout, s.load_watch)
        elif t == "click":
            loc = self._locator(s, a["target"])
            if loc is not None:
                loc.click(timeout=timeout)
            else:
                x, y = self._point(s, a["target"])
                page.mouse.click(x, y)
        elif t == "fill":
            self._locator(s, a["target"]).fill(a["text"], timeout=timeout)
        elif t == "press":
            self._locator(s, a["target"]).press(a["key"], timeout=timeout)
        elif t == "hover":
            self._locator(s, a["target"]).hover(timeout=timeout)
        elif t == "scroll":
            page.mouse.wheel(0, float(a["dy"]))
        elif t == "drag":
            x0, y0 = self._point(s, a["from"])
            x1, y1 = self._point(s, a["to"])
            page.mouse.move(x0, y0)
            page.mouse.down()
            if a.get("hold_ms"):
                page.wait_for_timeout(int(a["hold_ms"]))
            page.mouse.move(x1, y1, steps=int(a.get("steps") or 10))
            page.mouse.up()
        elif t == "wait_for_selector":
            page.wait_for_selector(a["selector"], timeout=timeout)
        elif t == "wait_ms":
            page.wait_for_timeout(int(a["ms"]))
        else:  # pragma: no cover — validate_actions gates this
            raise RuntimeError(f"unknown action {t!r}")

    def _shoot(self, page, full_page: bool, cap: int,
               artifact: bool = False) -> tuple[bytes, str]:
        """Screenshot within `cap` bytes. Artifacts prefer lossless PNG;
        observations go straight to JPEG (smaller, agent context is the
        scarce resource). Falls back to harsher JPEG when over cap."""
        if artifact:
            data = page.screenshot(type="png", full_page=full_page)
            if len(data) <= cap:
                return data, "image/png"
        for quality in (70, 40):
            data = page.screenshot(type="jpeg", quality=quality,
                                   full_page=full_page)
            if len(data) <= cap:
                return data, "image/jpeg"
        raise RuntimeError("screenshot exceeds size cap even at low quality")

    def _observe(self, s: _Session, full_page: bool = False) -> dict:
        data, mime = self._shoot(s.page, full_page, MAX_SCREENSHOT_BYTES)
        snapshot = ""
        try:
            body = s.page.locator("body")
            if s.snapshot_refs_ok:
                try:
                    snapshot = body.aria_snapshot(ref=True)
                except TypeError:
                    # nixpkgs Playwright predates ref support
                    s.snapshot_refs_ok = False
            if not snapshot:
                snapshot = body.aria_snapshot()
        except Exception:
            snapshot = "(aria snapshot unavailable)"
        enc = snapshot.encode("utf-8", errors="replace")
        if len(enc) > MAX_SNAPSHOT_BYTES:
            snapshot = enc[:MAX_SNAPSHOT_BYTES].decode("utf-8", errors="replace") \
                + "\n[snapshot truncated]"
        return {
            "screenshot_b64": base64.b64encode(data).decode("ascii"),
            "screenshot_mime": mime,
            "snapshot": snapshot,
            "final_url": s.page.url,
            "title": s.page.title(),
            "links": page_links(s.page),
        }

    def _sweep(self) -> None:
        now = time.monotonic()
        for sid in [k for k, v in self._sessions.items()
                    if now - v.last_used > self._ttl]:
            self._close(sid)

    def _close(self, sid: str) -> None:
        s = self._sessions.pop(sid, None)
        if s is None:
            return
        for closer in (s.context.close, s.browser.close):
            try:
                closer()
            except Exception:
                pass


_worker_lock = threading.Lock()
_worker: BrowserWorker | None = None


def get_worker() -> BrowserWorker:
    """Lazy singleton — first /session/open starts the thread."""
    global _worker
    with _worker_lock:
        if _worker is None or not _worker.is_alive():
            _worker = BrowserWorker()
            _worker.start()
        return _worker


def open_session_count() -> int:
    """Open browser sessions, for /health. Never boots the worker."""
    w = _worker
    return w.session_count() if w is not None and w.is_alive() else 0
