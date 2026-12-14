"""Scraper routes: the provenance gate, typed-text and browser-action
budgets, number snapping, session ownership and the run's nav snapshot.

The broker is the only holder of the scraper bearer and the only path from
the research VM to the scraper. Everything a model can push into a browser
passes here first (docs/egress-broker.md §0.1, §3):
  * every model-authored URL (render/intercept/open entry, act goto) is
    checked against the run's ledger, the shop templates and fixed URLs;
  * typed text (fill text, one per press) is bounded per call and per run;
  * model-chosen numbers are snapped and browser actions are budgeted;
  * outlinks, final URLs and URLs in returned text feed the ledger.
"""
from __future__ import annotations

import http.client
import json
import math
import socket
import time
import urllib.parse
from dataclasses import dataclass

from broker import config, stopclock
from broker.runs import RUN_GONE, RouteError, Run, log
from scraper import urlpolicy

# Reads the scraper's reply; render carries up to 512 KiB HTML + 256 KiB
# text, JSON-escaped, plus links[] (up to 2000 URLs).
MAX_SCRAPER_REPLY_BYTES = 16 * 1024 * 1024
MAX_INTERCEPT_ACTIONS = 32
MAX_ACT_ACTIONS = 20
_SID_CHARS = set("0123456789abcdef")


# The body cap of the scraper's gated routes, a protocol constant of the route
# (scraper/server.py MAX_POLICY_REQUEST_BYTES), never read from the scraper.
POLICY_BODY_MAX = urlpolicy.POLICY_REQUEST_MAX_BYTES


@dataclass(frozen=True)
class Cost:
    """What one scraper call charges its run (Run.charge): a call of
    `route` (None: no call), browser actions, typed chars, coordinate use."""

    route: str | None
    actions: int = 0
    typed: int = 0
    drags: int = 0
    xy: int = 0


class _DeadlineSocket(socket.socket):
    """A TCP socket whose every connect, send and receive ends by ONE
    wall-clock deadline: each operation gets what is left of it as its
    timeout. urllib's `timeout` bounds each socket operation on its own, so
    a peer trickling its reply held a call far past it (review round 4: a
    /health sending its 16 bytes 0.15 s apart held a 0.3 s read for 2.4 s)."""

    deadline = math.inf

    def _arm(self) -> None:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("deadline passed")
        self.settimeout(left)

    def connect(self, address) -> None:
        self._arm()
        super().connect(address)

    def recv(self, *args, **kwargs):
        self._arm()
        return super().recv(*args, **kwargs)

    def recv_into(self, *args, **kwargs):
        self._arm()
        return super().recv_into(*args, **kwargs)

    def send(self, *args, **kwargs):
        self._arm()
        return super().send(*args, **kwargs)

    def sendall(self, *args, **kwargs):
        self._arm()   # since 3.5 one timeout bounds the whole sendall
        return super().sendall(*args, **kwargs)


class _Connection(http.client.HTTPConnection):
    """Plain HTTP to the fixed loopback scraper, on a _DeadlineSocket."""

    def __init__(self, host: str, port: int, deadline: float):
        super().__init__(host, port)
        self._deadline = deadline

    def connect(self) -> None:
        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        sock = _DeadlineSocket(family, socket.SOCK_STREAM)
        sock.deadline = self._deadline
        try:
            sock.connect((self.host, self.port))
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


class Scraper:
    """HTTP client for the scraper API (host loopback hostfwd)."""

    def __init__(self, base: str = config.SCRAPER_BASE,
                 token_file: str = config.SCRAPER_TOKEN_FILE):
        self.base = base
        self.token_file = token_file
        # The broker's drain deadline (server.Broker sets its own); never
        # started here, so a bare client clamps nothing.
        self.stop = stopclock.StopClock()

    def _exchange(self, method: str, path: str, body: bytes | None, headers: dict,
                  timeout_s: float, limit: int) -> tuple[int, bool, bytes]:
        """One HTTP exchange, all of it inside min(timeout_s, the stop cut).
        Returns (status, whether the reply named a scraper boot, body). No
        answer is OSError / http.client.HTTPException; past the cut that is
        at once, and nothing is sent.

        A reply sent before the body was read (main's 404 for a gated route,
        its 400 for a body over 64 KiB) is still read: the scraper may reset
        the connection while the body is going out, after its answer."""
        deadline = self.stop.until(time.monotonic() + timeout_s)
        url = urllib.parse.urlsplit(self.base)
        conn = _Connection(url.hostname or "127.0.0.1", url.port or 80, deadline)
        try:
            try:
                conn.request(method, path, body=body, headers=headers)
            except (BrokenPipeError, ConnectionResetError):
                if conn.sock is None:
                    raise
            resp = conn.getresponse()
            return resp.status, bool(resp.headers.get("X-Scraper-Boot")), resp.read(limit)
        finally:
            conn.close()

    def nav_gate(self) -> bool | None:
        """One bounded GET /health, never cached: True for a scraper with the
        gated routes, False for main's (no `nav_gate` field), None when it is
        unreadable or anything else. Only the named field counts, and each
        read is logged."""
        try:
            status, _booted, raw = self._exchange(
                "GET", "/health", None, {}, config.SCRAPER_HEALTH_TIMEOUT_S, 64 * 1024)
            health = json.loads(raw) if status == 200 else None
        except (OSError, http.client.HTTPException, ValueError):
            health = None
        gate = None
        if isinstance(health, dict) and health.get("status") == "ok":
            if "nav_gate" not in health:
                gate = False
            elif health["nav_gate"] is True:
                gate = True
        log("scraper capability=unknown" if gate is None else
            f"scraper nav-gate=present policy-body-max={POLICY_BODY_MAX}" if gate else
            "scraper nav-gate=absent")
        return gate

    def _token(self) -> str:
        # Re-read per request: the host rotates it on demand.
        try:
            with open(self.token_file, encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return ""

    def bearer(self) -> str:
        """The bearer, read now; 502 without one."""
        token = self._token()
        if not token:
            raise RouteError(502, "scraper unavailable (no bearer)", "scraper_down")
        return token

    def send_for_run(self, run: Run, cost: Cost, path: str, payload: dict,
                     timeout_s: float, policy: dict | None = None) -> tuple[int, dict]:
        """The one way a run's call reaches the scraper: the bearer, then the
        charge under `run.lock`, refused if the run has retired or the
        stop's cut has come, then the post. A call that cannot be sent costs
        nothing, and one whose run ended (close_all marks it under the same
        lock) reaches nothing.

        With a `policy`, the call goes to the gated route (/gated + path),
        which runs it only under the nav gate. Main's scraper has no such
        route and answers 404 with no boot header: the call is then sent
        once more, on `path` with `nav_policy: null`, inside the same
        timeout and charged once. Main ignores the key, so an admitted run
        may be served by a legacy scraper (a scraper rollback; §12.4, a
        recorded trade-off). A scraper with the gate refuses any
        `nav_policy` on a legacy route and runs nothing, so one that rolled
        in between the two sends never runs the resend ungated."""
        token = self.bearer()
        with run.lock:
            if run.retired:
                raise RouteError(401, RUN_GONE, "unauthenticated")
            if self.stop.cut():   # past the cut nothing is sent: charge nothing
                raise stopclock.stopping()
            run.charge(cost.route, cost.actions, cost.typed, cost.drags, cost.xy)
        if policy is None:
            return self._post(path, payload, timeout_s, token)[:2]
        deadline = time.monotonic() + timeout_s
        status, out, booted = self._post("/gated" + path, dict(payload, nav_policy=policy),
                                         timeout_s, token)
        if status != 404 or booted:
            return status, out
        log(f"run={run.run_id} scraper has no gated routes: {path} sent ungated")
        return self._post(path, dict(payload, nav_policy=None),
                          deadline - time.monotonic(), token)[:2]

    def _post(self, path: str, payload: dict, timeout_s: float,
              token: str) -> tuple[int, dict, bool]:
        try:
            status, booted, raw = self._exchange(
                "POST", path, json.dumps(payload).encode("utf-8"),
                {"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                timeout_s, MAX_SCRAPER_REPLY_BYTES + 1)
        except (OSError, http.client.HTTPException):
            raise RouteError(502, "scraper unavailable", "scraper_down") from None
        if len(raw) > MAX_SCRAPER_REPLY_BYTES:
            raise RouteError(502, "scraper response too large", "scraper_error")
        try:
            body = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            raise RouteError(502, "scraper returned non-json", "scraper_error") from None
        return status, body if isinstance(body, dict) else {}, booted


def _ok(status: int, body: dict) -> bool:
    return status == 200 and body.get("status") == "ok"


def _session_gone(status: int, body: dict) -> bool:
    """The scraper's answer for a session it does not have (sessions.py)."""
    return status == 502 and "unknown or expired session" in str(body.get("error", ""))


def _ok_or_raise(status: int, body: dict) -> dict:
    if _ok(status, body):
        return body
    err = str(body.get("error") or "unknown")[:200]
    code = status if status in (400, 403, 404) else 502
    raise RouteError(code, f"scraper HTTP {status}: {err}", "scraper_error")


def _gate(run: Run, url, tool: str) -> str:
    if not isinstance(url, str) or not url:
        raise RouteError(400, "url is required", "bad_request")
    verdict = run.check(url)
    if not verdict.allowed:
        run.refuse(verdict.code or "refused")
        shown = (verdict.url or url)[:200]
        raise RouteError(403, f"{tool} refused by the provenance gate: {verdict.reason}\n"
                              f"URL: {shown}", verdict.code or "refused")
    # Forward exactly what was checked, never the caller's raw string. check()
    # decides on normalize(url), which drops the fragment (§3.1) — so returning the
    # raw URL would let `https://<ledgered>/#<data>` ride a ledgered entry into
    # chromium with arbitrary model-written bytes attached. Browsers never send a
    # fragment to the server, but the page's own JS reads location.hash and a
    # subresource beacon carries it out, and subresources are ungated by design
    # (scraper/netguard.py). The typed-text rule bounds fill text, not URLs, so
    # those bytes would also be unbudgeted. Every allowed branch of check() sets
    # verdict.url to the normalized form; if one ever does not, fail closed rather
    # than fall back to the attacker-influenceable input.
    if not verdict.url:
        raise RouteError(500, f"{tool}: the gate allowed a URL with no canonical form",
                         "gate_error")
    return verdict.url


def _timeout(req: dict, default: int = 30000) -> int:
    v = req.get("timeout_ms", default)
    if v is None:
        v = default
    try:
        return urlpolicy.snap_choice(v, urlpolicy.TIMEOUT_STEPS, "timeout_ms")
    except ValueError:
        raise RouteError(400, "timeout_ms must be a number", "bad_request") from None


def _typed(run: Run, fills: list[str], keys: list[str]) -> int:
    """Per-call typed rule + press grammar; returns the per-run cost."""
    for key in keys:
        err = urlpolicy.press_key_error(key)
        if err:
            run.refuse("press_key")
            raise RouteError(400, err, "press_key")
    err = urlpolicy.typed_text_error(fills)
    if err:
        run.refuse("typed_text")
        raise RouteError(400, err, "typed_text")
    # Every press costs 1, named keys and chords included: a keydown listener
    # on the page reads which key it was, so `Space` or `Control+Shift+F12`
    # carries as much as a letter. Enter too: the rule stays one line, and a
    # search submit costs 1 of a 300-char budget.
    return sum(len(t) for t in fills) + len(keys)


_EMPTY_POLICY_BYTES = len(json.dumps({"urls": [], "templates": True}).encode())


def _nav_policy(run: Run, payload: dict, extra: list[str]) -> dict:
    """The run's nav_policy for a gated route, sized to what `payload` leaves
    of the route's body cap. Measured, not a fixed reserve: the broker takes
    act/intercept bodies up to MAX_BROWSER_BODY_BYTES, and `_post`
    re-serializes them with ensure_ascii, which can triple non-ASCII text.
    64 bytes cover the `, "nav_policy": ` key the policy is added under."""
    room = POLICY_BODY_MAX - len(json.dumps(payload).encode()) - 64
    if room < _EMPTY_POLICY_BYTES:
        raise RouteError(400, f"request too large for the scraper (max {POLICY_BODY_MAX} bytes)",
                         "bad_request")
    return run.nav_policy(extra, room)


def _harvest(run: Run, out: dict, texts: list[str]) -> None:
    final = out.get("final_url") if isinstance(out.get("final_url"), str) else ""
    urls: list[str] = [final] if final else []
    links = out.get("links")
    if isinstance(links, list):
        urls += [u for u in links[:urlpolicy.MAX_URLS_PER_TEXT] if isinstance(u, str)]
    for text in texts:
        if not isinstance(text, str) or not text:
            continue
        urls += urlpolicy.extract_urls(text)
        if final:
            urls += urlpolicy.relative_targets(urlpolicy.relative_paths(text), final)
    run.harvest(urls)


def _strip(out: dict) -> dict:
    # links[] only feeds the ledger; the model's context does not grow.
    out = dict(out)
    out.pop("links", None)
    return out


def render(scraper: Scraper, run: Run, req: dict) -> dict:
    url = _gate(run, req.get("url"), "render_page")
    timeout_ms = _timeout(req)
    status, out = scraper.send_for_run(run, Cost("render"), "/render",
                                       {"url": url, "timeout_ms": timeout_ms},
                                       config.SCRAPER_TIMEOUT_S["render"])
    out = _ok_or_raise(status, out)
    # Never harvested: requested_url (model-authored).
    _harvest(run, out, [out.get("text"), out.get("html")])
    return _strip(out)


def intercept(scraper: Scraper, run: Run, req: dict) -> dict:
    url = _gate(run, req.get("url"), "intercept_page")
    actions = req.get("actions") or []
    if not isinstance(actions, list) or len(actions) > MAX_INTERCEPT_ACTIONS \
            or not all(isinstance(a, dict) for a in actions):
        raise RouteError(400, f"actions must be a list of at most {MAX_INTERCEPT_ACTIONS} "
                              "objects", "bad_request")
    patterns = req.get("capture_patterns") or []
    if not isinstance(patterns, list):
        raise RouteError(400, "capture_patterns must be a list", "bad_request")
    fills = [a.get("text", "") for a in actions if a.get("type") == "fill"]
    if not all(isinstance(t, str) for t in fills):
        raise RouteError(400, "fill text must be a string", "bad_request")
    keys = [a.get("key") for a in actions if a.get("type") == "press"]
    typed = _typed(run, fills, keys)
    try:
        actions = urlpolicy.normalize_intercept_actions(actions)
    except ValueError as e:
        raise RouteError(400, f"bad action number: {e}", "bad_request") from None
    timeout_ms = _timeout(req)
    payload = {"url": url, "actions": actions, "capture_patterns": patterns,
               "timeout_ms": timeout_ms, "run_id": run.run_id}
    status, out = scraper.send_for_run(run, Cost("render", len(actions), typed), "/intercept",
                                       payload, config.SCRAPER_TIMEOUT_S["intercept"],
                                       _nav_policy(run, payload, [url]))
    out = _ok_or_raise(status, out)
    texts: list[str] = []
    urls: list[str] = []
    for cap in out.get("captured") or []:
        if not isinstance(cap, dict):
            continue
        for side in ("request", "response"):
            part = cap.get(side) if isinstance(cap.get(side), dict) else {}
            if isinstance(part.get("url"), str):
                urls.append(part["url"])
            texts.append(part.get("body"))
    run.harvest(urls)
    _harvest(run, out, texts)
    return _strip(out)


def _count_targets(actions: list[dict]) -> tuple[int, int]:
    drags = sum(1 for a in actions if a.get("type") == "drag")
    xy = sum(1 for a in actions for k in ("target", "from", "to")
             if urlpolicy.is_xy_target(a.get(k)))
    return drags, xy


def session_open(scraper: Scraper, run: Run, req: dict) -> dict:
    url = _gate(run, req.get("url"), "browse_open")
    try:
        viewport = urlpolicy.snap_viewport(req.get("viewport"))
    except ValueError as e:
        raise RouteError(400, str(e), "bad_request") from None
    timeout_ms = _timeout(req)
    payload = {"url": url, "viewport": viewport, "timeout_ms": timeout_ms,
               "run_id": run.run_id}
    status, out = scraper.send_for_run(run, Cost("browse", 1), "/session/open", payload,
                                       config.SCRAPER_TIMEOUT_S["open"],
                                       _nav_policy(run, payload, [url]))
    out = _ok_or_raise(status, out)
    sid = out.get("session_id")
    if isinstance(sid, str) and len(sid) == 16 and set(sid) <= _SID_CHARS:
        # Published under the lock close_all retires the run under: either
        # the run's end sees this sid, or this open sees the run ended and
        # closes the sid itself (a DELETE can land while the open is at the
        # scraper, and nothing would ever close it on the detached run).
        with run.lock:
            late = run.retired
            if not late:
                run.sessions[sid] = viewport
        if late:
            _close(scraper, run, sid, time.monotonic() + config.SCRAPER_TIMEOUT_S["close"])
            raise RouteError(401, RUN_GONE, "unauthenticated")
    _harvest(run, out, [out.get("snapshot")])
    return _strip(out)


def _own_session(run: Run, sid: str, owner_of) -> dict:
    with run.lock:
        viewport = run.sessions.get(sid)
    if viewport is not None:
        return viewport
    if owner_of(sid) is not None:
        run.refuse("other_run_session")
        raise RouteError(403, "session belongs to another run", "other_run_session")
    raise RouteError(404, "unknown or expired session — call browse_open again",
                     "unknown_session")


def session_act(scraper: Scraper, run: Run, sid: str, req: dict, owner_of) -> dict:
    viewport = _own_session(run, sid, owner_of)
    actions = req.get("actions")
    if not isinstance(actions, list) or not actions or len(actions) > MAX_ACT_ACTIONS \
            or not all(isinstance(a, dict) for a in actions):
        raise RouteError(400, f"actions must be a non-empty list of at most "
                              f"{MAX_ACT_ACTIONS} objects", "bad_request")
    # Each goto travels as the URL _gate checked (normalized, fragment
    # dropped), never the caller's string: the same rule as render/open/
    # intercept, applied per action.
    actions = [dict(a, url=_gate(run, a.get("url"), "browse_act goto"))
               if a.get("type") == "goto" else a for a in actions]
    gotos = [a["url"] for a in actions if a.get("type") == "goto"]
    fills = [a.get("text") for a in actions if a.get("type") == "fill"]
    if not all(isinstance(t, str) for t in fills):
        raise RouteError(400, "fill text must be a string", "bad_request")
    keys = [a.get("key") for a in actions if a.get("type") == "press"]
    typed = _typed(run, fills, keys)
    try:
        actions = urlpolicy.normalize_session_actions(actions, viewport)
    except ValueError as e:
        raise RouteError(400, f"bad action number: {e}", "bad_request") from None
    drags, xy = _count_targets(actions)
    payload = {"actions": actions, "run_id": run.run_id}
    status, out = scraper.send_for_run(run, Cost("browse", len(actions), typed, drags, xy),
                                       f"/session/{sid}/act", payload,
                                       config.SCRAPER_TIMEOUT_S["act"],
                                       _nav_policy(run, payload, gotos))
    if _session_gone(status, out):
        with run.lock:
            run.sessions.pop(sid, None)
    out = _ok_or_raise(status, out)
    _harvest(run, out, [out.get("snapshot")])
    return _strip(out)


def session_op(scraper: Scraper, run: Run, sid: str, op: str, req: dict, owner_of) -> dict:
    _own_session(run, sid, owner_of)
    payload: dict = {"run_id": run.run_id}  # from the token, never the body
    if op == "screenshot":
        payload["full_page"] = req.get("full_page") is True
    elif op == "save_artifact":
        name = req.get("name")
        if not isinstance(name, str) or not name:
            raise RouteError(400, "name is required", "bad_request")
        payload["name"] = name
    status, out = scraper.send_for_run(run, Cost(None, 0 if op == "close" else 1),
                                       f"/session/{sid}/{op}", payload,
                                       config.SCRAPER_TIMEOUT_S[op])
    # A close the scraper refused leaves the session open there, so the run
    # keeps it (to close again, and for close_all at run end); one the
    # scraper no longer has is gone either way.
    if op == "close" and (_ok(status, out) or _session_gone(status, out)):
        with run.lock:
            run.sessions.pop(sid, None)
    out = _ok_or_raise(status, out)
    if op == "screenshot":  # an observation like open/act: feeds the ledger
        _harvest(run, out, [out.get("snapshot")])
    return _strip(out)


def close_all(scraper: Scraper, run: Run, deadline: float | None = None) -> None:
    """Run end: close the run's sessions (the scraper's idle TTL is the backstop).

    All of them share ONE close deadline (time.monotonic), by default
    `SCRAPER_TIMEOUT_S["close"]` from now: closing N sessions at a full
    timeout apiece made a retirement N closes long. A DELETE that retires
    several registrations of one run id passes one deadline to all of them
    (`Broker.deregister`), and in a drain each close is clamped to the stop
    deadline as well (`Scraper._exchange`).

    Marks the run retired under the same lock it takes the sids under, so
    an open still at the scraper closes its own sid (session_open)."""
    with run.lock:
        run.retired = True
        sids = list(run.sessions)
        run.sessions.clear()
    if deadline is None:
        deadline = time.monotonic() + config.SCRAPER_TIMEOUT_S["close"]
    for sid in sids:
        _close(scraper, run, sid, deadline)


def _close(scraper: Scraper, run: Run, sid: str, deadline: float) -> None:
    """Close one session of an ended run by `deadline` (time.monotonic).

    Best-effort by design (the scraper's idle TTL is the backstop), but not
    silent: a scraper that is refusing closes is worth seeing in the
    journal, and a silent pass here would hide it for a whole TTL. A refusal
    arrives either way: no answer (RouteError) or an error reply."""
    left = deadline - time.monotonic()
    if left <= 0:
        log(f"close_all: sid={sid} close skipped: close timeout spent")
        return
    try:   # uncharged, and past the retired check: the run has ended
        status, out, _booted = scraper._post(f"/session/{sid}/close", {"run_id": run.run_id},
                                             left, scraper.bearer())
    except RouteError as e:
        log(f"close_all: sid={sid} close failed: {e.status} {e.reason}")
        return
    if not _ok(status, out) and not _session_gone(status, out):
        log(f"close_all: sid={sid} close failed: {status} scraper_error")
