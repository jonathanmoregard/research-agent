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
import re
import socket
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from email.message import Message

from broker import config, stopclock
from broker.runs import RUN_GONE, RouteError, Run, log
from scraper import urlpolicy

# Reads the scraper's reply; render carries up to 512 KiB HTML + 256 KiB
# text, JSON-escaped, plus links[] (up to 2000 URLs).
MAX_SCRAPER_REPLY_BYTES = 16 * 1024 * 1024
MAX_INTERCEPT_ACTIONS = 32
MAX_ACT_ACTIONS = 20
_SID_CHARS = set("0123456789abcdef")


# origin/main's scraper caps every body at 64 KiB and has no nav gate. The
# broker meets it between a pin bump and the scraper VM's roll (§12.4).
MAIN_SCRAPER_BODY_MAX = 64 * 1024
_BOOT_RE = re.compile(r"[0-9a-f]{32}")


@dataclass(frozen=True)
class Capability:
    """What the running scraper takes, read from its /health per incarnation.

    nav_gate: it gates navigations against a sent nav_policy.
    body_max: the largest open/act/intercept body it accepts.
    boot_id:  its X-Scraper-Boot; "" for a scraper that predates this.
    """

    nav_gate: bool
    body_max: int
    boot_id: str


@dataclass(frozen=True)
class Cost:
    """What one scraper call charges its run (Run.charge): a call of
    `route` (None: no call), browser actions, typed chars, coordinate use."""

    route: str | None
    actions: int = 0
    typed: int = 0
    drags: int = 0
    xy: int = 0


def parse_capability(health) -> Capability | None:
    """Closed reading of a /health body: this branch's scraper, main's, or
    None (unknown, so the caller fails closed). Only the named fields count."""
    if not isinstance(health, dict) or health.get("status") != "ok":
        return None
    if "nav_gate" not in health and "policy_body_max_bytes" not in health:
        return Capability(nav_gate=False, body_max=MAIN_SCRAPER_BODY_MAX, boot_id="")
    cap, boot = health.get("policy_body_max_bytes"), health.get("boot_id")
    if health.get("nav_gate") is not True or not isinstance(cap, int) \
            or not MAIN_SCRAPER_BODY_MAX <= cap <= 64 * 1024 * 1024 \
            or not isinstance(boot, str) or not _BOOT_RE.fullmatch(boot):
        return None
    return Capability(nav_gate=True, body_max=cap, boot_id=boot)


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


@dataclass
class _Flight:
    """One /health read in progress, and the answer every waiter takes."""

    gen: int
    done: threading.Event = field(default_factory=threading.Event)
    cap: Capability | None = None


class Scraper:
    """HTTP client for the scraper API (host loopback hostfwd)."""

    def __init__(self, base: str = config.SCRAPER_BASE,
                 token_file: str = config.SCRAPER_TOKEN_FILE):
        self.base = base
        self.token_file = token_file
        # The broker's drain deadline (server.Broker sets its own); never
        # started here, so a bare client clamps nothing.
        self.stop = stopclock.StopClock()
        # Guards the four fields below; no I/O happens under it.
        self._cap_lock = threading.Lock()
        self._cap: Capability | None = None
        self._gen = 0                    # bumped whenever the cached cap is dropped
        self._flight: _Flight | None = None
        self._failed_until = 0.0         # time.monotonic(); a failed read is remembered

    def _exchange(self, method: str, path: str, body: bytes | None, headers: dict,
                  timeout_s: float, limit: int) -> tuple[int, Message, bytes]:
        """One HTTP exchange, all of it inside min(timeout_s, the stop cut).
        No answer is OSError / http.client.HTTPException; a stop cut already
        come is RouteError `stopping`, and nothing is sent."""
        if self.stop.cut():
            raise stopclock.stopping()
        deadline = self.stop.until(time.monotonic() + timeout_s)
        url = urllib.parse.urlsplit(self.base)
        conn = _Connection(url.hostname or "127.0.0.1", url.port or 80, deadline)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.headers, resp.read(limit)
        finally:
            conn.close()

    def capability(self) -> Capability:
        """The scraper's capability, read once per incarnation: dropped when
        a reply names another boot (or none) and on a connection failure.
        Unreadable means RouteError 502, never a guess (§12.4).

        Single-flight: one /health read at a time, made outside the lock, and
        every request that needs the capability meanwhile takes its answer.
        Reading under the lock queued them instead, each behind the last
        one's read (review round 4: an act waited out eight stalled reads).
        A failed read is remembered for SCRAPER_HEALTH_FAILURE_TTL_S."""
        with self._cap_lock:
            if self._cap is not None:
                return self._cap
            if time.monotonic() < self._failed_until:
                raise RouteError(502, "scraper unavailable", "scraper_down")
            flight = self._flight
            lead = flight is None
            if flight is None:
                flight = self._flight = _Flight(self._gen)
        if lead:
            self._lead(flight)
        else:
            flight.done.wait(self.stop.left(config.SCRAPER_HEALTH_TIMEOUT_S))
        if flight.cap is None:
            if self.stop.cut():
                raise stopclock.stopping()
            raise RouteError(502, "scraper unavailable", "scraper_down")
        return flight.cap

    def _lead(self, flight: _Flight) -> None:
        cap = None
        try:
            cap = self._read_health()
        finally:
            with self._cap_lock:
                self._flight = None
                flight.cap = cap
                if cap is None:
                    if not self.stop.cut():
                        self._failed_until = time.monotonic() + config.SCRAPER_HEALTH_FAILURE_TTL_S
                elif flight.gen == self._gen:
                    # Dropped while the read was out (a reply named another
                    # boot): the answer serves its waiters, never the cache.
                    self._cap = cap
            flight.done.set()
        if cap is None:
            if not self.stop.cut():
                log("scraper capability=unknown")
            return
        log("scraper nav-gate=absent" if not cap.nav_gate else
            f"scraper nav-gate=present policy-body-max={cap.body_max}")

    def _read_health(self) -> Capability | None:
        """GET /health, parsed closed; None if unreadable or unknown."""
        try:
            status, _headers, raw = self._exchange(
                "GET", "/health", None, {}, config.SCRAPER_HEALTH_TIMEOUT_S, 64 * 1024)
        except (OSError, http.client.HTTPException):
            return None   # unreachable: unknown, refused by the caller
        if status != 200:
            return None
        try:
            return parse_capability(json.loads(raw))
        except ValueError:
            return None   # not JSON: unknown

    def _drop(self) -> None:
        """Drop the cached capability (caller holds _cap_lock)."""
        self._cap = None
        self._gen += 1

    def forget_capability(self) -> None:
        """Drop the cached capability; the next request reads /health again."""
        with self._cap_lock:
            self._drop()
            self._failed_until = 0.0

    def _saw(self, boot: str | None) -> None:
        with self._cap_lock:
            if self._cap is not None and (boot or "") != self._cap.boot_id:
                self._drop()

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
                     timeout_s: float) -> tuple[int, dict]:
        """The one way a run's call reaches the scraper: the bearer, then the
        charge under `run.lock`, refused if the run has retired, then the
        post. A call that cannot be sent costs nothing, and one whose run
        ended (close_all marks it under the same lock) reaches nothing."""
        token = self.bearer()
        with run.lock:
            if run.retired:
                raise RouteError(401, RUN_GONE, "unauthenticated")
            run.charge(cost.route, cost.actions, cost.typed, cost.drags, cost.xy)
        return self._post(path, payload, timeout_s, token)

    def _post(self, path: str, payload: dict, timeout_s: float,
              token: str) -> tuple[int, dict]:
        try:
            status, headers, raw = self._exchange(
                "POST", path, json.dumps(payload).encode("utf-8"),
                {"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                timeout_s, MAX_SCRAPER_REPLY_BYTES + 1)
        except (OSError, http.client.HTTPException):
            if self.stop.cut():
                raise stopclock.stopping() from None
            with self._cap_lock:
                self._drop()   # it may come back as another incarnation
            raise RouteError(502, "scraper unavailable", "scraper_down") from None
        self._saw(headers.get("X-Scraper-Boot"))
        if len(raw) > MAX_SCRAPER_REPLY_BYTES:
            raise RouteError(502, "scraper response too large", "scraper_error")
        try:
            body = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            raise RouteError(502, "scraper returned non-json", "scraper_error") from None
        return status, body if isinstance(body, dict) else {}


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


def _with_nav_policy(scraper: Scraper, run: Run, payload: dict, extra: list[str]) -> None:
    """Add the nav_policy, sized to what `payload` itself leaves of the body
    cap the running scraper advertises. Measured, not a fixed reserve: the
    broker accepts act/intercept bodies up to MAX_BROWSER_BODY_BYTES, and
    `post` re-serializes them with ensure_ascii, which can triple non-ASCII
    text. 64 bytes cover the `, "nav_policy": ` key the policy is added under.

    The key goes on EVERY open/act/intercept, whatever the cached capability:
    its presence is what tells a gated scraper this is a broker request
    (sessions.nav_policy_of). Main's scraper (before its roll) ignores it and
    gets one trimmed to its 64 KiB cap. A cache gone stale by a roll to a new
    scraper therefore means a smaller snapshot, which fails closed; it never
    means a request the new scraper reads as legacy and leaves ungated.

    A request too large for the cached cap is measured once more against a
    fresh /health before it is refused: a refused request reaches no
    scraper, so no reply would ever name the new incarnation that a roll
    put there, and the stale cap would go on refusing it."""
    size = len(json.dumps(payload).encode()) + 64
    cap = scraper.capability()
    if cap.body_max - size < _EMPTY_POLICY_BYTES:
        scraper.forget_capability()
        cap = scraper.capability()
    room = cap.body_max - size
    if room < _EMPTY_POLICY_BYTES:
        raise RouteError(400, f"request too large for the scraper (max {cap.body_max} bytes)",
                         "bad_request")
    payload["nav_policy"] = run.nav_policy(extra, room)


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
    _with_nav_policy(scraper, run, payload, [url])
    status, out = scraper.send_for_run(run, Cost("render", len(actions), typed), "/intercept",
                                       payload, config.SCRAPER_TIMEOUT_S["intercept"])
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
    _with_nav_policy(scraper, run, payload, [url])
    status, out = scraper.send_for_run(run, Cost("browse", 1), "/session/open", payload,
                                       config.SCRAPER_TIMEOUT_S["open"])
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
    _with_nav_policy(scraper, run, payload, gotos)
    status, out = scraper.send_for_run(run, Cost("browse", len(actions), typed, drags, xy),
                                       f"/session/{sid}/act", payload,
                                       config.SCRAPER_TIMEOUT_S["act"])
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
        status, out = scraper._post(f"/session/{sid}/close", {"run_id": run.run_id}, left,
                                    scraper.bearer())
    except RouteError as e:
        log(f"close_all: sid={sid} close failed: {e.status} {e.reason}")
        return
    if not _ok(status, out) and not _session_gone(status, out):
        log(f"close_all: sid={sid} close failed: {status} scraper_error")
