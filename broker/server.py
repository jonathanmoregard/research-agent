#!/usr/bin/env python3
"""research-broker: host-side credential-injecting egress broker.

The research VM holds no third-party key. Every keyed API call (Exa,
Tavily, eBay, Tradera, EUIPO) and every scraper call goes through here:
the broker injects the key or the scraper bearer itself, gates every
model-authored URL against the run's ledger, and feeds the ledger from what
it returns. Design: docs/egress-broker.md.

Listeners (systemd socket activation, told apart by $LISTEN_FDNAMES):
  vm     TCP 127.0.0.1:8124 — the research VM (10.0.2.2:8124 via SLIRP).
         Every /v1 route needs `Authorization: Bearer <run token>`.
  admin  /run/research-broker/admin.sock (0600 jonathan) — the host MCP
         server registers and deregisters runs here.

Run as `python3 -I -B /run/rb/broker/server.py`: isolated mode, so the
directory holding broker/ and scraper/ is put on sys.path here, and only
that directory (in production it holds exactly those two read-only binds).

Lifecycle (docs/egress-broker.md §12.2). Code is a pinned store path
(`${src}`); a pin bump reaches this unit as `systemctl reload`
(`reloadIfChanged`), never as a restart:
  * SIGHUP is a HANDOVER — the drain below, then exit 0; socket activation
    starts the next process from the unit as it now is on the next
    connection and it loads the runs, so a reload mid-run is invisible to
    the run. Store-pinned ($RESEARCH_BROKER_CODE_LINK set): ALWAYS, because
    `reloadIfChanged` sends SIGHUP only when the unit changed, and the pin
    is only one of its inputs (python, Environment, hardening, credentials
    are others). Whether $RESEARCH_BROKER_CODE_LINK still resolves to
    $RESEARCH_BROKER_CODE_ROOT only labels the log: `reload, handing over
    (code changed|code same)`. Without the link (a run from a mutable
    checkout, no unit): hand over only when the code digest
    (broker/digest.py) differs from the one taken at boot; same is a no-op
    (no drain, no state write).
  * SIGTERM is a STOP (the unit was removed, an operator stop, shutdown):
    the same drain, but first the broker keeps serving its registered runs
    until they deregister, up to DRAIN_RUNS_BUDGET_S, refusing new ones
    with `503 stopping`, and logs `runs drained` or `DROPPING n run(s)`.
    DROPPING means left unserved, not revoked: those runs are saved and a
    successor within their TTL resumes them. Only DELETE or TTL revokes.
  The drain:
      0. fix ONE deadline, STOP_BUDGET_S from the signal; from here every
         wait a request starts ends by it (less the reply grace), and a
         request still waiting there is cut with `503 broker stopping`;
         and refuse new registrations (`503 stopping`) from here on;
      1. stop accepting at once (systemd keeps queueing on the held
         sockets, so nothing is refused);
      2. finish in-flight requests, joined until the deadline;
      3. persist the run registry to $STATE_DIRECTORY, once, now that
         nothing can change it (a DELETE in the drain is in it), waited for
         no longer than STOP_RESERVE_S (`_save`), then exit 0.
         TimeoutStopSec covers STOP_BUDGET_S + STOP_RESERVE_S, so this
         write always runs. A SIGKILL before it (an OOM kill) costs the
         registry: the successor starts empty and those runs fail closed.
         A save that fails or overruns its reserve exits 1, not 0, so
         systemd records the failed handover or stop.
"""
from __future__ import annotations

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

# Digest the tree BEFORE importing it: a pull landing between the two then
# leaves `code` older than the loaded modules, so the next SIGHUP reloads.
# The other order would let stale code pass as current.
from broker.digest import code_digest  # noqa: E402

BOOT_DIGEST = code_digest(_ROOT)

import json  # noqa: E402
import math  # noqa: E402
import re  # noqa: E402
import select  # noqa: E402
import signal  # noqa: E402
import socket  # noqa: E402
import socketserver  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402

from broker import (  # noqa: E402
    config, marketplaces, scraper_proxy, search, stopclock, trademark, upstream)
from broker.runs import RUN_GONE, Registry, RouteError, Run, finite, log  # noqa: E402
from scraper import urlpolicy  # noqa: E402

KEYED_ROUTES = {
    "/v1/exa/search": ("exa", search.exa_search),
    "/v1/tavily/search": ("tavily", search.tavily_search),
    "/v1/ebay/search": ("ebay", marketplaces.ebay_search),
    "/v1/tradera/search": ("tradera", marketplaces.tradera_search),
    "/v1/euipo/search": ("euipo", trademark.euipo_search),
}
_SESSION_PATH = re.compile(r"^/v1/scraper/session/([a-f0-9]{16})/(act|screenshot|save_artifact|close)$")
_ADMIN_RUN_PATH = re.compile(r"^/admin/runs/([a-f0-9]{32})$")
_RUN_ID_RE = re.compile(r"^[a-f0-9]{32}$")
STATE_FILE = "runs.json"
STATE_VERSION = 1
MAX_PROMPT_URLS = urlpolicy.MAX_URLS_PER_TEXT
# The reasons a request wait ends with (a route deadline or transport timeout,
# a route slot, the scraper exchange): answered `stopping` at the cut.
_WAIT_REASONS = frozenset({"timeout", "busy", "scraper_down"})


class Broker:
    """Everything request handling needs; no sockets (tests drive it directly)."""

    def __init__(self, creds: dict[str, str], transport=upstream.curl_transport,
                 scraper: scraper_proxy.Scraper | None = None,
                 registry: Registry | None = None, state_dir: str | None = None,
                 code_root: str = _ROOT, loaded_digest: str | None = None,
                 code_link: str | None = None, loaded_root: str | None = None,
                 sleep=time.sleep):
        self.creds = creds
        self.transport = transport
        # The drain's one deadline (§12.2 step 4), shared with the scraper
        # client so its reads and calls are clamped to it too.
        self.stop = stopclock.StopClock()
        self.scraper = scraper or scraper_proxy.Scraper()
        self.scraper.stop = self.stop
        self.registry = registry or Registry()
        self.state_dir = state_dir
        self.code_root = code_root
        self.loaded_digest = loaded_digest or code_digest(code_root)
        # Store-pinned identity (§12.2): the src the unit started this process
        # from, and the stable link the switch re-points at the current src.
        # Never derived from `code_root`: production runs the code from the
        # /run/rb binds, a path that names no src at all.
        self.code_link = code_link
        self.loaded_root = os.path.realpath(loaded_root or code_root)
        self.sleep = sleep
        # Set once a drain (SIGTERM or a SIGHUP handover, see `serve`) has
        # begun: the broker keeps serving the runs it has, and takes no new
        # ones, so a terminal stop's wait for an empty registry cannot be
        # extended indefinitely by arrivals, and the one state save after the
        # join names every run there is. Set and read under `_admission`,
        # which a registration holds from its `stopping` check to its insert:
        # once `stop_admitting` returns, every registration is either refused
        # or in the registry the serve-out counts and the save writes, never
        # published after them.
        self.stopping = False
        self._admission = threading.Lock()
        self._sems = {name: threading.BoundedSemaphore(config.UPSTREAM_CONCURRENCY)
                      for name in list(config.ROUTE_BUDGETS)}

    # --- secrets never leave ------------------------------------------------
    def scrub(self, text: str) -> str:
        tokens = [t for c in (marketplaces.EBAY_TOKEN, trademark.EUIPO_TOKEN)
                  for t in c.secrets()]
        secrets = [v for v in (*self.creds.values(), *tokens) if v and len(v) >= 6]
        for s in secrets:
            if s in text:
                text = text.replace(s, "[redacted]")
        return text

    # --- VM listener ----------------------------------------------------------
    def vm_refusal(self, method: str, path: str, auth: str
                   ) -> tuple[int, dict, None, str] | None:
        """The answer a VM request gets from its request line and headers
        alone (health, 404, 401), or None if it needs its body: a caller
        with no run behind it is answered before its body is read."""
        if method == "GET" and path == "/v1/health":
            return 200, {"status": "ok"}, None, ""
        if method != "POST" or not (path in KEYED_ROUTES or path.startswith("/v1/scraper/")):
            return 404, {"status": "error", "error": "not found"}, None, "not_found"
        if self._run_of(auth) is None:
            return 401, {"status": "error", "error": RUN_GONE}, None, "unauthenticated"
        return None

    def _run_of(self, auth: str) -> Run | None:
        token = auth[len("Bearer "):].strip() if auth.startswith("Bearer ") else ""
        return self.registry.lookup(token) if token else None

    def handle_vm(self, method: str, path: str, auth: str, body: dict | None
                  ) -> tuple[int, dict, Run | None, str]:
        """Returns (status, reply, run, reason)."""
        refusal = self.vm_refusal(method, path, auth)
        if refusal is not None:
            return refusal
        run = self._run_of(auth)
        if run is None:  # revoked or expired since the headers were checked
            return 401, {"status": "error", "error": RUN_GONE}, None, "unauthenticated"
        if body is None:
            return 400, {"status": "error", "error": "bad json"}, run, "bad_request"
        try:
            return 200, dict(self._dispatch(run, path, body), status="ok"), run, ""
        except RouteError as e:
            # Waits only clamp to the stop's cut and end with their own
            # reason; this is the one place that names the stop. A wait that
            # ran out by the time the cut has come, or was refused because it
            # would run out at the cut (`ends_at`), was the stop's doing.
            if e.reason in _WAIT_REASONS and self.stop.cut(e.ends_at):
                e = stopclock.stopping()
            run.refuse(e.reason)
            return e.status, dict(e.extra, status="error", error=e.message), run, e.reason

    def _dispatch(self, run: Run, path: str, body: dict) -> dict:
        if path in KEYED_ROUTES:
            name, fn = KEYED_ROUTES[path]
            ctx = upstream.Ctx(run=run, creds=self.creds, transport=self.transport,
                               deadline=self.stop.until(
                                   time.monotonic() + config.KEYED_ROUTE_DEADLINE_S),
                               sleep=self.sleep)
            return self._limited(name, lambda: fn(ctx, body))
        sp, sc = scraper_proxy, self.scraper
        if path == "/v1/scraper/render":
            return self._limited("render", lambda: sp.render(sc, run, body))
        if path == "/v1/scraper/intercept":
            return self._limited("render", lambda: sp.intercept(sc, run, body))
        if path == "/v1/scraper/session/open":
            return self._limited("browse", lambda: sp.session_open(sc, run, body))
        m = _SESSION_PATH.match(path)
        if m:
            sid, op = m.group(1), m.group(2)
            if op == "act":
                return self._limited("browse", lambda: sp.session_act(
                    sc, run, sid, body, self.registry.owner_of))
            return sp.session_op(sc, run, sid, op, body, self.registry.owner_of)
        raise RouteError(404, "not found", "not_found")

    def _limited(self, name: str, fn):
        sem = self._sems[name]
        if not sem.acquire(timeout=self.stop.left(config.ROUTE_SLOT_WAIT_S)):
            raise RouteError(503, f"{name}: broker busy, retry shortly", "busy")
        try:
            return fn()
        finally:
            sem.release()

    def code_changed(self) -> bool:
        """Is the code we should be running not the code we loaded?

        Store-pinned, this only labels a SIGHUP's log line: every SIGHUP
        hands over (see `serve`). From a checkout it decides the SIGHUP.

        Store-pinned (`code_link` set): does the stable link still resolve to
        the src this process was started from? The running tree is an
        immutable store path, so its digest can never change and comparing
        digests would answer "unchanged" to every reload — the broker would
        serve the old pin forever. An unresolvable link is not evidence of
        currency: hand over, and the successor starts from what the unit now
        names.

        Checkout (no link; a broker run from a mutable tree): the digest of
        the tree on disk against the digest taken at boot.
        """
        if self.code_link:
            try:
                return os.path.realpath(self.code_link, strict=True) != self.loaded_root
            except OSError:
                return True
        try:
            return code_digest(self.code_root) != self.loaded_digest
        except Exception:  # unreadable tree: hand over rather than guess
            return True

    # --- admin listener ---------------------------------------------------------
    def handle_admin(self, method: str, path: str, body: dict | None) -> tuple[int, dict]:
        if method == "GET" and path == "/admin/health":
            return 200, {"status": "ok", "active_runs": self.registry.active(),
                         "code": self.loaded_digest, "code_root": self.loaded_root,
                         "scraper_capability": self._scraper_capability()}
        if method == "POST" and path == "/admin/runs":
            return self._register(body)
        m = _ADMIN_RUN_PATH.match(path)
        if method == "DELETE" and m:
            return 200, {"status": "ok", "summaries": self.deregister(m.group(1))}
        return 404, {"status": "error", "error": "not found"}

    def _register(self, body: dict | None) -> tuple[int, dict]:
        # A drain is under way: serve the runs already registered, refuse
        # new ones. Without this a terminal stop's wait for an empty
        # registry could be held open indefinitely by fresh arrivals, and a
        # run admitted here would be orphaned seconds later anyway. A
        # pre-broker scraper is refused the same way. The MCP matches each
        # token exactly (docs §12.4): in the transition era, where code⁻¹
        # and the scraper's roll run, it takes legacy for that attempt; in
        # `broker-only` it waits the restart grace, then fails closed. No
        # I/O under `_admission`: the capability read comes first.
        if self._scraper_capability() == "legacy":
            return 503, {"status": "error", "error": "scraper-pre-broker"}
        with self._admission:
            if self.stopping:
                return 503, {"status": "error", "error": "stopping"}
            return self._register_admitted(body)

    def _scraper_capability(self) -> str:
        """The running scraper's capability, read live (one bounded /health
        read, never cached), as one of "broker" (the gated routes, §12.4),
        "legacy" (pre-broker: no nav gate) or "unknown". Registration
        refuses on "legacy"; /admin/health reports it (G3). Unknown is not
        legacy: a gated route either runs a call under the gate or does not
        exist."""
        gate = self.scraper.nav_gate()
        return "broker" if gate is True else "legacy" if gate is False else "unknown"

    def stop_admitting(self) -> None:
        """Refuse new registrations from now on (a drain, §12.2)."""
        with self._admission:
            self.stopping = True

    def begin_stop(self) -> None:
        """A drain has begun: fix its one deadline (§12.2 step 4)."""
        self.stop.start(config.STOP_BUDGET_S, config.STOP_REPLY_GRACE_S)

    def _register_admitted(self, body: dict | None) -> tuple[int, dict]:
        if not isinstance(body, dict):
            return 400, {"status": "error", "error": "bad json"}
        run_id, depth = body.get("run_id"), body.get("depth")
        provider, ttl = body.get("provider", "claude"), body.get("ttl_s")
        urls = body.get("prompt_urls", [])
        if not (isinstance(run_id, str) and _RUN_ID_RE.match(run_id)):
            return 400, {"status": "error", "error": "bad run_id"}
        if depth not in config.DEPTHS or provider not in ("claude", "codex"):
            return 400, {"status": "error", "error": "bad depth or provider"}
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) \
                or not finite(ttl) or ttl <= 0:
            return 400, {"status": "error", "error": "bad ttl_s"}
        if not isinstance(urls, list) or len(urls) > MAX_PROMPT_URLS \
                or not all(isinstance(u, str) for u in urls):
            return 400, {"status": "error", "error": "bad prompt_urls"}
        token, run = self.registry.register(run_id, depth, provider, urls, float(ttl))
        log(f"run={run_id} registered depth={depth} provider={provider} "
            f"prompt_urls={len(urls)} ttl_s={int(ttl)}")
        return 200, {"status": "ok", "token": token}

    def deregister(self, run_id: str) -> list[dict]:
        # One close deadline for every registration of the run id: a retried
        # attempt registers the id again, and retiring each with a close
        # timeout of its own made one DELETE several closes long.
        deadline = time.monotonic() + config.SCRAPER_TIMEOUT_S["close"]
        runs = self.registry.by_run_id(run_id)
        # Revoked before the slow closes: a drain's state save that runs
        # meanwhile no longer names these runs.
        for run in runs:
            self.registry.remove(run)
        return [self._retire(run, deadline) for run in runs]

    def _retire(self, run: Run, deadline: float | None = None) -> dict:
        self.registry.remove(run)
        scraper_proxy.close_all(self.scraper, run, deadline)
        summary = run.summary()
        log("run summary " + json.dumps(summary, sort_keys=True))
        return summary

    def sweep(self) -> None:
        # Only the registration that reached its TTL: the MCP can register a
        # run id again (a retried attempt), and that one is still live.
        for run in self.registry.expired():
            log(f"run={run.run_id} expired (TTL)")
            self._retire(run)

    # --- restart-safe state -----------------------------------------------------
    def save_state(self) -> None:
        """Write the registry to runs.json atomically (temp file, fsync,
        rename). The drain calls it once, after its join (§12.2), so there
        is never an older snapshot on disk for it to race. Raises OSError if
        the write fails."""
        if not self.state_dir:
            return
        runs = self._snapshot()
        fd, tmp = tempfile.mkstemp(dir=self.state_dir, prefix=".runs.")  # 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"version": STATE_VERSION, "runs": runs}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, os.path.join(self.state_dir, STATE_FILE))
        except BaseException:
            _unlink_quietly(tmp)
            raise
        log(f"state saved: {len(runs)} run(s)")

    def _snapshot(self) -> list[dict]:
        runs = []
        mono = time.monotonic()
        for run in self.registry.all():
            # Copies, all of them: the file is written after the lock is
            # released, while request threads go on changing the run.
            with run.lock:
                runs.append({
                    "run_id": run.run_id, "token_hash": run.token_hash, "depth": run.depth,
                    "provider": run.provider, "created": run.created,
                    "expires": run.expires, "ledger": run.ledger.recent(len(run.ledger))[::-1],
                    "ledger_full": run.ledger.full, "budgets": dict(run.budgets),
                    "typed_chars": run.typed_chars, "browser_actions": run.browser_actions,
                    "drags": run.drags, "xy_targets": run.xy_targets,
                    "sessions": {sid: dict(vp) for sid, vp in run.sessions.items()},
                    "refusals": dict(run.refusals),
                    "market_closed": dict(run.market_closed),
                    # Pacing reservations (time.monotonic) as ages, so the
                    # successor rebuilds them on its own clock reading.
                    "market_last_age": {m: mono - t for m, t in run.market_last.items()},
                })
        return runs

    def load_state(self) -> bool:
        """Consume the handover snapshot: read it, take it off disk, then
        adopt its runs. False when it cannot be read or removed: the caller
        must not serve. So no broker serves while a snapshot is on disk, and
        none can be replayed over what a serving broker answered (a
        revocation, a spend); a start that failed leaves it whole for the
        next. Called from `serve` once both listeners are held."""
        if not self.state_dir:
            return True
        path = os.path.join(self.state_dir, STATE_FILE)
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read()
            os.unlink(path)
        except FileNotFoundError:
            return True
        except OSError as e:
            log(f"state not consumed ({type(e).__name__}): not serving")
            return False
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return True
        if not isinstance(data, dict) or data.get("version") != STATE_VERSION:
            return True
        now = time.time()
        loaded = 0
        for r in data.get("runs") or []:
            try:
                if r["expires"] < now or r["depth"] not in config.DEPTHS:
                    continue
                run = Run(run_id=r["run_id"], token_hash=r["token_hash"], depth=r["depth"],
                          provider=r["provider"], created=r["created"], expires=r["expires"])
                run.ledger.add_urls(r.get("ledger") or [])
                # Or, never assign: replay past a smaller cap set it already.
                run.ledger.full = run.ledger.full or bool(r.get("ledger_full"))
                run.budgets.update(r.get("budgets") or {})
                run.typed_chars = int(r.get("typed_chars", 0))
                run.browser_actions = int(r.get("browser_actions", 0))
                run.drags = int(r.get("drags", 0))
                run.xy_targets = int(r.get("xy_targets", 0))
                run.sessions = {k: v for k, v in (r.get("sessions") or {}).items()
                                if isinstance(v, dict)}
                run.refusals.update(r.get("refusals") or {})
                run.market_closed = dict(r.get("market_closed") or {})
                mono = time.monotonic()
                run.market_last = {str(m): mono - float(age)
                                   for m, age in (r.get("market_last_age") or {}).items()
                                   if math.isfinite(float(age))}
            except (KeyError, TypeError, ValueError, OverflowError):
                continue
            self.registry.adopt(run)
            loaded += 1
        log(f"state loaded: {loaded} run(s)")
        return True


# --- HTTP plumbing ---------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    server_version = "research-broker"
    sys_version = ""
    timeout = 15  # slowloris bound on reads; long upstream waits happen between reads
    app: Broker

    def address_string(self) -> str:  # AF_UNIX peers have no address
        ca = self.client_address
        return ca[0] if isinstance(ca, tuple) and ca else "unix"

    def _reply(self, status: int, body: dict) -> None:
        data = self.app.scrub(json.dumps(body, ensure_ascii=False)).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self, cap: int) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length < 0 or length > cap:
            return None
        if length == 0:
            return {}
        try:
            body = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None
        return body if isinstance(body, dict) else None

    def setup(self) -> None:
        super().setup()
        self.server.reading(self.connection)

    def _received(self) -> bool:
        """The whole request is in: from here it is in flight and the drain
        waits for it. False if the drain already cut this connection."""
        return self.server.received(self.connection)

    def finish(self) -> None:
        try:
            super().finish()
        finally:
            self.server.forget(self.connection)

    def log_message(self, format, *args):  # noqa: A002 — per-request line is ours
        pass


class VMHandler(_Handler):
    def _handle(self) -> None:
        t0 = time.monotonic()
        path = self.path.split("?", 1)[0]
        auth = self.headers.get("Authorization", "")
        # A call with no run behind it is answered from its headers: its
        # body is never read, so it holds this thread for no read timeout.
        # The unread body is why the connection then closes.
        answer = self.app.vm_refusal(self.command, path, auth)
        body = None
        if answer is None:
            big = path.endswith("/act") or path == "/v1/scraper/intercept"
            body = self._body(config.MAX_BROWSER_BODY_BYTES if big else config.MAX_BODY_BYTES)
        else:
            self.close_connection = True
        if not self._received():
            return
        status, reply, run, reason = answer or self.app.handle_vm(self.command, path, auth, body)
        # Logged even when the reply cannot be written (the client left):
        # runbook item 6 counts these lines (§12.6).
        try:
            self._reply(status, reply)
        finally:
            if path != "/v1/health":
                detail = reply.get("error", "") if status != 200 else ""
                log(f"run={run.run_id if run else '-'} {self.command} {path} {status} "
                    f"reason={reason or '-'} upstream={reply.get('upstream_status', '-')} "
                    f"ms={int((time.monotonic() - t0) * 1000)}"
                    + (f" detail={self.app.scrub(str(detail))[:300]!r}" if detail else ""))

    do_GET = do_POST = do_DELETE = _handle


class AdminHandler(_Handler):
    def _handle(self) -> None:
        body = self._body(config.MAX_ADMIN_BODY_BYTES) if self.command == "POST" else {}
        if not self._received():
            return
        status, reply = self.app.handle_admin(self.command, self.path, body)
        self._reply(status, reply)

    do_GET = do_POST = do_DELETE = _handle


class _Draining:
    # The drain joins every in-flight request with `join_requests`, until the
    # stop deadline and no longer: a request still running there is
    # abandoned, never waited on into systemd's SIGKILL, which would take the
    # final state write with it. Every wait a request starts in a drain is
    # clamped to that deadline (§12.2 step 4), so one is abandoned only if
    # something unclamped holds it. The threads are daemons so an abandoned
    # one cannot hold the exit either; server_close() joins nothing.
    # "In flight" means fully received: a connection still sending its
    # request is tracked separately and cut by the drain (cut_unfinished),
    # or the join would wait on whoever opens a socket and goes quiet (the
    # 15 s read timeout) or trickles bytes (forever).
    daemon_threads = True
    block_on_close = False
    # Connection threads this listener may run at once; None: no cap. Set
    # on the VM listener only (make_server); past it a new connection is
    # closed at once, never queued on a thread.
    conn_slots: threading.BoundedSemaphore | None = None

    def __init__(self, *args, **kwargs):
        self._refused = 0
        self._refused_logged = -math.inf
        self._unfinished: set = set()
        self._cut: set = set()
        self._conn_lock = threading.Lock()
        self._cutting = False
        self._requests: list[threading.Thread] = []
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address) -> None:
        slots = self.conn_slots
        if slots is not None and not slots.acquire(blocking=False):
            self._refuse(request)
            return
        t = threading.Thread(target=self._serve_one, args=(request, client_address, slots),
                             daemon=True)
        try:
            t.start()
        except BaseException:
            # No thread (TasksMax): socketserver closes the connection; the
            # slot it would have held is given back.
            if slots is not None:
                slots.release()
            raise
        # Tracked once started (an unstarted thread cannot be joined). The
        # drain joins only after shutdown() has returned, and with it this
        # accept loop, so no started thread is missed.
        with self._conn_lock:
            self._requests = [r for r in self._requests if r.is_alive()]
            self._requests.append(t)

    def _serve_one(self, request, client_address, slots) -> None:
        try:
            self.process_request_thread(request, client_address)
        finally:
            if slots is not None:
                slots.release()

    def _refuse(self, request) -> None:
        """Close a connection over the cap; say so at most every 10 s, so a
        flood of them cannot flood the journal too."""
        self.shutdown_request(request)
        now = time.monotonic()
        with self._conn_lock:
            self._refused += 1
            if now - self._refused_logged < 10.0:
                return
            n, self._refused, self._refused_logged = self._refused, 0, now
        log(f"vm listener full ({config.VM_MAX_CONNECTIONS} connections): "
            f"closed {n} new connection(s)")

    def join_requests(self, deadline: float) -> int:
        """Join the request threads until `deadline` (time.monotonic);
        returns how many are still running."""
        with self._conn_lock:
            threads = list(self._requests)
        for t in threads:
            t.join(max(0.0, deadline - time.monotonic()))
        return sum(t.is_alive() for t in threads)

    def reading(self, conn) -> None:
        with self._conn_lock:
            if not self._cutting:
                self._unfinished.add(conn)
                return
            self._cut.add(conn)  # accepted just before the drain, started after
        _hang_up(conn)

    def received(self, conn) -> bool:
        with self._conn_lock:
            self._unfinished.discard(conn)
            return conn not in self._cut

    def forget(self, conn) -> None:
        with self._conn_lock:
            self._unfinished.discard(conn)
            self._cut.discard(conn)

    def unfinished(self) -> int:
        with self._conn_lock:
            return len(self._unfinished)

    def cut_unfinished(self) -> int:
        with self._conn_lock:
            self._cutting = True
            conns, self._unfinished = self._unfinished, set()
            self._cut |= conns
        for conn in conns:
            _hang_up(conn)
        return len(conns)


def _hang_up(conn) -> None:
    """Wake the handler blocked reading this connection (EOF); it then
    returns without dispatching, since received() says it was cut."""
    try:
        conn.shutdown(socket.SHUT_RDWR)
    # The point is to wake a blocked reader. A peer that has already gone away
    # raises ENOTCONN here, which IS the desired end state, so there is nothing
    # to report and nothing to retry.
    except OSError:  # arftl-allow: swallowed-exception
        pass


class TCPServer(_Draining, ThreadingHTTPServer):
    pass


class UnixServer(_Draining, socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    pass


def make_server(sock: socket.socket, handler: type[_Handler], app: Broker):
    handler_cls = type(handler.__name__, (handler,), {"app": app})
    cls = UnixServer if sock.family == socket.AF_UNIX else TCPServer
    srv = cls(sock.getsockname() if sock.family != socket.AF_UNIX else "",
              handler_cls, bind_and_activate=False)
    srv.socket.close()
    srv.socket = sock
    srv.server_address = sock.getsockname()
    if issubclass(handler, VMHandler):
        srv.conn_slots = threading.BoundedSemaphore(config.VM_MAX_CONNECTIONS)
    return srv


def inherited_sockets() -> dict[str, socket.socket]:
    """sd_listen_fds(): fds from 3, named by $LISTEN_FDNAMES, for this PID only."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        return {}
    try:
        n = int(os.environ.get("LISTEN_FDS", "0"))
    except ValueError:
        return {}
    names = os.environ.get("LISTEN_FDNAMES", "").split(":")
    out = {}
    for i in range(n):
        name = names[i] if i < len(names) and names[i] else f"fd{3 + i}"
        out[name] = socket.socket(fileno=3 + i)
    for var in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        os.environ.pop(var, None)
    return out


def _dev_sockets() -> dict[str, socket.socket]:
    """Without systemd (local runs): bind the same addresses ourselves."""
    vm = socket.create_server((config.VM_HOST, config.VM_PORT))
    path = os.environ.get("RESEARCH_BROKER_ADMIN_SOCKET", config.ADMIN_SOCKET)
    try:
        os.unlink(path)
    # Clearing a stale socket path before bind. ENOENT is the normal case (nothing
    # there). A path that exists and cannot be removed surfaces immediately as the
    # bind() failure below, which is not swallowed, so this cannot hide a broken
    # listener.
    except OSError:  # arftl-allow: swallowed-exception
        pass
    admin = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o177)
    try:
        admin.bind(path)
    finally:
        os.umask(old)
    admin.listen(16)
    return {config.FD_NAME_VM: vm, config.FD_NAME_ADMIN: admin}


def _sweep_loop(app: Broker) -> None:
    """TTL sweeps, deliberately OFF the loop that reads the signal fd.

    A sweep deregisters every expired run, and each deregister closes that run's
    scraper sessions (`deregister` -> `close_all`) in up to
    `SCRAPER_TIMEOUT_S["close"]` = 135 s per run against a hung scraper. Running that
    inline on the signal loop meant a SIGTERM arriving mid-sweep was not even READ
    for minutes: two expired runs' closes (270 s) plus the serve-out exceed `TimeoutStopSec`, so the drain's
    state save (§12.2) never ran and systemd SIGKILLed the broker with no
    handover file — losing the registry the switchover window depends on. This is the
    same latency the wakeup fd above was introduced to kill; the sweep was a second
    door into it.

    `Registry` and every `Run` carry their own locks, and the admin routes already
    call `deregister` from the request threads, so moving the sweep here introduces
    no concurrency that did not already exist.
    """
    while True:
        time.sleep(config.SWEEP_INTERVAL_S)
        try:
            app.sweep()
        except Exception as e:  # never let the sweeper kill the broker
            log(f"sweep failed: {type(e).__name__}")


def serve(app: Broker, socks: dict[str, socket.socket]) -> int:
    # Signals reach the main loop through a wakeup fd: CPython's C handler
    # writes the signal number there from whichever thread the kernel chose.
    # A Python-level handler alone runs only when the MAIN thread next runs
    # bytecode, so a SIGTERM delivered to a request thread would wait out the
    # main thread's sleep (SWEEP_INTERVAL_S) before the drain even began.
    wake_r, wake_w = os.pipe()
    os.set_blocking(wake_r, False)
    os.set_blocking(wake_w, False)
    signal.set_wakeup_fd(wake_w, warn_on_full_buffer=False)
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, lambda signum, frame: None)  # the fd carries it

    servers = [make_server(socks[config.FD_NAME_VM], VMHandler, app),
               make_server(socks[config.FD_NAME_ADMIN], AdminHandler, app)]
    # Consumed only by a start that has both listeners, before either serves;
    # one that cannot consume it exits without serving.
    if not app.load_state():
        for s in servers:
            s.server_close()
        return 2
    threads = [threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.5},
                                daemon=True) for s in servers]
    for t in threads:
        t.start()
    threading.Thread(target=_sweep_loop, args=(app,), daemon=True).start()

    terminal = True  # set by whichever signal ends the loop below
    while True:
        # Nothing but signals here. The timeout only bounds how long select blocks;
        # a wake with no signal pending just loops (see _sweep_loop for why no work
        # may run on this loop).
        if not select.select([wake_r], [], [], config.SWEEP_INTERVAL_S)[0]:
            continue
        try:
            got = set(os.read(wake_r, 64))
        except BlockingIOError:
            continue
        stop = sorted(got & {signal.SIGTERM, signal.SIGINT})
        if stop:
            log(f"signal {stop[0]}: draining")
            terminal = True
            break
        if signal.SIGHUP in got:
            if app.code_link:
                # Store-pinned unit (§12.2): systemd's `reloadIfChanged` sends
                # SIGHUP only when the UNIT changed, and the successor is
                # socket-activated from the new unit — its ExecStart,
                # Environment and credentials. The pin is one input of many:
                # a python/nixpkgs bump, an Environment, hardening or
                # LoadCredential change all reload with the link unmoved, and
                # comparing the pin alone kept the old config for ever. So
                # every SIGHUP hands over; the comparison only labels the log.
                why = "code changed" if app.code_changed() else "code same"
                log(f"signal {int(signal.SIGHUP)}: reload, handing over ({why})")
                terminal = False
                break
            # A broker run from a checkout: no unit to change, the tree is
            # the whole identity; an unchanged digest is a no-op.
            if app.code_changed():
                log(f"signal {int(signal.SIGHUP)}: code changed, draining for reload")
                terminal = False
                break
            log(f"signal {int(signal.SIGHUP)}: code unchanged "
                f"({app.loaded_digest[:12]}), still serving")
    # The one deadline first: everything below, and every wait a request
    # starts from here, ends by it (§12.2 step 4). Then no new runs, so the
    # one state save after the join sees every run there will be.
    app.begin_stop()
    app.stop_admitting()
    # SIGTERM is a STOP, never a handover (§12.2). Under store-pinned code a
    # code change reaches us as SIGHUP (`reloadIfChanged`); a SIGTERM means
    # the unit is going away (code⁻¹ removed it), an operator stop, or host
    # shutdown — none of which promises a successor that will load the state.
    # So it must wait for the RUNS, not just the requests: a registered run
    # is idle between calls, so an empty request queue means nothing about
    # whether it still needs us, and everything below stops serving. Measured
    # in b16's T6b: the drain finished in 4.9 s, saved 2 runs and exited with
    # ~55 s of a browse session left, and every later call got `broker
    # unavailable (infra)`. Keep serving the runs we already have;
    # `app.stopping` refuses new registrations so arrivals cannot hold this
    # open. The earlier test for "terminal" — is `broker/server.py` gone? —
    # can never be true of an immutable store path, so it is gone.
    if terminal:
        _serve_runs_out(app)
    for s in servers:
        s.shutdown()          # stop accepting at once; systemd queues new connections
    # Requests still arriving get a short grace, then are cut; only fully
    # received requests are in flight and worth the join below.
    grace = app.stop.until(time.monotonic() + config.DRAIN_READ_GRACE_S)
    while any(s.unfinished() for s in servers) and time.monotonic() < grace:
        time.sleep(0.05)
    cut = sum(s.cut_unfinished() for s in servers)
    if cut:
        log(f"drain: cut {cut} connection(s) that never finished their request")
    for s in servers:
        s.server_close()      # the listening socket; joins nothing
    left = sum(s.join_requests(app.stop.deadline) for s in servers)
    if left:
        log(f"drain: abandoned {left} request(s) still running at the stop deadline")
    # The one state save: the handover includes work finished during the
    # drain. Inside STOP_RESERVE_S, never past the deadline plus that
    # reserve, which is what TimeoutStopSec covers.
    # Exit 1 when it failed or overran: the successor may start without the
    # runs, and systemd should record that rather than a clean stop.
    saved = _save(app, min(time.monotonic(), app.stop.deadline) + config.STOP_RESERVE_S)
    log("drained, exiting")
    return 0 if saved else 1


def _save(app: Broker, deadline: float | None = None) -> bool:
    """The state save, waited for until `deadline` (time.monotonic; None:
    unbounded). The write runs on a daemon thread, so a save stalled in
    storage cannot hold the exit. True if it completed. A failure is
    logged, never raised: a full disk must not stop the drain."""
    done = threading.Event()
    failed: list[BaseException] = []

    def work() -> None:
        try:
            app.save_state()
        except Exception as e:  # reported below, on the waiting thread
            failed.append(e)
        finally:
            done.set()

    threading.Thread(target=work, name="state-save", daemon=True).start()
    if not done.wait(None if deadline is None else max(0.0, deadline - time.monotonic())):
        log("state save not finished by its deadline (storage stalled?); it finishes "
            "on its own if it can")
        return False
    if failed:
        log(f"state save failed: {type(failed[0]).__name__}")
        return False
    return True


def _unlink_quietly(path: str) -> None:
    try:
        os.unlink(path)
    # A temp file that cannot be removed is litter in the state directory:
    # load_state reads only runs.json, so it is never mistaken for state.
    except OSError:  # arftl-allow: swallowed-exception
        pass


def _serve_runs_out(app: Broker) -> None:
    """A terminal stop's wait: keep serving until the registry empties,
    bounded by DRAIN_RUNS_BUDGET_S, and say which way it ended. The drain
    has already stopped admitting (`serve`), so arrivals cannot extend it."""
    start = time.monotonic()
    deadline = app.stop.until(start + config.DRAIN_RUNS_BUDGET_S)
    left = app.registry.active()
    if left:
        log(f"terminal stop: serving {left} registered run(s) out, "
            f"up to {config.DRAIN_RUNS_BUDGET_S:.0f}s")
    while left and time.monotonic() < deadline:
        time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))
        left = app.registry.active()
    # Loud either way: a drop here is the one case §12.6's gate exists to
    # prevent, so it must never be inferable only from a later error.
    # A stop ends service, never authority: DELETE and TTL revoke. Runs left
    # here go into the state write, and a successor within TTL resumes them.
    took = f"{time.monotonic() - start:.1f}s"
    log(f"terminal stop: runs drained after {took}" if not left else
        f"terminal stop: DROPPING {left} run(s) from service after {took}; "
        "kept in state, a successor within TTL resumes them (a stop does not revoke)")


def main() -> int:
    creds = upstream.load_credentials()
    configured = sorted(k for k, v in creds.items() if v)
    app = Broker(creds, state_dir=os.environ.get("STATE_DIRECTORY", "").split(":")[0] or None,
                 loaded_digest=BOOT_DIGEST,
                 code_link=os.environ.get("RESEARCH_BROKER_CODE_LINK") or None,
                 loaded_root=os.environ.get("RESEARCH_BROKER_CODE_ROOT") or None)
    socks = inherited_sockets() or _dev_sockets()
    missing = {config.FD_NAME_VM, config.FD_NAME_ADMIN} - set(socks)
    if missing:
        log(f"missing listener(s): {sorted(missing)} (got {sorted(socks)})")
        return 2
    log(f"start code={app.loaded_digest[:12]} root={app.loaded_root} "
        f"link={app.code_link or '-'} credentials={configured}")
    return serve(app, socks)


if __name__ == "__main__":
    sys.exit(main())
