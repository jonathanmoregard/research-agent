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

Lifecycle: runs live in memory only. SIGTERM (a stop, a restart, a switch
that changed the unit) stops accepting and exits 0; systemd keeps the
sockets, and the next connection starts a fresh process that knows no run.
A run in flight then fails closed: its token is refused with RUN_GONE, and
the agent finishes with what it has (docs/egress-broker.md §2.5).
"""
from __future__ import annotations

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import json  # noqa: E402
import math  # noqa: E402
import re  # noqa: E402
import signal  # noqa: E402
import socket  # noqa: E402
import socketserver  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402

from broker import (  # noqa: E402
    config, marketplaces, scraper_proxy, search, trademark, upstream)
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
MAX_PROMPT_URLS = urlpolicy.MAX_URLS_PER_TEXT


class Broker:
    """Everything request handling needs; no sockets (tests drive it directly)."""

    def __init__(self, creds: dict[str, str], transport=upstream.curl_transport,
                 scraper: scraper_proxy.Scraper | None = None,
                 registry: Registry | None = None, sleep=time.sleep):
        self.creds = creds
        self.transport = transport
        self.scraper = scraper or scraper_proxy.Scraper()
        self.registry = registry or Registry()
        self.sleep = sleep
        self._sems = {name: threading.BoundedSemaphore(config.UPSTREAM_CONCURRENCY)
                      for name in list(config.ROUTE_BUDGETS)}

    # --- secrets never leave ------------------------------------------------
    def _secrets(self) -> list[str]:
        tokens = [t for c in (marketplaces.EBAY_TOKEN, trademark.EUIPO_TOKEN)
                  for t in c.secrets()]
        return [v for v in (*self.creds.values(), *tokens) if v and len(v) >= 6]

    def scrub(self, text: str) -> str:
        for s in self._secrets():
            if s in text:
                text = text.replace(s, "[redacted]")
        return text

    def reply_bytes(self, body: dict) -> bytes:
        """A reply as sent: scrubbed value by value, never as serialized
        text, so a redaction cannot break the JSON (an all-digit secret
        inside a number). "replace": upstream JSON can carry half a
        surrogate pair ("\\ud83d"), which json.loads keeps and UTF-8 cannot
        encode."""
        secrets = self._secrets()

        def clean(v):
            if isinstance(v, str):
                for s in secrets:
                    if s in v:
                        v = v.replace(s, "[redacted]")
                return v
            if isinstance(v, dict):
                return {clean(k): clean(x) for k, x in v.items()}
            if isinstance(v, list):
                return [clean(x) for x in v]
            if isinstance(v, (int, float)) and not isinstance(v, bool) \
                    and any(s in json.dumps(v) for s in secrets):
                return "[redacted]"
            return v

        return json.dumps(clean(body), ensure_ascii=False).encode("utf-8", "replace")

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
            run.refuse("bad_request")
            return 400, {"status": "error", "error": "bad json"}, run, "bad_request"
        try:
            return 200, dict(self._dispatch(run, path, body), status="ok"), run, ""
        except RouteError as e:
            run.refuse(e.reason)
            return e.status, dict(e.extra, status="error", error=e.message), run, e.reason
        except (ValueError, OverflowError, KeyError, TypeError):
            # A malformed body no route check named: answered, never a dropped connection.
            run.refuse("bad_request")
            return 400, {"status": "error", "error": "bad request"}, run, "bad_request"

    def _dispatch(self, run: Run, path: str, body: dict) -> dict:
        if path in KEYED_ROUTES:
            name, fn = KEYED_ROUTES[path]
            ctx = upstream.Ctx(run=run, creds=self.creds, transport=self.transport,
                               deadline=time.monotonic() + config.KEYED_ROUTE_DEADLINE_S,
                               sleep=self.sleep)
            return self._limited(name, ctx.deadline - upstream.SEND_MARGIN_S,
                                 lambda: fn(ctx, body))
        sp, sc, until = scraper_proxy, self.scraper, self._slot_deadline
        if path == "/v1/scraper/render":
            return self._limited("render", until("render", body),
                                 lambda: sp.render(sc, run, body))
        if path == "/v1/scraper/intercept":
            return self._limited("render", until("intercept", body),
                                 lambda: sp.intercept(sc, run, body))
        if path == "/v1/scraper/session/open":
            return self._limited("browse", until("open", body),
                                 lambda: sp.session_open(sc, run, body))
        m = _SESSION_PATH.match(path)
        if m:
            sid, op = m.group(1), m.group(2)
            if op == "act":
                return self._limited("browse", until("act", body), lambda: sp.session_act(
                    sc, run, sid, body, self.registry.owner_of))
            return sp.session_op(sc, run, sid, op, body, self.registry.owner_of)
        raise RouteError(404, "not found", "not_found")

    @staticmethod
    def _slot_deadline(route: str, body: dict) -> float:
        """Until when a scraper call may wait for a slot: the scraper's share
        still ends SHIM_MARGIN_S before the shim stops waiting."""
        return (time.monotonic() + config.SHIM_SCRAPER_TIMEOUT_S[route]
                - config.SHIM_MARGIN_S - scraper_proxy.scraper_wait_s(route, body))

    def _limited(self, name: str, until: float, fn):
        sem = self._sems[name]
        if not sem.acquire(timeout=max(0.0, until - time.monotonic())):
            raise RouteError(503, f"{name}: broker busy, retry shortly", "busy")
        try:
            return fn()
        finally:
            sem.release()

    # --- admin listener ---------------------------------------------------------
    def handle_admin(self, method: str, path: str, body: dict | None) -> tuple[int, dict]:
        if method == "GET" and path == "/admin/health":
            return 200, {"status": "ok", "active_runs": self.registry.active()}
        if method == "POST" and path == "/admin/runs":
            return self._register(body)
        m = _ADMIN_RUN_PATH.match(path)
        if method == "DELETE" and m:
            return 200, {"status": "ok", "summaries": self.deregister(m.group(1))}
        return 404, {"status": "error", "error": "not found"}

    def _register(self, body: dict | None) -> tuple[int, dict]:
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
        token, _run = self.registry.register(run_id, depth, provider, urls, float(ttl))
        log(f"run={run_id} registered depth={depth} provider={provider} "
            f"prompt_urls={len(urls)} ttl_s={int(ttl)}")
        return 200, {"status": "ok", "token": token}

    def deregister(self, run_id: str) -> list[dict]:
        # One close deadline for every registration of the run id: a retried
        # attempt registers the id again, and each retirement closing with a
        # timeout of its own made one DELETE several closes long.
        deadline = time.monotonic() + config.SCRAPER_TIMEOUT_S["close"]
        runs = self.registry.by_run_id(run_id)
        # Revoked before the slow closes: the token stops working at once.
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
        data = self.app.reply_bytes(body)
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
            body = upstream.loads_bounded(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError, upstream.TooDeep):
            return None
        return body if isinstance(body, dict) else None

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
        status, reply, run, reason = answer or self.app.handle_vm(self.command, path, auth, body)
        # Logged even when the reply cannot be written (the client left).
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
        status, reply = self.app.handle_admin(self.command, self.path, body)
        self._reply(status, reply)

    do_GET = do_POST = do_DELETE = _handle


class _Capped:
    """One daemon thread per connection, at most `conn_slots` at once.

    Set on the VM listener only (make_server); past the cap a new connection
    is closed at once, never queued on a thread, so a flood from the VM
    cannot take the threads registration and the sweep need (TasksMax)."""
    daemon_threads = True
    block_on_close = False
    conn_slots: threading.BoundedSemaphore | None = None

    def __init__(self, *args, **kwargs):
        self._refused = 0
        self._refused_logged = -math.inf
        self._refused_lock = threading.Lock()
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
        with self._refused_lock:
            self._refused += 1
            if now - self._refused_logged < 10.0:
                return
            n, self._refused, self._refused_logged = self._refused, 0, now
        log(f"vm listener full ({config.VM_MAX_CONNECTIONS} connections): "
            f"closed {n} new connection(s)")


class TCPServer(_Capped, ThreadingHTTPServer):
    pass


class UnixServer(_Capped, socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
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
    """TTL sweeps, off the main thread: a sweep closes expired runs' scraper
    sessions, which can take a close timeout per run against a hung scraper,
    and the main thread must stay free to act on SIGTERM."""
    while True:
        time.sleep(config.SWEEP_INTERVAL_S)
        try:
            app.sweep()
        except Exception as e:  # never let the sweeper kill the broker
            log(f"sweep failed: {type(e).__name__}")


def serve(app: Broker, socks: dict[str, socket.socket]) -> int:
    """Serve until SIGTERM or SIGINT, then stop accepting and exit 0.

    Requests in flight are not waited for: their threads are daemons, and
    their runs end with this process anyway (in memory only). systemd keeps
    the listening sockets, so nothing is refused while it starts the next
    process."""
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda signum, frame: stop.set())
    servers = [make_server(socks[config.FD_NAME_VM], VMHandler, app),
               make_server(socks[config.FD_NAME_ADMIN], AdminHandler, app)]
    for s in servers:
        threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.5},
                         daemon=True).start()
    threading.Thread(target=_sweep_loop, args=(app,), daemon=True).start()
    while not stop.wait(1.0):
        pass
    log(f"stopping: {app.registry.active()} registered run(s) end with this process")
    for s in servers:
        s.shutdown()
    return 0


def main() -> int:
    creds = upstream.load_credentials()
    configured = sorted(k for k, v in creds.items() if v)
    app = Broker(creds)
    socks = inherited_sockets() or _dev_sockets()
    missing = {config.FD_NAME_VM, config.FD_NAME_ADMIN} - set(socks)
    if missing:
        log(f"missing listener(s): {sorted(missing)} (got {sorted(socks)})")
        return 2
    log(f"start credentials={configured}")
    return serve(app, socks)


if __name__ == "__main__":
    sys.exit(main())
