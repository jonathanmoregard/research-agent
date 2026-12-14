"""Tests for /session/* and /artifacts/* HTTP routes in scraper/server.py.

Stubs playwright.sync_api and sessions.get_worker so the routes are exercised
without a real browser. Drives a real ThreadingHTTPServer on an ephemeral port.

Use:
    uv run python3 tests/test_scraper_session_routes.py
"""
from __future__ import annotations

import json
import sys
import threading
import types
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "scraper") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scraper"))

# Stub playwright.sync_api before the module-level import in server.py runs.
_pw_sync = types.ModuleType("playwright.sync_api")
class _StubError(Exception):
    pass
_pw_sync.Error = _StubError
def _stub_sync_playwright(*a, **kw):  # pragma: no cover — never called here
    raise NotImplementedError("test stub")
_pw_sync.sync_playwright = _stub_sync_playwright
sys.modules.setdefault("playwright", types.ModuleType("playwright"))
sys.modules["playwright.sync_api"] = _pw_sync

# Stub the token file before _load_token() runs at import time.
#
# Assign, don't setdefault: under a full-suite run the render-shim test
# modules import first (alphabetically) and hard-set SCRAPER_TOKEN_FILE
# to their own stub, whose contents are "test-token". setdefault would
# then be a no-op, scraper/server.py would cache that token at import,
# and every request here would come back 403 "bad bearer" — passing in
# isolation but failing in the suite. Each module owns the env var for
# the module it is about to import, so an explicit set is correct
# regardless of import order.
_TOKEN_FILE = REPO_ROOT / "tests" / "_scraper_token_stub"
_TOKEN_FILE.write_text("stub-token-for-tests\n")
import os
os.environ["SCRAPER_TOKEN_FILE"] = str(_TOKEN_FILE)

import server   # noqa: E402
import sessions  # noqa: E402

BEARER = "Bearer stub-token-for-tests"
RUN = "a" * 32


class _FakeWorker:
    def __init__(self):
        self.cmds = []
        # Shared singleton, mirroring BrowserWorker's default: the artifact
        # routes read sessions.get_artifact_store(), never the worker.
        self.artifacts = sessions.get_artifact_store()
        self._raise = False

    def submit(self, cmd, timeout_s=120.0):
        if self._raise:
            raise RuntimeError("worker exploded")
        self.cmds.append(cmd)
        if cmd["op"] == "open":
            return {
                "session_id": "ab12" * 4,
                "screenshot_b64": "aGk=",
                "screenshot_mime": "image/jpeg",
                "snapshot": "- s",
                "final_url": cmd["url"],
                "title": "t",
            }
        return {"ok": True}


_fake = _FakeWorker()
sessions.get_worker = lambda: _fake   # route layer must call through this
server.get_worker = lambda: _fake     # (server imports the symbol)

# Start a throwaway server on an ephemeral port.
_srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
_srv_port = _srv.server_address[1]
threading.Thread(target=_srv.serve_forever, daemon=True).start()


def _post(path: str, body: dict | None, *, auth: str | None = BEARER) -> tuple[int, dict]:
    url = f"http://127.0.0.1:{_srv_port}{path}"
    data = json.dumps(body).encode() if body is not None else b"{}"
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Content-Length", str(len(data)))
    if auth:
        req.add_header("Authorization", auth)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def _get(path: str, *, auth: str | None = BEARER) -> tuple[int, dict]:
    url = f"http://127.0.0.1:{_srv_port}{path}"
    req = urllib.request.Request(url, method="GET")
    if auth:
        req.add_header("Authorization", auth)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def _delete(path: str, *, auth: str | None = BEARER) -> tuple[int, dict]:
    url = f"http://127.0.0.1:{_srv_port}{path}"
    req = urllib.request.Request(url, method="DELETE")
    if auth:
        req.add_header("Authorization", auth)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def _assert(cond: bool, msg: str) -> None:
    if not cond:
        print(f"FAIL: {msg}", file=sys.stderr)
        sys.exit(1)


# ---- tests ----

def test_open_requires_auth():
    code, body = _post("/session/open", {"url": "https://example.com/", "run_id": RUN}, auth=None)
    _assert(code == 401, f"expected 401, got {code}: {body}")
    _assert(body["status"] == "error", "no error status")


def test_open_blocked_host():
    code, body = _post("/session/open", {"url": "http://127.0.0.1/", "run_id": RUN})
    _assert(code == 400, f"expected 400, got {code}: {body}")
    _assert("host not allowed" in body.get("error", ""), f"unexpected error: {body}")


def test_open_ok():
    _fake.cmds.clear()
    code, body = _post("/session/open", {"url": "https://example.com/", "run_id": RUN})
    _assert(code == 200, f"expected 200, got {code}: {body}")
    _assert(body.get("status") == "ok", f"bad status: {body}")
    _assert("session_id" in body, f"no session_id: {body}")
    _assert(len(_fake.cmds) == 1, f"wrong cmd count: {_fake.cmds}")
    _assert(_fake.cmds[0]["op"] == "open", f"wrong op: {_fake.cmds[0]}")


def test_open_odd_viewport_is_snapped_to_default():
    _fake.cmds.clear()
    code, body = _post("/session/open", {"url": "https://example.com/", "run_id": RUN,
                                         "viewport": {"width": 100, "height": 100}})
    _assert(code == 200, f"expected 200, got {code}: {body}")
    _assert(_fake.cmds[-1]["viewport"] == {"width": 1280, "height": 800}, f"{_fake.cmds[-1]}")


def test_open_preset_viewport_kept():
    _fake.cmds.clear()
    code, body = _post("/session/open", {"url": "https://example.com/", "run_id": RUN,
                                         "viewport": {"width": 390, "height": 844}})
    _assert(code == 200, f"expected 200 with valid viewport, got {code}: {body}")
    _assert(_fake.cmds[-1]["viewport"] == {"width": 390, "height": 844}, f"{_fake.cmds[-1]}")


def test_open_without_run_id_opens_an_unbound_session():
    """The switchover property (§12.4): the shims of an older deployed commit
    send no run_id, and a run that started before the scraper roll keeps them
    for life. 400-ing them here would break every in-flight legacy browse at
    the roll. Such a session is unbound — the worker gets run_id "".
    """
    _fake.cmds.clear()
    code, body = _post("/session/open", {"url": "https://example.com/"})
    _assert(code == 200, f"legacy open without run_id rejected: {code}: {body}")
    _assert(_fake.cmds[-1]["run_id"] == "",
            f"unbound session not forwarded as run_id '': {_fake.cmds[-1]}")


def test_open_with_malformed_run_id_is_still_400():
    """Optional is not "unvalidated": a present-but-wrong run_id still 400s,
    so a typo cannot silently open an unbound session."""
    for bad in ("short", "A" * 32, 123, ""):
        code, body = _post("/session/open", {"url": "https://example.com/", "run_id": bad})
        _assert(code == 400 and "run_id" in body.get("error", ""),
                f"run_id={bad!r} accepted: {code}: {body}")


def test_open_forwards_run_id_and_policy():
    _fake.cmds.clear()
    policy = {"urls": ["https://seen.test/"], "templates": True}
    code, body = _post("/gated/session/open", {"url": "https://example.com/", "run_id": RUN,
                                               "nav_policy": policy})
    _assert(code == 200, f"{code}: {body}")
    _assert(_fake.cmds[-1]["nav_policy"] == policy and _fake.cmds[-1]["run_id"] == RUN,
            f"{_fake.cmds[-1]}")


def test_session_ops_forward_run_id_and_map_forbidden_to_403():
    sid = "ab12" * 4
    for op, body in (("act", {"actions": []}), ("screenshot", {}), ("close", {}),
                     ("save_artifact", {"name": "shot"})):
        # Omitting it is allowed on every op but save_artifact, which needs a
        # run to bucket the artifact under (and /artifacts/<32 hex> cannot
        # express ""). Omission reaches the worker as "", where only an
        # unbound session accepts it.
        code, out = _post(f"/session/{sid}/{op}", body)
        if op == "save_artifact":
            _assert(code == 400 and "run_id" in out.get("error", ""),
                    f"{op} without run_id should 400: {code} {out}")
        else:
            _assert(code == 200 and _fake.cmds[-1]["run_id"] == "",
                    f"{op} without run_id should reach the worker as '': {code} {out}")
        # Present but malformed still 400s on every op.
        code, out = _post(f"/session/{sid}/{op}", dict(body, run_id="short"))
        _assert(code == 400 and "run_id" in out.get("error", ""),
                f"{op} with malformed run_id accepted: {code} {out}")
        _fake.cmds.clear()
        code, out = _post(f"/session/{sid}/{op}", dict(body, run_id=RUN))
        _assert(code == 200 and _fake.cmds[-1]["run_id"] == RUN, f"{op}: {code} {out}")
    orig = _fake.submit
    def _forbid(cmd, timeout_s=120.0):
        raise RuntimeError("SessionForbidden: session belongs to another run")
    _fake.submit = _forbid
    try:
        code, out = _post(f"/session/{sid}/act", {"actions": [], "run_id": RUN})
    finally:
        _fake.submit = orig
    _assert(code == 403 and "another run" in out["error"], f"{code}: {out}")


def test_act_validates_actions():
    sid = "ab12" * 4
    code, body = _post(f"/session/{sid}/act", {"actions": [{"type": "explode"}], "run_id": RUN})
    _assert(code == 400, f"expected 400, got {code}: {body}")
    _assert("unknown type" in body.get("error", ""), f"unexpected error: {body}")


def test_act_goto_blocked_host():
    sid = "ab12" * 4
    actions = [{"type": "goto", "url": "http://127.0.0.1/"}]
    code, body = _post(f"/session/{sid}/act", {"actions": actions, "run_id": RUN})
    _assert(code == 400, f"expected 400, got {code}: {body}")
    _assert("host not allowed" in body.get("error", ""), f"unexpected error: {body}")


def test_act_bad_session_path():
    # Non-hex session id should 404
    code, body = _post("/session/NOTHEXVALUE!!/act", {"actions": []})
    _assert(code == 404, f"expected 404 for bad path, got {code}: {body}")


def test_act_ok():
    _fake.cmds.clear()
    sid = "ab12" * 4
    actions = [{"type": "click", "target": {"selector": "#btn"}}]
    code, body = _post(f"/session/{sid}/act", {"actions": actions, "run_id": RUN})
    _assert(code == 200, f"expected 200, got {code}: {body}")
    _assert(_fake.cmds[-1]["op"] == "act", f"wrong op: {_fake.cmds[-1]}")


def test_save_artifact_bad_name():
    sid = "ab12" * 4
    run_id = "a" * 32
    code, body = _post(f"/session/{sid}/save_artifact", {"name": "../etc/passwd", "run_id": run_id})
    _assert(code == 400, f"expected 400, got {code}: {body}")
    _assert("bad artifact name" in body.get("error", ""), f"unexpected error: {body}")


def test_save_artifact_bad_run_id():
    sid = "ab12" * 4
    code, body = _post(f"/session/{sid}/save_artifact", {"name": "screenshot1", "run_id": "short"})
    _assert(code == 400, f"expected 400, got {code}: {body}")
    _assert("bad run_id" in body.get("error", ""), f"unexpected error: {body}")


def test_artifacts_get_and_clear():
    run_id = "c" * 32
    _fake.artifacts.add(run_id, "shot1", b"\x89PNG-fake", "image/png")
    code, body = _get(f"/artifacts/{run_id}")
    _assert(code == 200, f"expected 200, got {code}: {body}")
    _assert(body["status"] == "ok", f"bad status: {body}")
    items = body.get("artifacts", [])
    _assert(len(items) == 1, f"expected 1 artifact, got {len(items)}: {items}")
    _assert(items[0]["name"] == "shot1.png", f"wrong name: {items[0]}")
    # Second GET should return empty (take-and-clear)
    code2, body2 = _get(f"/artifacts/{run_id}")
    _assert(code2 == 200, f"second GET expected 200, got {code2}")
    _assert(body2["artifacts"] == [], f"second GET not cleared: {body2}")


def test_artifacts_delete():
    run_id = "d" * 32
    _fake.artifacts.add(run_id, "shot2", b"\x89PNG-fake", "image/png")
    code, body = _delete(f"/artifacts/{run_id}")
    _assert(code == 200, f"expected 200, got {code}: {body}")
    _assert(body.get("cleared") is True, f"no cleared=true: {body}")
    # Confirm cleared
    code2, body2 = _get(f"/artifacts/{run_id}")
    _assert(body2["artifacts"] == [], f"not cleared after DELETE: {body2}")


def test_worker_error_is_502():
    _fake._raise = True
    try:
        code, body = _post("/session/open", {"url": "https://example.com/", "run_id": RUN})
        _assert(code == 502, f"expected 502, got {code}: {body}")
        _assert(body["status"] == "error", f"bad status: {body}")
        _assert("worker exploded" in body.get("error", ""), f"wrong error: {body}")
    finally:
        _fake._raise = False


def test_open_bool_timeout_uses_default():
    """timeout_ms: true must not reach the worker as True/1 — clamp to default."""
    _fake.cmds.clear()
    code, body = _post("/session/open", {"url": "https://example.com/", "run_id": RUN, "timeout_ms": True})
    _assert(code == 200, f"expected 200, got {code}: {body}")
    _assert(len(_fake.cmds) == 1, f"no cmd recorded: {_fake.cmds}")
    got = _fake.cmds[0]["timeout_ms"]
    _assert(got == server.DEFAULT_TIMEOUT_MS, f"timeout_ms should be default ({server.DEFAULT_TIMEOUT_MS}), got {got!r}")


def test_open_malformed_viewport_is_400():
    """A viewport that is not an object is malformed (400); odd numbers snap."""
    code, body = _post("/session/open", {"url": "https://example.com/", "run_id": RUN, "viewport": "1280x800"})
    _assert(code == 400, f"expected 400 for malformed viewport, got {code}: {body}")
    _assert("viewport" in body.get("error", ""), f"unexpected error: {body}")
    _fake.cmds.clear()
    code, body = _post("/session/open", {"url": "https://example.com/", "run_id": RUN, "viewport": {"width": True, "height": 700}})
    _assert(code == 200 and _fake.cmds[-1]["viewport"] == {"width": 1280, "height": 800}, f"{code}: {body}")


def test_act_oversized_body_is_400():
    """A body larger than the policy cap on act must return 400, not 200."""
    sid = "ab12" * 4
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", _srv_port, timeout=10)
    conn.putrequest("POST", f"/gated/session/{sid}/act")
    conn.putheader("Content-Type", "application/json")
    # Declared length over the cap: refused before the body is read.
    conn.putheader("Content-Length", str(server.MAX_POLICY_REQUEST_BYTES + 1))
    conn.putheader("Authorization", BEARER)
    conn.endheaders()
    conn.send(b'{"actions":[]}')
    r = conn.getresponse()
    code, body = r.status, json.loads(r.read())
    conn.close()
    _assert(code == 400, f"expected 400 for oversized act body, got {code}: {body}")


def test_screenshot_oversized_body_is_400():
    """Only act/open/intercept get the large policy cap."""
    sid = "ab12" * 4
    url = f"http://127.0.0.1:{_srv_port}/session/{sid}/screenshot"
    big = b'{"run_id":"' + RUN.encode() + b'"}' + b" " * (70 * 1024)
    req = urllib.request.Request(url, data=big, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Content-Length", str(len(big)))
    req.add_header("Authorization", BEARER)
    try:
        with urllib.request.urlopen(req) as r:
            code, body = r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        code, body = e.code, json.loads(e.read())
    _assert(code == 400, f"expected 400 for oversized screenshot body, got {code}: {body}")


def test_act_goto_url_too_long_is_400():
    """goto action with URL > MAX_URL_LEN must return 400."""
    sid = "ab12" * 4
    long_url = "https://example.com/" + "a" * (server.MAX_URL_LEN + 1)
    actions = [{"type": "goto", "url": long_url}]
    code, body = _post(f"/session/{sid}/act", {"actions": actions, "run_id": RUN})
    _assert(code == 400, f"expected 400 for overlong goto url, got {code}: {body}")
    _assert("url too long" in body.get("error", ""), f"unexpected error: {body}")


def test_artifacts_get_without_bearer_is_401():
    """GET /artifacts/{id} without bearer must return 401."""
    run_id = "e" * 32
    code, body = _get(f"/artifacts/{run_id}", auth=None)
    _assert(code == 401, f"expected 401, got {code}: {body}")


def test_artifacts_delete_without_bearer_is_401():
    """DELETE /artifacts/{id} without bearer must return 401."""
    run_id = "f" * 32
    code, body = _delete(f"/artifacts/{run_id}", auth=None)
    _assert(code == 401, f"expected 401, got {code}: {body}")


def test_artifacts_get_does_not_start_worker():
    """GET /artifacts must go through the artifact-store singleton, never
    get_worker() — pulling artifacts must not boot Playwright."""
    run_id = "9" * 32
    sessions.get_artifact_store().add(run_id, "noworker", b"\x89PNG-fake", "image/png")
    worker_calls = []

    def _tripwire():
        worker_calls.append(1)
        return _fake

    orig_sessions_gw, orig_server_gw = sessions.get_worker, server.get_worker
    sessions.get_worker = _tripwire
    server.get_worker = _tripwire
    try:
        code, body = _get(f"/artifacts/{run_id}")
    finally:
        sessions.get_worker = orig_sessions_gw
        server.get_worker = orig_server_gw
    _assert(code == 200, f"expected 200, got {code}: {body}")
    items = body.get("artifacts", [])
    _assert(len(items) == 1, f"expected 1 artifact, got {items}")
    _assert(not worker_calls,
            "GET /artifacts called get_worker (would boot the browser)")
    _assert(sessions._worker is None,
            "a real browser worker was started by the artifact pull")


# ---- §12.4: the gated routes carry the nav gate; the legacy routes are main's ----

_GATED = (("/gated/session/open", {"url": "https://example.com/", "run_id": RUN}),
          ("/gated/session/ab12ab12ab12ab12/act", {"actions": [], "run_id": RUN}),
          ("/gated/intercept", {"url": "https://example.com/", "actions": [],
                                "capture_patterns": [".*"], "run_id": RUN}))


def _intercepts(fn):
    seen = []
    real = server.intercept
    server.intercept = lambda *a, **k: (seen.append(a[4]), {"status": "ok", "captured": []})[1]
    try:
        fn()
    finally:
        server.intercept = real
    return seen


def test_a_gated_route_refuses_a_request_without_a_policy():
    """A gated route never runs a request ungated: no policy (or one that is
    not an object) is a 400, and nothing reaches the worker or the browser."""
    for path, body in _GATED:
        for bad in ({}, {"nav_policy": None}, {"nav_policy": ["https://a.test/"]}):
            _fake.cmds.clear()
            res = {}
            seen = _intercepts(lambda: res.update(r=_post(path, dict(body, **bad))))
            code, out = res["r"]
            _assert(code == 400 and out.get("error") == "nav_policy is required",
                    f"{path} {bad}: {code} {out}")
            _assert(not _fake.cmds and not seen, f"{path} {bad} ran: {_fake.cmds} {seen}")


def test_a_gated_route_hands_its_policy_to_the_gate():
    policy = {"urls": ["https://a.test/"], "templates": True}
    _fake.cmds.clear()
    seen = _intercepts(lambda: [_post(path, dict(body, nav_policy=policy)) for path, body in _GATED])
    _assert([c.get("nav_policy") for c in _fake.cmds] == [policy, policy], f"{_fake.cmds}")
    _assert(seen == [policy], f"{seen}")


_LEGACY = (("/session/open", {"url": "https://example.com/", "run_id": RUN}),
           ("/session/ab12ab12ab12ab12/act", {"actions": []}),
           ("/intercept", {"url": "https://example.com/", "actions": [], "capture_patterns": [".*"]}))


def test_a_legacy_route_is_mains_and_never_gates():
    """The legacy routes keep main's protocol for the shims of a run older
    than the roll: no nav gate, main's 64 KiB body cap."""
    _fake.cmds.clear()
    seen = _intercepts(lambda: [_post(path, body) for path, body in _LEGACY])
    _assert([c["op"] for c in _fake.cmds] == ["open", "act"], f"{_fake.cmds}")
    _assert(all("nav_policy" not in c for c in _fake.cmds), f"{_fake.cmds}")
    _assert(seen == [None], f"{seen}")
    big = {"url": "https://example.com/", "pad": "x" * server.MAX_REQUEST_BYTES}
    code, out = _post("/session/open", big)
    _assert(code == 400 and out.get("error") == "bad length", f"{code} {out}")


def test_a_legacy_route_refuses_a_policy_it_would_not_enforce():
    """A legacy route never gates, so a body carrying `nav_policy` (any
    value) is a caller that wants a gate it would not get: 400 before
    anything runs. Since the gated routes, the legacy routes ignored the key,
    and a policy posted to one reached the upstream ungated (the switchover
    lane's T5p, 2026-12-14)."""
    for path, body in _LEGACY:
        for policy in ({"urls": ["https://a.test/"], "templates": True}, None, []):
            _fake.cmds.clear()
            res = {}
            seen = _intercepts(lambda: res.update(r=_post(path, dict(body, nav_policy=policy))))
            code, out = res["r"]
            _assert(code == 400 and out.get("error") == "nav_policy needs the gated route",
                    f"{path} {policy!r}: {code} {out}")
            _assert(not _fake.cmds and not seen, f"{path} {policy!r} ran: {_fake.cmds} {seen}")


def test_health_says_nav_gate_and_every_reply_names_the_boot():
    """`nav_gate` is what registration and G3 read; the boot header on every
    reply, a 404 included, is how the broker tells this scraper's 404 from
    main's (main sends none)."""
    url = f"http://127.0.0.1:{_srv_port}/health"
    with urllib.request.urlopen(url) as r:
        body, boot = json.loads(r.read()), r.headers.get("X-Scraper-Boot")
    _assert(body.get("nav_gate") is True, f"nav_gate: {body}")
    _assert(isinstance(boot, str) and len(boot) == 32 and int(boot, 16) >= 0, f"boot {boot!r}")
    req = urllib.request.Request(f"http://127.0.0.1:{_srv_port}/gated/nothing-here",
                                 data=b"{}", method="POST", headers={"Authorization": BEARER})
    try:
        urllib.request.urlopen(req)
        raise AssertionError("an unknown path answered 2xx")
    except urllib.error.HTTPError as e:
        _assert(e.code == 404 and e.headers.get("X-Scraper-Boot") == boot, f"{e.code} {e.headers}")


def test_the_broker_reaches_this_scraper_on_its_gated_routes_only():
    """Group A (review round 8), hermetic: whatever the broker read before,
    its open, act and intercept reach this scraper on the gated routes with
    the run's policy. No path exists on which this scraper could take a
    broker request as legacy."""
    import time as _time
    from broker import scraper_proxy
    from broker.runs import Run
    client = scraper_proxy.Scraper(base=f"http://127.0.0.1:{_srv_port}",
                                   token_file=str(_TOKEN_FILE))
    now = _time.time()
    run = Run(run_id="d" * 32, token_hash="x", depth="normal", provider="claude",
              created=now, expires=now + 3600)
    entry = "https://example.com/start"
    run.ledger.add_url(entry)
    _fake.cmds.clear()

    def calls():
        sid = scraper_proxy.session_open(client, run, {"url": entry})["session_id"]
        scraper_proxy.session_act(client, run, sid, {"actions": [{"type": "goto", "url": entry}]},
                                  lambda _sid: None)
        scraper_proxy.intercept(client, run, {"url": entry})

    seen = _intercepts(calls)
    _assert([c["op"] for c in _fake.cmds] == ["open", "act"], f"{_fake.cmds}")
    _assert(all(entry in c["nav_policy"]["urls"] for c in _fake.cmds), f"{_fake.cmds}")
    _assert(len(seen) == 1 and entry in seen[0]["urls"], f"{seen}")


def test_a_broker_resend_that_meets_this_scraper_after_a_roll_runs_nothing():
    """Review round 10: main's 404 on the gated route and the broker's
    legacy resend are two connections. A scraper rolled to the gate between
    them took the resend on its legacy route and ran it ungated (an open
    gated for none of its life, an intercept with no policy). Here every
    gated post meets main (404, no boot header) and every resend meets this
    scraper: nothing may run, and the broker gets a refusal, not a 200."""
    import time as _time
    from broker import scraper_proxy
    from broker.runs import Run, RouteError
    client = scraper_proxy.Scraper(base=f"http://127.0.0.1:{_srv_port}",
                                   token_file=str(_TOKEN_FILE))
    real = client._exchange

    def rolled(method, path, body, headers, timeout_s, limit):
        if path.startswith("/gated/"):       # main's answer, before the roll
            return 404, False, b'{"status": "error", "error": "not found"}'
        return real(method, path, body, headers, timeout_s, limit)

    client._exchange = rolled
    now = _time.time()
    run = Run(run_id="e" * 32, token_hash="x", depth="normal", provider="claude",
              created=now, expires=now + 3600)
    entry = "https://example.com/start"
    run.ledger.add_url(entry)
    run.sessions["ab12" * 4] = {"width": 1280, "height": 800}
    _fake.cmds.clear()
    refused = []

    def calls():
        for call in (lambda: scraper_proxy.session_open(client, run, {"url": entry}),
                     lambda: scraper_proxy.session_act(
                         client, run, "ab12" * 4,
                         {"actions": [{"type": "goto", "url": entry}]}, lambda _sid: None),
                     lambda: scraper_proxy.intercept(client, run, {"url": entry})):
            try:
                call()
            except RouteError as e:
                refused.append(e.status)

    seen = _intercepts(calls)
    _assert(not _fake.cmds and not seen, f"ran ungated: {_fake.cmds} {seen}")
    _assert(len(refused) == 3, f"refusals {refused}")


# ---- the broker's policy fits the scraper's body cap (real client, real Handler) ----

def _shop_link(page: int, i: int) -> str:
    # A typical shop search-result link with tracking params (~230 chars).
    return (f"https://www.amazon.se/Example-Product-Name-Long-Title-Variant/dp/B0{page:03d}{i:05d}"
            f"/ref=sr_1_{i}?crid=3QWERTYUIOPAS&dib=eyJ2IjoiMSJ9.abcdefghijklmnop"
            f"&keywords=vattenkokare+plast&qid=1733140000&sprefix=vattenkok%2Caps%2C120&sr=8-{i}")


def test_a_full_ledger_still_opens_a_session_through_the_real_scraper():
    """Ten link-heavy renders put ~4.5 MB of ledger in a 20 000-URL policy;
    the scraper refuses a body over 4 MiB on the header and resets the
    connection, which the broker reported as "scraper unavailable" for the
    rest of the run. The broker now sends the newest URLs that fit."""
    import time as _time
    from broker import scraper_proxy
    from broker.runs import Run
    client = scraper_proxy.Scraper(base=f"http://127.0.0.1:{_srv_port}",
                                   token_file=str(_TOKEN_FILE))
    now = _time.time()
    run = Run(run_id="c" * 32, token_hash="x", depth="normal", provider="claude",
              created=now, expires=now + 3600)
    for page in range(10):
        scraper_proxy._harvest(run, {"final_url": f"https://www.amazon.se/s?k=v&page={page}",
                                     "links": [_shop_link(page, i) for i in range(2000)]}, [])
    entry = "https://example.com/s?k=vattenkokare"  # resolvable under the test guard
    run.ledger.add_url(entry)
    _fake.cmds.clear()
    out = scraper_proxy.session_open(client, run, {"url": entry})
    _assert(out.get("session_id"), f"open failed: {out}")
    urls = _fake.cmds[-1]["nav_policy"]["urls"]
    _assert(urls[0] == entry, "the gated entry URL must lead the policy")
    _assert(_shop_link(9, 1999) in urls and _shop_link(0, 0) not in urls,
            "the oldest URLs are the ones dropped")


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"ok: {name}")
    print("ALL PASS")
