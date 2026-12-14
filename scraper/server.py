#!/usr/bin/env python3
"""Scraper HTTP API — runs inside the scraper microvm.

POST /render
    body:  {"url": "https://...", "timeout_ms": 30000}
    auth:  Authorization: Bearer <token-from-/etc/scraper/token>
    reply: {"status": "ok", "requested_url", "final_url", "http_status",
            "title", "html"}
          or {"status": "error", "error": "<short reason>"}

POST /gated/session/open, /gated/session/<sid>/act, /gated/intercept
    The broker's routes (docs/egress-broker.md §12.4): the legacy route's
    body plus a required `nav_policy` object, which the nav gate enforces,
    up to the policy body cap. A scraper without them (main) answers 404
    with no X-Scraper-Boot header, which every reply here carries, so a
    broker request can never run ungated on a scraper that has the gate.
    /session/open, /session/<sid>/act and /intercept stay main's protocol
    for the shims of runs older than the roll: no gate, 64 KiB bodies, and
    a body with a `nav_policy` key is 400: never run ungated. The broker's
    resend after main's 404 carries `nav_policy: null`, so if this scraper
    rolled in between, it refuses the resend instead of running it.

GET /health → {"status": "ok", "code", "code_on_disk", "stale",
               "open_sessions", "pending_artifacts", "nav_gate"}
    Unauthenticated. The drained roll (docs/egress-broker.md §12.3) reads
    it: `code` is the digest of the scraper code this process loaded,
    `code_on_disk` the same digest over the share now, `stale` their
    difference (the scraper checks its own code; root never hashes). It
    restarts only at 0 open sessions and 0 un-pulled artifacts. The broker
    reads `nav_gate` before it admits a run, and reports it to G3.

Per-request isolation: each call launches a fresh chromium process via
Playwright and tears it down. No shared browser, no shared context. A
JS exploit in one render cannot reach the next.

Defense-in-depth — the VM itself is the hard boundary; chromium's own
sandbox is the second layer. The HTTP API surface here just gates
authorization and basic input shape.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import digest

# The checkout root as this VM sees it (/workspace, holding scraper/). Hashed
# BEFORE the imports below: a pull landing in between leaves `code` older than
# the loaded modules, so the roll restarts us; never the other way round.
_CHECKOUT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_LOADED_DIGEST = digest.scraper_digest(_CHECKOUT)
# This process's identity, as X-Scraper-Boot on every reply: main's scraper
# sends none, which is how the broker tells main's 404 from this one (§12.4).
_BOOT_ID = uuid.uuid4().hex

from playwright.sync_api import Error as PWError
from playwright.sync_api import sync_playwright

import netguard
from netguard import (
    blocked_hop,
    install_request_guard,
    is_blocked_host,
)
import urlpolicy
from urlpolicy import press_key_error, typed_text_error
from sessions import (
    ACT_BUDGET_MS,
    get_artifact_store,
    get_worker,
    open_session_count,
    nav_ledger,
    nav_predicate,
    page_links,
    validate_actions,
    validate_artifact_name,
    validate_run_id,
)

PORT = int(os.environ.get("SCRAPER_PORT", "8000"))
TOKEN_FILE = os.environ.get("SCRAPER_TOKEN_FILE", "/etc/scraper/token")

MAX_URL_LEN = 4096
MAX_REQUEST_BYTES = urlpolicy.REQUEST_MAX_BYTES
# The gated routes carry the run's URL snapshot (`nav_policy`), so they get a
# larger body cap; the broker sizes the policy to fit what the rest of the
# request leaves (broker/scraper_proxy.py).
MAX_POLICY_REQUEST_BYTES = urlpolicy.POLICY_REQUEST_MAX_BYTES
MAX_TIMEOUT_MS = 60_000
DEFAULT_TIMEOUT_MS = 30_000
# Cap on returned HTML so a malicious target site can't balloon caller
# context. Truncation marker appended when hit; the agent gets a clear
# signal rather than silent loss.
MAX_HTML_BYTES = 512 * 1024
# Visible text of the rendered page (links inlined as [text](href)). Taken
# from the live DOM, so it is not cut short by MAX_HTML_BYTES — shop pages
# carry hundreds of KB of inline JSON ahead of the product grid.
MAX_TEXT_BYTES = 256 * 1024
# After `load`, how long render() waits for the network to go quiet.
SETTLE_TIMEOUT_MS = 5_000

# Walks the rendered DOM and returns visible text. Block elements become
# line breaks; anchors become `[text](absolute href)` so a product card
# keeps its title, price and link together on one line.
_VISIBLE_TEXT_JS = r"""
() => {
  const SKIP = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG",
                        "IFRAME", "CANVAS", "HEAD", "META", "LINK"]);
  const BLOCK = new Set(["ADDRESS", "ARTICLE", "ASIDE", "BLOCKQUOTE", "BR",
    "DD", "DIV", "DL", "DT", "FIELDSET", "FIGCAPTION", "FIGURE", "FOOTER",
    "FORM", "H1", "H2", "H3", "H4", "H5", "H6", "HEADER", "HR", "LI", "MAIN",
    "NAV", "OL", "P", "PRE", "SECTION", "TABLE", "TR", "UL"]);
  const out = [];
  const clean = (s) => (s || "").replace(/\s+/g, " ").trim();
  // Tracking and ad-redirect URLs run to kilobytes (Amazon) and pushed the
  // listings out of the agent's first slice. Long URLs lose their query;
  // a path that is still huge is an opaque redirect token, elided.
  const shortHref = (href) => {
    if (href.length <= 150) return href;
    const u = new URL(href);
    const bare = u.origin + u.pathname;
    return bare.length <= 300 ? bare : u.origin + "/…(long link elided)";
  };
  const hidden = (el) => {
    const cs = window.getComputedStyle(el);
    return cs.display === "none" || cs.visibility === "hidden";
  };
  const walk = (node) => {
    if (node.nodeType === Node.TEXT_NODE) { out.push(node.nodeValue); return; }
    if (node.nodeType !== Node.ELEMENT_NODE) return;
    const tag = node.tagName.toUpperCase();
    if (SKIP.has(tag) || hidden(node)) return;
    if (tag === "A" && node.href && !node.href.startsWith("javascript:")) {
      const img = node.querySelector("img[alt]");
      // Card overlays (Vinted) are empty anchors whose title attribute
      // carries the whole listing: title, brand, condition, price.
      const label = clean(node.innerText) || clean(node.getAttribute("aria-label"))
        || clean(node.getAttribute("title")) || clean(img && img.getAttribute("alt"));
      if (label) out.push(` [${label}](${shortHref(node.href)}) `);
      return;
    }
    const block = BLOCK.has(tag);
    if (block) out.push("\n");
    for (const child of node.childNodes) walk(child);
    if (block) out.push("\n");
  };
  if (document.body) walk(document.body);
  return out.join("")
    .replace(/[ \t\u00a0]+/g, " ")
    .replace(/ *\n */g, "\n")
    .replace(/\n{2,}/g, "\n")
    .trim();
}
"""


def _clamp_timeout(v) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v <= 0 or v > MAX_TIMEOUT_MS:
        return DEFAULT_TIMEOUT_MS
    return v


_SESSION_PATH = re.compile(
    r"^/session/([a-f0-9]{16})/(act|screenshot|save_artifact|close)$"
)
_GATED_ACT_PATH = re.compile(r"^/gated/session/([a-f0-9]{16})/act$")
_ARTIFACTS_PATH = re.compile(r"^/artifacts/([a-f0-9]{32})$")


def _load_token() -> str:
    """Read the bearer token from disk.

    Re-read on every request rather than cached at import: the host's
    scraper-bearer-init.service rotates the token on demand
    (`systemctl restart scraper-bearer-init`), and the agent-side
    render_shim already re-reads per call (process is spawned per MCP
    invocation). Caching here would desync the two sides on rotation,
    silently 403'ing every call until the scraper-http process restarts.
    Cost: ~microsecond tmpfs read per request — negligible vs the
    chromium spawn that follows.
    """
    with open(TOKEN_FILE, "r", encoding="utf-8") as f:
        tok = f.read().strip()
    if not tok:
        raise RuntimeError(f"scraper: token file {TOKEN_FILE} is empty")
    return tok


# Validate at startup that the token file exists + is non-empty —
# fail-fast at service boot rather than 500ing the first real request.
_load_token()


# SSRF gate: every destination must be a public unicast address. The
# scraper VM sits behind QEMU SLIRP, where 10.0.2.2 IS the host's loopback,
# so a private-range miss here means reading host-local services. See
# netguard.py for the layers (URL gate, per-request route guard, redirect
# chain check) and nixos-config scraper-microvm.nix for the guest firewall
# that backs them.
_is_blocked_host = is_blocked_host


class BlockedDestination(Exception):
    """A navigation (redirect hop or final URL) reached a blocked host."""


def _refuse_blocked_hop(resp, final_url: str) -> None:
    hop = blocked_hop(resp, final_url)
    if hop is not None:
        raise BlockedDestination(hop)


# --- intercept / form-driving config -----------------------------------------
#
# Defaults for the /intercept endpoint. Bound the size of any one captured
# response so a hostile target page can't balloon the agent's context with a
# multi-megabyte JSON payload; bound the number of actions per call so a
# poorly-written script can't pin a chromium process indefinitely; bound the
# capture-pattern list so we don't blow runtime walking a runaway regex set.
MAX_INTERCEPT_BODY_BYTES = 256 * 1024
MAX_INTERCEPT_CAPTURED = 16
MAX_INTERCEPT_ACTIONS = 32
MAX_INTERCEPT_PATTERNS = 8
# Response URLs remembered for wait_for_response; bounds memory on pages
# that stream thousands of requests.
MAX_SEEN_RESPONSES = 4096
_VALID_ACTION_TYPES = {
    "wait_for_selector",
    "wait_for_load_state",
    "wait_for_timeout_ms",
    "wait_for_response",
    "fill",
    "click",
    "press",
}


def _is_bounded_ms(v, lo: int) -> bool:
    return (
        isinstance(v, int)
        and not isinstance(v, bool)
        and lo <= v <= MAX_TIMEOUT_MS
    )


def _validate_intercept_inputs(
    url: str,
    actions: list,
    capture_patterns: list,
    timeout_ms: int,
) -> str | None:
    """Return None if valid, else an error string (no exception leaks)."""
    if not isinstance(url, str) or not url:
        return "bad url"
    if len(url) > MAX_URL_LEN:
        return "url too long"
    if not (url.startswith("http://") or url.startswith("https://")):
        return "scheme not allowed"
    if not isinstance(actions, list):
        return "actions must be a list"
    if len(actions) > MAX_INTERCEPT_ACTIONS:
        return f"too many actions (max {MAX_INTERCEPT_ACTIONS})"
    for i, action in enumerate(actions):
        if not isinstance(action, dict):
            return f"action {i} is not an object"
        t = action.get("type")
        if t not in _VALID_ACTION_TYPES:
            return f"action {i} has unknown type {t!r}"
        # Per-action times go straight to Playwright, so they get the same
        # ceiling as the top-level timeout. Without it one call could pin a
        # chromium + handler thread for days after the shim gave up.
        if "timeout_ms" in action and not _is_bounded_ms(action["timeout_ms"], lo=1):
            return f"action {i} bad timeout_ms (1..{MAX_TIMEOUT_MS})"
        if t == "wait_for_timeout_ms" and "ms" in action and not _is_bounded_ms(
            action["ms"], lo=0
        ):
            return f"action {i} bad ms (0..{MAX_TIMEOUT_MS})"
        if t == "wait_for_response":
            p = action.get("url_pattern")
            if not isinstance(p, str) or not p:
                return f"action {i} needs a url_pattern string"
            try:
                re.compile(p)
            except re.error:
                return f"action {i} url_pattern is not a valid regex"
        if t == "fill" and not isinstance(action.get("text", ""), str):
            return f"action {i} fill text must be a string"
        if t == "press" and press_key_error(action.get("key")):
            return f"action {i}: {press_key_error(action.get('key'))}"
    typed = typed_text_error(
        [a.get("text", "") for a in actions if a.get("type") == "fill"]
    )
    if typed:
        return typed
    if not isinstance(capture_patterns, list):
        return "capture_patterns must be a list"
    if len(capture_patterns) > MAX_INTERCEPT_PATTERNS:
        return f"too many capture_patterns (max {MAX_INTERCEPT_PATTERNS})"
    for i, p in enumerate(capture_patterns):
        if not isinstance(p, str) or not p:
            return f"capture_pattern {i} not a non-empty string"
        try:
            re.compile(p)
        except re.error:
            return f"capture_pattern {i} not a valid regex"
    if (
        not isinstance(timeout_ms, int)
        or timeout_ms <= 0
        or timeout_ms > MAX_TIMEOUT_MS
    ):
        return f"bad timeout_ms (1..{MAX_TIMEOUT_MS})"
    return None


_RESPONSE_POLL_MS = 100


def _do_action(page, action: dict, default_timeout_ms: int,
               seen_urls: list[str] | None = None,
               deadline: float | None = None,
               watch: netguard.LoadWatch | None = None) -> None:
    """Apply one action. Raises Playwright errors on failure — the caller
    catches them and returns a structured error to the API client.

    `seen_urls` is the running list of response URLs the page has received
    (filled by the caller's response listener). `wait_for_response` checks
    it rather than registering a fresh waiter: Python Playwright has no
    `page.wait_for_response`, and a page's search XHR often completes during
    `goto`, before any action runs — a waiter registered afterwards would
    miss it and time out.

    `deadline` (time.monotonic() seconds) is the whole action sequence's
    budget: every wait is clamped to what is left of it, and an action that
    starts after it is refused, so N actions cannot add up to N x timeout.
    """
    t = action["type"]
    timeout = int(action.get("timeout_ms") or default_timeout_ms)
    if deadline is not None:
        remaining = int((deadline - time.monotonic()) * 1000)
        if remaining <= 0:
            raise PWError("intercept action budget exhausted")
        timeout = min(timeout, remaining)
    if t == "wait_for_selector":
        page.wait_for_selector(action["selector"], timeout=timeout)
    elif t == "wait_for_load_state":
        # A navigation refused during the goto can leave the lifecycle
        # event unreported for good (netguard.wait_for_load).
        netguard.wait_for_load(page, action.get("state", "domcontentloaded"), timeout, watch)
    elif t == "wait_for_timeout_ms":
        page.wait_for_timeout(min(int(action.get("ms", 1000)), timeout))
    elif t == "wait_for_response":
        pattern = re.compile(action["url_pattern"])
        seen = seen_urls if seen_urls is not None else []
        waited = 0
        while not any(pattern.search(u) for u in seen):
            if waited >= timeout:
                raise PWError(
                    f"wait_for_response: no response matched within {timeout} ms"
                )
            page.wait_for_timeout(_RESPONSE_POLL_MS)
            waited += _RESPONSE_POLL_MS
    elif t == "fill":
        page.fill(action["selector"], action.get("text", ""), timeout=timeout)
    elif t == "click":
        page.click(action["selector"], timeout=timeout)
    elif t == "press":
        page.press(action["selector"], action["key"], timeout=timeout)
    else:  # pragma: no cover — _validate_intercept_inputs gates this
        raise ValueError(f"unknown action: {t}")


def _truncate_text(body: str, cap: int) -> tuple[str, bool]:
    enc = body.encode("utf-8", errors="replace")
    if len(enc) <= cap:
        return body, False
    return enc[:cap].decode("utf-8", errors="replace"), True


def intercept(
    url: str,
    actions: list,
    capture_patterns: list,
    timeout_ms: int,
    nav_policy: dict | None = None,
) -> dict:
    """Drive a SPA form and capture matching XHR responses.

    Loads `url`, registers a `response` listener that records every XHR whose
    URL matches any of the `capture_patterns` regexes, runs each action in
    `actions` in order, then returns the captured (request, response) pairs.

    Bodies are returned as text (errors='replace' on non-UTF-8 bytes) and
    capped at MAX_INTERCEPT_BODY_BYTES per response. The number of captured
    pairs is capped at MAX_INTERCEPT_CAPTURED.
    """
    captured: list[dict] = []
    seen_urls: list[str] = []
    blocked_navs: list[str] = []
    compiled = [re.compile(p) for p in capture_patterns]
    # Defence in depth: the broker already snapped every number.
    actions = urlpolicy.normalize_intercept_actions(actions)
    # None: the legacy /intercept route, no nav gate (§12.4).
    ledger = nav_ledger(nav_policy)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True,
            args=["--disable-dev-shm-usage"],
        )
        try:
            ctx = browser.new_context(
                user_agent=(
                    "Mozilla/5.0 (X11; Linux x86_64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/120.0.0.0 Safari/537.36"
                ),
                viewport=dict(urlpolicy.DEFAULT_VIEWPORT),
                accept_downloads=False,
                service_workers="block",
            )
            page = ctx.new_page()
            watch = netguard.LoadWatch(page)
            # Top-level navigations (clicks, submits, JS) are gated against
            # the run's snapshot; see sessions.nav_predicate.
            install_request_guard(
                ctx,
                nav_allowed=None if nav_policy is None else nav_predicate(
                    url, lambda: ledger, lambda: page.url),
                on_blocked_nav=blocked_navs.append,
                watch=watch,
            )

            def on_response(response):
                if len(seen_urls) < MAX_SEEN_RESPONSES:
                    seen_urls.append(response.url)
                if len(captured) >= MAX_INTERCEPT_CAPTURED:
                    return
                if not any(p.search(response.url) for p in compiled):
                    return
                try:
                    body = response.text()
                except Exception:
                    # Binary or otherwise non-text; keep the metadata anyway.
                    body = ""
                body_out, body_truncated = _truncate_text(
                    body, MAX_INTERCEPT_BODY_BYTES
                )
                try:
                    req_post = response.request.post_data or ""
                except Exception:
                    req_post = ""
                req_post_out, req_post_truncated = _truncate_text(
                    req_post, MAX_INTERCEPT_BODY_BYTES
                )
                captured.append({
                    "request": {
                        "method": response.request.method,
                        "url": response.request.url,
                        "headers": dict(response.request.headers),
                        "body": req_post_out,
                        "body_truncated": req_post_truncated,
                    },
                    "response": {
                        "status": response.status,
                        "url": response.url,
                        "headers": dict(response.headers),
                        "body": body_out,
                        "body_truncated": body_truncated,
                    },
                })

            page.on("response", on_response)
            try:
                # One budget for navigation AND actions, so the whole call
                # stays inside timeout_ms (plus browser launch/teardown).
                deadline = time.monotonic() + timeout_ms / 1000
                resp = netguard.goto(page, urlpolicy.without_fragment(url), "domcontentloaded",
                                     timeout_ms, watch)
                _refuse_blocked_hop(resp, page.url)
                for action in actions:
                    _do_action(page, action, timeout_ms, seen_urls, deadline, watch)
                # A click/submit may have navigated (and redirected) too.
                _refuse_blocked_hop(None, page.url)
                out = {
                    "status": "ok",
                    "requested_url": url,
                    "final_url": page.url,
                    "captured": captured,
                    "links": page_links(page),
                }
                if blocked_navs:
                    out["blocked_navigation"] = blocked_navs[0][:300]
                return out
            finally:
                ctx.close()
        finally:
            browser.close()


def render(url: str, timeout_ms: int) -> dict:
    """Launch chromium, navigate, snapshot post-JS HTML, tear down."""
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True,
            # Defaults from playwright that we keep:
            #   - chrome's own sandbox stays on (we are not in docker)
            #   - GPU off (no display)
            # Bound the navigation budget so a stuck page can't pin a
            # chromium process forever.
            args=["--disable-dev-shm-usage"],
        )
        try:
            ctx = browser.new_context(
                # Realistic UA so server-side bot detection (Qasa etc.)
                # serves the same HTML a human browser would. We are
                # not pretending to be human in any abusive sense —
                # just asking for the page the human user wanted.
                user_agent=(
                    "Mozilla/5.0 (X11; Linux x86_64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/120.0.0.0 Safari/537.36"
                ),
                viewport=dict(urlpolicy.DEFAULT_VIEWPORT),
                # Don't accept any cookies / persist any state — the
                # context is torn down at the end anyway, but explicit.
                accept_downloads=False,
                service_workers="block",
            )
            # No navigation gate here: the only model input is the URL the
            # broker already gated, and client-side redirects (consent
            # walls, locale) must keep working (docs/egress-broker.md §0.1).
            install_request_guard(ctx)
            page = ctx.new_page()
            try:
                # Navigate to `load`, then give client-side rendering a
                # bounded chance to settle. Waiting for `networkidle` as
                # the goto condition never finishes on pages that poll
                # or stream (Amazon), so every such render timed out.
                resp = page.goto(urlpolicy.without_fragment(url), wait_until="load",
                                 timeout=timeout_ms)
                # Redirect hops bypass the route guard; never return a
                # page that any hop of the chain placed on a blocked host.
                _refuse_blocked_hop(resp, page.url)
                # A page that never goes quiet is still rendered; report
                # it so the caller knows late content may be missing.
                network_settled = True
                try:
                    page.wait_for_load_state(
                        "networkidle",
                        timeout=min(SETTLE_TIMEOUT_MS, timeout_ms),
                    )
                except PWError:
                    network_settled = False
                # A client-side redirect may have moved the page since goto.
                _refuse_blocked_hop(None, page.url)
                html = page.content()
                title = page.title()
                final_url = page.url
                status = resp.status if resp else 0
                truncated = False
                encoded = html.encode("utf-8", errors="replace")
                if len(encoded) > MAX_HTML_BYTES:
                    html = encoded[:MAX_HTML_BYTES].decode(
                        "utf-8", errors="replace"
                    )
                    truncated = True
                text, text_truncated = _truncate_text(
                    page.evaluate(_VISIBLE_TEXT_JS) or "", MAX_TEXT_BYTES
                )
                return {
                    "status": "ok",
                    "requested_url": url,
                    "final_url": final_url,
                    "http_status": status,
                    "title": title,
                    "html": html,
                    "truncated": truncated,
                    "text": text,
                    "text_truncated": text_truncated,
                    "network_settled": network_settled,
                    "links": page_links(page),
                }
            finally:
                ctx.close()
        finally:
            browser.close()


class Handler(BaseHTTPRequestHandler):
    def _json(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Scraper-Boot", _BOOT_ID)
        self.end_headers()
        self.wfile.write(data)

    def _check_auth(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self._json(401, {"status": "error", "error": "missing bearer"})
            return False
        token = auth[len("Bearer ") :].strip()
        try:
            expected = _load_token()
        except (OSError, RuntimeError):
            self._json(503, {"status": "error", "error": "token unavailable"})
            return False
        if not hmac.compare_digest(token, expected):
            self._json(403, {"status": "error", "error": "bad bearer"})
            return False
        return True

    def _read_body(self, max_bytes: int = MAX_REQUEST_BYTES
                   ) -> tuple[int, dict | None, str | None]:
        """Returns (length, parsed_dict, error_string). Either parsed is set,
        or error is set. Empties everything else.
        """
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return 0, None, "bad length"
        if length <= 0 or length > max_bytes:
            return length, None, "bad length"
        raw = self.rfile.read(length)
        try:
            req = json.loads(raw)
        except json.JSONDecodeError:
            return length, None, "bad json"
        if not isinstance(req, dict):
            return length, None, "bad json"
        return length, req, None

    def _check_url_host(self, url: str) -> str | None:
        """Returns error string or None if the URL host is acceptable."""
        if not (url.startswith("http://") or url.startswith("https://")):
            return "scheme not allowed"
        try:
            parsed = urlparse(url)
        except ValueError:
            return "bad url"
        host = parsed.hostname or ""
        if not host or _is_blocked_host(host):
            return "host not allowed"
        return None

    def _route_body(self, gated: bool) -> dict | None:
        """An open/act/intercept body; None once a 400 has been answered. A
        gated route takes the policy cap and requires `nav_policy`, an
        object; a legacy route is main's: 64 KiB, and never gated, so it
        refuses a body that carries the key rather than run it ungated."""
        _length, req, err = self._read_body(
            MAX_POLICY_REQUEST_BYTES if gated else MAX_REQUEST_BYTES)
        if err is None and gated and not isinstance(req.get("nav_policy"), dict):
            err = "nav_policy is required"
        elif err is None and not gated and "nav_policy" in req:
            err = "nav_policy needs the gated route"
        if err is not None or req is None:
            self._json(400, {"status": "error", "error": err or "bad json"})
            return None
        return req

    def do_POST(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        if self.path == "/render":
            self._do_render()
            return
        if self.path in ("/intercept", "/gated/intercept"):
            self._do_intercept(gated=self.path != "/intercept")
            return
        if self.path in ("/session/open", "/gated/session/open"):
            self._do_session_open(gated=self.path != "/session/open")
            return
        m = _GATED_ACT_PATH.match(self.path)
        if m:
            self._do_session_op(m.group(1), "act", gated=True)
            return
        m = _SESSION_PATH.match(self.path)
        if m:
            self._do_session_op(m.group(1), m.group(2), gated=False)
            return
        self._json(404, {"status": "error", "error": "not found"})

    def _submit(self, cmd: dict, timeout_s: float = 120.0) -> None:
        """Submit to the browser worker; normalize errors like /render does.

        timeout_s must exceed the worker-side execution bound for the op
        (see sessions.ACT_BUDGET_MS hierarchy comment) so the HTTP layer
        never abandons a command the worker is still executing.
        """
        try:
            out = get_worker().submit(cmd, timeout_s=timeout_s)
        except RuntimeError as e:
            msg = str(e)
            if msg.startswith("SessionForbidden"):
                self._json(403, {"status": "error",
                                 "error": "session belongs to another run"})
                return
            self._json(502, {"status": "error", "error": msg[:300]})
            return
        out["status"] = "ok"
        self._json(200, out)

    def _do_session_open(self, gated: bool) -> None:
        if not self._check_auth():
            return
        req = self._route_body(gated)
        if req is None:
            return
        url = req.get("url")
        if not isinstance(url, str) or not url or len(url) > MAX_URL_LEN:
            self._json(400, {"status": "error", "error": "bad url"})
            return
        host_err = self._check_url_host(url)
        if host_err is not None:
            self._json(400, {"status": "error", "error": host_err})
            return
        # Naming the run is OPTIONAL here until PR 4 removes the legacy
        # :8123 route. That is main's behaviour, and it is load-bearing for
        # the switchover: a run that started before the scraper roll keeps
        # its own (older) shims for its whole life (§12.4), and those shims
        # send no run_id. Requiring one would 400 every in-flight legacy
        # browse the moment the scraper rolls — downtime the switchover
        # forbids. A session opened without a run is UNBOUND: no run owns
        # it, so the worker applies no run check (again, main's behaviour).
        # Broker calls always name the run — scraper_proxy fills it from the
        # token, never the body — so every broker session is bound, and
        # under `contract` there is no :8123 route, so no unbound session
        # can be created at all.
        run_id = req.get("run_id")
        if run_id is None:
            run_id = ""
        elif not validate_run_id(run_id):
            self._json(400, {"status": "error", "error": "bad run_id"})
            return
        try:
            # Snapped to a preset; only a non-object is malformed.
            viewport = urlpolicy.snap_viewport(req.get("viewport"))
        except ValueError:
            self._json(400, {"status": "error", "error": "bad viewport"})
            return
        timeout_ms = _clamp_timeout(req.get("timeout_ms"))
        # Browser launch + goto + observe: wait the goto timeout plus 60 s
        # launch/observe slack so we outlast the worker, never abandon it.
        cmd = {"op": "open", "url": url, "viewport": viewport,
               "timeout_ms": timeout_ms, "run_id": run_id}
        if gated:  # the worker gates the session for life (sessions.nav_policy_of)
            cmd["nav_policy"] = req["nav_policy"]
        self._submit(cmd, timeout_s=timeout_ms / 1000 + 60)

    def _do_session_op(self, sid: str, op: str, gated: bool) -> None:
        if not self._check_auth():
            return
        if op == "act":
            req = self._route_body(gated)
            if req is None:
                return
        else:
            _length, req, err = self._read_body()
            if err is not None or req is None:
                self._json(400, {"status": "error", "error": err or "bad json"})
                return
        # A bound session's ops must name the run that opened it — the
        # worker refuses any other run with 403, and refuses an unnamed
        # caller too. Naming it is optional only because an unbound session
        # has no run to match (see _do_session_open); save_artifact below
        # needs one regardless.
        run_id = req.get("run_id")
        if run_id is None:
            run_id = ""
        elif not validate_run_id(run_id):
            self._json(400, {"status": "error", "error": "bad run_id"})
            return
        if op == "act":
            actions = req.get("actions") or []
            verr = validate_actions(actions)
            if verr is not None:
                self._json(400, {"status": "error", "error": verr})
                return
            # URL gate on every goto — the ONLY navigation entry points are
            # /session/open and goto actions, both checked here at the HTTP
            # layer (spec parity with /render).
            for a in actions:
                if a["type"] == "goto":
                    if len(a["url"]) > MAX_URL_LEN:
                        self._json(400, {"status": "error", "error": "url too long"})
                        return
                    host_err = self._check_url_host(a["url"])
                    if host_err is not None:
                        self._json(400, {"status": "error", "error": host_err})
                        return
            # Worker bounds one act call to ACT_BUDGET_MS; wait that plus
            # 30 s queue/observe slack so we outlast it (see sessions.py).
            cmd = {"op": "act", "session_id": sid, "actions": actions,
                   "timeout_ms": _clamp_timeout(req.get("timeout_ms")),
                   "run_id": run_id}
            if gated:
                cmd["nav_policy"] = req["nav_policy"]
            self._submit(cmd, timeout_s=ACT_BUDGET_MS / 1000 + 30)
            return
        if op == "screenshot":
            self._submit({"op": "screenshot", "session_id": sid,
                          "full_page": bool(req.get("full_page")),
                          "run_id": run_id})
            return
        if op == "save_artifact":
            # The one session op that needs the run named even on the legacy
            # path: the artifact store is keyed by run and the pull route is
            # /artifacts/<32 hex>, which cannot express "". main required it
            # here too, and the legacy shims do send it on this call.
            if not validate_run_id(run_id):
                self._json(400, {"status": "error", "error": "bad run_id"})
                return
            name = req.get("name")
            if not validate_artifact_name(name):
                self._json(400, {"status": "error", "error": "bad artifact name"})
                return
            self._submit({"op": "save_artifact", "session_id": sid,
                          "name": name, "run_id": run_id})
            return
        if op == "close":
            self._submit({"op": "close", "session_id": sid, "run_id": run_id})
            return
        self._json(404, {"status": "error", "error": "not found"})

    def _do_render(self) -> None:
        if not self._check_auth():
            return
        _length, req, err = self._read_body()
        if err is not None or req is None:
            self._json(400, {"status": "error", "error": err or "bad json"})
            return
        url = req.get("url")
        if not isinstance(url, str) or not url or len(url) > MAX_URL_LEN:
            self._json(400, {"status": "error", "error": "bad url"})
            return
        if not (url.startswith("http://") or url.startswith("https://")):
            self._json(400, {"status": "error", "error": "scheme not allowed"})
            return
        # Host must resolve outside the loopback / link-local / IMDS
        # ranges — see _BLOCKED_NETS. Best-effort against DNS rebinding;
        # for airtight enforcement run chromium behind an HTTP proxy.
        host_err = self._check_url_host(url)
        if host_err is not None:
            self._json(400, {"status": "error", "error": host_err})
            return
        timeout_ms = req.get("timeout_ms", DEFAULT_TIMEOUT_MS)
        if (
            not isinstance(timeout_ms, int)
            or timeout_ms <= 0
            or timeout_ms > MAX_TIMEOUT_MS
        ):
            timeout_ms = DEFAULT_TIMEOUT_MS
        try:
            out = render(url, timeout_ms)
        except BlockedDestination:
            self._json(400, {"status": "error",
                             "error": "host not allowed (redirected)"})
            return
        except PWError as e:
            self._json(
                502,
                {"status": "error", "error": f"render failed: {type(e).__name__}"},
            )
            return
        except Exception as e:  # pragma: no cover — fail-loud catchall
            self._json(
                500,
                {"status": "error", "error": f"internal: {type(e).__name__}"},
            )
            return
        self._json(200, out)

    def _do_intercept(self, gated: bool) -> None:
        if not self._check_auth():
            return
        req = self._route_body(gated)
        if req is None:
            return
        url = req.get("url") or ""
        actions = req.get("actions") or []
        capture_patterns = req.get("capture_patterns") or []
        timeout_ms = req.get("timeout_ms", DEFAULT_TIMEOUT_MS)
        if (
            not isinstance(timeout_ms, int)
            or timeout_ms <= 0
            or timeout_ms > MAX_TIMEOUT_MS
        ):
            timeout_ms = DEFAULT_TIMEOUT_MS
        validation_err = _validate_intercept_inputs(
            url, actions, capture_patterns, timeout_ms
        )
        if validation_err is not None:
            self._json(400, {"status": "error", "error": validation_err})
            return
        host_err = self._check_url_host(url)
        if host_err is not None:
            self._json(400, {"status": "error", "error": host_err})
            return
        try:
            out = intercept(url, actions, capture_patterns, timeout_ms,
                            req["nav_policy"] if gated else None)
        except BlockedDestination:
            self._json(400, {"status": "error",
                             "error": "host not allowed (redirected)"})
            return
        except PWError as e:
            self._json(
                502,
                {"status": "error",
                 "error": f"intercept failed: {type(e).__name__}"},
            )
            return
        except Exception as e:  # pragma: no cover — fail-loud catchall
            self._json(
                500,
                {"status": "error", "error": f"internal: {type(e).__name__}"},
            )
            return
        self._json(200, out)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            on_disk = digest.scraper_digest(_CHECKOUT)
            self._json(200, {
                "status": "ok",
                "code": _LOADED_DIGEST,
                "code_on_disk": on_disk,
                "stale": on_disk != _LOADED_DIGEST,
                # Neither may boot the browser worker (or Playwright).
                "open_sessions": open_session_count(),
                "pending_artifacts": get_artifact_store().pending(),
                # The broker admits a run only on a scraper with the gated
                # routes; main's /health has no such field (docs §12.4).
                "nav_gate": True,
            })
            return
        m = _ARTIFACTS_PATH.match(self.path)
        if m:
            if not self._check_auth():
                return
            # Store singleton, not get_worker(): pulling artifacts must
            # never lazily boot the browser worker (and Playwright with it).
            items = get_artifact_store().take(m.group(1))
            self._json(200, {"status": "ok", "artifacts": items})
            return
        self._json(404, {"status": "error", "error": "not found"})

    def do_DELETE(self) -> None:  # noqa: N802
        m = _ARTIFACTS_PATH.match(self.path)
        if m:
            if not self._check_auth():
                return
            get_artifact_store().take(m.group(1))
            self._json(200, {"status": "ok", "cleared": True})
            return
        self._json(404, {"status": "error", "error": "not found"})

    def log_message(self, format, *args):  # noqa: A002 (stdlib API)
        sys.stderr.write(f"[scraper] {format % args}\n")


# Per-connection socket inactivity timeout. Bounds slowloris-style
# attackers that open the socket then trickle bytes — without this,
# BaseHTTPRequestHandler has no read deadline and a handful of slow
# clients can tie up every server thread indefinitely. 15 s is plenty
# of slack for the headers + ~64 KiB JSON body the API accepts.
Handler.timeout = 15


def main() -> None:
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    sys.stderr.write(f"[scraper] listening on 0.0.0.0:{PORT}\n")
    sys.stderr.flush()
    srv.serve_forever()


if __name__ == "__main__":
    main()
