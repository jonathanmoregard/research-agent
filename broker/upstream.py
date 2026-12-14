"""Upstream HTTP for the keyed routes: transport, credentials, OAuth cache.

The transport is a plain function so tests substitute it; nothing here can
change a route's host, path or method (those are constants in the route
modules).
"""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from broker import config, stopclock
from broker.runs import Run, RouteError

MAX_UPSTREAM_BYTES = 4 * 1024 * 1024
# A send with less than this left before its deadline is not made.
SEND_MARGIN_S = 0.5
USER_AGENT = "research-agent-broker/1.0 (personal read-only search)"


class TransportError(Exception):
    """No HTTP answer: timeout or network failure. Message is fixed text."""


# (method, url, headers, body, timeout_s, impersonate) -> (status, body)
Transport = Callable[[str, str, dict, "bytes | None", float, bool], "tuple[int, bytes]"]


def curl_transport(method: str, url: str, headers: dict, body: bytes | None,
                   timeout_s: float, impersonate: bool) -> tuple[int, bytes]:
    """curl_cffi: Exa's and EUIPO's WAFs reject stdlib TLS fingerprints."""
    # curl_cffi ships no type stubs, so this import cannot be checked. It is
    # deliberately function-local: importing it at module scope would make the
    # whole broker unimportable wherever curl_cffi is absent.
    # arftl-allow: suppression-marker — untyped third-party import, no stubs exist
    from curl_cffi import requests as cfrequests  # type: ignore

    try:
        r = cfrequests.request(
            method, url, headers=headers, data=body, timeout=timeout_s,
            impersonate="chrome" if impersonate else None,
            allow_redirects=False,
        )
    except Exception as e:  # curl_cffi raises its own hierarchy
        name = type(e).__name__.lower()
        raise TransportError("timeout" if "timeout" in name else "network error") from None
    data = r.content or b""
    if len(data) > MAX_UPSTREAM_BYTES:
        raise TransportError("response too large")
    return r.status_code, data


def load_credentials(directory: str | None = None) -> dict[str, str]:
    """$CREDENTIALS_DIRECTORY/<name> for each LoadCredential name.

    A missing or empty file (an agenix placeholder) reads as "" and that
    API answers 503 "<API> not configured". Never from the environment.
    """
    directory = directory if directory is not None else os.environ.get("CREDENTIALS_DIRECTORY", "")
    out: dict[str, str] = {}
    for name in config.CREDENTIAL_NAMES:
        value = ""
        if directory:
            try:
                with open(os.path.join(directory, name), encoding="utf-8") as f:
                    value = f.read().strip()
            except OSError:
                value = ""
        out[name] = value
    return out


@dataclass
class TokenCache:
    """An OAuth client-credentials access token, in broker memory only.

    Never returned to the VM; a refresh-token field in the mint response is
    ignored (client_credentials grants should not carry one).

    `secrets()` is what the broker scrubs from replies and logs: the live
    token and the last few it dropped. A route clears the token on a 401
    before its reply is written, and that 401's body is the one most likely
    to echo it.
    """

    token: str = ""
    exp: float = 0.0
    retired: list[str] = field(default_factory=list, repr=False)
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    RETIRED_KEPT = 4

    def get(self, mint: Callable[[], tuple[str, float]], clock=time.time) -> str:
        with self.lock:
            now = clock()
            if self.token and now < self.exp:
                return self.token
            token, ttl = mint()
            self._retire()
            self.token = token
            self.exp = now + max(30.0, ttl - 60.0)
            return token

    def clear(self) -> None:
        with self.lock:
            self._retire()
            self.token, self.exp = "", 0.0

    def _retire(self) -> None:
        if self.token:
            self.retired = [self.token, *self.retired][:self.RETIRED_KEPT]

    def secrets(self) -> list[str]:
        with self.lock:
            return [t for t in (self.token, *self.retired) if t]


@dataclass
class Ctx:
    """Everything one keyed-route call needs."""

    run: Run
    creds: dict
    transport: Transport
    deadline: float  # time.monotonic() by which the whole route must answer
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    # The broker's drain deadline, when the route runs under one: it tells a
    # call ended by the stop's cut from one ended by its own deadline.
    stop: stopclock.StopClock | None = None

    def remaining(self, cap: float) -> float:
        left = self.deadline - self.clock()
        if left <= SEND_MARGIN_S:
            raise self.out_of_time()
        return min(cap, left)

    def stop_bound(self) -> bool:
        """Is this route's deadline the drain's cut (the stop clamped it)?"""
        return self.stop is not None and self.stop.cut_at <= self.deadline

    def out_of_time(self) -> RouteError:
        """The refusal for a route whose time ran out: `503 broker stopping`
        when the stop's cut was its deadline, the route's own 504 otherwise."""
        if self.stop_bound():
            return stopclock.stopping()
        return RouteError(504, "timeout (broker route deadline)", "timeout")


def call(ctx: Ctx, api: str, method: str, url: str, headers: dict,
         body: bytes | None = None, impersonate: bool = False,
         cap_s: float = config.KEYED_UPSTREAM_TIMEOUT_S) -> tuple[int, bytes]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json", **headers}
    timeout = ctx.remaining(cap_s)
    try:
        return ctx.transport(method, url, headers, body, timeout, impersonate)
    except TransportError as e:
        # No answer by the deadline: the stop's doing when the stop's cut
        # clamped the timeout that ran out (a scraper call reports the same,
        # Scraper.post). Any other failure near the cut is the API's.
        if str(e) == "timeout" and ctx.stop_bound() and timeout < cap_s:
            raise stopclock.stopping() from None
        raise RouteError(502, f"{api} {e}", "upstream") from None


def parse_json(api: str, data: bytes):
    try:
        return json.loads(data.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        raise RouteError(502, f"{api} returned non-JSON", "upstream") from None


def clip(value, limit: int) -> str:
    s = " ".join(str(value or "").split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def upstream_error(api: str, status: int, data: bytes) -> RouteError:
    """502 with the API's status; the body (remote text) travels separately
    and the shim shows it only inside the untrusted wrap."""
    return RouteError(502, f"{api} HTTP {status}", "upstream", upstream_status=status,
                      upstream_body=clip(data.decode("utf-8", errors="replace"), 300))
