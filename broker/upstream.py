"""Upstream HTTP for the keyed routes: transport, credentials, OAuth cache.

The transport is a plain function so tests substitute it; nothing here can
change a route's host, path or method (those are constants in the route
modules).
"""
from __future__ import annotations

import enum
import json
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from broker import config
from broker.runs import RUN_GONE, Run, RouteError

MAX_UPSTREAM_BYTES = 4 * 1024 * 1024
# A send with less than this left before its deadline is not made.
SEND_MARGIN_S = 0.5
# The User-Agent of a non-impersonated call (eBay, Tradera): the one these
# APIs saw from the shopping shim before the broker made the calls.
USER_AGENT = "research-agent-shopping-shim/1.0 (personal read-only search)"


class Failure(enum.Enum):
    """Why a transport got no usable answer (closed set)."""

    TIMEOUT = "timeout"
    NETWORK = "network error"
    TOO_LARGE = "response too large"


class TransportError(Exception):
    """No usable HTTP answer, of a closed kind."""

    def __init__(self, kind: Failure):
        super().__init__(kind.value)
        self.kind = kind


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
        raise TransportError(Failure.TIMEOUT if "timeout" in name else Failure.NETWORK) from None
    data = r.content or b""
    if len(data) > MAX_UPSTREAM_BYTES:
        raise TransportError(Failure.TOO_LARGE)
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
    # Guards token/retired only, never held across a mint: secrets() runs
    # for every reply (an admin DELETE's too) and must not wait for one.
    published: threading.Lock = field(default_factory=threading.Lock, repr=False)

    RETIRED_KEPT = 4

    def get(self, mint: Callable[[], tuple[str, float]], ctx: Ctx, clock=time.time) -> str:
        """The live token, minted under the lock if stale. A wait for another
        call's mint ends at this call's route deadline."""
        if not self.lock.acquire(timeout=ctx.remaining(config.KEYED_ROUTE_DEADLINE_S)):
            raise deadline_passed(ctx.deadline)
        try:
            now = clock()
            if self.token and now < self.exp:
                return self.token
            token, ttl = mint()
            with self.published:
                self._retire()
                self.token = token
            self.exp = now + max(30.0, ttl - 60.0)
            return token
        finally:
            self.lock.release()

    def clear(self) -> None:
        with self.lock, self.published:
            self._retire()
            self.token, self.exp = "", 0.0

    def _retire(self) -> None:
        if self.token:
            self.retired = [self.token, *self.retired][:self.RETIRED_KEPT]

    def secrets(self) -> list[str]:
        with self.published:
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

    def remaining(self, cap: float) -> float:
        left = self.deadline - self.clock()
        if left <= SEND_MARGIN_S:
            raise deadline_passed(self.deadline)
        return min(cap, left)


def deadline_passed(deadline: float) -> RouteError:
    """The refusal for a route whose `deadline` leaves no time to send."""
    return RouteError(504, "timeout (broker route deadline)", "timeout")


def call(ctx: Ctx, api: str, method: str, url: str, headers: dict,
         body: bytes | None = None, impersonate: bool = False,
         cap_s: float = config.KEYED_UPSTREAM_TIMEOUT_S) -> tuple[int, bytes]:
    # An impersonated call sends no User-Agent of its own: curl_cffi then
    # sends Chrome's, matching its Chrome TLS fingerprint, as the shims did.
    ua = {} if impersonate else {"User-Agent": USER_AGENT}
    headers = {**ua, "Accept": "application/json", **headers}
    # Every keyed send (mints included) passes here: a call that waited for
    # a slot, a mint or a marketplace interval while its run was revoked
    # uses no credential (close_all marks the run retired at revocation).
    with ctx.run.lock:
        if ctx.run.retired:
            raise RouteError(401, RUN_GONE, "unauthenticated")
    try:
        return ctx.transport(method, url, headers, body, ctx.remaining(cap_s), impersonate)
    except TransportError as e:
        raise RouteError(502, f"{api} {e.kind.value}",
                         "timeout" if e.kind is Failure.TIMEOUT else "upstream") from None


# Deepest JSON the broker takes in (an upstream API, the scraper, the VM).
# Every walk over a parsed value (the reply scrub, the decisions URL check)
# recurses, so a value nested past Python's recursion limit raised
# RecursionError and the call got no reply. No real answer or request comes
# near this depth.
MAX_JSON_DEPTH = 64


class TooDeep(ValueError):
    pass


def loads_bounded(text: str | bytes):
    """json.loads, raising TooDeep for a value nested past MAX_JSON_DEPTH."""
    try:
        value = json.loads(text)
    except RecursionError:
        raise TooDeep() from None
    stack = [(value, 1)]
    while stack:
        v, depth = stack.pop()
        if isinstance(v, (dict, list)):
            if depth > MAX_JSON_DEPTH:
                raise TooDeep()
            stack.extend((x, depth + 1) for x in (v.values() if isinstance(v, dict) else v))
    return value


def parse_json(api: str, data: bytes):
    try:
        return loads_bounded(data.decode("utf-8", errors="replace"))
    except TooDeep:
        raise RouteError(502, f"{api} returned JSON nested too deep", "upstream") from None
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
