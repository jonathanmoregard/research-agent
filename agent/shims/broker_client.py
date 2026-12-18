"""Shim side of the egress broker (docs/egress-broker.md §2.4, §2.6, §4.4).

Every keyed and scraper tool posts to its broker route with the run's token
(RESEARCH_BROKER_TOKEN). The broker holds every key and derives the run
from the token — a shim never sends a key or a run id, and has no other
path out.

Stdlib only: it runs in the agent jail under the guest's python3.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

DEFAULT_URL = "http://10.0.2.2:8124"
# §2.3 shim waits, mirrored from broker/config.py (the jail cannot import it;
# tests/test_shim_broker_mode.py pins the two together).
KEYED_TIMEOUT_S = 45.0
SCRAPER_TIMEOUT_S = {
    "render": 115.0,
    "intercept": 115.0,
    "open": 150.0,
    "act": 180.0,
    "screenshot": 150.0,
    "save_artifact": 150.0,
    "close": 150.0,
}
MAX_REPLY_BYTES = 8 * 1024 * 1024
# Ceiling on one search answer handed to the agent, as render_shim's
# AGENT_OUTPUT_BYTES: past the clients' tool-result limit an answer is
# spooled to a file instead of shown. 1 KiB of it is left for the untrusted
# wrapper the shim adds after the cut.
AGENT_OUTPUT_BYTES = 40 * 1024
_WRAP_RESERVE_BYTES = 1024
UNAVAILABLE = "broker unavailable (infra)"
NO_TOKEN = ("no broker run token in this jail: the research-agent MCP server that "
            "started this run is out of date (reconnect the research-agent MCP)")


class BrokerError(RuntimeError):
    """The broker's message, shown to the model as the tool result (§3.8).

    `upstream_body` is remote text (an API error body). It is kept apart from
    the message so a shim shows it only inside the untrusted wrap.
    """

    def __init__(self, message: str, status: int = 0, upstream_body: str = ""):
        super().__init__(message)
        self.status = status
        self.upstream_body = upstream_body


# No proxy, ever: the token must only go to the broker.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def post(path: str, body: dict, timeout_s: float,
         max_bytes: int = MAX_REPLY_BYTES) -> dict:
    """POST one broker route. Returns the reply dict (status ok) or raises
    BrokerError with the broker's own wording (§2.6)."""
    token = os.environ.get("RESEARCH_BROKER_TOKEN", "")
    if not token:
        raise BrokerError(NO_TOKEN)
    base = os.environ.get("RESEARCH_BROKER_URL") or DEFAULT_URL
    req = urllib.request.Request(
        base.rstrip("/") + path,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    try:
        with _OPENER.open(req, timeout=timeout_s) as resp:
            status, raw = resp.status, resp.read(max_bytes + 1)
    except urllib.error.HTTPError as e:
        status = e.code
        try:
            raw = e.read(64 * 1024)
        except OSError:
            raw = b""
    except (urllib.error.URLError, OSError):
        raise BrokerError(UNAVAILABLE) from None
    if len(raw) > max_bytes:
        raise BrokerError("broker response too large")
    try:
        reply = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        reply = None
    if not isinstance(reply, dict):
        # Not the broker talking (it always answers JSON).
        raise BrokerError(UNAVAILABLE, status)
    if status != 200 or reply.get("status") != "ok":
        msg = reply.get("error")
        body = reply.get("upstream_body")
        raise BrokerError(msg if isinstance(msg, str) and msg else f"broker HTTP {status}",
                          status, body if isinstance(body, str) else "")
    return reply


def fit_output(text: str, hint: str) -> str:
    """`text` cut to fit AGENT_OUTPUT_BYTES (UTF-8) once wrapped, with a
    note naming `hint`, how to ask for less."""
    data = text.encode("utf-8", "replace")
    room = AGENT_OUTPUT_BYTES - _WRAP_RESERVE_BYTES
    if len(data) <= room:
        return text
    note = f"\n\n[shim-truncated: answer over {AGENT_OUTPUT_BYTES // 1024} KiB; {hint}]"
    return data[:room - len(note.encode("utf-8"))].decode("utf-8", "ignore") + note
