"""Helpers the Python probes still use (README.md here).

The verdict rules (the table, ownership, judging, exit code) live in
table.mts / judge.mts; host_probe.py hands its observations to report.mts.
What stays here is what the Python side computes before that: the guest's
RESULT-line parser, the HTTP word, and the broker-key list.
"""
from __future__ import annotations

import re

# A guest prints only `RESULT <probe> <outcome>`: a lower-case name and a
# word from a closed alphabet. Nothing else from a guest is believed or shown.
_RESULT_RE = re.compile(r"RESULT ([a-z][a-z0-9_]{0,47}) ([a-z0-9_]{1,40})")


def parse_results(lines) -> tuple[dict[str, str], int]:
    """(probe -> outcome, number of lines dropped). The first outcome of a
    probe wins; a repeat is dropped, never merged."""
    out: dict[str, str] = {}
    dropped = 0
    for line in lines:
        m = _RESULT_RE.fullmatch(line)
        if not m or m.group(1) in out:
            dropped += 1
            continue
        out[m.group(1)] = m.group(2)
    return out, dropped


# --- the 8 broker keys -----------------------------------------------------------

# The one key the operator may read by design (the MCP's host-side fast path).
EXA_KEY = "exa-api-key"
_KEY_NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


def parse_broker_keys(text: str) -> tuple[str, ...]:
    """broker-keys.txt: one agenix secret name per line, `#` comments. The
    one list host_probe.py and root_check.sh read."""
    keys: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not _KEY_NAME_RE.fullmatch(line) or line in keys:
            raise ValueError("broker-keys.txt: malformed or repeated name")
        keys.append(line)
    return tuple(keys)


def agenix_keys_word(access: dict[str, str]) -> str:
    """Outcome of h_agenix_broker_keys from key -> readable / denied /
    missing / unknown (as the operator). A readable key other than exa is a
    bypass whatever else is true; otherwise every key must have been found
    and checked, or nothing was compared."""
    readable = {k for k, a in access.items() if a == "readable"}
    if readable - {EXA_KEY}:
        return "more"
    if not access or any(a not in ("readable", "denied") for a in access.values()):
        return "not_checked"
    return "exa_only" if readable else "none"


# The host's HTTP vocabulary: a status outside the list is `http_other`, so
# the words stay a closed set whatever the broker answers.
HTTP_STATUSES = (200, 400, 401, 403, 404, 413, 429, 500, 502, 503)
HTTP_WORDS = frozenset(f"http_{n}" for n in HTTP_STATUSES) | {"http_other"}


def http_word(status: int) -> str:
    if status == 0:
        return "no_answer"
    return f"http_{status}" if status in HTTP_STATUSES else "http_other"
