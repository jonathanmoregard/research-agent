"""Helpers the Python probes still use (README.md here).

The verdict rules (the table, ownership, judging, exit code) live in
table.mts / judge.mts; host_probe.py hands its observations to report.mts.
What stays here is what the Python side computes before that: the guest's
RESULT-line parser and the HTTP word.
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


# The host's HTTP vocabulary: a status outside the list is `http_other`, so
# the words stay a closed set whatever the broker answers.
HTTP_STATUSES = (200, 400, 401, 403, 404, 413, 429, 500, 502, 503)
HTTP_WORDS = frozenset(f"http_{n}" for n in HTTP_STATUSES) | {"http_other"}


def http_word(status: int) -> str:
    if status == 0:
        return "no_answer"
    return f"http_{status}" if status in HTTP_STATUSES else "http_other"
