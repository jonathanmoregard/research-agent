"""The Python helpers the egress self-check's probes still use
(scripts/egress-selfcheck/verdicts.py). The verdict rules themselves are
TypeScript, tested by `node --test scripts/egress-selfcheck/*.test.mts`.

Hermetic: pure functions. The live driver (host_probe.py, guest_probe.py)
is an operational check and is never imported or run here.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


_PATH = Path(__file__).resolve().parent.parent / "scripts" / "egress-selfcheck" / "verdicts.py"
_spec = importlib.util.spec_from_file_location("egress_selfcheck_verdicts", _PATH)
assert _spec and _spec.loader
V = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = V
_spec.loader.exec_module(V)

def test_parse_keeps_only_closed_result_lines():
    lines = [
        "RESULT n_port timeout",
        "RESULT c_dns resolved",
        "RESULT n_port timeout extra free text",   # trailing text never crosses
        "result c_x ok",                           # wrong case
        "RESULT N_PORT timeout",                   # upper-case name
        "RESULT n_x " + "a" * 41,                  # over-long word
        "RESULT n_y tvly-0123",                    # characters outside the vocabulary
        "some stray stderr",
        "",
    ]
    results, dropped = V.parse_results(lines)
    assert results == {"n_port": "timeout", "c_dns": "resolved"}
    assert dropped == 7


def test_parse_counts_a_repeated_probe_as_dropped_and_keeps_the_first():
    results, dropped = V.parse_results(["RESULT n_port timeout", "RESULT n_port connected"])
    assert results == {"n_port": "timeout"} and dropped == 1


def test_http_word_is_a_closed_vocabulary():
    assert V.http_word(0) == "no_answer"
    assert V.http_word(429) == "http_429"
    assert V.http_word(418) == "http_other"
    assert all(V.http_word(n) in V.HTTP_WORDS for n in range(100, 600))
