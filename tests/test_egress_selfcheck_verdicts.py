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

import pytest

_PATH = Path(__file__).resolve().parent.parent / "scripts" / "egress-selfcheck" / "verdicts.py"
_spec = importlib.util.spec_from_file_location("egress_selfcheck_verdicts", _PATH)
assert _spec and _spec.loader
V = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = V
_spec.loader.exec_module(V)

_KEYS_TEXT = (_PATH.parent / "broker-keys.txt").read_text(encoding="ascii")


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


def test_agenix_word_needs_every_key_checked():
    exa, others = V.EXA_KEY, [k for k in V.parse_broker_keys(_KEYS_TEXT) if k != V.EXA_KEY]
    denied = {k: "denied" for k in others}
    assert V.agenix_keys_word(dict(denied, **{exa: "denied"})) == "none"
    assert V.agenix_keys_word(dict(denied, **{exa: "readable"})) == "exa_only"
    # A renamed key or an unlistable dir: nothing was compared.
    assert V.agenix_keys_word(dict(denied, **{exa: "missing"})) == "not_checked"
    assert V.agenix_keys_word(dict(denied, **{exa: "unknown"})) == "not_checked"
    assert V.agenix_keys_word({}) == "not_checked"
    # A readable non-exa key is a bypass whatever else is missing.
    assert V.agenix_keys_word({others[0]: "readable", exa: "missing"}) == "more"


def test_broker_keys_file_is_the_one_list():
    keys = V.parse_broker_keys(_KEYS_TEXT)
    assert len(keys) == 8 and len(set(keys)) == 8
    # The residual rule names the exa key; a rename here must not silently
    # turn "exa_only" into "more" or "none".
    assert V.EXA_KEY in keys
    for name in ("host_probe.py", "root_check.sh"):
        src = (_PATH.parent / name).read_text(encoding="utf-8")
        assert not [k for k in keys if k in src], f"{name} hand-copies a key name"


@pytest.mark.parametrize("bad", ["Exa\n", "../x\n", "a b\n", "exa-api-key\nexa-api-key\n"])
def test_parse_broker_keys_rejects_malformed_names(bad):
    assert V.parse_broker_keys("# comment\n\nexa-api-key\n") == ("exa-api-key",)
    with pytest.raises(ValueError):
        V.parse_broker_keys(bad)
