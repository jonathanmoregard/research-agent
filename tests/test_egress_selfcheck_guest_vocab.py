"""The guest prints only names and words from the vocabulary the host sends.

Hermetic: loads guest_probe.py and calls its emit helpers; no network, no VM.
"""

import importlib.util
import json
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "scripts" / "egress-selfcheck" / "guest_probe.py"

VOCAB = {"probes": ["n_gw_22"], "words": ["timeout"], "counts": ["k_files_scanned"],
         "http": [200, 401]}


def _guest():
    spec = importlib.util.spec_from_file_location("guest_probe", SRC)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_listed_names_print(capsys):
    g = _guest()
    g.set_vocab({"vocab": VOCAB})
    g.out("n_gw_22", "timeout")
    g.count("k_files_scanned", 3)
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert lines == [{"probe": "n_gw_22", "outcome": "timeout"},
                     {"count": "k_files_scanned", "n": 3}]


@pytest.mark.parametrize("call", [
    lambda g: g.out("n_gw_22", "short_connect"),   # word not listed
    lambda g: g.out("n_gw_9999", "timeout"),       # probe not listed
    lambda g: g.count("k_new_counter", 1),          # count not listed
])
def test_unlisted_raises_and_prints_nothing(call, capsys):
    g = _guest()
    g.set_vocab({"vocab": VOCAB})
    with pytest.raises(g.UnlistedWord):
        call(g)
    assert capsys.readouterr().out == ""


def test_nothing_is_listed_without_a_vocab():
    g = _guest()
    g.set_vocab({})
    with pytest.raises(g.UnlistedWord):
        g.out("n_gw_22", "timeout")


def test_http_words_come_from_the_vocab():
    g = _guest()
    g.set_vocab({"vocab": VOCAB})
    assert g.classify(401, b"") == "http_401"
    assert g.classify(404, b"") == "http_other"  # 404 is not in this vocab


def test_an_unlisted_word_ends_the_phase_as_a_closed_class(monkeypatch, capsys):
    g = _guest()
    monkeypatch.setitem(g.PHASES, "main", lambda cfg, cap: g.out("n_gw_22", "surprise"))
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO(
        json.dumps({"phase": "main", "vocab": VOCAB})))
    assert g.main() == 1
    assert json.loads(capsys.readouterr().out) == {"probe": "guest_exception",
                                                   "outcome": "unlistedword"}
