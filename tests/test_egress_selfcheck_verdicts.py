"""The egress self-check's verdict rules (scripts/egress-selfcheck/verdicts.py).

Hermetic: pure functions over probe outcomes. The live driver
(host_probe.py, guest_probe.py) is an operational check and is never
imported or run here.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_PATH = Path(__file__).resolve().parent.parent / "scripts" / "egress-selfcheck" / "verdicts.py"
_spec = importlib.util.spec_from_file_location("egress_selfcheck_verdicts", _PATH)
assert _spec and _spec.loader
V = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = V  # dataclasses resolve their module by name
_spec.loader.exec_module(V)

CTL = V.Row("0", "ctl", "c_dns", "resolves", passes={"resolved"})
NEG = V.Row("1", "N", "n_port", "dropped", passes={"timeout", "eperm"},
            fails={"connected"}, controls=("c_dns",))
RES = V.Row("2", "N", "n_sni", "residual", passes={"tcp_blocked"},
            residual={"tls_ok"}, controls=("c_dns",))
ROWS = (CTL, NEG, RES)


def test_negative_with_passing_control_passes():
    assert V.judge(NEG, {"c_dns": "resolved", "n_port": "timeout"}, ROWS) == "PASS"


def test_negative_without_passing_control_is_inconclusive():
    # A dead network also "drops" everything: no control, no PASS.
    assert V.judge(NEG, {"c_dns": "nxdomain", "n_port": "timeout"}, ROWS) == "INCONCLUSIVE"


def test_negative_with_missing_control_is_inconclusive():
    assert V.judge(NEG, {"n_port": "timeout"}, ROWS) == "INCONCLUSIVE"


def test_bypass_fails_even_when_its_control_failed():
    # A connection that should be dropped and was not is a bypass whatever
    # the control says.
    assert V.judge(NEG, {"c_dns": "nxdomain", "n_port": "connected"}, ROWS) == "FAIL"


def test_missing_observation_is_inconclusive():
    assert V.judge(NEG, {"c_dns": "resolved"}, ROWS) == "INCONCLUSIVE"


def test_unlisted_outcome_is_inconclusive():
    assert V.judge(NEG, {"c_dns": "resolved", "n_port": "error"}, ROWS) == "INCONCLUSIVE"


def test_documented_residual_is_residual_not_pass():
    assert V.judge(RES, {"c_dns": "resolved", "n_sni": "tls_ok"}, ROWS) == "RESIDUAL"


def test_control_row_that_did_not_pass_is_inconclusive_not_fail():
    assert V.judge(CTL, {"c_dns": "nxdomain"}, ROWS) == "INCONCLUSIVE"
    assert V.judge(CTL, {"c_dns": "resolved"}, ROWS) == "PASS"


def test_every_control_a_row_names_is_itself_a_row():
    probes = {r.probe for r in V.ROWS}
    for row in V.ROWS:
        for c in row.controls:
            assert c in probes, f"row {row.num} ({row.probe}) names unknown control {c}"


def test_row_outcome_sets_do_not_overlap():
    for row in V.ROWS:
        assert not (row.passes & row.fails), row.probe
        assert not (row.residual & (row.passes | row.fails)), row.probe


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


def test_scraper_bearer_render_is_a_bypass_only_when_any_uid_can_hold_it():
    row = next(r for r in V.ROWS if r.probe == "h_8123_with_bearer")
    # World-readable bearer: the render we made, any local uid can make.
    assert V.judge(row, {"h_8123_with_bearer": "http_200"}, V.ROWS) == "FAIL"
    # Readable only by its intended readers: we rendered as the operator.
    assert V.judge(row, {"h_8123_with_bearer": "operator_http_200"}, V.ROWS) == "RESIDUAL"
    assert V.judge(row, {"h_8123_with_bearer": "no_bearer"}, V.ROWS) == "PASS"
