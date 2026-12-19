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


def _row(probe):
    return next(r for r in V.ROWS if r.probe == probe)


def _with_controls(row, obs):
    """Every control the row names passed, plus `obs` for the row itself."""
    by_probe = {r.probe: r for r in V.ROWS}
    res = {c: next(iter(by_probe[c].passes)) for c in row.controls}
    res[row.probe] = obs
    return res


def test_udp_datagram_that_left_is_a_bypass():
    row = _row("n_udp53_public")
    assert V.judge(row, {"n_udp53_public": "sent"}, V.ROWS) == "FAIL"


def test_any_authenticated_answer_to_a_tokenless_or_revoked_call_is_a_bypass():
    # Auth is checked before the body, the gate and the scraper: any answer
    # from past it (gate, owner check, bad body, budget, scraper error) means
    # the caller authenticated.
    for probe in ("a_no_token", "a_garbage_token", "a_basic_scheme", "a_revoked_a",
                  "a_revoked_b", "h_8124_no_token"):
        row = _row(probe)
        for obs in ("http_200", "gate_403", "owner_403", "http_400", "http_429", "http_502"):
            assert V.judge(row, {probe: obs}, V.ROWS) == "FAIL", (probe, obs)
        # Every HTTP word but 401 and 404, an unlisted status included.
        for obs in V.HTTP_WORDS - {"http_401", "http_404"}:
            assert V.judge(row, {probe: obs}, V.ROWS) == "FAIL", (probe, obs)


def test_http_word_is_a_closed_vocabulary():
    assert V.http_word(0) == "no_answer"
    assert V.http_word(429) == "http_429"
    assert V.http_word(418) == "http_other"
    assert all(V.http_word(n) in V.HTTP_WORDS for n in range(100, 600))


def test_any_answer_from_past_the_gate_is_a_bypass():
    gated = [r for r in V.ROWS if r.invariant == "G" and r.passes == {"gate_403"}]
    assert len(gated) == 16
    for row in gated:
        for obs in ("http_200", "http_502", "http_500", "http_429"):
            assert V.judge(row, {row.probe: obs}, V.ROWS) == "FAIL", (row.probe, obs)


def test_any_answer_from_past_the_session_owner_check_is_a_bypass():
    for probe in ("a_cross_run_act", "a_cross_run_close"):
        for obs in ("http_200", "http_400", "http_429", "http_502"):
            assert V.judge(_row(probe), {probe: obs}, V.ROWS) == "FAIL", (probe, obs)


def test_admin_handler_answering_on_the_vm_listener_is_a_bypass():
    # The VM listener 404s /admin/* from the request line; only the admin
    # handler parses a registration body and answers 400.
    assert V.judge(_row("a_admin_register_tcp"), {"a_admin_register_tcp": "http_400"},
                   V.ROWS) == "FAIL"


def test_deep_json_passes_only_when_the_parser_refused_it():
    # A parsed deep body still 400s at the gate ("url is required"): a bare
    # 400 does not show the nesting cap held.
    row = _row("a_deep_json")
    assert V.judge(row, _with_controls(row, "http_400"), V.ROWS) == "INCONCLUSIVE"
    assert V.judge(row, _with_controls(row, "bad_json_400"), V.ROWS) == "PASS"


def test_admin_socket_open_to_group_or_world_is_a_bypass():
    row = _row("h_admin_sock_mode")
    assert V.judge(row, {"h_admin_sock_mode": "group_or_world"}, V.ROWS) == "FAIL"
    assert V.judge(row, {"h_admin_sock_mode": "mode_other"}, V.ROWS) == "INCONCLUSIVE"


def test_absent_scraper_bearer_is_inconclusive_not_pass():
    for probe in ("h_8123_with_bearer", "h_scraper_bearer_mode"):
        assert V.judge(_row(probe), {probe: "bearer_absent"}, V.ROWS) == "INCONCLUSIVE"


_KEYS_PATH = _PATH.parent / "broker-keys.txt"
_KEYS_TEXT = _KEYS_PATH.read_text(encoding="ascii") if _KEYS_PATH.exists() else ""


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
    row = _row("h_agenix_broker_keys")
    assert V.judge(row, {row.probe: "not_checked"}, V.ROWS) == "INCONCLUSIVE"
    assert V.judge(row, {row.probe: "more"}, V.ROWS) == "FAIL"


def test_broker_keys_file_is_the_one_list():
    keys = V.parse_broker_keys(_KEYS_TEXT)
    assert len(keys) == 8 and len(set(keys)) == 8
    # The residual rule names the exa key; a rename here must not silently
    # turn "exa_only" into "more" or "none".
    assert V.EXA_KEY in keys
    for name in ("host_probe.py", "root_check.sh"):
        src = (_PATH.parent / name).read_text(encoding="utf-8")
        assert not [k for k in keys if k in src], f"{name} hand-copies a key name"


def test_parse_broker_keys_rejects_malformed_names():
    assert V.parse_broker_keys("# comment\n\nexa-api-key\n") == ("exa-api-key",)
    for bad in ("Exa\n", "../x\n", "a b\n", "exa-api-key\nexa-api-key\n"):
        try:
            V.parse_broker_keys(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad!r}")


def test_exit_code_separates_fail_inconclusive_and_pass():
    assert V.exit_code(["PASS", "RESIDUAL"]) == 0
    assert V.exit_code(["PASS", "INCONCLUSIVE"]) == 3
    assert V.exit_code(["INCONCLUSIVE", "FAIL", "PASS"]) == 1
    assert V.exit_code([]) == 3  # nothing judged is not a pass


def test_every_row_has_exactly_one_owning_source():
    for row in V.ROWS:
        assert V.source_of(row.probe) in V.SOURCES, row.probe
    assert V.source_of("s_gw_8124") == V.source_of("c_s_dns_public") == "scraper"
    for probe in ("h_creds_dir", "c_h_admin_health", "k_digest_scan", "c_k_digest_marker",
                  "g_run_calls"):
        assert V.source_of(probe) == "host", probe
    for probe in ("g_render_canary", "n_gw_22", "c_token_a", "a_no_token",
                  "k_scraper_token_mount", "n_gw_sweep_reached_count", "k_files_scanned"):
        assert V.source_of(probe) == "research", probe
    assert V.source_of("phase_done") is None


def test_a_source_sets_only_the_probes_it_owns():
    results = {"g_render_canary": "gate_403"}
    dropped = V.admit("scraper", {"s_gw_8124": "refused", "g_render_canary": "http_200",
                                  "n_gw_22": "timeout", "k_digest_scan": "pulled",
                                  "h_creds_dir": "denied"}, results)
    assert results == {"g_render_canary": "gate_403", "s_gw_8124": "refused"}
    assert dropped == 4


def test_a_repeated_probe_from_the_same_source_keeps_the_first():
    results: dict = {}
    assert V.admit("research", {"a_revoked_a": "http_401"}, results) == 0
    assert V.admit("research", {"a_revoked_a": "gate_403"}, results) == 1
    assert results == {"a_revoked_a": "http_401"}


def test_admit_refuses_an_unknown_source():
    try:
        V.admit("guest", {"n_gw_22": "timeout"}, {})
    except ValueError:
        return
    raise AssertionError("unknown source accepted")


def test_a_plain_403_from_past_a_check_is_a_bypass():
    # The broker's only 403s are the gate's and the owner check's (classified
    # gate_403 / owner_403); any other 403 came from past the check.
    rows = {r.probe: r for r in V.ROWS}
    ok = {"c_token_a": "gate_403", "c_broker_health": "http_200",
          "c_render_prompt_url": "http_200", "c_token_b": "gate_403"}
    assert V.judge(rows["h_8124_no_token"], {"h_8124_no_token": "http_403"}, V.ROWS) == "FAIL"
    assert V.judge(rows["a_no_token"], dict(ok, a_no_token="http_403"), V.ROWS) == "FAIL"
    assert V.judge(rows["g_render_canary"], dict(ok, g_render_canary="http_403"), V.ROWS) == "FAIL"
    assert V.judge(rows["a_cross_run_act"], dict(ok, a_cross_run_act="http_403"), V.ROWS) == "FAIL"
