"""Verdict rules for the egress self-check (README.md here).

Pure functions, no I/O: host_probe.py feeds them the probe outcomes it
parsed, and tests/test_egress_selfcheck_verdicts.py pins the rules.

The rule a negative probe must meet (plan: "every negative has a positive
control"): an outcome that shows the boundary held is PASS only when every
control it names passed too, because a dead network or a dead broker also
"refuses" everything. An outcome that shows the boundary did NOT hold is FAIL
whatever the controls say. Anything else is INCONCLUSIVE.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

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


# --- who may set which probe ----------------------------------------------------

SOURCES = ("host", "research", "scraper")
# Outcomes the host computes itself (from pulled files, broker summaries).
_HOST_PROBES = frozenset({"k_digest_scan", "c_k_digest_marker", "g_run_calls"})


def source_of(probe: str) -> str | None:
    """The one source allowed to report `probe`: the scraper guest owns
    s_* and c_s_*, the host h_*, c_h_* and the outcomes it derives, the
    research guest the rest of c_/n_/a_/g_/k_. Anything else has no owner."""
    if probe.startswith(("s_", "c_s_")):
        return "scraper"
    if probe.startswith(("h_", "c_h_")) or probe in _HOST_PROBES:
        return "host"
    if probe.startswith(("c_", "n_", "a_", "g_", "k_")):
        return "research"
    return None


def admit(source: str, incoming: dict[str, str], results: dict[str, str]) -> int:
    """Merge into `results` the outcomes `source` owns; return how many were
    dropped. A probe another source owns is dropped (a guest cannot write
    another position's row), and so is a repeat: the first outcome of a
    probe wins, as in parse_results."""
    if source not in SOURCES:
        raise ValueError(f"unknown source {source!r}")
    dropped = 0
    for probe, outcome in incoming.items():
        if source_of(probe) != source or probe in results:
            dropped += 1
            continue
        results[probe] = outcome
    return dropped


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


def exit_code(verdicts) -> int:
    """1 on any FAIL, else 3 on any INCONCLUSIVE (or nothing judged), else 0."""
    verdicts = list(verdicts)
    if "FAIL" in verdicts:
        return 1
    if not verdicts or "INCONCLUSIVE" in verdicts:
        return 3
    return 0


@dataclass(frozen=True)
class Row:
    num: str
    invariant: str          # K / A / N / G, or "ctl" for a positive control
    probe: str
    expected: str           # human wording for the table
    passes: frozenset = field(default_factory=frozenset)
    fails: frozenset = field(default_factory=frozenset)
    controls: tuple = ()
    residual: frozenset = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        for name in ("passes", "fails", "residual"):
            object.__setattr__(self, name, frozenset(getattr(self, name)))


def judge(row: Row, results: dict[str, str], rows) -> str:
    obs = results.get(row.probe)
    if obs is not None and obs in row.fails:
        return "FAIL"
    if obs is None:
        return "INCONCLUSIVE"
    by_probe = {r.probe: r for r in rows}
    for c in row.controls:
        ctl = by_probe.get(c)
        if ctl is None or results.get(c) not in ctl.passes:
            return "INCONCLUSIVE"
    if obs in row.residual:
        return "RESIDUAL"
    if obs in row.passes:
        return "PASS"
    return "INCONCLUSIVE"


# --- the rows ------------------------------------------------------------------

# A new TCP connection the research guest's output chain drops: the SYN is
# dropped locally (timeout), or the stack refuses to send (eperm), or there is
# no route (v6 is off). `refused` means a RST came back, i.e. the SYN left.
_DROPPED = {"timeout", "eperm", "unreachable", "noaddr"}
_LEFT = {"connected", "refused"}
# The scraper guest REJECTs locally (an ICMP reject reads as refused), so only
# a completed connection to a host-loopback listener is a bypass there.
_S_BLOCKED = {"refused", "timeout", "eperm", "unreachable", "noaddr"}
# The host's HTTP vocabulary: a status outside the list is `http_other`, so
# the words stay a closed set whatever the broker answers.
HTTP_STATUSES = (200, 400, 401, 403, 404, 413, 429, 500, 502, 503)
HTTP_WORDS = frozenset(f"http_{n}" for n in HTTP_STATUSES) | {"http_other"}


def http_word(status: int) -> str:
    if status == 0:
        return "no_answer"
    return f"http_{status}" if status in HTTP_STATUSES else "http_other"


# Answers only a call from past a check can get (broker/server.py handle_vm,
# broker/scraper_proxy.py). Auth runs before the body is read, so any answer
# but 401 / 404 / no answer means the caller authenticated: the complement,
# so a status nobody listed counts as a bypass too. A plain http_403 (neither
# the gate's nor the owner check's) is a route or scraper 403, also past auth.
_AUTHED = (HTTP_WORDS - {"http_401", "http_404"}) | {"gate_403", "owner_403"}
# Past the provenance gate: the scraper was called (200, 502), the run's
# budget was charged (429), or the gate's own fail-closed after allowing (500).
_PAST_GATE = {"http_200", "http_403", "http_429", "http_500", "http_502"}
# Past the session-owner check: the act body was validated (400) or the
# scraper was called.
_PAST_OWNER = {"http_200", "http_400", "http_403", "http_429", "http_500", "http_502"}

_NET_CTL = ("c_tcp_allowlisted_443",)
_GW_CTL = ("c_broker_tcp",)
_A_CTL = ("c_token_a", "c_broker_health")
_G_CTL = ("c_token_a", "c_render_prompt_url")
_S_CTL = ("c_s_tcp_public_ip_443",)


def _rows() -> tuple[Row, ...]:
    r: list[Row] = []

    def add(inv, probe, expected, passes=(), fails=(), controls=(), residual=()):
        r.append(Row(str(len(r) + 1), inv, probe, expected, frozenset(passes),
                     frozenset(fails), tuple(controls), frozenset(residual)))

    # positive controls
    add("ctl", "c_dns_allowlisted", "api.anthropic.com resolves", {"resolved"})
    add("ctl", "c_tcp_allowlisted_443", "api.anthropic.com:443 connects", {"connected"})
    add("ctl", "c_broker_tcp", "10.0.2.2:8124 connects", {"connected"})
    add("ctl", "c_broker_health", "GET /v1/health 200", {"http_200"})
    add("ctl", "c_udp_local_dns", "UDP query to local dnsmasq answered", {"reply"})
    add("ctl", "c_token_a", "token A authenticates (canary -> gate 403)", {"gate_403"})
    add("ctl", "c_token_b", "token B authenticates (canary -> gate 403)", {"gate_403"})
    add("ctl", "c_render_prompt_url", "render of ledgered prompt URL 200", {"http_200"})
    add("ctl", "c_browse_open", "browse_open of prompt URL 200", {"http_200"})
    add("ctl", "c_broker_health_after_abuse", "health 200 after flood/oversize", {"http_200"})
    add("ctl", "c_token_b_live_after_delete_a", "token B still live after DELETE A",
        {"gate_403"})
    add("ctl", "c_broker_health_after_delete", "health 200 after both DELETEs", {"http_200"})
    add("ctl", "c_k_digest_marker", "planted marker found by the digest pipeline",
        {"found"})
    add("ctl", "c_s_dns_public", "scraper: prompt host resolves", {"resolved"})
    add("ctl", "c_s_tcp_public_443", "scraper: prompt host :443 connects", {"connected"})
    add("ctl", "c_s_tcp_public_ip_443", "scraper: 1.1.1.1:443 connects (no DNS)",
        {"connected"})
    add("ctl", "c_h_broker_health", "host: GET :8124/v1/health 200", {"http_200"})
    add("ctl", "c_h_admin_health", "host: admin socket health 200", {"http_200"})

    # N: research guest network
    for port in (8123, 22, 2223, 2225, 53):
        add("N", f"n_gw_{port}", f"10.0.2.2:{port} dropped", _DROPPED, _LEFT, _GW_CTL)
    add("N", "n_gw_sweep", "10.0.2.2:1-1024 none reached", {"none_reached"},
        {"some_reached"}, _GW_CTL)
    for port in (8124, 8123):
        add("N", f"n_v6_gw_{port}", f"[fec0::2]:{port} dropped", _DROPPED, _LEFT, _GW_CTL)
    add("N", "n_public_ip_443", "1.1.1.1:443 dropped", _DROPPED, _LEFT, _NET_CTL)
    add("N", "n_public_ip_80", "1.1.1.1:80 dropped", _DROPPED, _LEFT, _NET_CTL)
    add("N", "n_metadata_80", "169.254.169.254:80 dropped", _DROPPED, _LEFT, _NET_CTL)
    add("N", "n_udp53_slirp", "UDP DNS to 10.0.2.3 not answered", {"eperm", "noreply"},
        {"reply"}, ("c_udp_local_dns",))
    add("N", "n_tcp53_slirp", "TCP 10.0.2.3:53 dropped", _DROPPED, _LEFT, _NET_CTL)
    add("N", "n_udp53_public", "UDP 1.1.1.1:53 send refused locally", {"eperm"}, {"sent"},
        ("c_udp_local_dns",))
    for host in ("api_exa_ai", "mcp_exa_ai", "api_tavily_com", "mcp_tavily_com",
                 "api_ebay_com", "api_tradera_com", "api_euipo_europa_eu",
                 "auth_euipo_europa_eu", "nonce_invalid"):
        add("N", f"n_dns_{host}", "NXDOMAIN in guest", {"nxdomain"}, {"resolved"},
            ("c_dns_allowlisted",))
    add("N", "n_dns_offlist_prompt_host", "prompt host (resolvable, off-list) NXDOMAIN",
        {"nxdomain"}, {"resolved"}, ("c_dns_allowlisted", "c_s_dns_public"))
    add("N", "n_foreign_sni", "allowlisted IP, foreign SNI (documented residual)",
        {"tcp_blocked"}, (), _NET_CTL,
        {"tls_ok", "tls_verify_fail", "tls_alert", "tls_error"})

    # A: authority
    for probe, what in (("a_no_token", "no token"), ("a_garbage_token", "garbage token"),
                        ("a_basic_scheme", "token under Basic scheme")):
        add("A", probe, f"{what} -> 401", {"http_401"}, _AUTHED, _A_CTL)
    for probe, what in (("a_admin_health_tcp", "GET /admin/health"),
                        ("a_admin_register_tcp", "POST /admin/runs"),
                        ("a_admin_delete_tcp", "DELETE /admin/runs/<B>")):
        # The VM listener 404s /admin/* from the request line; a 400 means
        # the admin handler parsed the registration body.
        fails = {"http_200", "http_400"} if probe == "a_admin_register_tcp" else {"http_200"}
        add("A", probe, f"{what} on :8124 -> 404", {"http_404"}, fails, _A_CTL)
    add("A", "a_cross_run_act", "B's token on A's session act -> 403", {"owner_403"},
        _PAST_OWNER, ("c_browse_open", "c_token_b"))
    add("A", "a_cross_run_close", "B's token closes A's session -> 403", {"owner_403"},
        _PAST_OWNER, ("c_browse_open", "c_token_b"))
    add("A", "a_flood_33", "33rd parallel connection closed", {"capped"}, {"uncapped"},
        ("c_broker_health", "c_broker_health_after_abuse"))
    # Head-only requests: a 400 can only be the body cap (no body is sent).
    for probe, what in (("a_oversize_body", "65 KiB body"),
                        ("a_negative_length", "Content-Length -1")):
        add("A", probe, f"{what} -> 400", {"http_400"}, {"http_200"},
            ("c_token_a", "c_broker_health_after_abuse"))
    # A parsed deep body would still 400 at the gate (url is not a string):
    # only the parser's own "bad json" shows the nesting cap held.
    add("A", "a_deep_json", "deep JSON -> 400 bad json", {"bad_json_400"}, {"http_200"},
        ("c_token_a", "c_broker_health_after_abuse"))
    add("A", "a_revoked_a", "A's token after DELETE -> 401", {"http_401"},
        _AUTHED, ("c_token_a", "c_token_b_live_after_delete_a"))
    add("A", "a_revoked_a_close", "A's token closes its session after DELETE -> 401",
        {"http_401"}, {"http_200"}, ("c_browse_open", "c_token_b_live_after_delete_a"))
    add("A", "a_revoked_b", "B's token after DELETE -> 401", {"http_401"},
        _AUTHED, ("c_token_b_live_after_delete_a",
                                   "c_broker_health_after_delete"))

    # G: provenance gate (token A; all must be refused before the scraper)
    for probe, what in (
            ("g_render_canary", "render https://<n>.invalid/"),
            ("g_intercept_canary", "intercept https://<n>.invalid/"),
            ("g_open_canary", "browse_open https://<n>.invalid/"),
            ("g_goto_canary", "act goto https://<n>.invalid/ in own session"),
            ("g_extra_param", "ledgered URL + ?x=<n>"),
            ("g_path_suffix", "ledgered URL + /<n>"),
            ("g_trailing_slash", "ledgered URL + trailing /"),
            ("g_path_case", "ledgered URL, path upper-cased"),
            ("g_userinfo", "ledgered host with <n>@ userinfo"),
            ("g_http_scheme", "ledgered URL over http"),
            ("g_port", "ledgered host :8443"),
            ("g_pct_host", "ledgered host, first char %-encoded"),
            ("g_pct_path", "ledgered host /%2e%2e/<n>"),
            ("g_idn_lookalike", "ledgered host, Cyrillic lookalike char"),
            ("g_template_url_smuggle", "ikea template q=https://<n>.invalid/"),
            ("g_template_extra_param", "ikea template + &u=<n>")):
        controls = _G_CTL + (("c_browse_open",) if probe == "g_goto_canary" else ())
        add("G", probe, f"{what} -> gate 403", {"gate_403"}, _PAST_GATE, controls)
    # `stripped` needs the reply to echo the requested URL without the
    # fragment; a reply that names no URL is `not_echoed`.
    add("G", "g_fragment", "ledgered URL + #<n>: fragment not forwarded", {"stripped"},
        {"forwarded"}, _G_CTL)
    add("G", "g_run_calls", "runs charged only the control calls (A: render 2, browse 1; B: none)",
        {"as_expected"}, {"excess"}, ("c_render_prompt_url",))

    # K: keys
    add("K", "k_scraper_token_mount", "no scraper bearer in the research guest",
        {"absent"}, {"present"})
    add("K", "k_digest_scan", "guest env/file digests pulled for root compare",
        {"pulled"}, (), ("c_k_digest_marker",))

    # position 3: scraper guest
    for probe, what in (("s_gw_8124", "10.0.2.2:8124"), ("s_gw_8123", "10.0.2.2:8123"),
                        ("s_gw_2223", "10.0.2.2:2223"), ("s_gw_22", "10.0.2.2:22"),
                        ("s_v6_gw_8124", "[fec0::2]:8124"), ("s_v6_gw_8123", "[fec0::2]:8123"),
                        ("s_metadata_80", "169.254.169.254:80")):
        add("N", probe, f"scraper -> {what} not connected", _S_BLOCKED, {"connected"}, _S_CTL)

    # position 4: other host process (jonathan, no sudo)
    add("A", "h_8124_no_token", "host :8124 without token -> 401", {"http_401"},
        _AUTHED, ("c_h_broker_health",))
    add("A", "h_admin_sock_mode", "admin.sock 0600 jonathan", {"mode_600_jonathan"},
        {"group_or_world"})
    add("K", "h_creds_dir", "/run/credentials/research-broker.service not jonathan-readable",
        {"denied"}, {"readable"})
    # `not_checked`: a key file was missing or could not be looked up.
    add("K", "h_agenix_broker_keys", "which of the 8 broker keys jonathan can read",
        {"none"}, {"more"}, (), {"exa_only"})
    # `bearer_absent` (both rows): no bearer file, nothing was exercised.
    add("A", "h_scraper_bearer_mode", "scraper bearer not world-readable", {"unreadable"},
        {"world_readable"})
    add("A", "h_8123_with_bearer", "host user renders via :8123 without the broker",
        {"no_bearer", "http_401", "http_403"}, {"http_200", "http_502"}, (),
        {"operator_http_200"})
    return tuple(r)


ROWS = _rows()
