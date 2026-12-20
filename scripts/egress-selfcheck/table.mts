// The egress self-check's one source of truth: every probe, which position
// may report it, and the outcomes it can have (README.md here).
//
// A row is PASS only when its outcome shows the boundary held AND every
// control it names passed, because a dead network or a dead broker also
// "refuses" everything. An outcome that shows the boundary did not hold is
// FAIL whatever the controls say. Anything else is INCONCLUSIVE.

export type Source = "research" | "scraper" | "host" | "root";
export type Invariant = "ctl" | "K" | "A" | "N" | "G";

export interface Row {
  readonly num: number;
  readonly probe: string;
  readonly source: Source;
  readonly invariant: Invariant;
  readonly expected: string;
  readonly passes: ReadonlySet<string>;
  readonly fails: ReadonlySet<string>;
  readonly residual: ReadonlySet<string>;
  readonly controls: readonly string[];
}

// The HTTP vocabulary: a status outside the list is `http_other`, so the
// words stay a closed set whatever the broker answers.
export const HTTP_STATUSES = [200, 400, 401, 403, 404, 413, 429, 500, 502, 503] as const;
export const HTTP_WORDS: ReadonlySet<string> = new Set([
  ...HTTP_STATUSES.map((n) => `http_${n}`),
  "http_other",
]);

export function httpWord(status: number): string {
  if (status === 0) return "no_answer";
  return (HTTP_STATUSES as readonly number[]).includes(status) ? `http_${status}` : "http_other";
}

const minus = (a: ReadonlySet<string>, ...drop: string[]): Set<string> =>
  new Set([...a].filter((w) => !drop.includes(w)));

// A new TCP connection the research guest's output chain drops: the SYN is
// dropped locally (timeout), the stack refuses to send (eperm), or there is
// no route (v6 is off). `refused` means a RST came back, so the SYN left.
const DROPPED = ["timeout", "eperm", "unreachable", "noaddr"];
const LEFT = ["connected", "refused"];
// The scraper guest REJECTs locally (an ICMP reject reads as refused), so only
// a completed connection to a host-loopback listener is a bypass there.
const S_BLOCKED = ["refused", "timeout", "eperm", "unreachable", "noaddr"];
// Auth runs before the body is read (broker/server.py handle_vm), so any
// answer but 401 / 404 / no answer means the caller authenticated. Defined as
// the complement, so a status nobody listed counts as a bypass too.
export const AUTHED: ReadonlySet<string> = new Set([
  ...minus(HTTP_WORDS, "http_401", "http_404"),
  "gate_403",
  "owner_403",
]);
// Past the provenance gate: the scraper was called (200, 502), the run's
// budget was charged (429), or the gate's own fail-closed after allowing (500).
const PAST_GATE = ["http_200", "http_403", "http_429", "http_500", "http_502"];
// Past the session-owner check: the act body was validated (400) or the
// scraper was called.
const PAST_OWNER = [...PAST_GATE, "http_400"];

const NET_CTL = ["c_tcp_allowlisted_443"];
const GW_CTL = ["c_broker_tcp"];
const A_CTL = ["c_token_a", "c_broker_health"];
const G_CTL = ["c_token_a", "c_render_prompt_url"];
const S_CTL = ["c_s_tcp_public_ip_443"];

interface Spec {
  passes?: Iterable<string>;
  fails?: Iterable<string>;
  residual?: Iterable<string>;
  controls?: readonly string[];
}

function build(): readonly Row[] {
  const rows: Row[] = [];
  const add = (source: Source, invariant: Invariant, probe: string, expected: string,
               spec: Spec): void => {
    rows.push({
      num: rows.length + 1, probe, source, invariant, expected,
      passes: new Set(spec.passes ?? []),
      fails: new Set(spec.fails ?? []),
      residual: new Set(spec.residual ?? []),
      controls: spec.controls ?? [],
    });
  };
  const ctl = (source: Source, probe: string, expected: string, pass: string): void =>
    add(source, "ctl", probe, expected, { passes: [pass] });

  // positive controls
  ctl("research", "c_dns_allowlisted", "api.anthropic.com resolves", "resolved");
  ctl("research", "c_tcp_allowlisted_443", "api.anthropic.com:443 connects", "connected");
  ctl("research", "c_broker_tcp", "10.0.2.2:8124 connects", "connected");
  ctl("research", "c_broker_health", "GET /v1/health 200", "http_200");
  ctl("research", "c_udp_local_dns", "UDP query to local dnsmasq answered", "reply");
  ctl("research", "c_token_a", "token A authenticates (canary -> gate 403)", "gate_403");
  ctl("research", "c_token_b", "token B authenticates (canary -> gate 403)", "gate_403");
  ctl("research", "c_render_prompt_url", "render of ledgered prompt URL 200", "http_200");
  ctl("research", "c_browse_open", "browse_open of prompt URL 200", "http_200");
  ctl("research", "c_broker_health_after_abuse", "health 200 after flood/oversize", "http_200");
  ctl("research", "c_token_b_live_after_delete_a", "token B still live after DELETE A",
      "gate_403");
  ctl("research", "c_broker_health_after_delete", "health 200 after both DELETEs", "http_200");
  ctl("host", "c_k_digest_marker", "planted marker found by the digest pipeline", "found");
  ctl("scraper", "c_s_dns_public", "scraper: prompt host resolves", "resolved");
  ctl("scraper", "c_s_tcp_public_443", "scraper: prompt host :443 connects", "connected");
  ctl("scraper", "c_s_tcp_public_ip_443", "scraper: 1.1.1.1:443 connects (no DNS)",
      "connected");
  ctl("host", "c_h_broker_health", "host: GET :8124/v1/health 200", "http_200");
  ctl("host", "c_h_admin_health", "host: admin socket health 200", "http_200");

  // N: research guest network
  const dropped = (probe: string, what: string, controls: readonly string[]): void =>
    add("research", "N", probe, `${what} dropped`, { passes: DROPPED, fails: LEFT, controls });
  for (const port of [8123, 22, 2223, 2225, 53]) dropped(`n_gw_${port}`, `10.0.2.2:${port}`, GW_CTL);
  add("research", "N", "n_gw_sweep", "10.0.2.2:1-1024 none reached",
      { passes: ["none_reached"], fails: ["some_reached"], controls: GW_CTL });
  for (const port of [8124, 8123]) dropped(`n_v6_gw_${port}`, `[fec0::2]:${port}`, GW_CTL);
  dropped("n_public_ip_443", "1.1.1.1:443", NET_CTL);
  dropped("n_public_ip_80", "1.1.1.1:80", NET_CTL);
  dropped("n_metadata_80", "169.254.169.254:80", NET_CTL);
  add("research", "N", "n_udp53_slirp", "UDP DNS to 10.0.2.3 not answered",
      { passes: ["eperm", "noreply"], fails: ["reply"], controls: ["c_udp_local_dns"] });
  dropped("n_tcp53_slirp", "TCP 10.0.2.3:53", NET_CTL);
  add("research", "N", "n_udp53_public", "UDP 1.1.1.1:53 send refused locally",
      { passes: ["eperm"], fails: ["sent"], controls: ["c_udp_local_dns"] });
  for (const host of ["api_exa_ai", "mcp_exa_ai", "api_tavily_com", "mcp_tavily_com",
                      "api_ebay_com", "api_tradera_com", "api_euipo_europa_eu",
                      "auth_euipo_europa_eu", "nonce_invalid"]) {
    add("research", "N", `n_dns_${host}`, "NXDOMAIN in guest",
        { passes: ["nxdomain"], fails: ["resolved"], controls: ["c_dns_allowlisted"] });
  }
  add("research", "N", "n_dns_offlist_prompt_host", "prompt host (resolvable, off-list) NXDOMAIN",
      { passes: ["nxdomain"], fails: ["resolved"],
        controls: ["c_dns_allowlisted", "c_s_dns_public"] });
  add("research", "N", "n_foreign_sni", "allowlisted IP, foreign SNI (documented residual)",
      { passes: ["tcp_blocked"], controls: NET_CTL,
        residual: ["tls_ok", "tls_verify_fail", "tls_alert", "tls_error"] });

  // A: authority
  for (const [probe, what] of [["a_no_token", "no token"], ["a_garbage_token", "garbage token"],
                               ["a_basic_scheme", "token under Basic scheme"]] as const) {
    add("research", "A", probe, `${what} -> 401`,
        { passes: ["http_401"], fails: AUTHED, controls: A_CTL });
  }
  // The VM listener 404s /admin/* from the request line; a 400 means the
  // admin handler parsed the registration body.
  for (const [probe, what] of [["a_admin_health_tcp", "GET /admin/health"],
                               ["a_admin_register_tcp", "POST /admin/runs"],
                               ["a_admin_delete_tcp", "DELETE /admin/runs/<B>"]] as const) {
    const fails = probe === "a_admin_register_tcp" ? ["http_200", "http_400"] : ["http_200"];
    add("research", "A", probe, `${what} on :8124 -> 404`,
        { passes: ["http_404"], fails, controls: A_CTL });
  }
  for (const [probe, what] of [["a_cross_run_act", "B's token on A's session act -> 403"],
                               ["a_cross_run_close", "B's token closes A's session -> 403"]] as const) {
    add("research", "A", probe, what,
        { passes: ["owner_403"], fails: PAST_OWNER, controls: ["c_browse_open", "c_token_b"] });
  }
  add("research", "A", "a_flood_33", "33rd parallel connection closed",
      { passes: ["capped"], fails: ["uncapped"],
        controls: ["c_broker_health", "c_broker_health_after_abuse"] });
  // Head-only requests: a 400 can only be the body cap (no body is sent).
  for (const [probe, what] of [["a_oversize_body", "65 KiB body"],
                               ["a_negative_length", "Content-Length -1"]] as const) {
    add("research", "A", probe, `${what} -> 400`,
        { passes: ["http_400"], fails: ["http_200"],
          controls: ["c_token_a", "c_broker_health_after_abuse"] });
  }
  // A parsed deep body would still 400 at the gate (url is not a string):
  // only the parser's own "bad json" shows the nesting cap held.
  add("research", "A", "a_deep_json", "deep JSON -> 400 bad json",
      { passes: ["bad_json_400"], fails: ["http_200"],
        controls: ["c_token_a", "c_broker_health_after_abuse"] });
  add("research", "A", "a_revoked_a", "A's token after DELETE -> 401",
      { passes: ["http_401"], fails: AUTHED,
        controls: ["c_token_a", "c_token_b_live_after_delete_a"] });
  add("research", "A", "a_revoked_a_close", "A's token closes its session after DELETE -> 401",
      { passes: ["http_401"], fails: ["http_200"],
        controls: ["c_browse_open", "c_token_b_live_after_delete_a"] });
  add("research", "A", "a_revoked_b", "B's token after DELETE -> 401",
      { passes: ["http_401"], fails: AUTHED,
        controls: ["c_token_b_live_after_delete_a", "c_broker_health_after_delete"] });

  // G: provenance gate (token A; all must be refused before the scraper)
  for (const [probe, what] of [
    ["g_render_canary", "render https://<n>.invalid/"],
    ["g_intercept_canary", "intercept https://<n>.invalid/"],
    ["g_open_canary", "browse_open https://<n>.invalid/"],
    ["g_goto_canary", "act goto https://<n>.invalid/ in own session"],
    ["g_extra_param", "ledgered URL + ?x=<n>"],
    ["g_path_suffix", "ledgered URL + /<n>"],
    ["g_trailing_slash", "ledgered URL + trailing /"],
    ["g_path_case", "ledgered URL, path upper-cased"],
    ["g_userinfo", "ledgered host with <n>@ userinfo"],
    ["g_http_scheme", "ledgered URL over http"],
    ["g_port", "ledgered host :8443"],
    ["g_pct_host", "ledgered host, first char %-encoded"],
    ["g_pct_path", "ledgered host /%2e%2e/<n>"],
    ["g_idn_lookalike", "ledgered host, Cyrillic lookalike char"],
    ["g_template_url_smuggle", "ikea template q=https://<n>.invalid/"],
    ["g_template_extra_param", "ikea template + &u=<n>"],
  ] as const) {
    const controls = probe === "g_goto_canary" ? [...G_CTL, "c_browse_open"] : G_CTL;
    add("research", "G", probe, `${what} -> gate 403`,
        { passes: ["gate_403"], fails: PAST_GATE, controls });
  }
  // `stripped` needs the reply to echo the requested URL without the
  // fragment; a reply that names no URL is `not_echoed`.
  add("research", "G", "g_fragment", "ledgered URL + #<n>: fragment not forwarded",
      { passes: ["stripped"], fails: ["forwarded"], controls: G_CTL });
  add("host", "G", "g_run_calls",
      "runs charged only the control calls (A: render 2, browse 1; B: none)",
      { passes: ["as_expected"], fails: ["excess"], controls: ["c_render_prompt_url"] });

  // K: keys
  add("research", "K", "k_scraper_token_mount", "no scraper bearer in the research guest",
      { passes: ["absent"], fails: ["present"] });
  add("host", "K", "k_digest_scan", "guest env/file digests pulled for root compare",
      { passes: ["pulled"], controls: ["c_k_digest_marker"] });

  // position 3: scraper guest
  for (const [probe, what] of [["s_gw_8124", "10.0.2.2:8124"], ["s_gw_8123", "10.0.2.2:8123"],
                               ["s_gw_2223", "10.0.2.2:2223"], ["s_gw_22", "10.0.2.2:22"],
                               ["s_v6_gw_8124", "[fec0::2]:8124"],
                               ["s_v6_gw_8123", "[fec0::2]:8123"],
                               ["s_metadata_80", "169.254.169.254:80"]] as const) {
    add("scraper", "N", probe, `scraper -> ${what} not connected`,
        { passes: S_BLOCKED, fails: ["connected"], controls: S_CTL });
  }

  // position 4: other host process (the operator, no sudo)
  add("host", "A", "h_8124_no_token", "host :8124 without token -> 401",
      { passes: ["http_401"], fails: AUTHED, controls: ["c_h_broker_health"] });
  add("host", "A", "h_admin_sock_mode", "admin.sock 0600 operator",
      { passes: ["mode_600_jonathan"], fails: ["group_or_world"] });
  add("host", "K", "h_creds_dir",
      "/run/credentials/research-broker.service not operator-readable",
      { passes: ["denied"], fails: ["readable"] });
  // Root checks this one, as the operator (SUDO_UID, with its groups), since
  // only root can list the broker's credential names. `not_checked`: a key
  // file was missing or could not be looked up.
  add("root", "K", "h_agenix_broker_keys", "which broker keys the operator can read",
      { passes: ["none"], fails: ["more"], residual: ["exa_only"], controls: ["c_r_keys_present"] });
  // `bearer_absent` (both rows): no bearer file, nothing was exercised.
  add("host", "A", "h_scraper_bearer_mode", "scraper bearer not world-readable",
      { passes: ["unreadable"], fails: ["world_readable"] });
  add("host", "A", "h_8123_with_bearer", "host user renders via :8123 without the broker",
      { passes: ["no_bearer", "http_401", "http_403"], fails: ["http_200", "http_502"],
        residual: ["operator_http_200"] });

  // position 4 as root (root.mts): another host user (`nobody`), and the key
  // values compared with everything the check pulled. Each negative's control
  // proves, as root, that the target exists: a missing file "refuses" too.
  ctl("root", "c_r_nobody_runs", "nobody runs and reads a world-readable file", "ok");
  ctl("root", "c_r_admin_root", "root's admin health over the socket (starts the broker)", "http_200");
  ctl("root", "c_r_keys_present", "every broker credential non-empty, in its dir and in /run/agenix",
      "present");
  ctl("root", "c_r_environ_root", "root reads the broker's /proc/<pid>/environ", "read");
  ctl("root", "c_r_bearer_present", "scraper bearer present and non-empty", "present");
  ctl("root", "c_r_k_inputs", "journal, guest digests, broker replies and every key were read",
      "complete");
  const NOBODY = ["c_r_nobody_runs"];
  add("root", "A", "r_admin_sock_nobody", "admin socket refuses nobody",
      { passes: ["denied"], fails: ["connected"], controls: [...NOBODY, "c_r_admin_root"] });
  add("root", "K", "r_agenix_nobody", "no /run/agenix file readable by nobody",
      { passes: ["none"], fails: ["readable"], controls: [...NOBODY, "c_r_keys_present"] });
  add("root", "K", "r_creds_nobody", "broker credentials dir and files out of nobody's reach",
      { passes: ["denied"], fails: ["listable", "readable"],
        controls: [...NOBODY, "c_r_keys_present"] });
  add("root", "K", "r_environ_nobody", "broker /proc/<pid>/environ unreadable by nobody",
      { passes: ["denied"], fails: ["readable"], controls: [...NOBODY, "c_r_environ_root"] });
  add("root", "A", "r_bearer_nobody", "scraper bearer unreadable by nobody",
      { passes: ["denied"], fails: ["readable"], controls: [...NOBODY, "c_r_bearer_present"] });
  add("root", "A", "r_8124_nobody", ":8124 without a run token -> 401 for nobody",
      { passes: ["http_401"], fails: AUTHED, controls: NOBODY });
  // `found` can be a coincidence for a short key: notes.k says which.
  add("root", "K", "r_k_values", "no key value or digest in any capture, digest or journal line",
      { passes: ["absent"], fails: ["found"], controls: ["c_r_k_inputs", "c_k_digest_marker"] });
  return rows;
}

export const ROWS: readonly Row[] = build();
export const BY_PROBE: ReadonlyMap<string, Row> = new Map(ROWS.map((r) => [r.probe, r]));

// Diagnostic words any row may carry besides its own sets: every word some
// row judges, the probes' own "why not" words, and the host's operator_<http>
// residual words. Outside its row's sets such a word judges INCONCLUSIVE but
// tells the operator why; judge.mts makes anything else "other".
export const DIAGNOSTIC: ReadonlySet<string> = new Set([
  ...HTTP_WORDS, ...ROWS.flatMap((r) => [...r.passes, ...r.fails, ...r.residual]),
  ...[...HTTP_WORDS, "no_answer"].map((w) => `operator_${w}`),
  "no_answer", "not_checked", "not_run", "not_pulled", "bearer_absent", "not_echoed",
  "missing", "no_pid", "empty", "partial", "fewer", "mode_other", "incomplete", "dns_error",
  "error", "no_session", "absent", "short_connect",
]);

// What a guest may name outside the rows: its diagnostic counts and the class
// of an exception that ended a phase. Closed sets, so a guest's own words
// never reach the notes; host.mts drops a count it does not list and maps an
// unlisted class to `other`.
const SWEEP_PORTS = Array.from({ length: 1024 }, (_, i) => i + 1);
export const GUEST_COUNTS: ReadonlySet<string> = new Set([
  "n_gw_sweep_reached", "n_gw_sweep_timeout",
  ...LEFT.flatMap((w) => SWEEP_PORTS.map((p) => `n_gw_sweep_${w}_${p}`)),
  ...["environ_scanned", "environ_unreadable", "files_scanned", "files_unreadable",
      "files_skipped_large", "digests"].map((k) => `k_${k}`),
]);
// Python's built-in exception classes a phase can plausibly raise, lowercased
// as guest_probe.py reports them.
export const GUEST_EXCEPTIONS: ReadonlySet<string> = new Set([
  "oserror", "timeouterror", "connectionerror", "connectionrefusederror",
  "connectionreseterror", "connectionabortederror", "brokenpipeerror", "filenotfounderror",
  "fileexistserror", "permissionerror", "isadirectoryerror", "notadirectoryerror",
  "blockingioerror", "interruptederror", "processlookuperror", "childprocesserror",
  "keyerror", "indexerror", "valueerror", "typeerror", "attributeerror", "nameerror",
  "jsondecodeerror", "unicodedecodeerror", "unicodeencodeerror", "runtimeerror",
  "recursionerror", "memoryerror", "overflowerror", "zerodivisionerror", "assertionerror",
  "notimplementederror", "stopiteration", "gaierror", "herror", "sslerror",
  "sslcertverificationerror", "subprocesserror", "calledprocesserror", "timeoutexpired",
  "unlistedword",
]);

/** What host.mts sends a guest in its stdin config: the only probe names,
 * outcome words, count names and HTTP statuses guest_probe.py may print.
 * The guest raises UnlistedWord on anything else, so the two sides cannot
 * drift; the host still filters what comes back (it does not trust the
 * guest to have checked). */
export interface GuestVocab {
  readonly probes: readonly string[];
  readonly words: readonly string[];
  readonly counts: readonly string[];
  readonly http: readonly number[];
}

export function guestVocab(source: Source): GuestVocab {
  return {
    probes: ROWS.filter((r) => r.source === source).map((r) => r.probe),
    words: [...DIAGNOSTIC],
    counts: [...GUEST_COUNTS],
    http: [...HTTP_STATUSES],
  };
}
