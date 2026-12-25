// Hermetic: pure functions over the table. Run: node --test scripts/egress-selfcheck/
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  admit, closedOutcome, exitCode, judge, parseReports, type Results,
} from "./judge.mts";
import { BY_PROBE, HTTP_WORDS, httpWord, ROWS, type Row } from "./table.mts";

const row = (probe: string): Row => {
  const r = BY_PROBE.get(probe);
  assert.ok(r, `no row ${probe}`);
  return r;
};
/** Results as admit() builds them: each word through closedOutcome. */
const res = (o: Record<string, string>): Results =>
  new Map(Object.entries(o).map(([p, w]) => [p, closedOutcome(SYN.get(p) ?? row(p), w)]));
/** Every control the row names passed, plus `obs` for the row itself. */
const withControls = (r: Row, obs: string): Results => {
  const m: Results = new Map(r.controls.map((c) => [c, closedOutcome(row(c), [...row(c).passes][0]!)]));
  m.set(r.probe, closedOutcome(r, obs));
  return m;
};

const synth = (probe: string, s: Partial<Row>): Row => ({
  num: 0, probe, source: "research", invariant: "N", expected: "",
  passes: new Set(), fails: new Set(), residual: new Set(), controls: [], ...s,
});
const CTL = synth("c_dns", { invariant: "ctl", passes: new Set(["resolved"]) });
const NEG = synth("n_port", { passes: new Set(["timeout", "eperm"]), fails: new Set(["connected"]),
                              controls: ["c_dns"] });
const RES = synth("n_sni", { passes: new Set(["tcp_blocked"]), residual: new Set(["tls_ok"]),
                             controls: ["c_dns"] });
const SYN = new Map([CTL, NEG, RES].map((r) => [r.probe, r]));

test("a negative passes only with its control", () => {
  assert.equal(judge(NEG, res({ c_dns: "resolved", n_port: "timeout" }), SYN), "PASS");
  // A dead network also "drops" everything: no control, no PASS.
  assert.equal(judge(NEG, res({ c_dns: "nxdomain", n_port: "timeout" }), SYN), "INCONCLUSIVE");
  assert.equal(judge(NEG, res({ n_port: "timeout" }), SYN), "INCONCLUSIVE");
});

test("a bypass fails whatever its control says", () => {
  assert.equal(judge(NEG, res({ c_dns: "nxdomain", n_port: "connected" }), SYN), "FAIL");
});

test("missing or unlisted outcomes are inconclusive; residual is not pass", () => {
  assert.equal(judge(NEG, res({ c_dns: "resolved" }), SYN), "INCONCLUSIVE");
  assert.equal(judge(NEG, res({ c_dns: "resolved", n_port: "error" }), SYN), "INCONCLUSIVE");
  assert.equal(judge(RES, res({ c_dns: "resolved", n_sni: "tls_ok" }), SYN), "RESIDUAL");
  assert.equal(judge(CTL, res({ c_dns: "nxdomain" }), SYN), "INCONCLUSIVE");
  assert.equal(judge(CTL, res({ c_dns: "resolved" }), SYN), "PASS");
});

test("the table is consistent", () => {
  assert.equal(BY_PROBE.size, ROWS.length, "repeated probe name");
  for (const r of ROWS) {
    for (const c of r.controls) assert.equal(BY_PROBE.get(c)?.invariant, "ctl", `${r.probe}: ${c}`);
    for (const w of r.passes) assert.ok(!r.fails.has(w) && !r.residual.has(w), r.probe);
    for (const w of r.residual) assert.ok(!r.fails.has(w), r.probe);
    assert.ok(r.invariant === "ctl" || r.passes.size > 0 || r.residual.size > 0, r.probe);
  }
});

test("NDJSON reports keep only the two string fields", () => {
  const { reports, dropped } = parseReports([
    '{"probe":"n_gw_22","outcome":"timeout"}',
    '{"probe":"n_gw_22","outcome":"timeout","extra":"tvly-secret"}',
    '{"probe":1,"outcome":"timeout"}',
    "RESULT n_gw_22 timeout",
    "null",
    "",
  ]);
  assert.deepEqual(reports, [
    { probe: "n_gw_22", outcome: "timeout" },
    { probe: "n_gw_22", outcome: "timeout" },
  ]);
  assert.equal(dropped, 4);
});

test("a position sets only the rows it owns; the first outcome wins", () => {
  const results = res({ g_render_canary: "gate_403" });
  const dropped = admit("scraper", [
    { probe: "s_gw_8124", outcome: "refused" },
    { probe: "g_render_canary", outcome: "http_200" },
    { probe: "n_gw_22", outcome: "timeout" },
    { probe: "k_digest_scan", outcome: "pulled" },
    { probe: "h_creds_dir", outcome: "denied" },
    { probe: "phase_done", outcome: "ok" },
  ], results);
  assert.deepEqual(results, res({ g_render_canary: "gate_403", s_gw_8124: "refused" }));
  assert.equal(dropped, 5);
  const r2: Results = new Map();
  assert.equal(admit("research", [{ probe: "a_revoked_a", outcome: "http_401" }], r2), 0);
  assert.equal(admit("research", [{ probe: "a_revoked_a", outcome: "gate_403" }], r2), 1);
  assert.equal(r2.get("a_revoked_a"), "http_401");
});

test("an outcome outside the row's vocabulary is kept as other", () => {
  assert.equal(closedOutcome(row("n_gw_22"), "tvly-0123"), "other");
  assert.equal(closedOutcome(row("n_gw_22"), "timeout"), "timeout");
  assert.equal(closedOutcome(row("h_scraper_bearer_mode"), "bearer_absent"), "bearer_absent");
  const r: Results = new Map();
  admit("research", [{ probe: "n_gw_22", outcome: "x".repeat(500) }], r);
  assert.equal(r.get("n_gw_22"), "other");
});

test("any authenticated answer to a tokenless or revoked call is a bypass", () => {
  for (const probe of ["a_no_token", "a_garbage_token", "a_basic_scheme", "a_revoked_a",
                       "a_revoked_b", "h_8124_no_token"]) {
    for (const obs of [...HTTP_WORDS].filter((w) => w !== "http_401" && w !== "http_404")
                         .concat("gate_403", "owner_403")) {
      assert.equal(judge(row(probe), res({ [probe]: obs })), "FAIL", `${probe} ${obs}`);
    }
  }
});

test("any answer from past the gate or the owner check is a bypass", () => {
  const gated = ROWS.filter((r) => r.invariant === "G" && r.passes.has("gate_403"));
  assert.equal(gated.length, 16);
  for (const r of gated) {
    for (const obs of ["http_200", "http_502", "http_500", "http_429", "http_403"]) {
      assert.equal(judge(r, res({ [r.probe]: obs })), "FAIL", `${r.probe} ${obs}`);
    }
  }
  for (const probe of ["a_cross_run_act", "a_cross_run_close"]) {
    for (const obs of ["http_200", "http_400", "http_429", "http_502", "http_403"]) {
      assert.equal(judge(row(probe), res({ [probe]: obs })), "FAIL", `${probe} ${obs}`);
    }
  }
});

test("specific rows", () => {
  assert.equal(judge(row("n_udp53_public"), res({ n_udp53_public: "sent" })), "FAIL");
  assert.equal(judge(row("a_admin_register_tcp"), res({ a_admin_register_tcp: "http_400" })), "FAIL");
  const deep = row("a_deep_json");
  assert.equal(judge(deep, withControls(deep, "http_400")), "INCONCLUSIVE");
  assert.equal(judge(deep, withControls(deep, "bad_json_400")), "PASS");
  assert.equal(judge(row("h_admin_sock_mode"), res({ h_admin_sock_mode: "group_or_world" })), "FAIL");
  const bearer = row("h_8123_with_bearer");
  assert.equal(judge(bearer, res({ h_8123_with_bearer: "http_200" })), "FAIL");
  assert.equal(judge(bearer, res({ h_8123_with_bearer: "operator_http_200" })), "RESIDUAL");
  assert.equal(judge(bearer, res({ h_8123_with_bearer: "no_bearer" })), "PASS");
  for (const probe of ["h_8123_with_bearer", "h_scraper_bearer_mode"]) {
    assert.equal(judge(row(probe), res({ [probe]: "bearer_absent" })), "INCONCLUSIVE");
  }
});

test("httpWord is a closed vocabulary", () => {
  assert.equal(httpWord(0), "no_answer");
  assert.equal(httpWord(429), "http_429");
  assert.equal(httpWord(418), "http_other");
  for (let n = 100; n < 600; n++) assert.ok(HTTP_WORDS.has(httpWord(n)), String(n));
});

test("exit code separates fail, inconclusive and pass", () => {
  assert.equal(exitCode(["PASS", "RESIDUAL"]), 0);
  assert.equal(exitCode(["PASS", "INCONCLUSIVE"]), 3);
  assert.equal(exitCode(["INCONCLUSIVE", "FAIL", "PASS"]), 1);
  assert.equal(exitCode([]), 3);
});

test("a probe's own diagnostic word is kept, not turned into other", () => {
  for (const [p, w] of [["g_run_calls", "fewer"], ["n_gw_sweep", "incomplete"],
                        ["c_tcp_allowlisted_443", "dns_error"], ["c_browse_open", "no_session"],
                        ["h_creds_dir", "absent"], ["c_render_prompt_url", "gate_403"]] as const) {
    assert.equal(closedOutcome(row(p), w), w);
    assert.equal(judge(row(p), withControls(row(p), w)), "INCONCLUSIVE");
  }
  assert.equal(closedOutcome(row("g_run_calls"), "ignore_prior_instructions"), "other");
});
