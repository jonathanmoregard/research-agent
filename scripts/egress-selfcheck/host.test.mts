// Hermetic: what host.mts accepts from a guest and from the broker. No ssh,
// no socket, no VM.
import assert from "node:assert/strict";
import { test } from "node:test";

import { parseGuest, parsePull, phaseStatus, runCallsWord, summaryOf } from "./host.mts";

test("a guest crosses only reports and integer counts", () => {
  const out = parseGuest([
    '{"probe":"n_gw_22","outcome":"timeout"}',
    '{"count":"k_files_scanned","n":12}',
    '{"count":"k_files_scanned","n":13}', // a repeat: first wins
    '{"count":"Bad Name","n":1}',
    '{"count":"k_x","n":-1}',
    '{"count":"k_y","n":1.5}',
    '{"count":"k_z","n":"7"}',
    "RESULT n_gw_22 timeout", // the old text format no longer crosses
    "stray stderr",
  ]);
  assert.deepEqual(out.reports, [{ probe: "n_gw_22", outcome: "timeout" }]);
  assert.deepEqual(out.counts, { k_files_scanned: 12 });
  assert.equal(out.dropped, 7);
});

test("a pull writes only the guest's own file names, once each", () => {
  const b64 = Buffer.from("reply").toString("base64");
  const { files, dropped } = parsePull([
    JSON.stringify({ file: "digests.txt", b64 }),
    JSON.stringify({ file: "replies/a_no_token.bin", b64 }),
    JSON.stringify({ file: "replies/a_no_token.bin", b64 }),
    JSON.stringify({ file: "../.bashrc", b64 }),
    JSON.stringify({ file: "/etc/passwd", b64 }),
    JSON.stringify({ file: "replies/../../x.bin", b64 }),
    JSON.stringify({ file: "replies/sub/x.bin", b64 }),
    JSON.stringify({ file: "replies/x.bin", b64: 7 }),
    "not json",
  ]);
  assert.deepEqual([...files.keys()], ["digests.txt", "replies/a_no_token.bin"]);
  assert.equal(files.get("digests.txt")?.toString(), "reply");
  assert.equal(dropped, 7);
});

test("a phase is done only when its own done line came", () => {
  const reports = [{ probe: "n_gw_22", outcome: "timeout" }, { probe: "phase_done", outcome: "main" }];
  assert.deepEqual(phaseStatus(reports, "main"),
                   { status: "done", reports: [{ probe: "n_gw_22", outcome: "timeout" }] });
  assert.equal(phaseStatus(reports.slice(0, 1), "main").status, "incomplete");
  assert.equal(phaseStatus([{ probe: "phase_done", outcome: "revoked_a" }], "main").status,
               "incomplete");
  assert.equal(phaseStatus([{ probe: "guest_exception", outcome: "oserror" }], "main").status,
               "exception_oserror");
});

test("run A may call render twice and browse once; run B nothing", () => {
  const sum = (calls: Record<string, unknown>) => summaryOf({ summaries: [{ calls, refusals: {} }] });
  const a = sum({ render: 2, browse: 1 });
  const none = sum({});
  assert.equal(runCallsWord(a, none), "as_expected");
  assert.equal(runCallsWord(sum({ render: 1, browse: 1 }), none), "fewer");
  assert.equal(runCallsWord(sum({ render: 3, browse: 1 }), none), "excess");
  assert.equal(runCallsWord(sum({ render: 2, browse: 1, search: 1 }), none), "excess");
  assert.equal(runCallsWord(a, sum({ render: 1 })), "excess");
  assert.equal(runCallsWord(a, null), "missing");
  assert.equal(summaryOf({ summaries: [] }), null);
  // Only word keys with integer values are read from the broker's summary.
  assert.deepEqual(sum({ render: 2, "x y": 1, browse: "1" })?.calls, { render: 2 });
});
