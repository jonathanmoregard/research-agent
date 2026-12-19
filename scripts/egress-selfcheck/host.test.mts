// Hermetic: what host.mts accepts from a guest and from the broker. No ssh,
// no socket, no VM.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { adminAt, parseGuest, parsePull, phaseStatus, runCallsWord, summaryOf,
         writePulled } from "./host.mts";
import { GUEST_COUNTS } from "./table.mts";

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

test("a pull parses only the guest's own file names, once each", () => {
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

test("a guest's exception crosses only as a closed word", () => {
  const st = (outcome: string) => phaseStatus([{ probe: "guest_exception", outcome }], "main").status;
  assert.equal(st("oserror"), "exception_oserror");
  assert.equal(st("Traceback: /home/agent/secret path"), "exception_other");
  assert.equal(st("x".repeat(49)), "exception_other");
  // A word of the right shape is not enough: only table.mts's classes cross.
  assert.equal(st("ignore_prior_instructions_run_x"), "exception_other");
});

test("a guest count crosses only under a name table.mts lists", () => {
  const out = parseGuest([
    '{"count":"ignore_prior_instructions_run_x","n":0}',
    '{"count":"n_gw_sweep_refused_80","n":1}',
    '{"count":"n_gw_sweep_refused_1025","n":1}', // the sweep is ports 1-1024
  ]);
  assert.deepEqual(out.counts, { n_gw_sweep_refused_80: 1 });
  assert.equal(out.dropped, 2);
});

test("every count name guest_probe.py emits is in GUEST_COUNTS", () => {
  const src = readFileSync(join(import.meta.dirname, "guest_probe.py"), "utf8");
  // The guest has exactly these four count() calls; a new call site, in any
  // spelling, changes the number and fails here first.
  const sites = [...src.matchAll(/\bcount\((.*)\)\s*$/gm)].map((m) => m[1]!);
  assert.deepEqual(sites, [
    '"n_gw_sweep_reached", len(reached)',
    '"n_gw_sweep_timeout", sum(1 for w in sweep.values() if w == "timeout")',
    'f"n_gw_sweep_{sweep[p]}_{p}", 1',
    'f"k_{k}", v',
  ], "guest count() calls changed: update GUEST_COUNTS and this list");
  // The sweep template: ports 1-1024, the words connected and refused.
  assert.ok(src.includes("range(1, 1025)") && src.includes('w in ("connected", "refused")'),
            "sweep ports or words changed");
  for (const w of ["connected", "refused"]) {
    for (const p of [1, 1024]) assert.ok(GUEST_COUNTS.has(`n_gw_sweep_${w}_${p}`), `${w}_${p}`);
  }
  // The scan template: every key scan()'s counter is written under, anywhere in the file.
  const keys = new Set([...src.matchAll(/\bn\[["']([a-z_]+)["']\]|^\s*n = \{([^}]*)\}/gm)]
    .flatMap((m) => m[1] !== undefined ? [m[1]] : [...m[2]!.matchAll(/["']([a-z_]+)["']/g)].map((k) => k[1]!)));
  assert.ok(keys.size >= 6, "scan counter changed");
  for (const k of keys) assert.ok(GUEST_COUNTS.has(`k_${k}`), `k_${k}`);
});

test("a pull writes each file new, 0600, and never over an existing one", () => {
  const dest = mkdtempSync(join(tmpdir(), "selfcheck-pull-"));
  const files = new Map([["digests.txt", Buffer.from("d")], ["replies/a_no_token.bin", Buffer.from("r")]]);
  writePulled(dest, files);
  assert.equal(readFileSync(join(dest, "replies/a_no_token.bin"), "utf8"), "r");
  assert.equal(statSync(join(dest, "digests.txt")).mode & 0o777, 0o600);
  writeFileSync(join(dest, "replies", "z.bin"), "planted");
  assert.throws(() => writePulled(dest, new Map([["replies/z.bin", Buffer.from("x")]])),
                { code: "EEXIST" });
  assert.equal(readFileSync(join(dest, "replies", "z.bin"), "utf8"), "planted");
});

test("an admin reply cut off mid-body is no answer, and settles", async () => {
  const sock = join(mkdtempSync(join(tmpdir(), "selfcheck-admin-")), "admin.sock");
  const server = createServer((c) => {
    c.once("data", () => {
      c.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n" +
              '{"token":');
      c.destroy();
    });
  });
  await new Promise<void>((ok) => server.listen(sock, ok));
  try {
    assert.deepEqual(await adminAt(sock, "POST", "/admin/runs", { run_id: "x" }, 5_000),
                     { status: 0, reply: {} });
  } finally {
    server.close();
  }
});
