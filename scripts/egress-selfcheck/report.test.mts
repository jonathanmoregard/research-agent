import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { abortLine, judgeCapture } from "./report.mts";

const line = (source: string, probe: string, outcome: string): string =>
  JSON.stringify({ source, probe, outcome });

test("a capture is admitted by ownership and judged per row", () => {
  const { table, dropped, code } = judgeCapture([
    line("research", "c_tcp_allowlisted_443", "connected"),
    line("research", "n_public_ip_443", "timeout"),
    line("scraper", "n_public_ip_80", "connected"), // not the scraper's row
    line("host", "h_creds_dir", "readable"),
    "not json",
  ]);
  const by = new Map(table.map((t) => [t.probe, t]));
  assert.equal(by.get("n_public_ip_443")?.verdict, "PASS");
  assert.equal(by.get("n_public_ip_80")?.observed, "-");
  assert.equal(by.get("h_creds_dir")?.verdict, "FAIL");
  assert.equal(dropped["scraper"], 1);
  assert.equal(code, 1);
});

test("an empty capture is inconclusive, not a pass", () => {
  assert.equal(judgeCapture([]).code, 3);
});

test("an entrypoint run through a symlinked path still runs", () => {
  const dir = mkdtempSync(join(tmpdir(), "selfcheck-link-"));
  const link = join(dir, "selfcheck");
  symlinkSync(import.meta.dirname, link);
  // No capture argument: main prints usage and exits 2, not a silent 0.
  const r = spawnSync(process.execPath, [join(link, "report.mts")], { encoding: "utf8" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /usage/);
});

test("a crash prints the error's class and errno code, never its message", () => {
  const e = Object.assign(new Error("ENOENT: no such file, mkdir '/home/x/secret'"),
                          { code: "ENOENT" });
  assert.equal(abortLine(e), "aborted: Error ENOENT");
  assert.equal(abortLine(Object.assign(new Error("m"), { code: "not a code" })), "aborted: Error");
  assert.equal(abortLine("thrown string"), "aborted: error");
});

test("the privilege-drop child's crash line carries no message text", () => {
  const r = spawnSync(process.execPath, [join(import.meta.dirname, "drop.mts")],
                      { input: "not-a-job secret-ish", encoding: "utf8" });
  assert.equal(r.status, 2);
  assert.equal(r.stderr.trim(), "drop.mts: aborted: SyntaxError");
});
