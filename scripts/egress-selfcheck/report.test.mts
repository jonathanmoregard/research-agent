import assert from "node:assert/strict";
import { test } from "node:test";

import { judgeCapture } from "./report.mts";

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
