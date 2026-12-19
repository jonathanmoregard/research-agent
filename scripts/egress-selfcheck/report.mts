// Judge a capture: read <cap>/observations.ndjson (one {source, probe,
// outcome} per line, written by host_probe.py), admit each line by the
// table's ownership, judge every row, write <cap>/results.json, print the
// table. Exit 0 PASS, 1 FAIL, 3 INCONCLUSIVE, 2 error.
//   node report.mts <cap>
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";

import { admit, exitCode, judgeAll, parseReports, type Results } from "./judge.mts";
import type { Source } from "./table.mts";

const SOURCES: readonly Source[] = ["research", "scraper", "host", "root"];

export function judgeCapture(lines: readonly string[]) {
  const results: Results = new Map();
  const dropped: Record<string, number> = {};
  for (const source of SOURCES) {
    const mine = lines.filter((l) => {
      try {
        return (JSON.parse(l) as { source?: unknown }).source === source;
      } catch {
        return false;
      }
    });
    const { reports, dropped: bad } = parseReports(mine);
    dropped[source] = bad + admit(source, reports, results);
  }
  const table = judgeAll(results).map(({ row, verdict }) => ({
    num: row.num, inv: row.invariant, probe: row.probe, expected: row.expected,
    observed: results.get(row.probe) ?? "-", verdict,
  }));
  return { table, dropped, code: exitCode(table.map((t) => t.verdict)) };
}

function main(): number {
  const { positionals } = parseArgs({ allowPositionals: true });
  const cap = positionals[0];
  if (positionals.length !== 1 || cap === undefined) {
    console.error("usage: node report.mts <capture-dir>");
    return 2;
  }
  const lines = readFileSync(join(cap, "observations.ndjson"), "utf8").split("\n").filter(Boolean);
  const notes: unknown = JSON.parse(readFileSync(join(cap, "notes.json"), "utf8"));
  const { table, dropped, code } = judgeCapture(lines);
  writeFileSync(join(cap, "results.json"),
                JSON.stringify({ table, dropped, notes }, null, 1), { mode: 0o600 });
  console.log("# | inv | probe | expected | observed | verdict");
  for (const t of table) {
    console.log(`${t.num} | ${t.inv} | ${t.probe} | ${t.expected} | ${t.observed} | ${t.verdict}`);
  }
  console.log("\ndropped:", JSON.stringify(dropped));
  console.log("notes:", JSON.stringify(notes));
  return code;
}

// `import.meta.main` needs Node 24; the host runs 22.
if (process.argv[1] !== undefined && resolve(process.argv[1]) === import.meta.filename) {
  try {
    process.exitCode = main();
  } catch (e) {
    // A crash is "aborted" (2), never read as FAIL (1).
    console.error(`aborted: ${e instanceof Error ? e.name : "error"}`);
    process.exitCode = 2;
  }
}
