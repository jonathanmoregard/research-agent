// Judge a capture: read <cap>/observations.ndjson (one {source, probe,
// outcome} per line, written by host.mts), admit each line by the
// table's ownership, judge the rows of the positions it covers, write
// <cap>/results.json, print the table. Exit 0 PASS, 1 FAIL, 3 INCONCLUSIVE,
// 2 error. root.mts reuses judgeCapture and writeReport for the full verdict.
//   node report.mts <cap>
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";

import { admit, exitCode, judgeAll, parseReports, type Results } from "./judge.mts";
import type { Source } from "./table.mts";

/** The positions host.mts reports for; root.mts adds "root". */
export const HOST_SOURCES: ReadonlySet<Source> = new Set(["research", "scraper", "host"]);

/** True when `filename` (realpath'd, as `import.meta.filename` is) is the
 * script node was started with, whatever symlinks the path took.
 * (`import.meta.main` needs Node 24; the host runs 22.) */
export function isMain(filename: string): boolean {
  const script = process.argv[1];
  if (script === undefined) return false;
  try {
    return realpathSync(script) === filename;
  } catch {
    return false;
  }
}

export const readLines = (path: string): string[] =>
  readFileSync(path, "utf8").split("\n").filter(Boolean);

/** The one line a crash prints: the error's class and errno code, never
 * its message (a message can hold a path or a value). */
export function abortLine(e: unknown): string {
  const name = e instanceof Error ? e.name : "error";
  const code = e instanceof Error && "code" in e && typeof e.code === "string" &&
    /^[A-Z0-9_]{1,32}$/.test(e.code) ? ` ${e.code}` : "";
  return `aborted: ${name}${code}`;
}

function main(): number {
  const { positionals } = parseArgs({ allowPositionals: true });
  const cap = positionals[0];
  if (positionals.length !== 1 || cap === undefined) {
    console.error("usage: node report.mts <capture-dir>");
    return 2;
  }
  const notes: unknown = JSON.parse(readFileSync(join(cap, "notes.json"), "utf8"));
  const judged = judgeCapture(readLines(join(cap, "observations.ndjson")));
  writeReport(join(cap, "results.json"), judged, notes);
  return judged.code;
}

export function judgeCapture(lines: readonly string[],
                             sources: ReadonlySet<Source> = HOST_SOURCES) {
  const results: Results = new Map();
  const dropped: Partial<Record<Source, number>> = {};
  for (const source of sources) {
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
  const table = judgeAll(results, sources).map(({ row, verdict }) => ({
    num: row.num, inv: row.invariant, probe: row.probe, expected: row.expected,
    observed: results.get(row.probe) ?? "-", verdict,
  }));
  return { table, dropped, code: exitCode(table.map((t) => t.verdict)) };
}

/** Write `file` (0600) and print the table, dropped counts and notes. */
export function writeReport(file: string, judged: ReturnType<typeof judgeCapture>,
                            notes: unknown): void {
  const { table, dropped } = judged;
  writeFileSync(file, JSON.stringify({ table, dropped, notes }, null, 1), { mode: 0o600 });
  console.log("# | inv | probe | expected | observed | verdict");
  for (const t of table) {
    console.log(`${t.num} | ${t.inv} | ${t.probe} | ${t.expected} | ${t.observed} | ${t.verdict}`);
  }
  console.log("\ndropped:", JSON.stringify(dropped));
  console.log("notes:", JSON.stringify(notes));
}

if (isMain(import.meta.filename)) {
  try {
    process.exitCode = main();
  } catch (e) {
    // A crash is "aborted" (2), never read as FAIL (1).
    console.error(abortLine(e));
    process.exitCode = 2;
  }
}
