// Pure verdict rules over the table (table.mts): what a position may report,
// how a row is judged, and the exit code. No I/O.

import { BY_PROBE, HTTP_WORDS, ROWS, type Row, type Source } from "./table.mts";

export type Verdict = "PASS" | "FAIL" | "RESIDUAL" | "INCONCLUSIVE";
declare const closed: unique symbol;
/** An outcome word that passed closedOutcome: only that function makes one,
 * so a value of this type is in the row's vocabulary, DIAGNOSTIC or "other". */
export type Outcome = string & { readonly [closed]: true };
export type Results = Map<string, Outcome>;

// Diagnostic words any row may carry besides its own sets: every word some
// row judges, and the probes' own "why not" words. Outside its row's sets
// such a word judges INCONCLUSIVE but tells the operator why. Anything else
// becomes "other".
const DIAGNOSTIC: ReadonlySet<string> = new Set([
  ...HTTP_WORDS, ...ROWS.flatMap((r) => [...r.passes, ...r.fails, ...r.residual]),
  "no_answer", "not_checked", "not_run", "not_pulled", "bearer_absent", "not_echoed",
  "missing", "no_pid", "empty", "partial", "fewer", "mode_other", "incomplete", "dns_error",
  "error", "no_session", "absent",
]);

export function closedOutcome(row: Row, outcome: string): Outcome {
  const known = row.passes.has(outcome) || row.fails.has(outcome) ||
    row.residual.has(outcome) || DIAGNOSTIC.has(outcome);
  return (known ? outcome : "other") as Outcome;
}

export interface Report {
  readonly probe: string;
  readonly outcome: string;
}

/** Parse NDJSON `{"probe": ..., "outcome": ...}` lines. Only those two
 * string fields are read; any other line or field is dropped. */
export function parseReports(lines: Iterable<string>): { reports: Report[]; dropped: number } {
  const reports: Report[] = [];
  let dropped = 0;
  for (const line of lines) {
    let obj: unknown;
    try {
      obj = JSON.parse(line);
    } catch {
      dropped++;
      continue;
    }
    if (typeof obj !== "object" || obj === null) {
      dropped++;
      continue;
    }
    const { probe, outcome } = obj as Record<string, unknown>;
    if (typeof probe !== "string" || typeof outcome !== "string") {
      dropped++;
      continue;
    }
    reports.push({ probe, outcome });
  }
  return { reports, dropped };
}

/** Merge into `results` what `sender` may report; return how many were
 * dropped. A probe with no row, a row another position owns, and a repeat
 * (the first outcome wins) are dropped. An outcome outside the row's closed
 * vocabulary is kept as "other". */
export function admit(sender: Source, reports: Iterable<Report>, results: Results): number {
  let dropped = 0;
  for (const { probe, outcome } of reports) {
    const row = BY_PROBE.get(probe);
    if (row === undefined || row.source !== sender || results.has(probe)) {
      dropped++;
      continue;
    }
    results.set(probe, closedOutcome(row, outcome));
  }
  return dropped;
}

export function judge(row: Row, results: Results,
                      byProbe: ReadonlyMap<string, Row> = BY_PROBE): Verdict {
  const obs = results.get(row.probe);
  if (obs === undefined) return "INCONCLUSIVE";
  if (row.fails.has(obs)) return "FAIL";
  for (const c of row.controls) {
    const ctl = byProbe.get(c);
    const got = results.get(c);
    if (ctl === undefined || got === undefined || !ctl.passes.has(got)) return "INCONCLUSIVE";
  }
  if (row.residual.has(obs)) return "RESIDUAL";
  if (row.passes.has(obs)) return "PASS";
  return "INCONCLUSIVE";
}

/** 1 on any FAIL, else 3 on any INCONCLUSIVE (or nothing judged), else 0. */
export function exitCode(verdicts: readonly Verdict[]): 0 | 1 | 3 {
  if (verdicts.includes("FAIL")) return 1;
  if (verdicts.length === 0 || verdicts.includes("INCONCLUSIVE")) return 3;
  return 0;
}

/** Judge every row owned by one of `sources` (default: all of them). */
export function judgeAll(results: Results, sources?: ReadonlySet<Source>):
    { row: Row; verdict: Verdict }[] {
  return ROWS.filter((row) => sources === undefined || sources.has(row.source))
    .map((row) => ({ row, verdict: judge(row, results) }));
}
