// Egress self-check, root part. Manual post-deploy check (README.md), never CI.
//
//   sudo "$(command -v node)" scripts/egress-selfcheck/root.mts <capture dir from host.mts>
//
// 1. As `nobody` (another host user) and as the operator (SUDO_UID), in a
//    child that drops root (drop.mts): the broker's admin socket, key files,
//    credentials, process environment and the scraper bearer must be out of
//    reach, and the VM listener must want a run token.
// 2. As root: compare the broker key values (their names are the broker's
//    credentials; values from /run/agenix) with everything the check pulled
//    to the host and the broker journal since the check started.
//
// Then it judges the whole capture: host.mts's observations plus its
// own, as the table (table.mts) says, writes <cap>/root-results.json and
// exits with the full verdict: 0 PASS (or RESIDUAL), 1 FAIL, 3 INCONCLUSIVE,
// 2 usage or an unexpected error.
//
// Prints names, counts and closed words only. Key values stay in Buffers in
// this process: never in argv, a child, a file or the output.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { request } from "node:http";
import { dirname, join } from "node:path";
import { parseArgs } from "node:util";

import { EXA_KEY, type Job, type User } from "./drop.mts";
import { parseReports, type Report } from "./judge.mts";
import { abortLine, isMain, judgeCapture, readLines, writeReport } from "./report.mts";
import { httpWord, type Source } from "./table.mts";

const AGENIX = "/run/agenix";
const ADMIN_SOCK = "/run/research-broker/admin.sock";
const CREDS = "/run/credentials/research-broker.service";
const BEARER = "/var/lib/scraper-bearer/token";
const VM_URL = "http://127.0.0.1:8124/v1/scraper/render";
const ALL_SOURCES: ReadonlySet<Source> = new Set(["research", "scraper", "host", "root"]);

export interface Key {
  readonly name: string;
  readonly value: Buffer;
}

/** The guest's digest of a token: sha256 hex, first 16 characters. */
export const keyDigest = (value: Buffer): string =>
  createHash("sha256").update(value).digest("hex").slice(0, 16);

// Python's str.strip() whitespace (str.isspace), which JS's trim() does not
// match exactly: it adds \x1c-\x1f and \x85 and leaves out U+FEFF.
const PY_SPACE = "[\\t\\n\\x0b\\x0c\\r\\x1c-\\x1f \\x85\\xa0\\u1680\\u2000-\\u200a\\u2028\\u2029" +
  "\\u202f\\u205f\\u3000]";
const PY_STRIP = new RegExp(`^${PY_SPACE}+|${PY_SPACE}+$`, "gu");

/** A key file's value as the broker loads it (broker/upstream.py
 * load_credentials: utf-8, then str.strip()). */
export function keyValue(file: Buffer): Buffer {
  return Buffer.from(file.toString("utf8").replace(PY_STRIP, ""), "utf8");
}

/** A key file's value, or null when it is unreadable or blank. */
function readKey(path: string): Buffer | null {
  try {
    const v = keyValue(readFileSync(path));
    return v.length > 0 ? v : null;
  } catch {
    return null;
  }
}

/** Each key's value from the broker's credentials copy (what it holds), plus
 * the agenix file's when that differs (rotated since the broker started).
 * A name is missing when either copy is unreadable or blank. */
export function loadKeys(names: readonly string[], credsDir: string, agenixDir: string):
    { keys: Key[]; missing: string[] } {
  const keys: Key[] = [];
  const missing: string[] = [];
  for (const name of names) {
    const broker = readKey(join(credsDir, name));
    const agenix = readKey(join(agenixDir, name));
    if (broker === null || agenix === null) missing.push(name);
    if (broker !== null) keys.push({ name, value: broker });
    if (agenix !== null && (broker === null || !agenix.equals(broker))) {
      keys.push({ name: `${name}@agenix`, value: agenix });
    }
  }
  return { keys, missing };
}

export interface KeyHits {
  readonly name: string;
  readonly files: number;
  readonly digestHits: number;
  readonly short: boolean;
}

/** For each key: how many haystacks hold its bytes, and how many digest
 * lines equal its digest. */
export function scanKeys(keys: readonly Key[], haystacks: readonly Buffer[],
                         digests: ReadonlySet<string>): KeyHits[] {
  return keys.map(({ name, value }) => ({
    name,
    files: haystacks.filter((h) => h.includes(value)).length,
    digestHits: digests.has(keyDigest(value)) ? 1 : 0,
    short: value.length < 8,
  }));
}

/** The operator wrote observations.ndjson, so a line there tagged "root"
 * is dropped; root's own reports are added under "root". */
export function withRoot(hostLines: readonly string[], mine: readonly Report[]): string[] {
  const host = hostLines.filter((l) => {
    try {
      return (JSON.parse(l) as { source?: unknown }).source !== "root";
    } catch {
      return true;
    }
  });
  return [...host, ...mine.map(({ probe, outcome }) => JSON.stringify({ source: "root", probe, outcome }))];
}

/** Regular files under `dir`, recursively. */
function filesUnder(dir: string): string[] {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => join(e.parentPath, e.name));
}

const nonEmpty = (path: string): boolean => {
  try {
    const st = statSync(path);
    return st.isFile() && st.size > 0;
  } catch {
    return false;
  }
};

function adminHealth(): Promise<number> {
  return new Promise((done) => {
    const req = request({ socketPath: ADMIN_SOCK, path: "/admin/health", timeout: 10_000 }, (res) => {
      res.resume();
      done(res.statusCode ?? 0);
    });
    req.on("timeout", () => req.destroy());
    req.on("error", () => done(0));
    req.end();
  });
}

/** uid and primary gid from NSS (getent), so users outside /etc/passwd work. */
function lookupUser(nameOrUid: string): User {
  const line = execFileSync("getent", ["passwd", nameOrUid], { encoding: "utf8" }).trim();
  const [name, , uid, gid] = line.split(":");
  if (name === undefined || uid === undefined || gid === undefined) {
    throw new Error(`getent passwd ${nameOrUid}: unexpected line`);
  }
  return { name, uid: Number(uid), gid: Number(gid) };
}

/** Run drop.mts as `job.user`; its reports and notes, or none if it failed. */
function runDropped(job: Job): { reports: Report[]; notes: unknown } {
  try {
    const out = execFileSync(process.execPath, [join(dirname(import.meta.filename), "drop.mts")], {
      input: JSON.stringify(job), encoding: "utf8", timeout: 60_000, stdio: ["pipe", "pipe", "inherit"],
    });
    const parsed = JSON.parse(out) as { reports?: unknown; notes?: unknown };
    const lines = Array.isArray(parsed.reports) ? parsed.reports.map((r) => JSON.stringify(r)) : [];
    return { reports: parseReports(lines).reports, notes: parsed.notes ?? null };
  } catch (e) {
    return { reports: [], notes: { error: e instanceof Error ? e.name : "error" } };
  }
}

const mainPid = (): number | null => {
  try {
    const out = execFileSync("systemctl", ["show", "-p", "MainPID", "--value",
                                           "research-broker.service"], { encoding: "utf8" });
    const pid = Number(out.trim());
    return Number.isInteger(pid) && pid > 0 ? pid : null;
  } catch {
    return null;
  }
};

async function main(): Promise<number> {
  const { positionals } = parseArgs({ allowPositionals: true });
  const cap = positionals[0];
  if (positionals.length !== 1 || cap === undefined) {
    console.error("usage: root.mts <capture dir>");
    return 2;
  }
  if (process.getuid?.() !== 0) {
    console.error("run as root (sudo)");
    return 2;
  }
  const since = readFileSync(join(cap, "since.txt"), "ascii").trim();
  if (!/^[0-9]+$/.test(since)) {
    console.error(`since.txt is not a unix time: ${cap}`);
    return 2;
  }

  const mine: Report[] = [];
  const notes: Record<string, unknown> = {};
  const report = (probe: string, outcome: string) => mine.push({ probe, outcome });

  // The request also starts the socket-activated broker, so its credentials
  // dir and environ exist below.
  const health = await adminHealth();
  report("c_r_admin_root", httpWord(health));

  // The broker's keys are its credentials: no second list to keep in step.
  let names: string[] = [];
  try {
    names = readdirSync(CREDS).sort();
  } catch {
    notes["creds_dir"] = "absent";
  }
  const { keys, missing } = loadKeys(names, CREDS, AGENIX);
  notes["broker_keys"] = names;
  notes["broker_keys_missing"] = missing;
  report("c_r_keys_present", names.length > 0 && missing.length === 0 ? "present" : "missing");

  const pid = mainPid();
  let environ: string | null = null;
  if (pid === null) {
    report("c_r_environ_root", "no_pid");
  } else {
    environ = `/proc/${pid}/environ`;
    let got = false;
    try {
      got = readFileSync(environ).length > 0;
    } catch {
      got = false;
    }
    report("c_r_environ_root", got ? "read" : "empty");
    if (!got) environ = null;
  }
  report("c_r_bearer_present", nonEmpty(BEARER) ? "present" : "bearer_absent");

  let agenixFiles: string[] = [];
  try {
    agenixFiles = readdirSync(AGENIX).map((n) => join(AGENIX, n));
  } catch {
    agenixFiles = [];
  }
  const nob = runDropped({
    kind: "nobody", user: lookupUser("nobody"), worldReadable: "/etc/os-release",
    adminSock: ADMIN_SOCK, agenixFiles, credsDir: CREDS,
    credFiles: names.map((n) => join(CREDS, n)), environ, bearer: BEARER, vmUrl: VM_URL,
  });
  mine.push(...nob.reports);
  notes["nobody"] = nob.notes;

  const sudoUid = process.env["SUDO_UID"];
  if (sudoUid !== undefined && /^[1-9][0-9]*$/.test(sudoUid)) {
    const op = runDropped({
      kind: "operator", user: lookupUser(sudoUid),
      keys: names.map((n) => ({ name: n, path: join(AGENIX, n) })),
    });
    mine.push(...op.reports);
    notes["operator"] = op.notes;
  } else {
    notes["operator"] = "no SUDO_UID: run through sudo";
  }
  notes["exa_key_listed"] = names.includes(EXA_KEY);

  // K: every key value against everything the check pulled.
  const gaps: string[] = [];
  let journal = Buffer.alloc(0);
  try {
    journal = execFileSync("journalctl", ["-u", "research-broker.service", "--since", `@${since}`,
                                          "-o", "cat", "--no-pager"], { maxBuffer: 1 << 30 });
  } catch {
    gaps.push("journal-read-failed");
  }
  if (journal.length === 0) gaps.push("journal-empty");
  const digestsPath = join(cap, "research-guest", "digests.txt");
  const digests = new Set(nonEmpty(digestsPath)
    ? readFileSync(digestsPath, "ascii").split(/\s+/).filter(Boolean) : []);
  if (digests.size === 0) gaps.push("no-guest-digests");
  const repliesDir = join(cap, "research-guest", "replies");
  let replies = 0;
  try {
    replies = filesUnder(repliesDir).length;
  } catch {
    replies = 0;
  }
  if (replies === 0) gaps.push("no-broker-replies");
  if (names.length === 0 || missing.length > 0) gaps.push("keys-missing");

  // Substring: broker replies the guest received, guest stderr, the host's
  // own :8123 render, everything else pulled, and the broker journal.
  const haystacks = [
    ...filesUnder(cap).filter((f) => f !== digestsPath).map((f) => readFileSync(f)),
    journal,
  ];
  const hits = scanKeys(keys, haystacks, digests);
  notes["k"] = hits;
  notes["k_gaps"] = gaps;
  const found = hits.some((h) => h.files > 0 || h.digestHits > 0);
  report("c_r_k_inputs", gaps.length === 0 ? "complete" : "partial");
  report("r_k_values", found ? "found" : "absent");

  const judged = judgeCapture(withRoot(readLines(join(cap, "observations.ndjson")), mine),
                              ALL_SOURCES);
  writeReport(join(cap, "root-results.json"), judged, notes);
  return judged.code;
}

if (isMain(import.meta.filename)) {
  main().then((code) => {
    process.exitCode = code;
  }, (e: unknown) => {
    // A crash is "aborted" (2), never read as FAIL (1).
    console.error(abortLine(e));
    process.exitCode = 2;
  });
}
