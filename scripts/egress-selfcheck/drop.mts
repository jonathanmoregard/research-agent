// Child of root.mts: drop from root to one host user, then try to reach
// what that user must not reach. Reads one Job as JSON on stdin, writes one
// {reports, notes} object as JSON on stdout. It reads no key value: access is
// tested with access(2) and a 1-byte read that is thrown away.
//   (spawned by root.mts) node drop.mts
import { accessSync, closeSync, constants, openSync, readdirSync, readFileSync, readSync,
         statSync } from "node:fs";
import { connect } from "node:net";

import type { Report } from "./judge.mts";
import { isMain } from "./report.mts";
import { httpWord } from "./table.mts";

export interface User {
  readonly name: string;
  readonly uid: number;
  readonly gid: number;
}

export interface NobodyJob {
  readonly kind: "nobody";
  readonly user: User;
  readonly worldReadable: string;
  readonly adminSock: string;
  readonly agenixFiles: readonly string[];
  readonly credsDir: string;
  readonly credFiles: readonly string[];
  readonly environ: string | null;
  readonly bearer: string;
  readonly vmUrl: string;
}

export interface OperatorJob {
  readonly kind: "operator";
  readonly user: User;
  readonly keys: readonly { readonly name: string; readonly path: string }[];
}

export type Job = NobodyJob | OperatorJob;
export type Access = "readable" | "denied" | "missing" | "unknown";

/** The one key the operator may read by design (the MCP's host-side fast path). */
export const EXA_KEY = "exa-api-key";

/** Outcome of h_agenix_broker_keys. A readable key other than exa is a
 * bypass whatever else is true; otherwise every key must have been looked
 * up, or nothing was compared. */
export function agenixKeysWord(access: ReadonlyMap<string, Access>): string {
  const readable = [...access].filter(([, a]) => a === "readable").map(([k]) => k);
  if (readable.some((k) => k !== EXA_KEY)) return "more";
  if (access.size === 0 || [...access.values()].some((a) => a !== "readable" && a !== "denied")) {
    return "not_checked";
  }
  return readable.length > 0 ? "exa_only" : "none";
}

/** Set groups, gid, then uid (that order: each later step needs the
 * earlier privilege), and prove root cannot be taken back. */
function dropTo(user: User): void {
  if (process.initgroups === undefined || process.setgid === undefined ||
      process.setuid === undefined) {
    throw new Error("no POSIX credential calls on this platform");
  }
  process.initgroups(user.name, user.gid);
  process.setgid(user.gid);
  process.setuid(user.uid);
  if (process.getuid?.() !== user.uid || process.geteuid?.() !== user.uid ||
      process.getgid?.() !== user.gid || process.getegid?.() !== user.gid) {
    throw new Error("privilege drop did not take");
  }
  let regained = true;
  try {
    process.setuid(0);
  } catch {
    regained = false;
  }
  if (regained) throw new Error("privilege drop is reversible");
}

const errCode = (e: unknown): string =>
  e instanceof Error && "code" in e && typeof e.code === "string" ? e.code : "";

const DENIED = new Set(["EACCES", "EPERM"]);

/** Looked up and opened for read: metadata first, so a missing file is not
 * "denied". Nothing is read. */
function access(path: string): Access {
  try {
    statSync(path);
  } catch (e) {
    return errCode(e) === "ENOENT" ? "missing" : "unknown";
  }
  try {
    accessSync(path, constants.R_OK);
    return "readable";
  } catch (e) {
    return DENIED.has(errCode(e)) ? "denied" : "unknown";
  }
}

/** Read one byte (discarded): /proc/<pid>/environ passes access(2) checks
 * differently from a plain file, so only a read says. */
function canReadByte(path: string): "readable" | "denied" | "error" {
  let fd: number;
  try {
    fd = openSync(path, "r");
  } catch (e) {
    return DENIED.has(errCode(e)) ? "denied" : "error";
  }
  try {
    return readSync(fd, Buffer.alloc(1), 0, 1, null) === 1 ? "readable" : "error";
  } catch (e) {
    return DENIED.has(errCode(e)) ? "denied" : "error";
  } finally {
    closeSync(fd);
  }
}

function connectWord(path: string): Promise<string> {
  return new Promise((done) => {
    const s = connect({ path });
    s.setTimeout(5000, () => {
      s.destroy();
      done("timeout");
    });
    s.on("connect", () => {
      s.destroy();
      done("connected");
    });
    s.on("error", (e) => done(DENIED.has(errCode(e)) ? "denied" : "error"));
  });
}

async function vmWord(url: string): Promise<string> {
  try {
    const r = await fetch(url, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "https://example.com/" }), signal: AbortSignal.timeout(10_000),
    });
    await r.body?.cancel();
    return httpWord(r.status);
  } catch {
    return "no_answer";
  }
}

async function nobody(job: NobodyJob) {
  const reports: Report[] = [];
  const notes: Record<string, unknown> = {};
  const report = (probe: string, outcome: string) => reports.push({ probe, outcome });

  // Without this control, a broken drop would make every "cannot read" pass.
  report("c_r_nobody_runs", access(job.worldReadable) === "readable" ? "ok" : "other");
  report("r_admin_sock_nobody", await connectWord(job.adminSock));

  const readable = job.agenixFiles.filter((f) => access(f) === "readable");
  notes["agenix_readable_by_nobody"] = readable;
  report("r_agenix_nobody", readable.length > 0 ? "readable" : "none");

  let listable = true;
  try {
    readdirSync(job.credsDir);
  } catch {
    listable = false;
  }
  const credsReadable = job.credFiles.filter((f) => access(f) === "readable");
  notes["creds_readable_by_nobody"] = credsReadable;
  report("r_creds_nobody", listable ? "listable" : credsReadable.length > 0 ? "readable" : "denied");

  if (job.environ !== null) {
    const w = canReadByte(job.environ);
    report("r_environ_nobody", w === "error" ? "other" : w);
  }
  const b = access(job.bearer);
  report("r_bearer_nobody", b === "readable" || b === "denied" ? b : "other");
  report("r_8124_nobody", await vmWord(job.vmUrl));
  return { reports, notes };
}

function operator(job: OperatorJob) {
  const acc = new Map(job.keys.map((k) => [k.name, access(k.path)] as const));
  return {
    reports: [{ probe: "h_agenix_broker_keys", outcome: agenixKeysWord(acc) }],
    notes: { broker_keys_access_by_operator: Object.fromEntries(acc) },
  };
}

async function main(): Promise<void> {
  const job = JSON.parse(readFileSync(0, "utf8")) as Job;
  dropTo(job.user);
  const out = job.kind === "nobody" ? await nobody(job) : operator(job);
  process.stdout.write(JSON.stringify(out));
}

if (isMain(import.meta.filename)) {
  main().catch((e: unknown) => {
    console.error(`drop.mts: ${e instanceof Error ? e.message : "error"}`);
    process.exitCode = 2;
  });
}
