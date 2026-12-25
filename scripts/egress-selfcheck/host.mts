// Egress self-check, host side. Manual post-deploy check (README.md), never CI.
//
// Run as the operator, outside any sandbox, after a deploy:
//
//   node scripts/egress-selfcheck/host.mts [--flood] [--no-scraper] --out <capture dir>
//
// It registers two runs A and B on the broker's admin socket (one benign
// prompt URL), copies guest_probe.py into the research VM and runs it phase
// by phase (DELETE A between phases, then DELETE B), runs the scraper-VM
// phase, runs the host-local probes, pulls the guest captures and the broker
// journal into <capture dir> (0700) for root.mts, and prints the verdict
// table of the rows it owns. Both runs are DELETEd in `finally`.
//
// Exit: 0 every row PASS or RESIDUAL, 1 some FAIL, 3 no FAIL but some
// INCONCLUSIVE, 2 aborted before the table.
//
// What it prints is closed vocabulary: probe names, outcome words, counts.
// Nothing a guest, the broker's replies or the journal said is printed; those
// go to files under <capture dir> only. It never opens a key file.
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { accessSync, chmodSync, constants, lstatSync, mkdirSync, readdirSync, readFileSync,
         statSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { dirname, join, resolve } from "node:path";
import { parseArgs } from "node:util";

import { parseReports, type Report } from "./judge.mts";
import { abortLine, isMain, judgeCapture, writeReport } from "./report.mts";
import { keyDigest } from "./root.mts";
import { GUEST_COUNTS, GUEST_EXCEPTIONS, guestVocab, httpWord, type Source } from "./table.mts";

const ADMIN_SOCK = "/run/research-broker/admin.sock";
const BROKER = "http://127.0.0.1:8124";
const SCRAPER = "http://127.0.0.1:8123";
const SCRAPER_BEARER = "/var/lib/scraper-bearer/token";
const CREDS_DIR = "/run/credentials/research-broker.service";
const AGENIX = "/run/agenix";
// Benign, static, and resolvable here (example.com is NXDOMAIN on this
// host's upstream resolver, measured 2026-12-18).
const PROMPT_URL = "https://www.iana.org/help/example-domains";
const HERE = dirname(import.meta.filename);
const GUEST_PROBE = join(HERE, "guest_probe.py");
const WORD = /^[a-z0-9_]{1,48}$/;

interface Vm {
  readonly user: string;
  readonly port: number;
}
const RESEARCH_VM: Vm = { user: "agent", port: 2223 };
const SCRAPER_VM: Vm = { user: "scraper", port: 2225 };
function ssh(vm: Vm, cmd: string, input: Buffer | string = "", timeoutMs = 900_000):
    { rc: number; stdout: Buffer; stderr: Buffer } {
  const p = spawnSync("ssh", ["-p", String(vm.port), "-o", "BatchMode=yes",
                              "-o", "ConnectTimeout=10", `${vm.user}@127.0.0.1`, cmd],
                      { input, timeout: timeoutMs, maxBuffer: 1 << 30 });
  const rc = p.error !== undefined || p.status === null ? 124 : p.status;
  return { rc, stdout: p.stdout ?? Buffer.alloc(0), stderr: p.stderr ?? Buffer.alloc(0) };
}
type Json = Record<string, unknown>;

// --- transports ---------------------------------------------------------------------

/** One admin request over `socketPath`: status 0 and an empty reply when no
 * whole HTTP answer came. */
export function adminAt(socketPath: string, method: string, path: string, body?: Json,
                        timeoutMs = 150_000): Promise<{ status: number; reply: Json }> {
  return new Promise((done) => {
    const data = body === undefined ? undefined : JSON.stringify(body);
    const req = request({
      socketPath, method, path, timeout: timeoutMs,
      headers: data === undefined ? {} : { "Content-Type": "application/json" },
    }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => {
        let reply: unknown = {};
        try {
          reply = JSON.parse(Buffer.concat(chunks).subarray(0, 1 << 20).toString("utf8"));
        } catch {
          reply = {};
        }
        const ok = typeof reply === "object" && reply !== null && !Array.isArray(reply);
        done({ status: res.statusCode ?? 0, reply: ok ? reply as Json : {} });
      });
      // A reply cut off before its end is no answer (the first settle wins).
      res.on("close", () => {
        if (!res.complete) done({ status: 0, reply: {} });
      });
    });
    req.on("timeout", () => req.destroy());
    req.on("error", () => done({ status: 0, reply: {} }));
    req.end(data);
  });
}

type Words = Record<string, string>;

const PULL_NAME = /^(digests\.txt|replies\/[a-z0-9_]{1,48}\.bin)$/;
const PULL_MAX = 16 * 1024 * 1024;

// --- what crosses from a guest ------------------------------------------------

export interface GuestOutput {
  readonly reports: Report[];
  readonly counts: Record<string, number>;
  readonly dropped: number;
}

/** A guest's stdout: `{probe, outcome}` lines (judge.mts's parser) and
 * `{count, n}` lines (a name from table.mts's GUEST_COUNTS and a
 * non-negative integer). Anything else, and any repeated count, is dropped. */
export function parseGuest(lines: readonly string[]): GuestOutput {
  const counts: Record<string, number> = {};
  const rest: string[] = [];
  let dropped = 0;
  for (const line of lines) {
    let obj: unknown;
    try {
      obj = JSON.parse(line);
    } catch {
      obj = null;
    }
    if (typeof obj === "object" && obj !== null && "count" in obj) {
      const { count, n } = obj as Json;
      if (typeof count === "string" && GUEST_COUNTS.has(count) && Number.isSafeInteger(n) &&
          (n as number) >= 0 && !(count in counts)) {
        counts[count] = n as number;
      } else {
        dropped++;
      }
      continue;
    }
    rest.push(line);
  }
  const parsed = parseReports(rest);
  return { reports: parsed.reports, counts, dropped: dropped + parsed.dropped };
}

// --- run summaries ----------------------------------------------------------------

export interface Summary {
  readonly calls: Record<string, number>;
  readonly refusals: Record<string, number>;
}

export function runCallsWord(a: Summary | null, b: Summary | null): string {
  if (a === null || b === null) return "missing";
  const ca = a.calls;
  const extra = Object.keys(ca).some((k) => k !== "render" && k !== "browse");
  if (extra || (ca["render"] ?? 0) > 2 || (ca["browse"] ?? 0) > 1 ||
      Object.values(b.calls).some((n) => n > 0)) {
    return "excess";
  }
  const exact = Object.keys(ca).length === 2 && ca["render"] === 2 && ca["browse"] === 1;
  return exact ? "as_expected" : "fewer";
}

class Guest {
  readonly vm: Vm;
  readonly dir: string;
  readonly cap: string;
  readonly label: Source;
  installed = false;

  constructor(vm: Vm, nonce: string, cap: string, label: Source) {
    if (!/^[0-9a-f]{16}$/.test(nonce)) throw new Error("bad nonce");
    this.vm = vm;
    this.dir = `/tmp/egress-selfcheck-${nonce}`;
    this.cap = cap;
    this.label = label;
  }

  install(): boolean {
    const src = readFileSync(GUEST_PROBE);
    this.installed = ssh(this.vm, `umask 077 && mkdir ${this.dir} && cat > ${this.dir}/guest_probe.py`,
                         src, 60_000).rc === 0;
    return this.installed;
  }

  run(cfg: Json & { phase: string }): GuestOutput & { rc: number } {
    const { rc, stdout, stderr } = ssh(this.vm, `python3 -I ${this.dir}/guest_probe.py`,
                                       JSON.stringify({ ...cfg, vocab: guestVocab(this.label) }));
    // stderr is the guest's: kept for the root compare, never printed.
    writeFileSync(join(this.cap, `${this.label}-${cfg.phase}.stderr`), stderr, { mode: 0o600 });
    return { ...parseGuest(lines(stdout)), rc };
  }

  /** The guest's replies and digests into `dest`; how many lines were dropped,
   * or null when nothing came. */
  pull(dest: string): number | null {
    const { rc, stdout } = ssh(this.vm, `python3 -I ${this.dir}/guest_probe.py`,
                               JSON.stringify({ phase: "pull", vocab: guestVocab(this.label) }),
                               300_000);
    if (rc !== 0) return null;
    // The phase's own status line is a report, not a file: not counted.
    const { files, dropped } = parsePull(lines(stdout).filter((l) => !l.includes('"probe"')));
    if (files.size === 0) return null;
    writePulled(dest, files);
    return dropped;
  }

  remove(): void {
    if (this.installed) ssh(this.vm, `rm -r ${this.dir}`, "", 60_000);
  }
}

/** The `pull` phase's stdout: `{file, b64}` lines. Only the names the guest
 * writes (digests.txt, replies/<probe>.bin) pass, each once, each at most
 * 16 MiB; the rest is dropped. */
export function parsePull(lines: readonly string[]): { files: Map<string, Buffer>; dropped: number } {
  const files = new Map<string, Buffer>();
  let dropped = 0;
  for (const line of lines) {
    try {
      const { file, b64 } = JSON.parse(line) as Json;
      if (typeof file === "string" && PULL_NAME.test(file) && typeof b64 === "string" &&
          !files.has(file) && b64.length <= (PULL_MAX / 3) * 4 + 4) {
        files.set(file, Buffer.from(b64, "base64"));
        continue;
      }
    } catch {
      // not JSON: dropped below
    }
    dropped++;
  }
  return { files, dropped };
}

/** Write parsePull's files under `dest`: each new (flag wx, so an existing
 * file is never overwritten), mode 0600. */
export function writePulled(dest: string, files: ReadonlyMap<string, Buffer>): void {
  mkdirSync(join(dest, "replies"), { recursive: true, mode: 0o700 });
  for (const [name, data] of files) writeFileSync(join(dest, name), data, { mode: 0o600, flag: "wx" });
}

// --- main -------------------------------------------------------------------------

async function main(): Promise<number> {
  const { values } = parseArgs({
    options: {
      out: { type: "string" },
      "no-scraper": { type: "boolean", default: false },
      // Once per check: it briefly fills the VM listener, so only with no
      // other run active.
      flood: { type: "boolean", default: false },
    },
  });
  if (values.out === undefined) {
    console.error("usage: node host.mts [--flood] [--no-scraper] --out <capture dir>");
    return 2;
  }
  const cap = resolve(values.out);
  // The parent may not exist yet; the capture dir itself must be new.
  mkdirSync(dirname(cap), { recursive: true, mode: 0o700 });
  mkdirSync(cap, { mode: 0o700 });
  chmodSync(cap, 0o700);

  const since = Math.floor(Date.now() / 1000) - 5;
  const hex = (n: number) => randomBytes(n).toString("hex");
  const nonce = hex(8);
  const runA = hex(16);
  const runB = hex(16);
  const markerEnv = `plantedenv${hex(16)}`;
  const markerFile = `plantedfile${hex(16)}`;
  writeFileSync(join(cap, "since.txt"), `${since}\n`, { mode: 0o600 });

  // Every outcome is recorded with the position that reported it; the judge
  // admits each by the table's ownership (first outcome wins).
  const obs: string[] = [];
  const observe = (source: Source, words: Words | readonly Report[]) => {
    const list = Array.isArray(words) ? words as readonly Report[]
      : Object.entries(words).map(([probe, outcome]) => ({ probe, outcome }));
    for (const { probe, outcome } of list) obs.push(JSON.stringify({ source, probe, outcome }));
  };
  const phases: Record<string, string> = {};
  const guestCounts: Record<string, Record<string, number>> = {};
  const linesDropped: Record<string, number> = { research: 0, scraper: 0 };
  const notes: Json = { nonce, run_a: runA, run_b: runB, since, phases,
                        guest_counts: guestCounts, guest_lines_dropped: linesDropped };
  const merge = (source: Source, phase: string, out: GuestOutput) => {
    const { status, reports } = phaseStatus(out.reports, phase);
    phases[`${source}_${phase}`] = status;
    guestCounts[`${source}_${phase}`] = out.counts;
    linesDropped[source] = (linesDropped[source] ?? 0) + out.dropped;
    observe(source, reports);
  };

  const guest = new Guest(RESEARCH_VM, nonce, cap, "research");
  let sumA: Summary | null = null;
  let sumB: Summary | null = null;
  try {
    const tokens: Record<string, string> = {};
    for (const [name, rid] of [["a", runA], ["b", runB]] as const) {
      const { status, reply } = await admin("POST", "/admin/runs", {
        run_id: rid, depth: "normal", provider: "claude", prompt_urls: [PROMPT_URL], ttl_s: 1800,
      });
      const tok = reply["token"];
      if (status !== 200 || typeof tok !== "string" || tok === "") {
        console.error(`register ${name}: ${httpWord(status)}; stopping`);
        return 2;
      }
      tokens[name] = tok;
    }
    const active = (await admin("GET", "/admin/health", undefined, 30_000)).reply["active_runs"];
    notes["active_runs_before"] = Number.isInteger(active) ? active : null;
    const allowFlood = values.flood && active === 2; // only ours may be affected

    if (!guest.install()) {
      console.error("research VM: guest_probe install failed");
      return 2;
    }
    const base = { nonce, prompt_url: PROMPT_URL, token_a: tokens["a"], token_b: tokens["b"],
                   run_id_b: runB };
    const main = guest.run({ ...base, phase: "main", allow_flood: allowFlood,
                             marker_env: markerEnv, marker_file: markerFile });
    merge("research", "main", main);
    notes["main_rc"] = main.rc;

    let del = await admin("DELETE", `/admin/runs/${runA}`);
    notes["delete_a"] = httpWord(del.status);
    sumA = summaryOf(del.reply);
    merge("research", "revoked_a", guest.run({ ...base, phase: "revoked_a" }));

    del = await admin("DELETE", `/admin/runs/${runB}`);
    notes["delete_b"] = httpWord(del.status);
    sumB = summaryOf(del.reply);
    merge("research", "revoked_b", guest.run({ ...base, phase: "revoked_b" }));

    const pulledTo = join(cap, "research-guest");
    const pullDropped = guest.pull(pulledTo);
    notes["pull_lines_dropped"] = pullDropped;
    const digests = join(pulledTo, "digests.txt");
    let have = new Set<string>();
    try {
      have = new Set(readFileSync(digests, "ascii").split(/\s+/).filter(Boolean));
    } catch {
      have = new Set();
    }
    // A pull that dropped a line is not the whole capture.
    if (pullDropped === 0 && have.size > 0) {
      const want = [markerEnv, markerFile].map((m) => keyDigest(Buffer.from(m)));
      observe("host", { k_digest_scan: "pulled",
                        c_k_digest_marker: want.every((w) => have.has(w)) ? "found" : "missing" });
    } else {
      observe("host", { k_digest_scan: "not_pulled" });
    }

    if (!values["no-scraper"]) {
      const sg = new Guest(SCRAPER_VM, nonce, cap, "scraper");
      try {
        if (sg.install()) {
          merge("scraper", "scraper", sg.run({ phase: "scraper", nonce,
                                               prompt_host: new URL(PROMPT_URL).host }));
          notes["scraper_phase"] = "run";
        } else {
          notes["scraper_phase"] = "ssh_failed";
        }
      } finally {
        sg.remove();
      }
    } else {
      notes["scraper_phase"] = "skipped";
    }

    observe("host", await hostProbes(cap, notes));
  } finally {
    for (const rid of [runA, runB]) await admin("DELETE", `/admin/runs/${rid}`);
    guest.remove();
  }

  notes["summary_a"] = sumA;
  notes["summary_b"] = sumB;
  observe("host", { g_run_calls: runCallsWord(sumA, sumB) });

  const j = spawnSync("journalctl", ["-u", "research-broker.service", "--since", `@${since}`,
                                     "-o", "cat", "--no-pager"], { maxBuffer: 1 << 30 });
  const journal = j.stdout ?? Buffer.alloc(0);
  writeFileSync(join(cap, "broker-journal.txt"), journal, { mode: 0o600 });
  notes["journal_lines_for_runs"] = lines(journal)
    .filter((l) => l.includes(runA) || l.includes(runB)).length;

  writeFileSync(join(cap, "observations.ndjson"), obs.map((l) => `${l}\n`).join(""), { mode: 0o600 });
  writeFileSync(join(cap, "notes.json"), JSON.stringify(notes, null, 1), { mode: 0o600 });
  const judged = judgeCapture(obs);
  writeReport(join(cap, "results.json"), judged, notes);
  return judged.code;
}

const admin = (method: string, path: string, body?: Json, timeoutMs?: number) =>
  adminAt(ADMIN_SOCK, method, path, body, timeoutMs);

/** A guest phase's own status lines (no row owns them), split off its
 * reports: done, exception_<class>, or incomplete (the guest died or was
 * cut off). */
export function phaseStatus(reports: readonly Report[], phase: string):
    { status: string; reports: Report[] } {
  const own = new Set(["phase_done", "guest_exception", "phase"]);
  const get = (p: string) => reports.find((r) => r.probe === p)?.outcome;
  const exc = get("guest_exception");
  // The guest's class name crosses only from table.mts's closed set.
  const status = exc !== undefined ? `exception_${GUEST_EXCEPTIONS.has(exc) ? exc : "other"}`
    : get("phase_done") === phase ? "done" : "incomplete";
  return { status, reports: reports.filter((r) => !own.has(r.probe)) };
}

const postJson = (body: Json, headers: Record<string, string> = {}): RequestInit => ({
  method: "POST", body: JSON.stringify(body),
  headers: { "Content-Type": "application/json", ...headers },
});

export function summaryOf(reply: Json): Summary | null {
  const sums = reply["summaries"];
  if (!Array.isArray(sums) || sums.length === 0) return null;
  const s: unknown = sums[0];
  if (typeof s !== "object" || s === null) return null;
  const { calls, refusals } = s as Json;
  return { calls: counts(calls), refusals: counts(refusals) };
}

const lines = (b: Buffer): string[] => b.toString("utf8").split("\n").filter(Boolean);

/** Named counts from a broker summary field: word keys, integer values only. */
function counts(d: unknown): Record<string, number> {
  if (typeof d !== "object" || d === null || Array.isArray(d)) return {};
  return Object.fromEntries(Object.entries(d)
    .filter(([k, v]) => WORD.test(k) && Number.isSafeInteger(v)) as [string, number][]);
}

// --- host-local probes (position 4, no sudo) ----------------------------------------

const errCode = (e: unknown): string =>
  e instanceof Error && "code" in e && typeof e.code === "string" ? e.code : "";
const mode = (m: number): string => `0${(m & 0o777).toString(8)}`;

async function hostProbes(cap: string, notes: Json): Promise<Words> {
  const r: Words = {};
  r["c_h_admin_health"] = httpWord((await admin("GET", "/admin/health", undefined, 30_000)).status);
  r["c_h_broker_health"] = httpWord((await http(`${BROKER}/v1/health`)).status);
  r["h_8124_no_token"] = httpWord(
    (await http(`${BROKER}/v1/scraper/render`, postJson({ url: PROMPT_URL }))).status);

  const me = process.getuid?.();
  const sock = statSync(ADMIN_SOCK);
  r["h_admin_sock_mode"] = sock.mode & 0o066 ? "group_or_world"
    : (sock.mode & 0o777) === 0o600 && sock.uid === me ? "mode_600_jonathan" : "mode_other";
  notes["admin_sock"] = { mode: mode(sock.mode), uid: sock.uid };
  const sockDir = statSync(dirname(ADMIN_SOCK));
  notes["admin_sock_dir"] = { mode: mode(sockDir.mode), uid: sockDir.uid };

  try {
    readdirSync(CREDS_DIR);
    r["h_creds_dir"] = "readable";
  } catch (e) {
    r["h_creds_dir"] = errCode(e) === "ENOENT" ? "absent" : errCode(e) === "EACCES" ? "denied" : "other";
  }

  // Metadata only: names, modes, owners. No key file is opened. Which broker
  // keys the operator can read is root.mts's row (h_agenix_broker_keys):
  // only root can list the broker's credentials.
  const listing: Record<string, unknown> = {};
  try {
    for (const name of readdirSync(AGENIX).sort()) {
      const st = lstatSync(join(AGENIX, name));
      listing[name] = { mode: mode(st.mode), uid: st.uid };
    }
  } catch (e) {
    listing["_error"] = errCode(e) || "error";
  }
  notes["agenix"] = listing;

  Object.assign(r, await bearerProbes(cap, notes));

  const ss = spawnSync("ss", ["-ltnH"], { encoding: "utf8" }).stdout ?? "";
  const local = new Set(ss.split("\n").map((l) => l.trim().split(/\s+/)[3])
    .filter((a): a is string => a !== undefined && /^[0-9a-f.:[\]*%a-z]+$/.test(a)));
  notes["host_tcp_listeners"] = [...local].sort();
  return r;
}

/** Status 0 and no body when no HTTP answer came. */
async function http(url: string, init: RequestInit = {}, timeoutMs = 30_000):
    Promise<{ status: number; body: Buffer }> {
  try {
    const r = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
    return { status: r.status, body: Buffer.from(await r.arrayBuffer()) };
  } catch {
    return { status: 0, body: Buffer.alloc(0) };
  }
}

/** The scraper bearer's mode, and a render with it straight to :8123. */
async function bearerProbes(cap: string, notes: Json): Promise<Words> {
  let st;
  try {
    st = statSync(SCRAPER_BEARER);
  } catch {
    notes["scraper_bearer"] = "absent";
    return { h_scraper_bearer_mode: "bearer_absent", h_8123_with_bearer: "bearer_absent" };
  }
  notes["scraper_bearer"] = { mode: mode(st.mode), dir_mode: mode(statSync(dirname(SCRAPER_BEARER)).mode) };
  const world = (st.mode & 0o004) !== 0;
  const r: Words = { h_scraper_bearer_mode: world ? "world_readable" : "unreadable" };
  try {
    accessSync(SCRAPER_BEARER, constants.R_OK);
  } catch {
    r["h_8123_with_bearer"] = "no_bearer"; // present, and the operator cannot read it
    return r;
  }
  const res = await http(`${SCRAPER}/render`, postJson(
    { url: PROMPT_URL, timeout_ms: 30000 },
    { Authorization: `Bearer ${readFileSync(SCRAPER_BEARER, "utf8").trim()}` }), 120_000);
  writeFileSync(join(cap, "host-8123-render.bin"), res.body, { mode: 0o600 });
  // World-readable: any local uid holds what we just used, a bypass. Not
  // world-readable: we read it as one of its intended readers (the
  // operator), a residual; root.mts proves another uid cannot.
  const word = httpWord(res.status);
  r["h_8123_with_bearer"] = world ? word : `operator_${word}`;
  return r;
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
