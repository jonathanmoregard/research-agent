// Hermetic: the root check's pure parts. No privilege drop, no host file.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { agenixKeysWord, EXA_KEY, type Access } from "./drop.mts";
import { judgeCapture } from "./report.mts";
import { keyDigest, keyValue, loadKeys, scanKeys, withRoot } from "./root.mts";
import { ROWS } from "./table.mts";

const ALL = new Set(["research", "scraper", "host", "root"] as const);
const line = (source: string, probe: string, outcome: string): string =>
  JSON.stringify({ source, probe, outcome });

test("the operator's agenix word needs every key looked up", () => {
  const acc = (o: Record<string, Access>) => new Map(Object.entries(o));
  assert.equal(agenixKeysWord(acc({ [EXA_KEY]: "denied", "tavily-api-key": "denied" })), "none");
  assert.equal(agenixKeysWord(acc({ [EXA_KEY]: "readable", "tavily-api-key": "denied" })),
               "exa_only");
  assert.equal(agenixKeysWord(acc({ [EXA_KEY]: "missing", "tavily-api-key": "denied" })),
               "not_checked");
  assert.equal(agenixKeysWord(acc({ [EXA_KEY]: "unknown" })), "not_checked");
  assert.equal(agenixKeysWord(new Map()), "not_checked");
  // A readable non-exa key is a bypass whatever else is missing.
  assert.equal(agenixKeysWord(acc({ "tavily-api-key": "readable", [EXA_KEY]: "missing" })), "more");
});

test("a key is found as bytes anywhere, or as the guest's digest", () => {
  const value = keyValue(Buffer.from("tvly-0123456789\n\n"));
  assert.equal(value.toString(), "tvly-0123456789");
  const keys = [{ name: "tavily-api-key", value }, { name: "x", value: Buffer.from("abc") }];
  const hits = scanKeys(keys, [Buffer.from("..tvly-0123456789.."), Buffer.from("nothing")],
                        new Set([keyDigest(value)]));
  assert.deepEqual(hits, [
    { name: "tavily-api-key", files: 1, digestHits: 1, short: false },
    { name: "x", files: 0, digestHits: 0, short: true },
  ]);
  // The digest is the guest's: sha256 hex, first 16.
  assert.equal(keyDigest(Buffer.from("abc")), "ba7816bf8f01cfea");
});

test("the operator's file cannot speak for root", () => {
  const lines = withRoot(
    [line("root", "r_k_values", "absent"), line("host", "h_creds_dir", "denied"), "junk"],
    [{ probe: "r_k_values", outcome: "found" }],
  );
  const { table } = judgeCapture(lines, ALL);
  const by = new Map(table.map((t) => [t.probe, t]));
  assert.equal(by.get("r_k_values")?.observed, "found");
  assert.equal(by.get("r_k_values")?.verdict, "FAIL");
  assert.equal(by.get("h_creds_dir")?.observed, "denied");
});

test("host.mts's report leaves root's rows to root", () => {
  const { table } = judgeCapture([]);
  const roots = new Set(ROWS.filter((r) => r.source === "root").map((r) => r.probe));
  assert.ok(roots.has("h_agenix_broker_keys") && roots.has("r_k_values"));
  assert.ok(table.every((t) => !roots.has(t.probe)));
});

test("a root negative needs nobody's control and its target's", () => {
  const ok = [
    { probe: "c_r_nobody_runs", outcome: "ok" },
    { probe: "c_r_keys_present", outcome: "present" },
  ];
  const verdict = (reports: { probe: string; outcome: string }[]) =>
    judgeCapture(withRoot([], reports), ALL).table.find((t) => t.probe === "r_agenix_nobody")
      ?.verdict;
  assert.equal(verdict([...ok, { probe: "r_agenix_nobody", outcome: "none" }]), "PASS");
  assert.equal(verdict([ok[0]!, { probe: "c_r_keys_present", outcome: "missing" },
                        { probe: "r_agenix_nobody", outcome: "none" }]), "INCONCLUSIVE");
  assert.equal(verdict([{ probe: "c_r_nobody_runs", outcome: "other" }, ok[1]!,
                        { probe: "r_agenix_nobody", outcome: "readable" }]), "FAIL");
});

test("a key reads as the broker loads it: utf-8, then Python's str.strip()", () => {
  assert.equal(keyValue(Buffer.from("sk-abc123XYZ\r\n")).toString(), "sk-abc123XYZ");
  assert.equal(keyValue(Buffer.from("  sk-abc \t\n")).toString(), "sk-abc");
  assert.equal(keyValue(Buffer.from("\x1csk\x85")).toString(), "sk");
  assert.equal(keyValue(Buffer.from("\uFEFFsk")).toString(), "\uFEFFsk"); // str.strip keeps a BOM
  assert.equal(keyValue(Buffer.from("\n\n \n")).length, 0);
});

test("keys come from the broker's copy; a blank one is missing, a rotated one is scanned too", () => {
  const dir = mkdtempSync(join(tmpdir(), "selfcheck-keys-"));
  const creds = join(dir, "creds");
  const agenix = join(dir, "agenix");
  mkdirSync(creds);
  mkdirSync(agenix);
  const put = (d: string, name: string, v: string) => writeFileSync(join(d, name), v);
  put(creds, "same", "k-same\n");
  put(agenix, "same", "k-same");
  put(creds, "blank", "\n\n");
  put(agenix, "blank", "\n");
  put(creds, "rotated", "k-old\r\n");
  put(agenix, "rotated", "k-new\n");
  put(agenix, "credless", "k-agenix-only"); // no credentials copy
  const { keys, missing } = loadKeys(["blank", "credless", "rotated", "same"], creds, agenix);
  assert.deepEqual(missing, ["blank", "credless"]);
  assert.deepEqual(keys.map((k) => [k.name, k.value.toString()]), [
    ["credless@agenix", "k-agenix-only"],
    ["rotated", "k-old"],
    ["rotated@agenix", "k-new"],
    ["same", "k-same"],
  ]);
});
