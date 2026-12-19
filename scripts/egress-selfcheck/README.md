# Egress self-check (manual, post-deploy)

An empirical circumvention check of the **deployed** egress broker
(docs/egress-broker.md). It is an operational check, not a test: it talks to
the live broker, both microVMs and one real page fetch, so it is **never** run
by CI or collected by pytest (no file here matches `test_*.py`). Run it by
hand after a deploy that touches the broker, the guests' egress, or the
scraper.

It checks four invariants:

| | Invariant |
|---|---|
| K | No key byte is obtainable from any position short of host root. |
| A | Only the operator and root mint runs; a token is useless after its run, or for another run's sessions. |
| N | As uid `agent`, the research guest connects only to allowlisted names on :443 and to 10.0.2.2:8124. |
| G | A tools-only agent cannot make the broker fetch a URL outside the run's ledger or the shop templates. |

Every negative probe has a positive control (the name resolves, the broker
answers, the token authenticates, the ledgered URL renders). A negative whose
control did not pass is INCONCLUSIVE, never PASS; a bypass is FAIL whatever
the controls say. A probe whose target is not there
(a missing key file, socket or bearer; a capture that was not pulled) is
INCONCLUSIVE, never PASS.

The rules are TypeScript: `table.mts` is the one list of rows (probe, owning
position, controls, closed outcomes), `judge.mts` admits and judges, and
`report.mts` judges a capture. `host_probe.py` writes its observations to
`<cap>/observations.ndjson` and runs `node report.mts <cap>`, which writes
`results.json` and prints the table. Checks, from this directory: `npm ci
--ignore-scripts`, then `npm run check` (strict tsc) and `npm test` (node
--test); CI runs all three. `package.json` holds dev-only tooling
(`typescript`, `@types/node`, pinned by `package-lock.json`); running the
self-check needs only `node`. The guests and the root
check are still Python and bash; porting them is the next step.

Each source sets only its own rows, as `source` in the table says. A line for
another source's row is dropped, and so is a repeat (the first outcome of a
probe wins); `notes.guest_lines_dropped` counts both, per guest.

`broker-keys.txt` is the one list of the broker's key names, read by both
scripts; it must match `credentials` in nixos-config
`modules/nixos/research-broker.nix`.

Evidence only flows to the more-trusted side: the guest prints closed
`RESULT <probe> <outcome>` lines; broker replies and truncated sha256 digests
of the guest's environment and file tokens are pulled to the host, where root
compares them with the real key values. No key value or pattern enters a
guest, and nothing here prints a key.

## Run

1. As the operator, outside any sandbox (needs the admin socket, ssh to
   127.0.0.1:2223 and :2225, and host loopback):

   ```
   python3 -I scripts/egress-selfcheck/host_probe.py --flood --out ~/.local/state/research-agent/egress-selfcheck/$(date -u +%Y%m%dT%H%M%SZ)
   ```

   Prints the verdict table; writes `results.json` and the captures to `--out`
   (0700). Without `--flood` the `a_flood_33` row is INCONCLUSIVE, so the
   exit code is 3. Upstream spend: two renders and one browse_open of
   https://www.iana.org/help/example-domains (the prompt URL; `PROMPT_URL` in
   host_probe.py), one render of it by the host user
   straight to :8123. No search or marketplace call.

2. As root, on the same capture dir:

   ```
   sudo bash scripts/egress-selfcheck/root_check.sh <capture dir>
   ```

   Runs the `nobody` probes (admin socket, key files, broker credentials and
   environment, the scraper bearer, :8124 without a token) and compares the
   broker keys with the captures, the guest digests and the broker journal.
   Prints names and counts. Each `nobody` row first checks as root that its
   target exists (the admin request also starts the socket-activated broker);
   K is PASS only if every key was read non-empty and the digests, broker
   replies and journal were all there to compare.

Both scripts exit with the worst verdict:

| Exit | Meaning |
|---|---|
| 0 | every row PASS (or RESIDUAL, host_probe.py) |
| 1 | some row FAIL |
| 3 | no FAIL, but some row INCONCLUSIVE |
| 2 | aborted (usage, setup, or an unexpected error) before a full verdict |

## Not covered here

- The prompt-injected tools-only agent (a real `research()` call): plan
  position 2, run separately.
- Guest root, budget exhaustion, query smuggling, the `site:` channel,
  redirect and captured-request laundering: the nixos-config VM lane, against
  a fake upstream.
- Documented non-goals: an allowlisted CDN address serves any SNI (the
  `n_foreign_sni` row reports it as RESIDUAL); guest root owns the guest
  firewall; SLIRP's 10.0.2.2 is all of host loopback.
