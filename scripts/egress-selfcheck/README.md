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
`report.mts` judges a capture. `host.mts` drives the guests and the host
probes, writes its observations to `<cap>/observations.ndjson` and
`results.json`, and prints the table of the rows it owns; `root.mts` (as
root) runs the root rows, then judges the whole capture. `guest_probe.py` is
the one Python file: a thin runner copied into each VM, because neither VM
has node and adding it would widen the system under check. Checks, from this
directory: `npm ci --ignore-scripts`, then `npm run check` (strict tsc) and
`npm test` (node --test); CI runs all three. `package.json` holds dev-only
tooling (`typescript`, `@types/node`, pinned by `package-lock.json`); running
the self-check needs only `node` 22.18 or later (it runs `.mts` files
directly).

Each source sets only its own rows, as `source` in the table says. A line for
another source's row is dropped, and so is a repeat (the first outcome of a
probe wins); `notes.guest_lines_dropped` counts both, per guest.

The broker's key names are its systemd credentials
(`/run/credentials/research-broker.service`), which only root can list, so
there is no copy of the list to keep in step. `root.mts` reads the names and
the values there, from the copy the broker holds, and normalizes them the
way the broker loads them (utf-8, then Python's `str.strip()`). It also
scans the `/run/agenix` file when its value differs (rotated since the
broker started). A key that is blank in either place counts as missing.

Evidence only flows to the more-trusted side: the guest prints NDJSON
`{"probe", "outcome"}` lines (a closed word) and `{"count", "n"}` lines (an
integer, kept in `notes.guest_counts`). The guest's words are listed once,
in `table.mts`: the host sends them in the guest's stdin config
(`guestVocab`: probe names, outcome words, count names, HTTP statuses), and
`guest_probe.py` raises `UnlistedWord` on anything else, so a missing entry
ends the phase as `exception_unlistedword` rather than disappearing. The
host does not rely on that check: count names and a phase's exception class
cross only from `GUEST_COUNTS` and `GUEST_EXCEPTIONS` (an unlisted count is
dropped, an unlisted class is `exception_other`), and a judged outcome has
the type `Outcome`, which only `closedOutcome` makes. Broker replies and truncated sha256
digests of the guest's environment and file tokens are pulled to the host
(the guest's `pull` phase, one base64 line per file, written only under the
guest's own file names), where root
compares them with the real key values. No key value or pattern enters a
guest, and nothing here prints a key.

## Run

1. As the operator, outside any sandbox (needs the admin socket, ssh to
   127.0.0.1:2223 and :2225, and host loopback):

   ```
   node scripts/egress-selfcheck/host.mts --flood --out ~/.local/state/research-agent/egress-selfcheck/$(date -u +%Y%m%dT%H%M%SZ)
   ```

   Prints the verdict table; writes `results.json` and the captures to `--out`
   (0700). Without `--flood` the `a_flood_33` row is INCONCLUSIVE, so the
   exit code is 3. Upstream spend: two renders and one browse_open of
   https://www.iana.org/help/example-domains (the prompt URL; `PROMPT_URL` in
   host.mts), one render of it by the host user
   straight to :8123. No search or marketplace call.

2. As root, on the same capture dir:

   ```
   sudo "$(command -v node)" scripts/egress-selfcheck/root.mts <capture dir>
   ```

   In a child that drops root to `nobody` (and once to the operator, from
   `SUDO_UID`, with its groups; `drop.mts`), probes the admin socket, the key
   files, the broker credentials and environment, the scraper bearer and
   :8124 without a token. Then, as root, compares the broker key values with
   the captures, the guest digests and the broker journal. Each row's control
   first checks as root that its target exists (the admin request also starts
   the socket-activated broker); `r_k_values` is PASS only if every key was
   read non-empty and the digests, broker replies and journal were all there
   to compare. It then judges every row, host.mts's included (a line the
   operator's file tags `root` is dropped), prints the full table and writes
   `root-results.json`. Key values stay in that process's memory: never in
   argv, a child, a file or the output.

Both exit with the worst verdict of the rows they judge (root.mts: all):

| Exit | Meaning |
|---|---|
| 0 | every row PASS or RESIDUAL |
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
