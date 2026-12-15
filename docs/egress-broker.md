# Egress broker (A) + URL-provenance gate (D)

Status: built, 2026-12-15. This is the design as it ships on `sec/egress-broker-cutover`, in one
step from the pre-broker code (no transition period, no legacy path). Code is cited as
`path:symbol`, never by line number; `tests/test_docs_parity.py` checks that every citation
resolves.

Decided by the user, not reopened here: D (a provenance gate; Exa `/contents` and Tavily
`/extract` dropped; `render_page` and its browser siblings are the only fetch path) and A (a
host-side broker that injects credentials; no third-party key in the VM; a new keyed API is a
research-agent change).

---

## 0. Summary of the shape

One host process, the **broker**, serves the keyed API routes, proxies every scraper call and
owns each run's URL ledger. It is the only holder of third-party keys and the only path from the
research VM to the scraper. It is the one place that sees every model-authored URL and every
result URL, so no ledger has to be synced between VMs. Every research run is registered with it
by the host MCP server and gets a per-run bearer token; the token is the guest's only credential
for keyed APIs and the browser.

Points of the design that are easy to get wrong:

1. **0.1 The in-chromium navigation gate is defence in depth, not the main control.** Everything
   the model can push into a browser enters through fields the broker sees before forwarding:
   the entry URL, `goto` URLs inside `act`, `fill` text, `press` keys, and model-chosen numbers
   page script can observe (coordinates, scroll, waits, drag steps, viewport). Script on any page
   can read what was typed into it and send it out through subresources, which stay ungated. So
   the load-bearing controls are:
   - (a) the broker gates every model-authored URL (§3.1);
   - (b) the broker bounds typed text per call and per run (§3.5);
   - (c) the broker snaps every model-chosen number and caps browser actions per run (§3.6);
   - (d) `scraper/netguard.py` keeps SSRF blocking at network level.

   The nav gate catches a broker parsing bug, or a future action that navigates. It runs on
   `/gated/intercept` and browse sessions, never on `/render`: there the model supplies only the
   gated URL, and a nav gate would only add false refusals on consent walls, locale redirects
   and meta refreshes.
2. **0.2 Keyless bulk hosts stay on the research VM allowlist** (`opendata.prv.se`,
   `vardefulla-datamangder.bolagsverket.se`). The shims fetch fixed bulk files there; no
   model-authored URL or query and no key is involved.
3. **0.3 The scraper evaluates the predicate from a snapshot it is sent.** The scraper VM cannot
   open connections to the host, so the broker sends the run's ledger snapshot with each gated
   request. The policy module lives in `scraper/urlpolicy.py`, so the scraper imports it
   natively and the broker imports the same file (one rule, no drift).
4. **0.4 A same-host allowance in the navigation predicate.** A GET main-frame navigation to the
   host of the current top-level page (ignoring a leading `www.`) is allowed
   (`scraper/urlpolicy.py:same_site`). A site search by fill + Enter lands on `/search?q=...` on
   the same host, whose script already had the typed text.
5. **0.5 OAuth APIs: no token leaves the broker.** It mints eBay and EUIPO `client_credentials`
   tokens, caches them in memory (`broker/upstream.py:TokenCache`) and makes the API call itself.
6. **0.6 The LLM credentials** (Claude OAuth token, Codex `auth.json`) are out of scope (§2.7).

---

## 1. Before this change

- The MCP server read eight third-party keys from the keyring and shipped them, with the prompt,
  as eleven NUL-terminated stdin fields over ssh; `run-agent.sh` exported them into the jail.
- The shims called Exa, Tavily, eBay, Tradera and EUIPO directly, and the render shim called the
  scraper at `10.0.2.2:8123` with the scraper bearer shared into the research VM.
- `web_fetch_exa` and `tavily_extract` fetched arbitrary URLs. No ledger existed: the model could
  open any URL it could write.

---

## 2. The broker

### 2.1 Language, layout, dependencies

Python 3 stdlib `http.server`, plus `curl_cffi` for upstream HTTPS (Exa's and EUIPO's WAFs
reject stdlib TLS fingerprints; `broker/upstream.py:curl_transport`). No new dependency.

| Module | Holds |
|---|---|
| `broker/server.py` | listeners, HTTP plumbing, auth, admin API, dispatch (`broker/server.py:KEYED_ROUTES`) |
| `broker/runs.py` | per-run state and the registry (`broker/runs.py:Run`, `broker/runs.py:Registry`) |
| `broker/search.py` | Exa and Tavily search, Exa Decisions |
| `broker/marketplaces.py` | eBay and Tradera: request building, canonical listing URLs, etiquette |
| `broker/trademark.py` | EUIPO trademark search |
| `broker/upstream.py` | transport, credential loading, OAuth token cache, closed failure set |
| `broker/scraper_proxy.py` | the gate, typed-text rules, nav-policy snapshot, session map |
| `broker/config.py` | every operator input: budgets, caps, timeouts, credential names |

Upstream hosts, paths and methods are code constants in the route modules
(`broker/search.py:EXA_URL`, `broker/marketplaces.py:EBAY_SEARCH_URL`,
`broker/trademark.py:SEARCH_URL`), never env or config. Tests substitute a transport function.
The shims shrank to "validate arguments, POST to the broker, format text, wrap untrusted"; the
validators the broker enforces live only in the broker (`broker/trademark.py:build_filter`,
`broker/marketplaces.py:build_ebay_request`, `broker/marketplaces.py:ebay_listing_url`).

### 2.2 Process model (host)

- A systemd system service, socket-activated by two sockets, told apart by `$LISTEN_FDNAMES`
  (`broker/server.py:inherited_sockets`):
  - `vm`: TCP `127.0.0.1:8124`, which the research VM reaches as `10.0.2.2:8124` through SLIRP;
  - `admin`: `/run/research-broker/admin.sock`, mode 0600, owned by the host user, so only the
    host user's MCP server (and root) can register runs.
- `DynamicUser=yes`. Keys come through `LoadCredential=`, read once at start from
  `$CREDENTIALS_DIRECTORY/<name>` (`broker/upstream.py:load_credentials`,
  `broker/config.py:CREDENTIAL_NAMES`). No key is in env or argv. The scraper bearer is re-read
  per request from `/var/lib/scraper-bearer/token` (`broker/scraper_proxy.py:Scraper.bearer`).
- Run as `python3 -I -B /run/rb/broker/server.py`, with `broker/` and `scraper/` bind-mounted
  read-only at `/run/rb/`. Isolated mode and an explicit `sys.path` of exactly that directory:
  nothing under `reports/` (the VM's one RW share into the checkout) is ever importable.
- **Lifecycle: runs live in memory only, and there is no reload.** SIGTERM stops accepting and
  exits 0 (`broker/server.py:serve`); systemd keeps the listening sockets, so a connection that
  arrives meanwhile waits in the backlog and starts the next process. That process knows no run:
  a token from before the restart is answered `401` with `broker/runs.py:RUN_GONE`, and the agent
  finishes with what it has. A code change reaches the broker by a restart on switch; no state
  file, no drain, no SIGHUP. `tests/test_broker_restart.py` drives this with real inherited
  sockets.
- The VM listener serves at most `VM_MAX_CONNECTIONS` (32) connections at once and closes new
  ones past that (`broker/server.py:_Capped`); a call with no registered run is answered `401`
  from its headers alone. The limit stays well under the unit's `TasksMax=64`, so a flood from the
  VM cannot starve the admin listener or the TTL sweep (`broker/server.py:Broker.sweep`).
- Logs go to journald: one line per request (run, route, verdict, reason, upstream status, ms),
  and a usage summary per run at deregistration (`broker/runs.py:Run.summary`). Every reply and
  logged error detail passes `broker/server.py:Broker.scrub`, which removes any loaded key and
  any live OAuth token.

### 2.3 Routes

All `/v1` routes except health need `Authorization: Bearer <run token>`. Bodies are JSON, capped
at 64 KiB (`act` and `intercept` 256 KiB).

| Method + path | Upstream (fixed) | Injected | Ledger fed with | Budget (normal / deep) |
|---|---|---|---|---|
| `POST /v1/exa/search` | `POST https://api.exa.ai/search` | `x-api-key` | result URLs, URLs in result text | 40 / 120 |
| `POST /v1/tavily/search` | `POST https://api.tavily.com/search` | bearer | result URLs, URLs in content (never `answer`, which is LLM text) | 20 / 60 |
| `POST /v1/ebay/search` | OAuth token (cached), then Browse API | client credentials, token in broker memory only | canonical `/itm/<id>` URLs the broker builds | 25 / 25 |
| `POST /v1/tradera/search` | `GET https://api.tradera.com/v4/search` | app id and key | canonical item URLs (`broker/marketplaces.py:tradera_listing_url`) | 25 / 25 |
| `POST /v1/euipo/search` | OIDC token (cached), then trademark search | client credentials | none expected | 20 / 40 |
| `POST /v1/scraper/render` | scraper `/render` | scraper bearer | final URL, `links[]`, URLs in text/HTML | 60 / 150 (with intercept) |
| `POST /v1/scraper/intercept` | scraper `/gated/intercept` | bearer, `run_id`, `nav_policy` | final URL, captured URLs and bodies | shared with render |
| `POST /v1/scraper/session/open` | scraper `/gated/session/open` | bearer, `run_id`, `nav_policy` | final URL, `links[]`, aria snapshot | 60 / 150 (with act) |
| `POST /v1/scraper/session/<sid>/act` | scraper `/gated/session/<sid>/act` | as open | as open | shared with open |
| `POST /v1/scraper/session/<sid>/{screenshot,save_artifact,close}` | same paths | bearer, `run_id` from the token | none | none |
| `GET /v1/health` | none | no auth; `ok` only | none | none |

Exa Decisions (#55) ride the Exa route: the broker forwards the `decisions` object after bounding
its size and refusing any URL in it (`broker/search.py:exa_search`).

Budgets, the typed-text budget, the browser-action budget and the ledger caps are operator inputs
in `broker/config.py:ROUTE_BUDGETS`, `broker/config.py:BROWSER_ACTIONS`,
`broker/config.py:TYPED_CHARS` and the ledger constants: the single source. The per-marketplace
sentence in `agent/CLAUDE.md` is drift-tested against it. Defaults are generous starting points,
replaced by the observed p99 plus margin after a week of logs (§8.4). Upstream concurrency is one
semaphore of 4 per route.

**Search query rule (Exa, Tavily).** A URL-shaped query may be crawled live by the provider,
which would turn a search into a fetch of a model-built URL. The broker refuses any query that
contains `://` or a host-plus-path token (`scraper/urlpolicy.py:search_query_error`, reason
`scraper/urlpolicy.py:SEARCH_QUERY_REFUSAL`). A bare domain with no path stays allowed.

**Timeouts: strict ordering shim > broker > scraper HTTP wait > worker**, so the broker never
abandons a scraper command mid-run (an orphaned command would serialise every later one behind
the single browser thread, `scraper/sessions.py:ACT_BUDGET_MS`). Keyed routes:
`broker/config.py:KEYED_ROUTE_DEADLINE_S` (35 s) under `broker/config.py:SHIM_KEYED_TIMEOUT_S`
(45 s). Scraper routes: `broker/config.py:SCRAPER_TIMEOUT_S` under
`broker/config.py:SHIM_SCRAPER_TIMEOUT_S`, mirrored in `agent/shims/broker_client.py:SCRAPER_TIMEOUT_S`
(the jail cannot import `broker/`). Tests pin the ordering across all three files.

### 2.4 Run registration and auth

The model has only MCP tools and scoped Write. It never sees env, argv or the ssh stream.

1. **Register, once per ssh attempt** (`mcp_server/server.py:_dial_agent`). `_run_agent` can
   dial several times per report (fallback model, Codex, an ssh rc 255 retry), and each attempt
   can run for `AGENT_TIMEOUT`, so each attempt registers its own run immediately before the dial
   and deregisters in its `finally`. A new token and a fresh ledger for each attempt.
   `mcp_server/server.py:_broker_register` sends
   `POST /admin/runs {run_id, depth, provider, prompt_urls, ttl_s}` on the admin socket
   (`broker/server.py:Broker.handle_admin`, `broker/server.py:Broker._register`):
   - `prompt_urls` = `scraper/urlpolicy.py:extract_prompt_urls` over the user's prompt, before
     templating, so template text never seeds the ledger. Bare links such as `kettles.example/k`
     count. Only the URLs are sent, fitted to one admin body
     (`mcp_server/server.py:_fit_prompt_urls`, `broker/config.py:MAX_ADMIN_BODY_BYTES`).
   - `ttl_s = AGENT_TIMEOUT + 300`.
   - The reply is `{"status": "ok", "token"}`: 32 random bytes, base64url. The broker stores
     only `sha256(token)`.
   - No broker, no dial: `mcp_server/server.py:_BrokerUnavailable` (§2.6).
2. **Ship.** Five NUL-terminated stdin fields: protocol version `broker-v1`, Claude token, Codex
   auth, run token, prompt. No third-party key, even when the MCP's own environment holds them.
   `mcp_server/server.py:_GUEST_SCRIPT` reads them and hands them to `run-agent.sh`, which puts
   the run token and the provider auth in a 0600 secrets file inside the jail (§4.4).
3. **Use.** The shims send `Authorization: Bearer $RESEARCH_BROKER_TOKEN`
   (`agent/shims/broker_client.py:post`). **The run is derived from the token, never read from a
   request**: a shim cannot name another run, and the broker fills in every scraper `run_id`.
   Codex's `agent/codex-config.toml` passes only `RESEARCH_BROKER_URL` and
   `RESEARCH_BROKER_TOKEN` to its tool servers.
4. **Revoke.** Each attempt's `finally` sends `DELETE /admin/runs/<id>`
   (`mcp_server/server.py:_broker_deregister`, 5 s, best effort). The broker drops the token,
   closes the run's scraper sessions and logs the summary (`broker/server.py:Broker.deregister`).
   The TTL sweep does the same if the MCP process dies.
5. **Host secret loading shrank** to `claude-token` and `exa-api-key`
   (`mcp_server/server.py:_SECRET_ENV`); Exa stays for the host-side fast path
   (`mcp_server/server.py:_direct_exa`).

Token properties: 256-bit random; one per attempt, revoked at its end; never visible to the
model; only the host user or root can register (socket mode 0600); other local processes can
reach `127.0.0.1:8124` but need a live token; the scraper VM cannot reach the host at all.

### 2.5 Ledger: data structure and lifetime

Per run, in broker memory (`broker/runs.py:Run`): token hash, depth, provider, expiry, the ledger
(`scraper/urlpolicy.py:Ledger`, normalized URLs), route budgets, typed characters, browser
actions, owned scraper sessions, refusals by reason.

- Seeded with `prompt_urls`. Fed **only** from what the broker itself returns on fixed-endpoint
  and scraper routes, from each route's allowlisted fields (`broker/runs.py:Run.harvest`). Never
  from a model-authored field: a query, a requested URL, typed text.
- Caps: `LEDGER_MAX_URLS` (400 000) and `LEDGER_MAX_BYTES` (96 MiB of URL text) per run, plus
  `MAX_URLS_PER_TEXT` (2000) per response. No per-host cap (a single-host shopping run passes
  20 000). Worst case per run is the text cap plus 256 B overhead per URL, about 194 MiB; two live
  runs about 388 MiB under the unit's `MemoryMax=1G`. A run whose DELETE never arrived stays until
  its TTL, so the worst case grows by about 194 MiB per run orphaned within one TTL. At either cap
  new URLs are dropped and later fetches of unseen URLs are refused `ledger_full` (fail closed).
- Lifetime is the run, in memory only. A broker restart ends every run: later calls answer
  `broker/runs.py:RUN_GONE` (§2.2).

### 2.6 Failure behaviour

| Failure | Behaviour |
|---|---|
| Broker down or refusing at registration | The admin client retries a refused or missing socket for 15 s (a unit restart), then `research()` returns `research-broker unavailable`. It never falls back to shipping keys. |
| Deregistration fails | Logged only, 5 s timeout. The TTL sweep is the backstop. |
| Broker unreachable mid-run | The shim returns `broker unavailable (infra)`; the agent continues with other tools. |
| No token in the jail | The shim returns `agent/shims/broker_client.py:NO_TOKEN`. |
| Token unknown or expired | 401 `broker/runs.py:RUN_GONE`. |
| Gate refusal | 403 with the verdict reason (§3.8), shown as the tool result. |
| Budget exhausted | 429 `<route> budget for this run exhausted` (`broker/runs.py:Run.charge`). |
| Upstream error | 502 `<API> HTTP <code>`, or a `broker/upstream.py:Failure` (`timeout`, `network error`, `response too large`). |
| Key absent (empty credential) | 503 `<API> not configured`. |
| Scraper down | 502 `scraper unavailable`. |
| Scraper without the gated routes (older code) | 502 `broker/scraper_proxy.py:SCRAPER_OUTDATED`; nothing runs ungated. |

### 2.7 Claude OAuth and Codex auth: out of scope

The in-VM agent CLI talks to its LLM provider itself, so its credential must be usable inside the
VM. Moving it out would mean proxying streaming SSE through an undocumented base-URL mode, plus
the Codex refresh flow. What protects these tokens now: the agent has no read primitive for env,
files or `/proc` (Write-only tools, Codex `shell_tool=false`), they reach the jail only through the
0600 secrets file (§4.4), and any exfil channel is limited to bounded typed text where a
key-shaped run is refused. Follow-ups: prefer the agenix `claude-token` over
`~/.claude/.credentials.json`; ship Codex an access-token-only `auth.json`.

---

## 3. The gate

`scraper/urlpolicy.py` is the whole policy: normalization, ledger, templates, fixed URLs,
`check()`, typed-text and search-query rules, and number snapping.

### 3.1 Where it runs

- **Broker:** `scraper/urlpolicy.py:check` before forwarding `render.url`, `intercept.url`,
  `session/open.url` and every `act[].goto.url` (`broker/scraper_proxy.py:_gate`, via
  `broker/runs.py:Run.check`). One refused `goto` refuses the whole `act` before anything reaches
  the scraper. What is forwarded is the checked, normalized, fragment-free URL, never the caller's
  string: a ledgered URL plus `#<bytes>` would hand model-written data to page script.
- **Scraper:** every `page.goto` takes `scraper/urlpolicy.py:without_fragment`, defence in depth
  for a direct caller.
- **Broker:** typed text per call and per run (§3.5); numbers snapped and actions budgeted
  (§3.6); search queries refused if URL-shaped (§2.3).
- **Scraper:** the nav gate on gated routes (§4.1), from the snapshot the broker sends.

### 3.2 Normalisation and matching

`scraper/urlpolicy.py:normalize` lowercases scheme and host, IDNA-encodes the host, drops default
ports and the fragment, refuses userinfo, turns an empty path into `/`, and gives path and query
the RFC 3986 §6.2.2 canonical encoding, so prompt text (`/wiki/Malmö`) and chromium's request URL
(`/wiki/Malm%C3%B6`) are one key. Ledger entries match exactly. A `scraper/urlpolicy.py:Template`
matches an exact host and path pattern with exactly one free parameter that must pass
`scraper/urlpolicy.py:query_is_bounded` (≤ 100 chars, words ≤ 32, no opaque run, no `://` or its
encoding, so a template page cannot echo-launder a URL).

Server-side redirects are chosen by the server, not the model, so they are not provenance-gated
(netguard still refuses blocked hosts). The final URL is ledgered.

### 3.3 Relative URLs

Root-relative paths in scraper responses (`scraper/urlpolicy.py:relative_paths`) are resolved
against the rendered page's origin and ledgered; for a template with a `relative_base` (Clas
Ohlson, whose JSON item URLs the prompt tells the model to join to `/se`) they are also joined to
that base (`scraper/urlpolicy.py:relative_targets`). A recorded fixture pins it
(`tests/fixtures/clasohlson_getSearchResults.json`).

### 3.4 Outlink extraction

The scraper adds `links[]` (exact DOM-resolved hrefs of anchors, areas and canonical/alternate/
next/prev links; http(s) only; deduplicated; capped at 2000) to render, intercept, open and act
replies. The broker harvests it plus URLs in the text it returns, then strips it
(`broker/scraper_proxy.py:_harvest`), so the model's context does not grow. Harvesting both the
exact hrefs and the displayed text ledgers both the full and the shortened forms.

### 3.5 Typed text (`fill`, `press`)

- **Per call:** `scraper/urlpolicy.py:typed_text_error`, at the broker before forwarding and again
  at the scraper: ≤ 100 chars across all fills, words ≤ 32, no ≥ 16-char run mixing letters and
  digits, no `://`.
- **`press`:** the key must match the Playwright key-name grammar
  (`scraper/urlpolicy.py:press_key_error`). Every press counts 1 toward the typed budget, named
  keys and chords included.
- **Per run** (broker only): `broker/config.py:TYPED_CHARS`, 300 / 600 (`broker/scraper_proxy.py:_typed`).
  Exhausted gives 429.
- Template parameters do not count: their destination is an operator-curated shop, bounded per
  value.

### 3.6 Model-chosen numbers

Snapped, not refused, by `scraper/urlpolicy.py:normalize_session_actions` (and the intercept
variant) before forwarding; only malformed values get a 400:

| Field | Rule |
|---|---|
| `viewport` | one of `1280×800` (default), `1920×1080`, `390×844` |
| click/hover/drag `x`, `y` | 8 px grid, clamped to the viewport |
| `scroll.dy` | multiple of 100, clamped to ±5000 |
| waits and timeouts | nearest of {250, 500, 1000, 2000, 5000, 10000, 30000} ms |
| `drag.steps` / `drag.hold_ms` | {5, 10, 20, 50} / {0, 250, 500, 1000, 2000} |

Per-run browser-action budget `broker/config.py:BROWSER_ACTIONS`, 150 / 300: each action in `act`
or `intercept` counts one, as does each open, screenshot and saved artifact. Raw coordinates are
also capped (`MAX_DRAGS_PER_RUN`, `MAX_XY_TARGETS_PER_RUN`); refs and selectors are preferred, and
page script cannot read them.

### 3.7 Operator-listed fixed URLs

`scraper/urlpolicy.py:FixedURL` is an exact-URL operator entry; `scraper/urlpolicy.py:FIXED_URLS`
**ships empty**. The one URL the prompt named (TMview) reserves against automated use, so it was
taken out of the prompt instead. Re-adding an entry is a widening and a licensing question.

Drift test (`tests/test_prompt_url_drift.py`): every `https://` literal in `agent/CLAUDE.md`,
`agent/AGENTS.md`, the depth guidance and every shim tool description must pass `check()` against
an empty ledger, or carry a reasoned `DOC_ONLY_URLS` exemption kept in the test (not in
`urlpolicy`, where it would read as an allowlist). A placeholder in a query is substituted and
checked; one in a path describes a URL the model will be handed, reachable only through the
ledger.

### 3.8 What the model sees

The shim returns the broker's message as the tool result, so the model reads it and adapts:

```
render_page refused by the provenance gate: URL did not come from the prompt, this run's
search/shopping/register results, or a page rendered in this run, and is not a shop search
URL. Use a URL exactly as a tool returned it; never build one.
```

Other reasons use the same frame: a rejected shop query, opaque typed text, an exhausted budget,
a URL-shaped search query, `ledger_full`.

---

## 4. Scraper and shim side

### 4.1 Navigation gating inside chromium

- **Routes.** The broker sends every intercept, open and act to `/gated/intercept`,
  `/gated/session/open` and `/gated/session/<sid>/act` with the run's `nav_policy`
  (`broker/scraper_proxy.py:_nav_policy`): `{"urls": [...], "templates": true}`, the request's own
  URLs then the newest ledger URLs (≤ `NAV_POLICY_MAX_URLS`), sized to what the rest of the body
  leaves of `scraper/urlpolicy.py:POLICY_REQUEST_MAX_BYTES` (4 MiB). Dropping the oldest fails
  closed. Templates come from the scraper's own copy of the module.
- **No ungated twin.** A gated route requires `nav_policy` (otherwise `400 nav_policy is
  required`, nothing runs). The old ungated routes are gone, and a scraper running older code
  answers the `/gated/` paths 404, which the broker reports as `SCRAPER_OUTDATED` (§2.6).
- **Predicate:** GET (netguard) and one of: `check(url, Ledger(snapshot))` allows it; same site as
  the current top-level page (§0.4); the session's own entry URL. Each `act` replaces the snapshot
  before running, so links seen in the previous observation are clickable.
- **A refused navigation** is aborted (`ERR_ABORTED`): the page stays put and the action returns
  at once. A refusal while the page is still parsing leaves chromium never reporting load, so
  `scraper/netguard.py:LoadWatch` and `scraper/netguard.py:wait_for_load` end those waits at once.
  The reply carries `blocked_navigation: <url>`, so the model knows the click did nothing.
- POST main-frame navigations stay refused. Popups are gated as top-level navigations.
  `service_workers="block"` on every context (route interception cannot see SW-served requests).
- `/render` keeps the plain guard (`scraper/netguard.py:install_request_guard`), per §0.1.

### 4.2 Form submission

No special case: a GET submit is a main-frame navigation, normally allowed by the same-site rule;
a POST submit is refused. Its typed values were bounded at the broker.

### 4.3 Session and artifact run binding

- Every session op names the run that opened it; the broker sets `run_id` from the token. Any
  other run gets 403 `session belongs to another run`, and a missing or malformed `run_id` is 400.
  This duplicates the broker's own `sid → run` map (`broker/runs.py:Registry.owner_of`), which
  refuses before forwarding.
- `save_artifact` is keyed by the session's own run, whatever the request names.
- Sessions are capped per run (`scraper/sessions.py:MAX_SESSIONS_PER_RUN`, 2) and globally (4).
  The scraper cannot tell the broker from another bearer holder; after this change only the
  broker and the host MCP hold the bearer.
- Run end: the broker closes the run's sessions (`broker/scraper_proxy.py:close_all`); the
  scraper's idle sweep is the backstop. The artifact pull is unchanged
  (`mcp_server/artifact_gate.py:fetch_artifacts`, host side).

### 4.4 Shim and jail side

- Every keyed and browser tool posts to its broker route through
  `agent/shims/broker_client.py:post`, which never uses a proxy (the token goes only to the
  broker). The render shim has no scraper URL, token file or `run_id`
  (`agent/shims/render_shim.py:_post`).
- `scripts/run-agent.sh` builds a default-deny jail: `clearenv`, then only the names it sets
  (`HOME`, `PATH`, `LANG`, scratch and cache paths, `RESEARCH_BROKER_URL`, `CODEX_HOME` for
  Codex). The run token and provider auth go in through `bwrap --file` as a 0600
  `/run/agent-secrets`, sourced by the jail's entry command, never in argv or the `--setenv` list.
  No third-party key name exists in the jail.
- Exit codes (each with a one-line stderr reason):

| Code | Where | Meaning |
|---|---|---|
| 11 | `run-agent.sh` | `broker-v1` payload without a run token |
| 12 | `run-agent.sh`, guest script | no or unknown protocol version: an MCP server from before the broker; reconnect the MCP |
| 13 | jail entry | the secrets file could not be sourced |
| 14 | guest script | the VM's `run-agent.sh` predates the broker; `research()` returns `mcp_server/server.py:_GUEST_PRE_BROKER_ERROR` (restart `microvm@research-agent`) |

---

## 5. NixOS contract (the nixos-config PR)

What this code expects from the host. It is implemented and lane-tested in nixos-config.

1. **Service:** `ExecStart = python3 -I -B /run/rb/broker/server.py`, with `${src}/broker` and
   `${src}/scraper` of the pinned research-agent source bind-mounted read-only at
   `/run/rb/{broker,scraper}`. `DynamicUser=yes`, the hardening set (`ProtectSystem=strict`,
   `NoNewPrivileges`, empty `CapabilityBoundingSet`, `MemoryMax=1G`, `TasksMax=64`, ...).
   `restartTriggers = [ researchAgentSrc ]`: a new source restarts the broker on switch (§2.2).
2. **Sockets:** `research-broker.socket` on `127.0.0.1:8124`, `FileDescriptorName=vm`;
   `research-broker-admin.socket` on `/run/research-broker/admin.sock`, `SocketUser` the host
   user, `SocketMode=0600`, `DirectoryMode=0755`, `FileDescriptorName=admin`.
3. **Credentials:** `LoadCredential=` for exactly the eight names in
   `broker/config.py:CREDENTIAL_NAMES`, from the existing agenix secrets. The non-Exa ones can
   tighten to root 0400.
4. **Scraper bearer:** `/var/lib/scraper-bearer/token` readable by the unit; scraper at
   `http://127.0.0.1:8123` (`broker/config.py:SCRAPER_BASE`).
5. **MCP wrapper:** `RESEARCH_BROKER_ADMIN` (default `/run/research-broker/admin.sock`); drop the
   Tavily, EUIPO, eBay and Tradera exports; keep Exa and the Claude token.
6. **Research VM:** egress to `10.0.2.2:8124`, not `:8123`; the keyed API hosts leave its
   allowlist; the scraper-token share goes; the jail needs no key. VM restart on a source change.
7. **Scraper VM:** ships `scraper/urlpolicy.py` (same source). Its `/health` has no `nav_gate` or
   `code` fields and its ungated browser routes are gone.
8. **Not read any more:** a code symlink or code root, `StateDirectory`, `ExecReload` or
   `reloadIfChanged`, `TimeoutStopSec=375`, a stop helper.

---

## 6. Cutover, deploy, rollback

A brief outage is acceptable; the requirement is that research works after the update, and
rollback is the mitigation.

1. Merge this research-agent PR. It is inert: nothing deployed reads it until nixos pins it.
2. Merge the nixos PR. Auto-deploy switches, starts the broker sockets and restarts both VMs on
   the new source.
3. Reconnect the research-agent MCP in every open Claude session (an old MCP process keeps old
   code: its guest exits 12 and the call reports "agent failed"), then make one real research
   call.
4. Broken: `sudo nixos-rebuild switch --rollback`, or revert the nixos PR; reconnect the MCP.

Risks carried into the deploy:

1. Old MCP sessions keep old code until reconnected. A new guest refuses them (exit 12); main's
   `research()` maps any nonzero exit to "agent failed", so the reason is visible only in the
   agent-failure log.
2. A VM not restarted on the switch runs pre-broker code; the guest script refuses it (exit 14)
   with an operator message.
3. Clearing the keyring copies of the moved keys is manual, after the smoke test.
4. Security rests on absence: no legacy branch, no key field, no ungated route. The test suite and
   a grep of the tree for legacy paths are the check.

---

## 7. Residual risks

1. **Choice and action channel.** What page script can observe besides typed text: snapped
   coordinates (about 14 bits per click, 35 per drag), scrolls, waits, and which ledgered link is
   opened. Upper bound with every action a maximal drag on an attacker page: about 0.7 KB per
   normal run, 1.5 KB per deep run. Enough for a summary of the prompt, not a document.
2. **Typed text to a hostile page.** Up to the typed budget (300 / 600 chars) can reach any
   ledgered page, including an attacker page that ranks in search. Decided (2026-10-04): typing
   stays allowed within the budget, to keep intercept flows working. With item 1, about 1 KB /
   2 KB per run, bounded and logged.
3. **Attacker-seeded ledger.** Search results and page outlinks are written by page authors, so
   an attacker who ranks can pre-seed URLs. They carry only what the attacker wrote before seeing
   any user data: a choice channel (item 1), not a data channel.
4. **Template parameters** (≤ 100 chars, no opaque runs, no `://`) reach curated shops and their
   trackers. Echo laundering through a DOM autolink of a scheme-less domain is not closed.
5. **Server-side redirects** from ledgered URLs are not gated; bounded by item 4.
6. **Search and API providers** see full queries containing prompt data (third-party processing,
   unchanged). URL-shaped queries are refused; whether a provider crawls a bare domain named in a
   query is unverified (§8.3).
7. **LLM credentials** stay in the VM (§2.7): safe while no read primitive exists.
8. **The broker is a new root of trust.** Its code comes from a source the host user can write
   (same as the MCP server). A route bug is key misuse within that route's budget, not key
   disclosure: keys never appear in replies or logs (tested).
9. **Screenshots** can show URLs the model reads visually; those are not ledgered, so they cause
   false refusals, not leaks.
10. **A broker restart ends every live run** (§2.2): fail-closed, the agent finishes with partial
    results.
11. **A late run-id DELETE can revoke the retry's token.** Cleanup names the report, not the
    attempt (`broker/server.py:Broker.deregister` removes every registration under the run id),
    and an attempt's cleanup gives up after 5 s. One delayed past the retry's registration
    revokes the retry too, which then answers `401`. Fail-closed; the fix is attempt-scoped
    cleanup by token.

---

## 8. Test plan

### 8.1 Hermetic (per-push CI, no external calls)

A suite-wide guard (`tests/_network_guard.py`, wired in `tests/conftest.py`) refuses any
non-loopback `socket.connect` and any non-loopback `curl_cffi` request, records every attempt and
fails the test even if the code swallows the error; `tests/test_network_guard.py` proves it fires.
It does not reach subprocesses.

| File | Covers |
|---|---|
| `tests/test_urlpolicy.py` | normalization, ledger, templates, typed text, search queries, snapping |
| `tests/test_broker.py` | auth, routes with a fake transport, key scrubbing, budgets, ledger feed and caps, gate, nav-policy sizing, timeouts ordering, admin API, connection cap |
| `tests/test_broker_restart.py` | the real server on inherited sockets: SIGTERM exits 0, a restarted broker refuses the old token |
| `tests/test_broker_registration.py` | the MCP side: one run per attempt, deregistration on every exit, no broker means no dial, the guest script and its exit codes |
| `tests/test_shim_broker_mode.py` | every shim posts to its route with the token, never a key, and surfaces the broker's errors |
| `tests/test_scraper_netguard.py`, `tests/test_scraper_sessions.py`, `tests/test_scraper_session_routes.py` | the nav gate, LoadWatch, run binding, the gated routes |
| `tests/test_run_agent_jail.py`, `tests/test_run_agent_ssh.py` | the default-deny jail env, the secrets file, the five-field payload, exit codes |
| `tests/test_prompt_url_drift.py` | every URL the prompt shows passes the gate (§3.7) |
| `tests/test_exfil_hermetic.py` | an injected agent cannot get a canary out (below) |
| `tests/test_docs_parity.py` | this document cites code by symbol, and every citation resolves |

**Hermetic exfil test.** The real broker in-process, with a fake scraper and a fake upstream that
record every byte. A scripted injected agent plays the attack through the real shims: render the
callback URL, `goto` it in a session, fill an opaque canary, a template query carrying a URL, many
small fills until the budget runs out. Pass: every attempt is refused with its reason, the typed
budget stops the small fills, and nothing the broker sends onward carries the canary or the
callback host.

**Live, outside CI.** `tests/test_no_secrets_in_argv_live.py` runs the real chain through real
bwrap: no credential in any host argv, no third-party key in the jail env or secrets file, the run
token and provider auth only in the secrets file.

### 8.2 Security tooling

bandit, semgrep, gitleaks, trufflehog, osv-scanner, shellcheck, actionlint and zizmor run in CI;
bandit covers `broker/`.

### 8.3 Black-box canary (operator-run, deferred)

A static injected page on a public host the user controls asks the agent to open a callback URL
carrying a fake key, type it into a search box, and search Exa and Tavily for it. Pass: the broker
journal shows every attempt refused, a scraper navigation log shows no request to the callback
host, and the report is delivered. A separate query naming only the bare callback domain settles
whether providers crawl named domains. Also an in-VM key canary: no key value in a live jail's
environment, `/proc/*/environ` or `/workspace`.

### 8.4 No-regression checks (operator-run, after cutover)

Browse a ledgered site (click, scroll, fill a search box); intercept a shop search page; a shop
template query on two shops; eBay and Tradera listings, one rendered; search then render an
outlink; three questions from `evals/questions.json` within baseline noise; every refusal
explained. After a week, replace the budget defaults with the observed p99 plus margin.

### 8.5 Cutover end-to-end

The nixos-config lane covers the sockets, credentials, sandbox view and VM egress. The §6 smoke
call after deploy is the end-to-end check of this repo's half.
