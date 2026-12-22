"""Broker operator inputs: the single source for budgets, caps and timeouts.

Budgets are inputs, not constants the design depends on; every run's usage is
logged at deregistration to tune them.

Upstream hosts, paths and methods are not here: they are code constants in
the route modules, never config or env.
"""
from __future__ import annotations

# Dev fallbacks; under systemd the listeners come by socket activation.
VM_HOST = "127.0.0.1"
VM_PORT = 8124  # research VM reaches it as 10.0.2.2:8124 through SLIRP
ADMIN_SOCKET = "/run/research-broker/admin.sock"
# systemd FileDescriptorName= of each socket unit
FD_NAME_VM = "vm"
FD_NAME_ADMIN = "admin"

# Host loopback hostfwd into the scraper VM.
SCRAPER_BASE = "http://127.0.0.1:8123"
SCRAPER_TOKEN_FILE = "/var/lib/scraper-bearer/token"

# LoadCredential= names, read from $CREDENTIALS_DIRECTORY.
CREDENTIAL_NAMES = (
    "exa-api-key",
    "tavily-api-key",
    "euipo-client-id",
    "euipo-client-secret",
    "ebay-client-id",
    "ebay-client-secret",
    "tradera-app-id",
    "tradera-app-key",
)

MAX_BODY_BYTES = 64 * 1024
MAX_BROWSER_BODY_BYTES = 256 * 1024  # act / intercept
MAX_ADMIN_BODY_BYTES = 256 * 1024    # prompt_urls

DEPTHS = ("normal", "deep")

ROUTE_BUDGETS: dict[str, dict[str, int]] = {
    "exa": {"normal": 40, "deep": 120},
    "tavily": {"normal": 20, "deep": 60},
    # Also stated in agent/CLAUDE.md and shopping_shim.py's tool descriptions.
    "ebay": {"normal": 25, "deep": 25},
    "tradera": {"normal": 25, "deep": 25},
    "euipo": {"normal": 20, "deep": 40},
    # renders + intercepts share one budget
    "render": {"normal": 60, "deep": 150},
    # session/open + act calls share one budget
    "browse": {"normal": 60, "deep": 150},
}
# Browser actions per run: each act/intercept action, each open, each
# screenshot and each saved artifact counts one.
BROWSER_ACTIONS = {"normal": 150, "deep": 300}
# Characters typed into pages per run (fill text + 1 per press, any key).
TYPED_CHARS = {"normal": 300, "deep": 600}
# Raw-coordinate channel caps: refs are preferred; these bound the rest.
MAX_DRAGS_PER_RUN = 10
MAX_XY_TARGETS_PER_RUN = 30

# At either cap the ledger is full (fail closed). The text cap is what bounds a
# link farm, since one URL may be MAX_URL_LEN long; the worst legitimate feed
# (2000 links x 150 renders, deep, plus search results) is about 36 MB. Per run
# the worst case is LEDGER_MAX_BYTES + LEDGER_MAX_URLS x LEDGER_URL_OVERHEAD_B
# (tests/test_broker.py); two VM slots must stay under half of the unit's
# MemoryMax. No per-host cap: a single-host shopping run exceeds 20 000 URLs.
LEDGER_MAX_URLS = 400_000
LEDGER_MAX_BYTES = 96 * 1024 * 1024
LEDGER_URL_OVERHEAD_B = 256
# How many ledger URLs travel to the scraper with each intercept/open/act.
NAV_POLICY_MAX_URLS = 20_000

MARKETPLACE_MIN_INTERVAL_S = 2.0
UPSTREAM_CONCURRENCY = 4  # per route

# Timeouts nest: shim > broker > scraper HTTP wait > worker.
# Keyed APIs: one upstream call is bounded by KEYED_UPSTREAM_TIMEOUT_S; a
# route that first mints an OAuth token (eBay, EUIPO cold cache) is bounded
# as a whole by KEYED_ROUTE_DEADLINE_S, so the shim (SHIM_KEYED_TIMEOUT_S)
# always sees the upstream error, never "broker unavailable".
KEYED_UPSTREAM_TIMEOUT_S = 30.0
OAUTH_MINT_TIMEOUT_S = 10.0
KEYED_ROUTE_DEADLINE_S = 35.0
SHIM_KEYED_TIMEOUT_S = 45.0
# A request waits for one of its route's UPSTREAM_CONCURRENCY slots inside
# one deadline set when it arrives, then gets `503 busy`. Keyed: the route
# deadline. Scraper: SHIM_MARGIN_S before the shim stops waiting, less what
# the scraper call itself may take (scraper_proxy.scraper_wait_s).
SHIM_MARGIN_S = 5.0
# Connections the VM listener serves at once (one thread each); past it a new
# connection is closed. Only a peer that sends its headers slowly holds one,
# for up to the 15 s read timeout. Sized as every route slot plus 4 for the
# unslotted session ops and /v1/health, well under the unit's TasksMax: the
# remaining tasks run the accept loops, sweep, admin requests and one libcurl
# resolver thread per keyed call, and a VM flood must not starve registration.
VM_MAX_CONNECTIONS = 32
# Scraper routes: broker -> scraper HTTP timeout per endpoint, for the whole
# exchange (connect, send, every byte of the reply), not per socket operation.
# At the largest timeout_ms; a call with a smaller one waits that much less.
SCRAPER_TIMEOUT_S = {
    "render": 100.0,
    "intercept": 100.0,
    "open": 135.0,
    "act": 165.0,
    "screenshot": 135.0,
    "save_artifact": 135.0,
    "close": 135.0,
}
# What the shims wait for the broker (mirrored in agent/shims; tested).
SHIM_SCRAPER_TIMEOUT_S = {
    "render": 115.0,
    "intercept": 115.0,
    "open": 150.0,
    "act": 180.0,
    "screenshot": 150.0,
    "save_artifact": 150.0,
    "close": 150.0,
}

MAX_RUN_TTL_S = 6 * 3600
SWEEP_INTERVAL_S = 30.0
