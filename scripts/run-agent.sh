#!/usr/bin/env bash
# Runs one research call inside an ephemeral bubblewrap jail.
#
#     run-agent.sh <report_uuid> <prompt_file>
#
# The agent keeps only its Write tool, scoped to /scratch, so it cannot read
# its environment, config or anything else in the jail. No third-party key
# enters the jail: the shims reach every keyed API and the scraper through the
# egress broker (docs/egress-broker.md) with this run's token. Network is
# inherited; PRV and Bolagsverket fetch their open data directly. The report
# is copied to /out after the jail exits; only it and the /tool-cache indexes
# outlive the call.

set -euo pipefail

# Resolved first, so the memguard helper is found whatever the caller's cwd.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/memguard.sh disable=SC1091
. "${SCRIPT_DIR}/lib/memguard.sh"

REPORT_UUID="${1:?uuid required}"
PROMPT_FILE="${2:?prompt file required}"
DEPTH="${RESEARCH_DEPTH:-normal}"
PROVIDER="${RESEARCH_PROVIDER:-claude}"

# Checked before the uuid reaches any path. The MCP server sends uuid4().hex,
# so only a direct ssh caller could pass a bad one.
if ! [[ "${REPORT_UUID}" =~ ^[a-f0-9]{32}$ ]]; then
  echo "run-agent: invalid REPORT_UUID '${REPORT_UUID}'" >&2
  exit 4
fi
case "${PROVIDER}" in
  claude|codex) ;;
  *) echo "run-agent: invalid RESEARCH_PROVIDER=${PROVIDER}" >&2; exit 7 ;;
esac

# The MCP server's guest script exports the broker run token. Refuse without
# it rather than start an agent whose every tool fails.
if [[ -z "${RESEARCH_BROKER_TOKEN:-}" ]]; then
  echo "run-agent: no RESEARCH_BROKER_TOKEN (an MCP server from before the egress broker?); reconnect the research-agent MCP and retry" >&2
  exit 11
fi

EXA_TOOLS="mcp__exa__web_search_exa"
# tavily_shim.py implements tavily_search only. URL-fetch tools (Exa
# /contents, Tavily /extract) stay out: their crawlers fetch any URL the
# model writes.
TAVILY_SEARCH="mcp__tavily-remote-mcp__tavily_search"
RENDER_TOOLS="mcp__render__render_page,mcp__render__intercept_page"
BROWSE_TOOLS="mcp__render__browse_open,mcp__render__browse_act,mcp__render__browse_screenshot,mcp__render__browse_save_screenshot,mcp__render__browse_close"
# The broker answers "not configured" without EUIPO credentials, so listing it is safe.
TRADEMARK_TOOLS="mcp__trademark__trademark_search"
# Bolagsverket: the Swedish company register, indexed into SQLite on first call.
BOLAGSVERKET_TOOLS="mcp__bolagsverket__bolagsverket_search"
# PRV (Swedish trademark register) via open-data FTP. Needs opendata.prv.se
# in the microvm egress allowlist and the /tool-cache bind: the index is too
# large to rebuild per jail.
PRV_TOOLS="mcp__prv__prv_search"
# Read-only marketplace search; the keys live in the broker.
SHOPPING_TOOLS="mcp__shopping__ebay_search,mcp__shopping__tradera_search"
# The one built-in the agent keeps, and only under /scratch. Claude Code
# matches writes against Edit(path) rules (Write(path) is ignored), and `//`
# anchors at the filesystem root. A bare `Write` would reach the RW
# /tool-cache share.
SCRATCH_WRITE="Edit(//scratch/**)"

# Default model for both agent depths (fast runs no agent), overridden per
# depth by RESEARCH_MODEL_NORMAL / RESEARCH_MODEL_DEEP and per call by
# RESEARCH_MODEL. Needs claude-code >= 2.1.280. No `[1m]` suffix: MODEL_ID_RE
# in server.py and the gate below admit no brackets, and the CLI applies the
# real context window to the bare id.
DEFAULT_MODEL="claude-opus-5-5"

case "${DEPTH}" in
  normal)
    ALLOWED_TOOLS="${EXA_TOOLS},${TAVILY_SEARCH},${RENDER_TOOLS},${BROWSE_TOOLS},${TRADEMARK_TOOLS},${BOLAGSVERKET_TOOLS},${PRV_TOOLS},${SHOPPING_TOOLS},${SCRATCH_WRITE}"
    MODEL="${DEFAULT_MODEL}"
    ;;
  deep)
    ALLOWED_TOOLS="${EXA_TOOLS},${TAVILY_SEARCH},${RENDER_TOOLS},${BROWSE_TOOLS},${TRADEMARK_TOOLS},${BOLAGSVERKET_TOOLS},${PRV_TOOLS},${SHOPPING_TOOLS},${SCRATCH_WRITE}"
    MODEL="${DEFAULT_MODEL}"
    ;;
  *)
    # fast is handled server-side; anything else is an error.
    echo "run-agent: invalid RESEARCH_DEPTH=${DEPTH}" >&2
    exit 2
    ;;
esac

case "${DEPTH}" in
  normal) MODEL="${RESEARCH_MODEL_NORMAL:-$MODEL}" ;;
  deep)   MODEL="${RESEARCH_MODEL_DEEP:-$MODEL}" ;;
esac

# The per-call override (the MCP tool's `model` param) beats both.
if [[ -n "${RESEARCH_MODEL:-}" ]]; then
  MODEL="${RESEARCH_MODEL}"
fi

# Gate the final model id, whatever its source, before it reaches claude's
# argv. A leading alphanumeric keeps it from parsing as a flag.
if [[ -n "${MODEL}" ]] && ! [[ "${MODEL}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]; then
  echo "run-agent: invalid model id '${MODEL}'" >&2
  exit 5
fi

MODEL_FLAGS=()
if [[ -n "${MODEL}" ]]; then
  MODEL_FLAGS=(--model "${MODEL}")
fi

# Validated with the other config gates, so a bad RESEARCH_MEM_MAX fails now
# rather than as an opaque systemd-run error later.
if ! MEM_CAP="$(memguard_cap)"; then
  echo "run-agent: invalid RESEARCH_MEM_MAX '${RESEARCH_MEM_MAX:-}' (want bytes or K/M/G/T suffix, e.g. 2G; or off)" >&2
  exit 6
fi

AGENT_DIR="/workspace/agent"
OUT_DIR="${RESEARCH_REPORTS_DIR:-/out}"
SCRATCH_FILE="/scratch/${REPORT_UUID}.md"
FINAL_FILE="${OUT_DIR}/${REPORT_UUID}.md"

# The host's report slot, never seen by the jail. The agent writes a new
# file under /scratch (Write refuses to overwrite a file it has not Read, and
# it has no Read); publish_report copies it here afterwards.
touch "${FINAL_FILE}"

# Prompt passed via a file to avoid shell-quoting issues with arbitrary content.
PROMPT_CONTENT="$(cat "${PROMPT_FILE}")"

# The EXIT trap is installed before the first per-call directory is made, so
# no early exit leaks one into the guest's /tmp. Cleanup must never change
# the exit code, which a failing command in an EXIT trap under `set -e`
# would, so a path it cannot remove is only logged.
SCRATCH_DIR=""
CODEX_STATE_DIR=""
# shellcheck disable=SC2329  # invoked by the EXIT trap below
remove_tree() {
  [[ -n "$1" ]] || return 0
  rm -rf -- "$1" || echo "run-agent: cleanup: cannot remove $1" >&2
}
# shellcheck disable=SC2329  # invoked by the EXIT trap below
cleanup() {
  remove_tree "${SCRATCH_DIR}"
  remove_tree "${CODEX_STATE_DIR}"
}
trap cleanup EXIT

# Bound at /scratch in the jail. Guest /tmp (in-VM disk), never a
# host-visible share.
SCRATCH_DIR=$(mktemp -d --suffix=.scratch)
case "${SCRATCH_DIR}" in
  /tmp/*) ;;
  *) echo "run-agent: refusing scratch dir outside /tmp (got ${SCRATCH_DIR})" >&2; exit 3 ;;
esac
chmod 700 "${SCRATCH_DIR}"

# Codex state lives in a fresh directory on guest /tmp, bound into the jail's
# home and removed on exit. The auth JSON arrived over ssh stdin, never argv.
CODEX_AUTH_FD=""
CODEX_BIND_ARGS=()
if [[ "${PROVIDER}" == "codex" ]]; then
  command -v codex >/dev/null 2>&1 || {
    echo "run-agent: codex provider requested but codex is not installed" >&2
    exit 8
  }
  [[ -n "${CODEX_AUTH_JSON:-}" ]] || {
    echo "run-agent: codex provider requested but auth is unavailable" >&2
    exit 9
  }
  CODEX_STATE_DIR=$(mktemp -d --suffix=.codex-home)
  case "${CODEX_STATE_DIR}" in
    /tmp/*) ;;
    *) echo "run-agent: refusing Codex state outside /tmp" >&2; exit 10 ;;
  esac
  chmod 700 "${CODEX_STATE_DIR}"
  # bwrap materializes this pipe as a writable auth.json inside the jail only,
  # so the credential is in no file outside it and Codex can still persist an
  # in-call token refresh.
  : > "${CODEX_STATE_DIR}/auth.json"
  exec {CODEX_AUTH_FD}< <(printf '%s' "${CODEX_AUTH_JSON}")
  cp "${AGENT_DIR}/codex-config.toml" "${CODEX_STATE_DIR}/config.toml"
  chmod 600 "${CODEX_STATE_DIR}/auth.json" "${CODEX_STATE_DIR}/config.toml"
  CODEX_BIND_ARGS=(
    --dir "/home/agent/.codex"
    --bind "${CODEX_STATE_DIR}" "/home/agent/.codex"
    --perms 0600
    --bind-data "${CODEX_AUTH_FD}" "/home/agent/.codex/auth.json"
    --setenv CODEX_HOME "/home/agent/.codex"
  )
  # The Codex child gets its auth from the file above. Do not leave either
  # provider credential in the process environment inherited by its tools.
  unset CODEX_AUTH_JSON CLAUDE_CODE_OAUTH_TOKEN
else
  unset CODEX_AUTH_JSON
fi

HOME_DIR="/home/agent"
# A nested `claude -p` with these set can hang (anthropic/claude-code#26190).
unset CLAUDECODE CLAUDE_CODE_ENTRYPOINT

# /tool-cache is a RW virtiofs share of the host's tool-cache, so the PRV and
# Bolagsverket indexes survive across calls; built in the jail's RAM-backed
# /tmp they fail with "database or disk is full".
CACHE_ARGS=()
if [ -d /tool-cache ]; then
  CACHE_ARGS=(
    --bind /tool-cache /tool-cache
    --setenv PRV_CACHE_DIR "${PRV_CACHE_DIR:-/tool-cache/prv}"
    --setenv BOLAGSVERKET_CACHE_DIR "${BOLAGSVERKET_CACHE_DIR:-/tool-cache/bolagsverket}"
  )
else
  CACHE_ARGS=(--setenv PRV_CACHE_DIR "${PRV_CACHE_DIR:-/tmp/prv-cache}")
fi

# Per-call memory cap (lib/memguard.sh): bwrap shares the guest's memory with
# every other call. MEMGUARD_ARGV stays empty when the cap is off or
# unavailable; expanding an empty array under `set -u` needs bash >= 4.4.
MEMGUARD_ARGV=()
if [[ "${MEM_CAP}" != "off" ]]; then
  if memguard_available; then
    # Unique per call, and `systemctl --user status research-<uuid>.scope` is a
    # live debug handle.
    mapfile -t MEMGUARD_ARGV < <(
      memguard_scope_argv \
        "${MEM_CAP}" \
        "research-${REPORT_UUID}.scope" \
        "${SCRIPT_DIR}/lib/memguard.sh"
    )
    echo "run-agent: memory cap ${MEM_CAP} armed (scope research-${REPORT_UUID}.scope)" >&2
  else
    # Degrade rather than fail, so the script stays usable outside the VM, where
    # there is no user manager.
    echo "run-agent: WARNING memory cap ${MEM_CAP} requested but systemd-run --user --scope is unavailable — running UNCAPPED" >&2
  fi
fi

if [[ "${PROVIDER}" == "codex" ]]; then
  AGENT_ARGV=(
    codex exec
    --strict-config
    --skip-git-repo-check
    --sandbox read-only
    --ephemeral
    --cd "${AGENT_DIR}"
    --output-last-message "${SCRATCH_FILE}"
    -- "${PROMPT_CONTENT}"
  )
else
  AGENT_ARGV=(
    claude -p "${PROMPT_CONTENT}"
    --add-dir /scratch
    "${MODEL_FLAGS[@]}"
    # --tools sets the built-in tool set; with --allowed-tools alone, headless
    # mode leaves Read/Glob/Grep live. MCP tools are unaffected.
    --tools Write
    # Anything not pre-approved below is denied, never prompted for.
    --permission-mode dontAsk
    --allowed-tools "${ALLOWED_TOOLS}"
    # Belt to --tools: deny the readers and executors by name as well.
    --disallowed-tools "Read,Glob,Grep,Bash,NotebookEdit,WebFetch,WebSearch,Task,Agent"
  )
fi

# Copy the agent's report from the scratch dir to the host-visible report
# slot. Only a regular file is taken, never a symlink. No report leaves the
# pre-created empty file, which the host already treats as "wrote nothing".
publish_report() {
  local src="${SCRATCH_DIR}/${REPORT_UUID}.md"
  if [[ -f "${src}" && ! -L "${src}" ]]; then
    cat -- "${src}" > "${FINAL_FILE}"
  fi
}

# Secrets never travel as argv: /proc/<pid>/cmdline is world-readable, and
# systemd-run builds the scope's description from it. After --clearenv,
# non-secret names come by --setenv and secrets as NAME=value lines in a pipe
# that bwrap puts at /run/agent-secrets (0600) in the jail. Never --unsetenv
# instead: a variable exported upstream must stay out unless named here.
ENV_ARGS=(
  --clearenv
  --setenv LANG "${LANG:-C.UTF-8}"
  --setenv RESEARCH_BROKER_URL "http://10.0.2.2:8124"
)
# printf is a builtin and the process substitution only forks, so no
# process carries a value in argv. %q quotes for the bash entry point.
SECRETS_FD=""
exec {SECRETS_FD}< <(
  printf 'RESEARCH_BROKER_TOKEN=%q\n' "${RESEARCH_BROKER_TOKEN}"
  if [[ "${PROVIDER}" == "claude" ]]; then
    printf 'CLAUDE_CODE_OAUTH_TOKEN=%q\n' "${CLAUDE_CODE_OAUTH_TOKEN:-}"
  fi
)
SECRET_ARGS=(--perms 0600 --file "${SECRETS_FD}" /run/agent-secrets)
# shellcheck disable=SC2016  # expanded by the jail's bash, not here
ENTRY_ARGV=(
  /run/current-system/sw/bin/bash -c
  'set -a; . /run/agent-secrets || exit 13; set +a; exec "$@"'
  agent-entry
)

agent_rc=0
"${MEMGUARD_ARGV[@]}" \
bwrap \
  "${ENV_ARGS[@]}" \
  "${SECRET_ARGS[@]}" \
  --ro-bind /nix/store /nix/store \
  --ro-bind /run/current-system /run/current-system \
  --ro-bind /run/systemd/resolve /run/systemd/resolve \
  --ro-bind /etc /etc \
  --tmpfs /etc/ssh \
  --ro-bind /bin /bin \
  --ro-bind /usr /usr \
  --proc /proc \
  --dev /dev \
  --tmpfs /tmp \
  --tmpfs "${HOME_DIR}" \
  --ro-bind "${AGENT_DIR}" "${AGENT_DIR}" \
  "${CODEX_BIND_ARGS[@]}" \
  --bind "${SCRATCH_DIR}" /scratch \
  --unshare-user \
  --unshare-pid \
  --unshare-uts \
  --unshare-ipc \
  --die-with-parent \
  --new-session \
  --as-pid-1 \
  --chdir "${AGENT_DIR}" \
  --setenv HOME "${HOME_DIR}" \
  --setenv PATH "/run/current-system/sw/bin:/run/current-system/sw/sbin" \
  --setenv RESEARCH_SCRATCH_PATH "${SCRATCH_FILE}" \
  "${CACHE_ARGS[@]}" \
  --setenv CLAUDE_STREAM_IDLE_TIMEOUT_MS "1800000" \
  -- \
  "${ENTRY_ARGV[@]}" \
  "${AGENT_ARGV[@]}" || agent_rc=$?

publish_report
exit "${agent_rc}"
