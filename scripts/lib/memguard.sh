#!/usr/bin/env bash
# Per-call memory cap for the research jail. Sourced by run-agent.sh for its
# helpers; executed as `bash memguard.sh --shim <cap> <cmd...>` inside a
# `systemd-run --user --scope` with MemoryMax, where it runs the jail and then
# reads the scope's own memory.events (the transient cgroup is gone once the
# scope empties). The cap makes a runaway call die alone instead of pushing
# the VM into reclaim, which trips the host watchdog and restarts the VM
# under every other call.
#
# The system manager denies the `agent` user a scope; the user manager works
# because run-agent.sh runs inside a live ssh session with memory delegated.
# `ulimit -v` cannot replace this: V8 reserves far more address space than it
# touches. `ulimit -m` is a no-op on Linux.

# Must satisfy  slots * cap + guest_base <= guest_mem, since N slots can hold
# N runaway calls at once. guest_mem is microvm.mem (nixos-config
# modules/nixos/research-agent-microvm.nix), slots is _VM_SLOTS_DEFAULT in
# mcp_server/server.py, guest_base is the idle guest's used + buff/cache
# (~1100 MiB). Not tighter toward a real call's peak: there the cgroup thrashes
# page cache instead of failing. RESEARCH_MEM_MAX overrides (bare bytes or
# K/M/G/T); "off", "none" or "0" disables the cap.
MEMGUARD_DEFAULT_CAP="1536M"

# 75 = EX_TEMPFAIL: retryable. 137/143 would look like an operator kill, and it
# must stay clear of run-agent.sh's own exit codes.
MEMGUARD_EXIT_MEMCAP=75

# Must not contain "usage limit": mcp_server/server.py's `_hit_usage_limit`
# matches that case-insensitively and would retry the call on the fallback
# quota. tests/test_memguard.py checks this.
MEMGUARD_MARKER="MEMORY CAP EXCEEDED"


memguard_cap() {
    # Print the cap from RESEARCH_MEM_MAX, or "off"; return 1 on a value systemd
    # would reject. `${VAR-}`: an exported but empty value means the default, not
    # uncapped.
    local raw="${RESEARCH_MEM_MAX-}"
    [ -n "${raw}" ] || raw="${MEMGUARD_DEFAULT_CAP}"

    case "${raw}" in
        off | OFF | none | 0) printf 'off\n'; return 0 ;;
    esac

    # Validated here, since a bad value would fail every call with an opaque
    # systemd error. systemd wants "2G", not "2GB".
    if [[ "${raw}" =~ ^[1-9][0-9]*[KMGT]?$ ]]; then
        printf '%s\n' "${raw}"
        return 0
    fi
    return 1
}


memguard_scope_argv() {
    # Print the systemd-run argv one element per line, for `mapfile -t`; no
    # element can contain a newline.
    local cap="${1:?cap required}"
    local unit="${2:?unit name required}"
    local shim="${3:?shim path required}"

    printf '%s\n' \
        systemd-run \
        --user \
        --scope \
        --quiet \
        --collect \
        "--unit=${unit}" \
        "--property=MemoryMax=${cap}" \
        "--property=MemorySwapMax=0" \
        "--property=OOMPolicy=continue" \
        -- \
        bash \
        "${shim}" \
        --shim \
        "${cap}"

    # --quiet: run-agent.sh prints its own line.
    # --collect: reap the unit even when it failed, so dead scopes do not pile up.
    # MemorySwapMax=0: a capped but swappable jail would thrash the VM instead of
    #   dying.
    # OOMPolicy=continue: the default tears the scope down on the first OOM, so
    #   the shim would die with rc 143 instead of reading memory.events.
}


memguard_self_cgroup() {
    # Print the calling process's cgroup v2 directory; without a unified
    # hierarchy print nothing and return 1.
    local rel
    rel="$(awk -F: '$1 == "0" { print $3; exit }' /proc/self/cgroup 2>/dev/null)"
    [ -n "${rel}" ] || return 1
    printf '%s\n' "/sys/fs/cgroup${rel}"
}


memguard_oom_count() {
    # Print the cgroup's oom_kill count, or 0 if unreadable. Only oom_kill means
    # the cap killed something: `max` counts mere touches of the ceiling, and
    # `oom` counts handler runs in which nothing may have died.
    local dir="${1-}"
    local n=""
    if [ -n "${dir}" ] && [ -r "${dir}/memory.events" ]; then
        n="$(awk '$1 == "oom_kill" { print $2; exit }' "${dir}/memory.events" 2>/dev/null)"
    fi
    [[ "${n}" =~ ^[0-9]+$ ]] || n=0
    printf '%s\n' "${n}"
}


memguard_report() {
    # One place for the cap-fired line, so tests can check what it must not say
    # (MEMGUARD_MARKER).
    local cap="${1}" rc="${2}" killed="${3}" peak="${4-}"
    printf 'run-agent: %s — per-call memory cap %s fired: the kernel SIGKILLed %s process(es) inside the jail (jail rc=%s, cgroup peak=%s bytes). This is a resource guard rail, NOT a model quota rejection and NOT an ordinary agent error. Retry the call; if it recurs, raise RESEARCH_MEM_MAX or split the prompt.\n' \
        "${MEMGUARD_MARKER}" "${cap}" "${killed}" "${rc}" "${peak:-unknown}"
}


memguard_shim_run() {
    # Run <cmd...> and classify the outcome against <cgdir>'s oom counter. cgdir
    # is a parameter so tests can pass a fixture with a fake memory.events.
    local cgdir="${1-}"; shift
    local cap="${1:?cap required}"; shift

    local before after rc=0 peak=""
    before="$(memguard_oom_count "${cgdir}")"

    # The jail's subshell raises its own oom_score_adj (unprivileged processes
    # may raise it, and children inherit it), so the OOM killer picks the jail
    # over this shell, which must survive to read the counter. A failed write
    # only loses the bias.
    ( { echo 500 > /proc/self/oom_score_adj; } 2>/dev/null; exec "$@" ) || rc=$?

    after="$(memguard_oom_count "${cgdir}")"
    peak="$(cat "${cgdir}/memory.peak" 2>/dev/null || true)"

    if [ "${after}" -gt "${before}" ]; then
        # Fail even when rc is 0: a process vanished mid-run, so a written report
        # may be silently incomplete.
        memguard_report "${cap}" "${rc}" "$((after - before))" "${peak}" >&2
        return "${MEMGUARD_EXIT_MEMCAP}"
    fi

    # The cgroup and its memory.peak vanish when this shell exits, so the peak
    # is logged here or never.
    printf 'run-agent: memory cap %s ok (cgroup peak=%s bytes)\n' \
        "${cap}" "${peak:-unknown}" >&2
    return "${rc}"
}


memguard_available() {
    # `systemd-run --user` needs a running user manager and user bus: an ssh
    # session in the guest has both, a container or dev checkout does not.
    command -v systemd-run > /dev/null 2>&1 || return 1
    systemd-run --user --scope --quiet --collect -- true > /dev/null 2>&1
}


# Executed rather than sourced: act as the in-scope shim. `--shim` is
# required so a stray `bash memguard.sh ...` never runs its arguments.
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    set -uo pipefail
    if [ "${1-}" != "--shim" ]; then
        echo "memguard.sh: not a standalone command." >&2
        echo "memguard.sh: source it for helpers, or run: memguard.sh --shim <cap> <cmd...>" >&2
        exit 64
    fi
    shift
    memguard_shim_run "$(memguard_self_cgroup || true)" "$@"
    exit $?
fi
