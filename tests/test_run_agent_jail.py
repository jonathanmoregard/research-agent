"""Regression tests for the agent jail that scripts/run-agent.sh builds.

Runs the real script with a fake `bwrap` first on PATH. The fake records
the argv it was given, scans every file the jail would see from a
per-call bind for the canary key values, and plays the agent: it writes a
report into whatever directory is bound at /scratch.

Invariants pinned (each was violated before the 2026-10-03 fix):
  - no third-party key value is in any file bound into the jail
    (it used to be rendered into .mcp.json in the agent's cwd);
  - the Claude agent's built-in tool set is Write only, and nothing it
    was not pre-approved for can be prompted through;
  - Write is scoped to /scratch, so the RW /tool-cache share is not
    agent-writable;
  - the report still reaches /out and the agent's exit code survives.

And since 2026-10-11: no credential VALUE is in bwrap's argv. argv is
world-readable through /proc/<pid>/cmdline (`ps aux`) and becomes the
description of the memguard systemd scope; `--setenv KEY value` leaked
live keys to agent sessions that ran `ps aux`. The keys reach the jail by
environment inheritance instead, which the fake models: the jail env is
bwrap's own environ with its --setenv/--unsetenv/--clearenv applied.
"""
from __future__ import annotations

import json
import os
import shlex
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RUN_AGENT = REPO_ROOT / "scripts" / "run-agent.sh"
UUID = "0123456789abcdef0123456789abcdef"
# Fake, recognisable values for every third-party key the host ships in.
CANARIES = {
    name: f"CANARY-{name}"
    for name in (
        "EXA_API_KEY", "TAVILY_API_KEY",
        "EUIPO_CLIENT_ID", "EUIPO_CLIENT_SECRET",
        "EBAY_CLIENT_ID", "EBAY_CLIENT_SECRET",
        "TRADERA_APP_ID", "TRADERA_APP_KEY",
    )
}

# Provider credentials. The guest script always exports both names; the
# run-agent.sh provider branch decides which (if any) reaches the jail.
PROVIDER_CANARIES = {
    "CLAUDE_CODE_OAUTH_TOKEN": "CANARY-CLAUDE-TOKEN",
    "CODEX_AUTH_JSON": '{"tokens":{"access_token":"CANARY-CODEX-AUTH"}}',
}

FAKE_BWRAP = r'''#!/usr/bin/env python3
import json, os, sys
argv = sys.argv[1:]
binds, bind_flags, scratch = [], [], None
# Every bind-family flag, with its writability: a writable --bind where a
# --ro-bind belongs is invisible in `binds` alone.
BIND_FLAGS = ("--bind", "--ro-bind", "--dev-bind",
              "--bind-try", "--ro-bind-try", "--dev-bind-try")
i = 0
while i < len(argv):
    a = argv[i]
    if a in BIND_FLAGS:
        binds.append((argv[i + 1], argv[i + 2]))
        bind_flags.append((a, argv[i + 1], argv[i + 2]))
        if argv[i + 2] == "/scratch":
            scratch = argv[i + 1]
        i += 3
        continue
    if a == "--":
        break
    i += 1
canaries = json.loads(os.environ["CANARY_JSON"])
# The environment bwrap hands the jailed command: its own environ (bwrap
# keeps it unless --clearenv) with the env flags applied in order. Read the
# environ as exec'd: CPython adds LC_CTYPE (PEP 538) and may add
# LD_LIBRARY_PATH to os.environ after start, which a real bwrap never sees.
jail_env = dict(kv.split("=", 1) for kv in
                open("/proc/self/environ").read().split("\0") if "=" in kv)
j = 0
while j < len(argv) and argv[j] != "--":
    a = argv[j]
    if a == "--clearenv":
        jail_env = {}
    elif a == "--setenv":
        jail_env[argv[j + 1]] = argv[j + 2]
        j += 2
    elif a == "--unsetenv":
        jail_env.pop(argv[j + 1], None)
        j += 1
    j += 1
# `--file FD DEST` materialises FD's content as DEST inside the sandbox;
# `--perms MODE` applies to the next such operation.
files, perms, k = {}, None, 0
while k < len(argv) and argv[k] != "--":
    if argv[k] == "--perms":
        perms = argv[k + 1]
        k += 2
        continue
    if argv[k] == "--file":
        fd = int(argv[k + 1])
        chunks = []
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            chunks.append(b)
        files[argv[k + 2]] = {"content": b"".join(chunks).decode(), "perms": perms}
        perms = None
        k += 3
        continue
    if argv[k] in ("--bind-data", "--ro-bind-data"):
        perms = None
    k += 1
hits = []
for src, dst in binds:
    # System trees (/nix/store, /etc, ...) are not per-call; per-call
    # material lives under /tmp or the test's dirs.
    if not (src.startswith("/tmp/") or src.startswith(os.environ["TEST_ROOT"])):
        continue
    paths = [src] if os.path.isfile(src) else [
        os.path.join(d, f) for d, _, fs in os.walk(src) for f in fs]
    for p in paths:
        try:
            data = open(p, errors="replace").read()
        except OSError:
            continue
        hits += [(dst, k) for k, v in canaries.items() if v in data]
# Modes of the tree that lands at /workspace/agent, relative to its root.
agent_modes = {}
for src, dst in binds:
    if dst == "/workspace/agent" and os.path.isdir(src):
        for d, ds, fs in os.walk(src):
            for n in ds + fs:
                p = os.path.join(d, n)
                agent_modes[os.path.relpath(p, src)] = os.lstat(p).st_mode & 0o7777
json.dump({"argv": argv, "binds": binds, "hits": hits, "scratch": scratch,
           "jail_env": jail_env, "files": files, "agent_modes": agent_modes,
           "bind_flags": bind_flags},
          open(os.environ["BWRAP_LOG"], "w"))
if scratch:
    open(os.path.join(scratch, os.environ["REPORT_NAME"]), "w").write("# report\nok\n")
sys.exit(int(os.environ.get("FAKE_RC", "0")))
'''


@pytest.fixture
def jail(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "bwrap"
    fake.write_text(FAKE_BWRAP)
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    out = tmp_path / "out"
    out.mkdir()
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("research something")
    # `command -v codex` gate for the codex provider; never actually run.
    codex = bin_dir / "codex"
    codex.write_text("#!/bin/sh\nexit 99\n")
    codex.chmod(0o755)
    # The codex path copies /workspace/agent/codex-config.toml (the guest's
    # read-only share). Map that prefix onto this checkout for the copy.
    real_cp = shutil.which("cp")
    cp = bin_dir / "cp"
    cp.write_text(
        "#!/usr/bin/env bash\n"
        'args=("${@//\\/workspace\\/agent/${FAKE_AGENT_SRC:-' + str(REPO_ROOT / "agent") + '}}")\n'
        f'exec {real_cp} "${{args[@]}}"\n'
    )
    cp.chmod(0o755)
    # `rm` passes through, except that it fails on an argument ending in
    # $FAKE_RM_FAIL_SUFFIX: a cleanup that cannot remove something.
    real_rm = shutil.which("rm")
    rm = bin_dir / "rm"
    rm.write_text(
        "#!/usr/bin/env bash\n"
        'if [[ -n "${FAKE_RM_FAIL_SUFFIX:-}" ]]; then\n'
        '  for a in "$@"; do\n'
        '    if [[ "$a" == *"${FAKE_RM_FAIL_SUFFIX}" ]]; then\n'
        '      echo "rm: cannot remove \'$a\': Permission denied" >&2; exit 1\n'
        '    fi\n'
        '  done\n'
        'fi\n'
        f'exec {real_rm} "$@"\n'
    )
    rm.chmod(0o755)
    # The guest log. Faked so a test never writes to this host's journal.
    logger = bin_dir / "logger"
    logger.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{tmp_path / "guest.log"}"\n')
    logger.chmod(0o755)

    def run(provider="claude", rc=0, drop=(), extra=None):
        log = tmp_path / "bwrap.json"
        env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "HOME": str(tmp_path),
            "RESEARCH_REPORTS_DIR": str(out),
            "RESEARCH_MEM_MAX": "off",
            "RESEARCH_PROVIDER": provider,
            "RESEARCH_DEPTH": "normal",
            "BWRAP_LOG": str(log),
            "CANARY_JSON": json.dumps(CANARIES),
            "TEST_ROOT": str(tmp_path),
            "REPORT_NAME": f"{UUID}.md",
            "FAKE_RC": str(rc),
            "CLAUDE_CODE_OAUTH_TOKEN": PROVIDER_CANARIES["CLAUDE_CODE_OAUTH_TOKEN"],
            "CODEX_AUTH_JSON": PROVIDER_CANARIES["CODEX_AUTH_JSON"],
            **CANARIES,
        }
        env.update(extra or {})
        for name in drop:
            del env[name]
        p = subprocess.run(["bash", str(RUN_AGENT), UUID, str(prompt)],
                           env=env, capture_output=True, text=True, timeout=60)
        rec = json.loads(log.read_text()) if log.exists() else None
        return p, rec, out / f"{UUID}.md"

    return run


def _agent_argv(rec):
    argv = rec["argv"]
    return argv[argv.index("--") + 1:]


def _flag(argv, name):
    return argv[argv.index(name) + 1]


def test_no_key_value_in_any_file_the_jail_sees(jail):
    p, rec, _ = jail()
    assert p.returncode == 0, p.stderr
    assert rec["hits"] == [], f"canary keys visible inside the jail: {rec['hits']}"
    # The shipped MCP config itself carries no secret placeholders either.
    mcp = (REPO_ROOT / "agent" / ".mcp.json").read_text()
    assert "${" not in mcp, "agent/.mcp.json must not template anything"
    # Nothing is bound over /workspace/agent/.mcp.json any more.
    assert all(dst != "/workspace/agent/.mcp.json" for _, dst in rec["binds"])


def test_claude_builtin_tools_are_write_only(jail):
    _, rec, _ = jail()
    argv = _agent_argv(rec)
    assert argv[:2] == ["claude", "-p"]
    assert _flag(argv, "--tools") == "Write"
    assert _flag(argv, "--permission-mode") == "dontAsk"
    denied = set(_flag(argv, "--disallowed-tools").split(","))
    assert {"Read", "Glob", "Grep", "Bash", "WebFetch", "WebSearch"} <= denied


def test_write_is_scoped_to_scratch(jail):
    _, rec, _ = jail()
    allowed = _flag(_agent_argv(rec), "--allowed-tools").split(",")
    # The only non-MCP approval is a path-scoped file-write rule; a bare
    # `Write` (or `Edit`) would reach the RW /tool-cache bind.
    builtins = [t for t in allowed if not t.startswith("mcp__")]
    assert builtins == ["Edit(//scratch/**)"], builtins


def test_report_published_and_exit_code_kept(jail):
    p, rec, final = jail(rc=3)
    assert p.returncode == 3, p.stderr
    assert final.read_text() == "# report\nok\n"
    # Per-call scratch dir is removed on exit.
    assert rec["scratch"] and not Path(rec["scratch"]).exists()
    # The jail never gets a bind of the host-visible report file.
    assert all(not src.startswith(str(final.parent)) for src, _ in rec["binds"])


@pytest.mark.parametrize("provider", ["claude", "codex"])
def test_no_credential_value_in_bwrap_argv(jail, provider):
    p, rec, _ = jail(provider=provider)
    assert p.returncode == 0, p.stderr
    values = list(CANARIES.values()) + ["CANARY-CLAUDE-TOKEN", "CANARY-CODEX-AUTH"]
    leaked = sorted({v for v in values for a in rec["argv"] if v in a})
    assert leaked == [], f"credential values in bwrap argv: {leaked}"


@pytest.mark.parametrize("provider", ["claude", "codex"])
def test_jail_env_still_carries_the_tool_keys(jail, provider):
    _, rec, _ = jail(provider=provider)
    env = rec["jail_env"]
    for name, value in CANARIES.items():
        assert env.get(name) == value, f"{name} missing from the jail env"
    if provider == "claude":
        assert env.get("CLAUDE_CODE_OAUTH_TOKEN") == "CANARY-CLAUDE-TOKEN"
    else:
        # Codex reads auth from the bound auth.json, never the env.
        assert "CLAUDE_CODE_OAUTH_TOKEN" not in env
    assert "CODEX_AUTH_JSON" not in env


def test_optional_keys_default_to_empty_in_jail_env(jail):
    """An optional shim key absent upstream still reaches the jail as "",
    exactly as `--setenv NAME "${NAME:-}"` used to deliver it."""
    p, rec, _ = jail(drop=("EUIPO_CLIENT_SECRET",))
    assert p.returncode == 0, p.stderr
    assert rec["jail_env"].get("EUIPO_CLIENT_SECRET") == ""


# --- §12.4 protocol dispatch -------------------------------------------------
#
# The new guest script exports RESEARCH_GUEST_PROTOCOL=broker-v1 and the run
# token, and no third-party key. An OLD server.py's inline script exports the
# keys and no version: that must keep today's jail exactly.

BROKER_TOKEN = "CANARY-BROKER-TOKEN"
BROKER = {"RESEARCH_GUEST_PROTOCOL": "broker-v1", "RESEARCH_BROKER_TOKEN": BROKER_TOKEN}
SECRETS_PATH = "/run/agent-secrets"
# §8.1 channel 1: the non-secret names, set explicitly.
CHANNEL_1 = {"HOME", "PATH", "LANG", "RESEARCH_SCRATCH_PATH", "RESEARCH_RUN_ID",
             "RESEARCH_BROKER_URL", "CLAUDE_STREAM_IDLE_TIMEOUT_MS", "PRV_CACHE_DIR"} | (
    {"BOLAGSVERKET_CACHE_DIR"} if os.path.isdir("/tool-cache") else set())


def _pre(rec):
    return rec["argv"][:rec["argv"].index("--")]


def _setenv_names(rec):
    pre = _pre(rec)
    return [pre[i + 1] for i, a in enumerate(pre) if a == "--setenv"]


@pytest.mark.parametrize("provider", ["claude", "codex"])
def test_broker_jail_env_is_default_deny(jail, provider):
    """--clearenv, then exactly channel 1 by --setenv; no --unsetenv
    denylist, which would let a variable exported upstream tomorrow through.
    Here all 8 keys are exported upstream, as by a stale wrapper."""
    p, rec, _ = jail(provider=provider, extra=BROKER)
    assert p.returncode == 0, p.stderr
    pre = _pre(rec)
    assert "--clearenv" in pre
    assert "--unsetenv" not in pre
    # --clearenv first: nothing set before it survives.
    assert pre.index("--clearenv") < pre.index("--setenv")
    names = _setenv_names(rec)
    expected = CHANNEL_1 | ({"CODEX_HOME"} if provider == "codex" else set())
    assert sorted(names) == sorted(expected)
    env = rec["jail_env"]
    assert set(env) == expected
    assert env["RESEARCH_BROKER_URL"] == "http://10.0.2.2:8124"


@pytest.mark.parametrize("provider", ["claude", "codex"])
def test_broker_secrets_reach_the_jail_only_through_the_secrets_file(jail, provider):
    """§8.1 channel 2: `bwrap --file <fd> /run/agent-secrets`, 0600."""
    p, rec, _ = jail(provider=provider, extra=BROKER)
    assert p.returncode == 0, p.stderr
    f = rec["files"][SECRETS_PATH]
    assert f["perms"] == "0600"
    lines = sorted(f["content"].splitlines())
    want = [f"RESEARCH_BROKER_TOKEN={BROKER_TOKEN}"]
    if provider == "claude":
        want.append("CLAUDE_CODE_OAUTH_TOKEN=CANARY-CLAUDE-TOKEN")
    assert lines == sorted(want)
    assert not any(v in f["content"] for v in CANARIES.values())
    assert "CANARY-CODEX-AUTH" not in f["content"]


@pytest.mark.parametrize("provider", ["claude", "codex"])
def test_broker_jail_keeps_secrets_out_of_argv(jail, provider):
    p, rec, _ = jail(provider=provider, extra=BROKER)
    assert p.returncode == 0, p.stderr
    values = [BROKER_TOKEN, "CANARY-CLAUDE-TOKEN", "CANARY-CODEX-AUTH", *CANARIES.values()]
    leaked = sorted({v for v in values for a in rec["argv"] if v in a})
    assert leaked == [], f"credential values in bwrap argv: {leaked}"


def test_broker_entry_point_exports_the_secrets_and_execs_the_cli(jail, tmp_path):
    """Run the real entry-point script (bash) against the secrets file the
    script produced — with a token that would break naive quoting."""
    nasty = "tok'en \"$(touch PWNED)\" ;`id` $HOME\\n end"
    p, rec, _ = jail(extra=dict(BROKER, RESEARCH_BROKER_TOKEN=nasty))
    assert p.returncode == 0, p.stderr
    agent = _agent_argv(rec)
    assert agent[:2] == ["/run/current-system/sw/bin/bash", "-c"]
    script, cli = agent[2], agent[4:]
    assert cli[:2] == ["claude", "-p"]
    secrets = tmp_path / "agent-secrets"
    secrets.write_text(rec["files"][SECRETS_PATH]["content"])
    out = subprocess.run(
        # Quoted: the script sources the path unquoted, and pytest's
        # basetemp may hold spaces or shell metacharacters.
        ["bash", "-c", script.replace(SECRETS_PATH, shlex.quote(str(secrets))), "agent-entry",
         "bash", "-c", 'printf "%s\\0%s" "$RESEARCH_BROKER_TOKEN" "$CLAUDE_CODE_OAUTH_TOKEN"'],
        capture_output=True, text=True, cwd=tmp_path, env={"PATH": os.environ["PATH"]},
        timeout=30)
    assert out.returncode == 0, out.stderr
    assert out.stdout.split("\0") == [nasty, "CANARY-CLAUDE-TOKEN"]
    assert not (tmp_path / "PWNED").exists()


def test_broker_entry_point_refuses_without_the_secrets_file(jail, tmp_path):
    _, rec, _ = jail(extra=BROKER)
    script = _agent_argv(rec)[2]
    out = subprocess.run(
        ["bash", "-c", script.replace(SECRETS_PATH, shlex.quote(str(tmp_path / "missing"))),
         "agent-entry", "true"], capture_output=True, text=True, timeout=30)
    assert out.returncode != 0


def test_broker_protocol_without_token_exits_11(jail):
    p, rec, _ = jail(extra={"RESEARCH_GUEST_PROTOCOL": "broker-v1"})
    assert p.returncode == 11, p.stderr
    assert rec is None, "the jail must not start"


def test_legacy_jail_has_no_env_scrub(jail):
    """No version field → today's jail: keys inherited, no env flags added."""
    p, rec, _ = jail()
    assert p.returncode == 0, p.stderr
    pre = _pre(rec)
    assert "--unsetenv" not in pre and "--clearenv" not in pre
    assert rec["files"] == {}
    assert "RESEARCH_BROKER_URL" not in rec["jail_env"]
    assert _agent_argv(rec)[:2] == ["claude", "-p"]


@pytest.mark.parametrize("extra,line", [
    ({}, "protocol=legacy fields=11 broker_token=absent"),
    (BROKER, "protocol=broker-v1 fields=4 broker_token=present"),
])
def test_received_protocol_is_recorded_to_the_guest_log(jail, tmp_path, extra, line):
    """The lane attributes legacy dials guest-side: an old server.py writes
    no `mode=` line of its own (§12.5 T2, §12.6 G2)."""
    p, _, _ = jail(extra=extra)
    assert p.returncode == 0, p.stderr
    log = (tmp_path / "guest.log").read_text()
    assert line in log and UUID in log
    assert line in p.stderr
    assert BROKER_TOKEN not in log


def _agent_bind(rec):
    """The bind source that lands at /workspace/agent inside the jail."""
    srcs = [src for src, dst in rec["binds"] if dst == "/workspace/agent"]
    assert len(srcs) == 1, f"expected exactly one /workspace/agent bind: {rec['binds']}"
    return srcs[0]


def test_the_jail_binds_a_per_run_snapshot_of_agent_not_the_live_tree(jail):
    """A pull landing mid-run must not change the code that run is using.

    /workspace/agent used to be bound straight from the live checkout, and
    the host pulls every 30 minutes with runs in flight. Shims are separate
    processes started after the jail, so a run could end up loading shim
    code from a different commit than it registered with — and a pre-broker
    `render_shim.py` has no broker client, so it posts directly to the
    scraper at 10.0.2.2:8123 and every later call in that run skips the URL
    gate. vm-egress-switchover caught it at T6b (2026-11-04): the rollback's
    revert landed mid-run and two canary URLs came back `ok` instead of
    `refused`, with the canary host actually resolved.
    """
    p, rec, _ = jail()
    assert p.returncode == 0, p.stderr
    src = _agent_bind(rec)

    # Not the live tree: that is the whole point.
    assert src != "/workspace/agent", (
        "the jail binds the live checkout, so a pull mid-run still swaps a "
        "running run's shim code"
    )
    assert src.startswith("/tmp/") and src.endswith(".agentsnap"), (
        f"unexpected agent bind source: {src}"
    )

    # The path inside the jail is unchanged, so .mcp.json, CLAUDE.md and the
    # agent's cwd all still resolve exactly where they did before.
    pre = _pre(rec)
    assert _flag(pre, "--chdir") == "/workspace/agent"

    # NOT inside the directory bound writable at /scratch. If it were, the
    # agent could rewrite its own shim code and have the next shim load it.
    assert rec["scratch"], "no /scratch bind recorded"
    assert not src.startswith(rec["scratch"].rstrip("/") + "/"), (
        f"agent snapshot {src} sits inside the writable scratch bind "
        f"{rec['scratch']}: the agent could edit its own shims"
    )

    # Read-only inside the jail: that, not its file modes, is what stops the
    # agent rewriting its own shim code for the next shim to load.
    assert ["--ro-bind", src, "/workspace/agent"] in rec["bind_flags"], rec["bind_flags"]

    # Removed when the call exits — a snapshot per run, not a growing pile.
    assert not os.path.exists(src), f"agent snapshot {src} outlived the run"


def test_each_run_snapshots_the_agent_tree_separately(jail):
    """Per-run, not a shared cache.

    A single cached copy would be poisoned by one pull for every run that
    followed it, which is the same defect with a longer fuse.
    """
    p1, rec1, _ = jail()
    p2, rec2, _ = jail()
    assert p1.returncode == 0 and p2.returncode == 0
    assert _agent_bind(rec1) != _agent_bind(rec2), (
        "both runs bound the same agent snapshot path"
    )


def _store_like_copy(src: Path, dst: Path) -> Path:
    """A copy of `src` with nix-store modes: dirs 0555, files 0444 / 0555.

    Under the store-pinned switchover /workspace is a store path shared over
    virtiofs, so every directory the snapshot copies from is read-only.
    """
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__"))
    for d, ds, fs in os.walk(dst, topdown=False):
        for f in fs:
            p = os.path.join(d, f)
            os.chmod(p, 0o555 if os.stat(p).st_mode & 0o100 else 0o444)
        os.chmod(d, 0o555)
    return dst


def _make_writable(root: Path) -> None:
    """Let tmp_path's own teardown remove a store-mode tree."""
    for d, _, _ in os.walk(root):
        os.chmod(d, 0o755)


def test_a_store_mode_agent_tree_snapshots_and_cleans_up(jail, tmp_path):
    """A read-only (nix store) /workspace/agent must not fail the run.

    `cp -a` preserves 0555 directories, so the EXIT trap's `rm -rf` of the
    snapshot hit "Permission denied" on every file, and under `set -e` that
    turned a run whose agent exited 0 into exit 1 — every call failed
    (vm-egress-switchover lane run 4, step T2r) and every run leaked a
    snapshot into the guest's /tmp.
    """
    src = _store_like_copy(REPO_ROOT / "agent", tmp_path / "store-agent")
    try:
        p, rec, final = jail(extra={"FAKE_AGENT_SRC": str(src)})
    finally:
        _make_writable(src)
    assert p.returncode == 0, p.stderr
    assert final.read_text() == "# report\nok\n"
    snap = _agent_bind(rec)
    assert not os.path.exists(snap), f"agent snapshot {snap} outlived the run"
    modes = rec["agent_modes"]
    # Exec bits survive the copy: wrap-untrusted.py is run as a program.
    assert modes["wrap-untrusted.py"] & 0o100, oct(modes["wrap-untrusted.py"])
    assert not modes[".mcp.json"] & 0o111, oct(modes[".mcp.json"])


def test_a_cleanup_failure_is_logged_and_never_changes_the_exit_code(jail):
    """Cleanup runs after the result is decided; it must not rewrite it.

    A snapshot the trap cannot remove is a leak worth a log line, not a
    failed research call. The agent's own exit code, success or not, is
    what the run returns.
    """
    for rc in (0, 3):
        p, rec, _ = jail(rc=rc, extra={"FAKE_RM_FAIL_SUFFIX": ".agentsnap"})
        assert p.returncode == rc, (rc, p.stderr)
        snap = _agent_bind(rec)
        assert f"run-agent: cleanup: cannot remove {snap}" in p.stderr, p.stderr
        # The rest of the cleanup still ran.
        assert not os.path.exists(rec["scratch"]), "scratch dir leaked"
        _make_writable(Path(snap))
        shutil.rmtree(snap)


# The only jail paths the design makes writable: the report scratch dir, the
# shims' index cache, and Codex's own state dir (its auth file arrives by
# --bind-data, not a bind). Everything else bound in is read-only.
WRITABLE_BIND_DESTS = {"/scratch", "/tool-cache", "/home/agent/.codex"}


@pytest.mark.parametrize("provider", ["claude", "codex"])
def test_every_bind_outside_the_writable_set_is_read_only(jail, provider):
    """`--bind` and `--ro-bind` differ by one token; a slip on the agent
    snapshot (or /etc, /nix/store, ...) would let the agent rewrite code a
    later shim loads, and nothing else in the suite would notice."""
    p, rec, _ = jail(provider=provider)
    assert p.returncode == 0, p.stderr
    assert rec["bind_flags"], "no binds recorded"
    writable = [(f, s, d) for f, s, d in rec["bind_flags"]
                if f not in ("--ro-bind", "--ro-bind-try")]
    stray = [b for b in writable if b[2] not in WRITABLE_BIND_DESTS]
    assert not stray, f"bound writable outside {sorted(WRITABLE_BIND_DESTS)}: {stray}"


# --- early exits leave nothing behind (F5) -----------------------------------------
#
# run-agent.sh makes three per-call directories in the guest's /tmp (scratch,
# agent snapshot, Codex state). The EXIT trap that removes them used to be
# installed only after all three, so every exit in between leaked them —
# codex not installed (8), no Codex auth (9), a failed snapshot or config
# copy. TMPDIR points at a private dir so every leftover is this run's.

@pytest.fixture
def private_tmpdir():
    """An empty TMPDIR under /tmp for one run-agent.sh call, so its leftovers
    can be counted. Made under /tmp explicitly, not under pytest's tmp_path:
    run-agent.sh refuses per-call dirs outside /tmp (guest disk, never a
    host-visible share), and tmp_path follows the caller's TMPDIR, which on
    a GitHub runner is /home/runner/work/_temp."""
    d = Path(tempfile.mkdtemp(prefix="run-agent-leaks-", dir="/tmp"))
    yield d
    for n in os.listdir(d):  # a failed case may leave a read-only tree
        _make_writable(d / n)
    shutil.rmtree(d)


def _leftovers(d):
    left = sorted(os.listdir(d))
    for n in left:  # let tmp_path's teardown remove a read-only leftover
        _make_writable(d / n)
    return left


def _path_without_codex(tmp_path):
    """The fixture's PATH with every `codex` hidden: bin dirs that hold one
    are mirrored minus that entry."""
    bin2 = tmp_path / "bin-no-codex"
    bin2.mkdir()
    dirs = [str(tmp_path / "bin"), *os.environ["PATH"].split(":")]
    keep = [str(bin2)]
    for x in dirs:
        if os.path.exists(os.path.join(x, "codex")):
            for n in os.listdir(x):
                if n != "codex" and not (bin2 / n).exists():
                    os.symlink(os.path.join(x, n), bin2 / n)
        else:
            keep.append(x)
    return ":".join(keep)


def _agent_without(tmp_path, name):
    src = tmp_path / f"agent-without-{name}"
    shutil.copytree(REPO_ROOT / "agent", src,
                    ignore=shutil.ignore_patterns("__pycache__", name))
    return src


@pytest.mark.parametrize("case", [
    "codex-not-installed", "codex-no-auth", "codex-config-missing",
    "mcp-json-missing", "snapshot-source-missing", "snapshot-copy-fails-midway",
    "normal",
])
def test_no_exit_path_leaves_a_per_call_dir_behind(jail, tmp_path, private_tmpdir, case):
    td = private_tmpdir
    extra = {"TMPDIR": str(td)}
    provider, drop, want_rc = "claude", (), 0
    if case == "codex-not-installed":
        provider, want_rc = "codex", 8
        extra["PATH"] = _path_without_codex(tmp_path)
    elif case == "codex-no-auth":
        provider, drop, want_rc = "codex", ("CODEX_AUTH_JSON",), 9
    elif case == "codex-config-missing":  # `cp` under set -e: its own rc
        provider, want_rc = "codex", 1
        extra["FAKE_AGENT_SRC"] = str(_agent_without(tmp_path, "codex-config.toml"))
    elif case == "mcp-json-missing":
        want_rc = 3
        extra["FAKE_AGENT_SRC"] = str(_agent_without(tmp_path, ".mcp.json"))
    elif case == "snapshot-source-missing":
        want_rc = 3
        extra["FAKE_AGENT_SRC"] = str(tmp_path / "no-such-agent-dir")
    elif case == "snapshot-copy-fails-midway":
        # A store-mode tree with one unreadable file: `cp -a` copies the
        # rest, applies the 0555 dir modes, then fails, so the partial
        # snapshot cannot be removed without making it writable first.
        if os.geteuid() == 0:
            pytest.skip("root reads a 0000 file")
        src = _store_like_copy(REPO_ROOT / "agent", tmp_path / "store-agent")
        os.chmod(src / "shims", 0o755)
        os.chmod(src / "shims" / "exa_shim.py", 0o000)
        os.chmod(src / "shims", 0o555)
        want_rc = 3
        extra["FAKE_AGENT_SRC"] = str(src)
    try:
        p, _, _ = jail(provider=provider, drop=drop, extra=extra)
    finally:
        if case == "snapshot-copy-fails-midway":
            _make_writable(src)
    left = _leftovers(td)
    assert p.returncode == want_rc, (case, p.returncode, p.stderr)
    assert left == [], f"{case}: leaked {left}"
