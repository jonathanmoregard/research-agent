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
live keys to agent sessions that ran `ps aux`.

Since the egress broker: no third-party key enters the jail at all. The jail
env is default-deny (--clearenv plus named --setenv); the two secrets it does
carry (the run token, the Claude token) arrive in a 0600 file bwrap writes
inside the sandbox. The fake models all of it: the jail env is bwrap's own
environ with its --setenv/--unsetenv/--clearenv applied.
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
# Fake, recognisable values for every third-party key. The guest no longer
# receives any of them; a stale wrapper exporting them must not leak them in.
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

# What the MCP server's guest script exports: the protocol version and the
# run token, and no third-party key.
BROKER_TOKEN = "CANARY-BROKER-TOKEN"
BROKER = {"RESEARCH_GUEST_PROTOCOL": "broker-v1", "RESEARCH_BROKER_TOKEN": BROKER_TOKEN}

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
json.dump({"argv": argv, "binds": binds, "hits": hits, "scratch": scratch,
           "jail_env": jail_env, "files": files,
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
        '[[ -z "${FAKE_CP_FAIL:-}" ]] || { echo "cp: cannot stat" >&2; exit 1; }\n'
        'args=("${@//\\/workspace\\/agent/' + str(REPO_ROOT / "agent") + '}")\n'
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
            **BROKER,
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


def _cli_argv(rec):
    """The agent CLI's argv, after the jail's entry point (bash -c SCRIPT NAME)."""
    argv = _agent_argv(rec)
    assert argv[:2] == ["/run/current-system/sw/bin/bash", "-c"], argv[:4]
    return argv[4:]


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
    argv = _cli_argv(rec)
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
def test_no_third_party_key_reaches_the_jail(jail, provider):
    """Exported upstream by a stale wrapper, still nowhere in the jail: not
    in its env, not in the secrets file, not in a bound file."""
    p, rec, _ = jail(provider=provider)
    assert p.returncode == 0, p.stderr
    blob = json.dumps(rec["jail_env"]) + json.dumps(rec["files"])
    assert not [k for k, v in CANARIES.items() if k in blob or v in blob]
    assert rec["hits"] == []
    assert "CODEX_AUTH_JSON" not in rec["jail_env"]


@pytest.mark.parametrize("provider", ["claude", "codex"])
def test_no_credential_value_in_bwrap_argv(jail, provider):
    p, rec, _ = jail(provider=provider)
    assert p.returncode == 0, p.stderr
    values = list(CANARIES.values()) + ["CANARY-CLAUDE-TOKEN", "CANARY-CODEX-AUTH",
                                        BROKER_TOKEN]
    leaked = sorted({v for v in values for a in rec["argv"] if v in a})
    assert leaked == [], f"credential values in bwrap argv: {leaked}"




# --- the broker-v1 jail ---------------------------------------------------------

SECRETS_PATH = "/run/agent-secrets"
# §8.1 channel 1: the non-secret names, set explicitly.
CHANNEL_1 = {"HOME", "PATH", "LANG", "RESEARCH_SCRATCH_PATH",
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
    Here all 8 keys are exported upstream, as by a stale wrapper. No run id
    either: the broker derives the run from the token."""
    p, rec, _ = jail(provider=provider)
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
    p, rec, _ = jail(provider=provider)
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
    p, rec, _ = jail(provider=provider)
    assert p.returncode == 0, p.stderr
    values = [BROKER_TOKEN, "CANARY-CLAUDE-TOKEN", "CANARY-CODEX-AUTH", *CANARIES.values()]
    leaked = sorted({v for v in values for a in rec["argv"] if v in a})
    assert leaked == [], f"credential values in bwrap argv: {leaked}"


def test_broker_entry_point_exports_the_secrets_and_execs_the_cli(jail, tmp_path):
    """Run the real entry-point script (bash) against the secrets file the
    script produced — with a token that would break naive quoting."""
    nasty = "tok'en \"$(touch PWNED)\" ;`id` $HOME\\n end"
    p, rec, _ = jail(extra={"RESEARCH_BROKER_TOKEN": nasty})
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
    _, rec, _ = jail()
    script = _agent_argv(rec)[2]
    out = subprocess.run(
        ["bash", "-c", script.replace(SECRETS_PATH, shlex.quote(str(tmp_path / "missing"))),
         "agent-entry", "true"], capture_output=True, text=True, timeout=30)
    assert out.returncode != 0


def test_broker_protocol_without_token_exits_11(jail):
    p, rec, _ = jail(drop=("RESEARCH_BROKER_TOKEN",))
    assert p.returncode == 11, p.stderr
    assert rec is None, "the jail must not start"


def test_a_pre_broker_server_is_refused_with_the_fix_named(jail):
    """An MCP server from before the broker sends keys and no protocol
    version. The guest runs no agent with keys: it refuses, says why and
    what to do, and starts no jail."""
    p, rec, _ = jail(drop=("RESEARCH_GUEST_PROTOCOL", "RESEARCH_BROKER_TOKEN"))
    assert p.returncode == 12, p.stderr
    assert "predates the egress broker" in p.stderr
    assert "reconnect the research-agent MCP" in p.stderr
    assert rec is None, "the jail must not start"










def test_a_cleanup_failure_is_logged_and_never_changes_the_exit_code(jail):
    """Cleanup runs after the result is decided; it must not rewrite it.

    A directory the trap cannot remove is a leak worth a log line, not a
    failed research call. The agent's own exit code, success or not, is
    what the run returns.
    """
    for rc in (0, 3):
        p, rec, _ = jail(provider="codex", rc=rc,
                         extra={"FAKE_RM_FAIL_SUFFIX": ".scratch"})
        assert p.returncode == rc, (rc, p.stderr)
        scratch = rec["scratch"]
        assert f"run-agent: cleanup: cannot remove {scratch}" in p.stderr, p.stderr
        # The rest of the cleanup still ran.
        codex = [src for src, dst in rec["binds"] if dst == "/home/agent/.codex"]
        assert codex and not os.path.exists(codex[0]), "codex state dir leaked"
        shutil.rmtree(scratch)


# The only jail paths the design makes writable: the report scratch dir, the
# shims' index cache, and Codex's own state dir (its auth file arrives by
# --bind-data, not a bind). Everything else bound in is read-only.
WRITABLE_BIND_DESTS = {"/scratch", "/tool-cache", "/home/agent/.codex"}


@pytest.mark.parametrize("provider", ["claude", "codex"])
def test_every_bind_outside_the_writable_set_is_read_only(jail, provider):
    """`--bind` and `--ro-bind` differ by one token; a slip on
    /workspace/agent (or /etc, /nix/store, ...) would let the agent rewrite
    code a later shim loads, and nothing else in the suite would notice."""
    p, rec, _ = jail(provider=provider)
    assert p.returncode == 0, p.stderr
    assert rec["bind_flags"], "no binds recorded"
    writable = [(f, s, d) for f, s, d in rec["bind_flags"]
                if f not in ("--ro-bind", "--ro-bind-try")]
    stray = [b for b in writable if b[2] not in WRITABLE_BIND_DESTS]
    assert not stray, f"bound writable outside {sorted(WRITABLE_BIND_DESTS)}: {stray}"


# --- early exits leave nothing behind (F5) -----------------------------------------
#
# run-agent.sh makes two per-call directories in the guest's /tmp (scratch,
# Codex state). The EXIT trap that removes them used to be installed only
# after both, so every exit in between leaked them — codex not installed (8),
# no Codex auth (9), a failed config copy. TMPDIR points at a private dir so
# every leftover is this run's.

@pytest.fixture
def private_tmpdir():
    """An empty TMPDIR under /tmp for one run-agent.sh call, so its leftovers
    can be counted. Made under /tmp explicitly, not under pytest's tmp_path:
    run-agent.sh refuses per-call dirs outside /tmp (guest disk, never a
    host-visible share), and tmp_path follows the caller's TMPDIR, which on
    a GitHub runner is /home/runner/work/_temp."""
    d = Path(tempfile.mkdtemp(prefix="run-agent-leaks-", dir="/tmp"))
    yield d
    shutil.rmtree(d)


def _leftovers(d):
    return sorted(os.listdir(d))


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



@pytest.mark.parametrize("case", [
    "codex-not-installed", "codex-no-auth", "codex-config-missing", "normal",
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
        extra["FAKE_CP_FAIL"] = "1"
    p, _, _ = jail(provider=provider, drop=drop, extra=extra)
    left = _leftovers(td)
    assert p.returncode == want_rc, (case, p.returncode, p.stderr)
    assert left == [], f"{case}: leaked {left}"
