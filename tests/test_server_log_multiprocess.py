"""server.log is shared by every MCP server process; the handler must survive that.

One MCP server runs per Claude Code session, ~a dozen at once, all appending
to the same file. The old `RotatingFileHandler` rotated in-process: once one
process renamed server.log away, the others kept writing into the renamed
inode, saw its size still over `maxBytes`, and rotated again on their next
line — a cascade of renames that `os.remove()`d `.3` and lost history (and
with it the `mode=legacy` evidence gate G3 scans for). Rotation now belongs
to an external logrotate; each process only appends, and follows a rename.

These tests drive real child processes through the module's own import-time
handler (tests/_log_writer.py), so they check the handler production wires,
not a copy of it.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import pytest

from tests._log_writer import payload_char

REPO_ROOT = Path(__file__).resolve().parent.parent
WRITER = REPO_ROOT / "tests" / "_log_writer.py"

_BURST_RE = re.compile(r"\S+ INFO pid=(\d+) research-agent seq=(\d+) len=(\d+) ([a-z]*)")


def _child_env(**overrides: str | None) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    for key, value in overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return env


def _spawn(args: list[str], env: dict[str, str]) -> subprocess.Popen[str]:
    proc = subprocess.Popen(
        [sys.executable, str(WRITER), *args],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=env, cwd=REPO_ROOT,
    )
    assert proc.stdout is not None
    ready = proc.stdout.readline().strip()
    if ready != "ready":
        _, err = proc.communicate(timeout=30)
        pytest.fail(f"writer did not start: {ready!r}\n{err}")
    return proc


def _release_and_wait(procs: list[subprocess.Popen[str]]) -> None:
    for p in procs:
        assert p.stdin is not None
        p.stdin.write("go\n")
        p.stdin.flush()
    for p in procs:
        _, err = p.communicate(timeout=120)
        assert p.returncode == 0, err


def test_concurrent_writers_keep_every_line_once_and_never_rotate(tmp_path):
    """Four processes push >2 MiB (the old maxBytes) through the real handler.

    Every (pid, seq) record must appear exactly once, intact, in server.log,
    and no process may rotate the file.
    """
    log_path = tmp_path / "server.log"
    env = _child_env(RESEARCH_AGENT_LOG=str(log_path))
    lines, big_every, big_len, small_len = 800, 300, 64 * 1024, 700
    planned = 4 * sum(big_len if s % big_every == 0 else small_len for s in range(lines))
    assert planned > 2 * 1024 * 1024, "volume must exceed the old 2 MiB maxBytes"
    writers = [
        _spawn(["burst", str(lines), str(big_every), str(big_len), str(small_len)], env)
        for _ in range(4)
    ]
    _release_and_wait(writers)
    pids = {p.pid for p in writers}

    files = sorted(tmp_path.glob("server.log*"))
    seen: Counter[tuple[int, int]] = Counter()
    corrupt: list[str] = []
    for f in files:
        data = f.read_text(encoding="utf-8")
        for line in data.splitlines():
            m = _BURST_RE.fullmatch(line)
            if m is None:
                corrupt.append(f"{f.name}: {line[:120]!r}")
                continue
            pid, seq, n, body = int(m[1]), int(m[2]), int(m[3]), m[4]
            if pid not in pids or len(body) != n or body != payload_char(pid, seq) * n:
                corrupt.append(f"{f.name}: pid={pid} seq={seq} len={n} body_len={len(body)}")
                continue
            seen[(pid, seq)] += 1

    expected = {(pid, seq) for pid in pids for seq in range(lines)}
    missing = expected - seen.keys()
    duplicated = [k for k, c in seen.items() if c > 1]
    assert not corrupt, f"{len(corrupt)} corrupt line(s), first: {corrupt[:3]}"
    assert not missing and not duplicated, (
        f"{len(missing)} record(s) lost, {len(duplicated)} duplicated "
        f"across {[f.name for f in files]}"
    )
    assert [f.name for f in files] == ["server.log"], (
        f"a writer rotated the shared log: {[f.name for f in files]}"
    )


def test_writer_follows_external_rename_to_a_fresh_file(tmp_path):
    """logrotate renames server.log away; the next line must start a new one."""
    log_path = tmp_path / "server.log"
    rotated = tmp_path / "server.log.1"
    proc = _spawn(["probe"], _child_env(RESEARCH_AGENT_LOG=str(log_path)))
    log_path.rename(rotated)
    _release_and_wait([proc])

    assert "probe before" in rotated.read_text(encoding="utf-8")
    assert "probe after" not in rotated.read_text(encoding="utf-8")
    assert log_path.exists(), "writer kept appending to the renamed file"
    assert "probe after" in log_path.read_text(encoding="utf-8")


def test_line_stamp_is_utc_iso8601_with_z_under_a_non_utc_tz(tmp_path):
    """Gate G3 compares stamps across DST; local time with no offset misorders
    the repeated autumn hour. The stamp must be UTC with a literal Z, whatever
    TZ the process runs in, and everything after it must keep its shape.
    """
    log_path = tmp_path / "server.log"
    env = _child_env(RESEARCH_AGENT_LOG=str(log_path), TZ="Europe/Stockholm")
    proc = _spawn(["probe"], env)
    _release_and_wait([proc])

    line = log_path.read_text(encoding="utf-8").splitlines()[0]
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3})Z INFO pid=\d+ research-agent probe before$", line)
    assert m, f"stamp is not ISO 8601 UTC with Z: {line!r}"
    stamp = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
    skew = abs((datetime.now(timezone.utc) - stamp).total_seconds())
    assert skew < 60, f"stamp is {skew:.0f}s from UTC now: {line!r}"


@pytest.mark.parametrize("xdg_set", [True, False], ids=["xdg-state-home", "home-fallback"])
def test_default_log_path_is_xdg_state(tmp_path, xdg_set):
    """With RESEARCH_AGENT_LOG unset the log lives under XDG state, not ~/.cache.

    Old pre-fix processes rotate ~/.cache/research-agent/server.log* by
    themselves; a different file is what keeps them away from the new one.
    `_LOG_PATH` is computed at import, so import in a child with the env set.
    """
    home = tmp_path / "home"
    home.mkdir()
    state = tmp_path / "state"
    env = _child_env(
        RESEARCH_AGENT_LOG=None,
        HOME=str(home),
        XDG_STATE_HOME=str(state) if xdg_set else None,
    )
    out = subprocess.run(
        [sys.executable, "-c", "from mcp_server import server; print(server._LOG_PATH)"],
        env=env, cwd=REPO_ROOT, capture_output=True, text=True, timeout=60, check=True,
    ).stdout.strip()

    base = state if xdg_set else home / ".local" / "state"
    want = base / "research-agent" / "server.log"
    assert Path(out) == want
    assert want.is_file(), "the import-time handler did not open the new path"
    assert not (home / ".cache" / "research-agent" / "server.log").exists()
