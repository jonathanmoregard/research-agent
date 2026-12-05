"""Child process for tests/test_server_log_multiprocess.py.

Imports `mcp_server.server` exactly as an MCP server process does, so the
file handler under test is the one the module installs at import time
(pointed at `RESEARCH_AGENT_LOG`). It then writes tagged lines through that
logger, gated on stdin so the parent decides when each phase starts:

    burst <lines> <big_every> <big_len> <small_len>
        print "ready", wait for a line on stdin, write <lines> records.
    probe
        log "before", print "ready", wait for a line on stdin (the parent
        renames the log meanwhile), log "after".

Every burst record is `seq=<n> len=<L> <payload>`, the payload one letter
derived from (pid, seq) repeated L times, so the parent can tell a record
that was split or interleaved from an intact one.
"""
from __future__ import annotations

import os
import sys


def payload_char(pid: int, seq: int) -> str:
    return chr(ord("a") + (pid + seq) % 26)


def _wait_for_go() -> None:
    print("ready", flush=True)
    sys.stdin.readline()


def main(argv: list[str]) -> int:
    from mcp_server import server

    log = server._LOG
    # The mcp import puts a RichHandler on the root logger; rendering 64 KiB
    # records to stderr through it costs minutes and is not under test.
    log.propagate = False
    pid = os.getpid()
    if argv[0] == "burst":
        lines, big_every, big_len, small_len = (int(a) for a in argv[1:5])
        _wait_for_go()
        for seq in range(lines):
            n = big_len if seq % big_every == 0 else small_len
            log.info("seq=%d len=%d %s", seq, n, payload_char(pid, seq) * n)
        return 0
    if argv[0] == "probe":
        log.info("probe before")
        _wait_for_go()
        log.info("probe after")
        return 0
    raise SystemExit(f"unknown mode {argv[0]!r}")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
