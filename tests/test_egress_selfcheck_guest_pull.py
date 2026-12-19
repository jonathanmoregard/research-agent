"""The guest's pull phase fails on a file it cannot read, never skips it.

Hermetic: runs guest_probe.phase_pull on a temporary capture dir.
"""

import importlib.util
import os
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "scripts" / "egress-selfcheck" / "guest_probe.py"


def _guest():
    spec = importlib.util.spec_from_file_location("guest_probe", SRC)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-000 file")
def test_unreadable_reply_fails_the_pull(tmp_path):
    replies = tmp_path / "replies"
    replies.mkdir()
    (tmp_path / "digests.txt").write_text("0123456789abcdef\n")
    (replies / "a_ok.bin").write_bytes(b"ok")
    locked = replies / "b_locked.bin"
    locked.write_bytes(b"locked")
    locked.chmod(0)
    try:
        with pytest.raises(OSError):
            _guest().phase_pull({"phase": "pull"}, str(tmp_path))
    finally:
        locked.chmod(0o600)


def test_readable_capture_pulls_every_file(tmp_path, capsys):
    replies = tmp_path / "replies"
    replies.mkdir()
    (tmp_path / "digests.txt").write_text("d\n")
    (replies / "a_ok.bin").write_bytes(b"ok")
    _guest().phase_pull({"phase": "pull"}, str(tmp_path))
    out = capsys.readouterr().out
    assert '"file": "digests.txt"' in out
    assert '"file": "replies/a_ok.bin"' in out
