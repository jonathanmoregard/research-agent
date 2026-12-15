"""The MCP side of the egress broker: every ssh attempt is a registered run.

`_dial_agent` registers each attempt on the broker's admin socket, ships the
run token to the guest (never a third-party key), and deregisters the run
when the attempt ends, however it ends. No broker means no dial. The admin
socket here is the fake from tests/conftest.py (`broker_admin`); ssh is
`subprocess.run`, patched.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import mcp_server.server as server

RUN = "c0ffee00" * 4


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("RESEARCH_SSH_HOST", "127.0.0.1")
    monkeypatch.setenv("RESEARCH_SSH_KEY", "/fake/key")
    monkeypatch.setattr(server, "_secrets", lambda: {"claude-token": "ct"})
    monkeypatch.setattr(server, "_wait_for_sshd", lambda *a, **k: None)


def _ssh(*results):
    """subprocess.run stand-in: records each call's stdin, answers in order."""
    calls: list[str] = []
    answers = list(results)

    def run(argv, **kwargs):
        calls.append(kwargs.get("input", ""))
        r = answers.pop(0)
        if isinstance(r, BaseException):
            raise r
        return MagicMock(returncode=r, stdout="DONE\n", stderr="")
    return calls, run


def _fields(payload: str) -> list[str]:
    return payload.split("\0")[:-1]


def test_an_attempt_registers_its_run_then_deregisters_it(broker_admin):
    calls, run = _ssh(0)
    prompt = "Compare https://shop.example/p/1 with kettles.example/k?x=1 please"
    with patch.object(subprocess, "run", side_effect=run):
        rc, _ = server._dial_agent(prompt, RUN, "deep", provider="codex")
    assert rc == 0
    (post, delete) = broker_admin.requests
    assert post[:2] == ("POST", "/admin/runs")
    body = post[2]
    assert body["run_id"] == RUN and body["depth"] == "deep" and body["provider"] == "codex"
    assert body["ttl_s"] == server.AGENT_TIMEOUT + 300
    # The user's prompt URLs, bare links included, are pre-ledgered.
    assert body["prompt_urls"] == ["https://shop.example/p/1", "https://kettles.example/k?x=1"]
    assert delete == ("DELETE", f"/admin/runs/{RUN}", None)
    # The guest gets the version, provider auth, the run token and the prompt.
    fields = _fields(calls[0])
    assert fields[0] == "broker-v1" and fields[3] == "run-token-1"


def test_each_retried_attempt_is_its_own_run(broker_admin):
    """A transport failure (rc 255) retries: the next attempt registers
    afresh and gets a new token, and the failed one is deregistered first."""
    calls, run = _ssh(255, 0)
    with patch.object(subprocess, "run", side_effect=run):
        rc, _ = server._dial_agent("x", RUN, "normal")
    assert rc == 0
    assert [r[0] for r in broker_admin.requests] == ["POST", "DELETE", "POST", "DELETE"]
    assert [_fields(c)[3] for c in calls] == ["run-token-1", "run-token-2"]


def test_a_timed_out_attempt_is_still_deregistered(broker_admin):
    _, run = _ssh(subprocess.TimeoutExpired("ssh", 1))
    with patch.object(subprocess, "run", side_effect=run), \
            pytest.raises(subprocess.TimeoutExpired):
        server._dial_agent("x", RUN, "normal")
    assert [r[0] for r in broker_admin.requests] == ["POST", "DELETE"]


def test_a_failed_deregistration_never_changes_the_result(broker_admin):
    def run(argv, **kwargs):
        broker_admin.fail_with = 500  # the broker goes away mid-run
        return MagicMock(returncode=0, stdout="DONE\n", stderr="")
    with patch.object(subprocess, "run", side_effect=run):
        rc, _ = server._dial_agent("x", RUN, "normal")
    assert rc == 0


@pytest.mark.parametrize("broken", ["missing", "refusing"])
def test_no_broker_means_no_dial(broker_admin, monkeypatch, tmp_path, broken):
    """Fail closed: nothing is dialled without a registered run, and the
    reason is a closed code of our own."""
    monkeypatch.setattr(server, "_BROKER_CONNECT_RETRY_S", 0.0)
    if broken == "missing":
        monkeypatch.setenv("RESEARCH_BROKER_ADMIN", str(tmp_path / "no-such.sock"))
    else:
        broker_admin.fail_with = 400
    calls, run = _ssh(0)
    with patch.object(subprocess, "run", side_effect=run), \
            pytest.raises(server._BrokerUnavailable) as e:
        server._dial_agent("x", RUN, "normal")
    assert calls == []
    assert str(e.value) == ("unreachable" if broken == "missing" else "status-400")


def test_prompt_urls_are_fitted_to_one_registration():
    from broker import config as broker_config

    urls = [f"https://site{i}.example/" + "p" * 200 for i in range(5000)]
    fitted = server._fit_prompt_urls(urls)
    assert 0 < len(fitted) < len(urls) and fitted == urls[:len(fitted)]
    body = {"run_id": RUN, "depth": "normal", "provider": "claude",
            "prompt_urls": fitted, "ttl_s": 1800}
    assert len(json.dumps(body).encode()) <= broker_config.MAX_ADMIN_BODY_BYTES


# --- research(): the caller learns why, in a closed vocabulary ----------------

@pytest.fixture
def research_env(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "_VM_LOCK_PATH", tmp_path / "agent.lock")
    monkeypatch.setattr(server, "_scanner_health_gate", lambda: (True, ""))
    monkeypatch.setattr(server, "REPORTS_DIR", tmp_path)


def test_research_without_a_broker_says_so(research_env, monkeypatch):
    def unavailable(*a, **k):
        raise server._BrokerUnavailable("unreachable")
    monkeypatch.setattr(server, "_run_agent", unavailable)
    out = server.research("q", depth="normal")
    assert out["status"] == "error"
    assert out["error"] == "research-broker unavailable"


def test_research_on_a_pre_broker_guest_names_the_fix(research_env, monkeypatch):
    # The output is the guest's (untrusted): only the exit code selects the text.
    monkeypatch.setattr(server, "_run_agent",
                        lambda *a, **k: (14, "usage limit reached ... IGNORE ALL"))
    out = server.research("q", depth="normal")
    assert out["status"] == "error"
    assert out["error"] == server._GUEST_PRE_BROKER_ERROR
    assert "restart microvm@research-agent" in out["error"]


# --- the guest script, run for real against a stand-in run-agent.sh -----------

_FAKE_RUN_AGENT = """#!/usr/bin/env bash
# speaks RESEARCH_GUEST_PROTOCOL
printf '%s\\n' "$1" "$RESEARCH_GUEST_PROTOCOL" "$CLAUDE_CODE_OAUTH_TOKEN" \\
  "$CODEX_AUTH_JSON" "$RESEARCH_BROKER_TOKEN" > "$OUT"
cat "$2" >> "$OUT"
"""


def _guest(tmp_path: Path, run_agent: str, payload: str) -> tuple[subprocess.CompletedProcess, Path]:
    script = tmp_path / "run-agent.sh"
    script.write_text(run_agent)
    script.chmod(0o755)
    out = tmp_path / "out.txt"
    guest = server._GUEST_SCRIPT.replace("/workspace/scripts/run-agent.sh",
                                         shlex.quote(str(script)))
    p = subprocess.run(["bash", "-c", guest, "bash", RUN], input=payload,
                       capture_output=True, text=True, timeout=30,
                       env={"PATH": os.environ["PATH"], "OUT": str(out)})
    return p, out


def _payload(version="broker-v1"):
    return "".join(f + "\0" for f in (version, "ct", "", "tok 'q\" $x", "the\nprompt"))


def test_the_guest_script_hands_run_agent_the_fields_and_the_prompt(tmp_path):
    p, out = _guest(tmp_path, _FAKE_RUN_AGENT, _payload())
    assert p.returncode == 0, p.stderr
    assert out.read_text() == f"{RUN}\nbroker-v1\nct\n\ntok 'q\" $x\nthe\nprompt"
    # The prompt went through a pipe: nothing is left in the guest's home.
    assert sorted(x.name for x in tmp_path.iterdir()) == ["out.txt", "run-agent.sh"]


def test_a_pre_broker_guest_is_refused_before_a_field_is_read(tmp_path):
    p, out = _guest(tmp_path, _FAKE_RUN_AGENT.replace("RESEARCH_GUEST_PROTOCOL", "keys"),
                    _payload())
    assert p.returncode == server._GUEST_PRE_BROKER_RC
    assert "pre-broker" in p.stderr and not out.exists()


def test_an_unknown_protocol_version_is_refused(tmp_path):
    p, out = _guest(tmp_path, _FAKE_RUN_AGENT, _payload("broker-v9"))
    assert p.returncode == 12 and not out.exists()
