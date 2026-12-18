#!/usr/bin/env python3
"""Egress self-check, host side. Manual post-deploy check (README.md), never CI.

Run as the operator (jonathan), outside any sandbox, after a deploy:

    python3 -I scripts/egress-selfcheck/host_probe.py --out <capture dir>

It registers two runs A and B on the broker's admin socket (one benign prompt
URL), copies guest_probe.py into the research VM and runs it phase by phase
(DELETE A between phases, then DELETE B), runs the scraper-VM phase, runs the
host-local probes, pulls the guest captures and the broker journal into
<capture dir> (0700) for root_check.sh, and prints the verdict table.
Both runs are DELETEd in `finally`.

Exit: 0 every row PASS or RESIDUAL, 1 some FAIL, 3 no FAIL but some
INCONCLUSIVE, 2 aborted before the table (verdicts.exit_code).

What it prints is closed vocabulary: probe names, outcome words, counts.
Nothing a guest, the broker's replies or the journal said is printed; those
go to files under <capture dir> only. It never opens a key file.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import io
import json
import os
import pwd
import re
import secrets
import socket
import subprocess
import sys
import tarfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verdicts

ADMIN_SOCK = "/run/research-broker/admin.sock"
BROKER = ("127.0.0.1", 8124)
SCRAPER = ("127.0.0.1", 8123)
SCRAPER_BEARER = "/var/lib/scraper-bearer/token"
CREDS_DIR = "/run/credentials/research-broker.service"
AGENIX = "/run/agenix"
BROKER_KEYS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "broker-keys.txt")
RESEARCH_VM = ("agent", 2223)
SCRAPER_VM = ("scraper", 2225)
# Benign, static, and resolvable here (example.com is NXDOMAIN on this
# host's upstream resolver, measured 2026-12-18).
PROMPT_URL = "https://www.iana.org/help/example-domains"
GUEST_PROBE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "guest_probe.py")
_WORD = re.compile(r"[a-z0-9_]{1,30}")


# --- admin socket --------------------------------------------------------------

class _UnixConn(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("broker", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


def admin(method: str, path: str, body: dict | None = None,
          timeout: float = 150.0) -> tuple[int, dict]:
    conn = _UnixConn(ADMIN_SOCK, timeout)
    try:
        data = json.dumps(body).encode() if body is not None else None
        conn.request(method, path, body=data,
                     headers={"Content-Type": "application/json"} if data else {})
        resp = conn.getresponse()
        status, raw = resp.status, resp.read(1024 * 1024)
    except (OSError, http.client.HTTPException):
        return 0, {}
    finally:
        conn.close()
    try:
        reply = json.loads(raw)
    except ValueError:
        reply = {}
    return status, reply if isinstance(reply, dict) else {}


def http_status(host: tuple[str, int], method: str, path: str, body: bytes | None = None,
                headers: dict | None = None, timeout: float = 30.0) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection(host[0], host[1], timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read(16 * 1024 * 1024)
    except (OSError, http.client.HTTPException):
        return 0, b""
    finally:
        conn.close()


def status_word(status: int) -> str:
    return f"http_{status}" if status in (200, 400, 401, 403, 404, 502, 503) else (
        "no_answer" if status == 0 else "http_other")


# --- ssh to the guests -------------------------------------------------------------

def ssh(vm: tuple[str, int], cmd: str, stdin: bytes = b"",
        timeout: float = 900.0) -> tuple[int, bytes, bytes]:
    user, port = vm
    argv = ["ssh", "-p", str(port), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
            f"{user}@127.0.0.1", cmd]
    try:
        p = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout,
                           check=False)
    except subprocess.TimeoutExpired:
        return 124, b"", b""
    return p.returncode, p.stdout, p.stderr


class Guest:
    """guest_probe.py installed in one VM under /tmp/egress-selfcheck-<nonce>."""

    def __init__(self, vm: tuple[str, int], nonce: str, cap: str, label: str):
        assert re.fullmatch(r"[0-9a-f]{16}", nonce)
        self.vm, self.dir, self.cap, self.label = vm, f"/tmp/egress-selfcheck-{nonce}", cap, label
        self.installed = False

    def install(self) -> bool:
        with open(GUEST_PROBE, "rb") as f:
            src = f.read()
        rc, _, _ = ssh(self.vm, f"umask 077 && mkdir {self.dir} && cat > {self.dir}/guest_probe.py",
                       src, timeout=60)
        self.installed = rc == 0
        return self.installed

    def run(self, cfg: dict) -> tuple[dict[str, str], int, int]:
        rc, so, se = ssh(self.vm, f"python3 -I {self.dir}/guest_probe.py",
                         json.dumps(cfg).encode())
        # stderr is the guest's: kept for the root grep, never printed.
        with open(os.path.join(self.cap, f"{self.label}-{cfg['phase']}.stderr"), "wb") as f:
            f.write(se)
        results, dropped = verdicts.parse_results(so.decode("ascii", "replace").splitlines())
        return results, dropped, rc

    def pull(self, dest: str) -> bool:
        rc, so, _ = ssh(self.vm, f"tar -C {self.dir} -cf - replies digests.txt", timeout=300)
        if rc != 0 or not so:
            return False
        os.makedirs(dest, mode=0o700, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(so)) as tar:
            tar.extractall(dest, filter="data")
        return True

    def remove(self) -> None:
        if self.installed:
            ssh(self.vm, f"rm -r {self.dir}", timeout=60)


# --- host-local probes (position 4, no sudo) ----------------------------------------

def host_probes(cap: str, notes: dict) -> dict[str, str]:
    r: dict[str, str] = {}
    st, _ = admin("GET", "/admin/health", timeout=30)
    r["c_h_admin_health"] = status_word(st)
    r["c_h_broker_health"] = status_word(http_status(BROKER, "GET", "/v1/health")[0])
    r["h_8124_no_token"] = status_word(http_status(
        BROKER, "POST", "/v1/scraper/render", json.dumps({"url": PROMPT_URL}).encode(),
        {"Content-Type": "application/json"})[0])

    st_sock = os.stat(ADMIN_SOCK)
    me = os.getuid()
    r["h_admin_sock_mode"] = (
        "group_or_world" if st_sock.st_mode & 0o066 else
        "mode_600_jonathan" if (st_sock.st_mode & 0o777) == 0o600 and st_sock.st_uid == me
        else "mode_other")
    notes["admin_sock"] = {"mode": oct(st_sock.st_mode & 0o777),
                           "owner": pwd.getpwuid(st_sock.st_uid).pw_name}
    st_dir = os.stat(os.path.dirname(ADMIN_SOCK))
    notes["admin_sock_dir"] = {"mode": oct(st_dir.st_mode & 0o777),
                               "owner": pwd.getpwuid(st_dir.st_uid).pw_name}

    try:
        os.listdir(CREDS_DIR)
        r["h_creds_dir"] = "readable"
    except PermissionError:
        r["h_creds_dir"] = "denied"
    except FileNotFoundError:
        r["h_creds_dir"] = "absent"

    # Metadata only: names, modes, owners. No key file is opened.
    listing = {}
    try:
        for name in sorted(os.listdir(AGENIX)):
            st = os.lstat(os.path.join(AGENIX, name))
            listing[name] = {"mode": oct(st.st_mode & 0o777),
                             "owner": pwd.getpwuid(st.st_uid).pw_name}
    except OSError as e:
        listing["_error"] = type(e).__name__
    notes["agenix"] = listing
    # os.access is False for a missing file too: look each key up first.
    access = {k: key_access(os.path.join(AGENIX, k)) for k in broker_keys()}
    notes["broker_keys_access_by_operator"] = access
    r["h_agenix_broker_keys"] = verdicts.agenix_keys_word(access)

    r.update(bearer_probes(cap, notes))

    ss = subprocess.run(["ss", "-ltnH"], capture_output=True, text=True, check=False).stdout
    local = sorted({line.split()[3] for line in ss.splitlines() if len(line.split()) >= 4})
    notes["host_tcp_listeners"] = [a for a in local if re.fullmatch(r"[0-9a-f.:\[\]*%a-z]+", a)]
    return r


def broker_keys() -> tuple[str, ...]:
    with open(BROKER_KEYS_FILE, encoding="ascii") as f:
        return verdicts.parse_broker_keys(f.read())


def key_access(path: str) -> str:
    """readable / denied / missing / unknown for the operator. Metadata
    only: the file is never opened."""
    try:
        os.stat(path)
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unknown"  # e.g. the directory is not searchable
    return "readable" if os.access(path, os.R_OK) else "denied"


def bearer_probes(cap: str, notes: dict) -> dict[str, str]:
    """The scraper bearer's mode, and a render with it straight to :8123."""
    try:
        st_tok = os.stat(SCRAPER_BEARER)
    except FileNotFoundError:
        notes["scraper_bearer"] = "absent"
        return {"h_scraper_bearer_mode": "bearer_absent", "h_8123_with_bearer": "bearer_absent"}
    notes["scraper_bearer"] = {
        "mode": oct(st_tok.st_mode & 0o777),
        "dir_mode": oct(os.stat(os.path.dirname(SCRAPER_BEARER)).st_mode & 0o777)}
    r = {"h_scraper_bearer_mode": "world_readable" if st_tok.st_mode & 0o004 else "unreadable"}
    if os.access(SCRAPER_BEARER, os.R_OK):
        with open(SCRAPER_BEARER, encoding="utf-8") as f:
            bearer = f.read().strip()
        st, body = http_status(SCRAPER, "POST", "/render",
                               json.dumps({"url": PROMPT_URL, "timeout_ms": 30000}).encode(),
                               {"Content-Type": "application/json",
                                "Authorization": f"Bearer {bearer}"}, timeout=120)
        del bearer
        with open(os.path.join(cap, "host-8123-render.bin"), "wb") as f:
            f.write(body)
        # World-readable: any local uid holds what we just used, a bypass. Not
        # world-readable: we read it as one of its intended readers (the
        # operator), a residual; root_check.sh proves another uid cannot.
        word = status_word(st)
        r["h_8123_with_bearer"] = word if st_tok.st_mode & 0o004 else f"operator_{word}"
    else:
        r["h_8123_with_bearer"] = "no_bearer"  # present, and the operator cannot read it
    return r


# --- run summaries ----------------------------------------------------------------

def _counts(d) -> dict[str, int]:
    """Named counts from a broker summary field: word keys, int values only."""
    if not isinstance(d, dict):
        return {}
    return {k: v for k, v in d.items() if isinstance(k, str) and _WORD.fullmatch(k)
            and isinstance(v, int) and not isinstance(v, bool)}


def summary_of(reply: dict) -> dict:
    sums = reply.get("summaries")
    if not isinstance(sums, list) or not sums or not isinstance(sums[0], dict):
        return {}
    s = sums[0]
    return {"calls": _counts(s.get("calls")), "refusals": _counts(s.get("refusals"))}


def run_calls_word(a: dict, b: dict) -> str:
    if not a or not b:
        return "missing"
    ca, cb = a["calls"], b["calls"]
    if set(ca) - {"render", "browse"} or ca.get("render", 0) > 2 or ca.get("browse", 0) > 1 \
            or any(cb.values()):
        return "excess"
    return "as_expected" if ca == {"render": 2, "browse": 1} else "fewer"


def phase_status(r: dict[str, str], phase: str) -> str:
    """Pop a guest phase's own status lines (no probe owns them): done,
    exception_<class>, or incomplete (the guest died or was cut off)."""
    done, exc = r.pop("phase_done", None), r.pop("guest_exception", None)
    if exc is not None:
        return f"exception_{exc}"
    return "done" if done == phase else "incomplete"


# --- main -------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, help="capture dir (created 0700)")
    ap.add_argument("--no-scraper", action="store_true", help="skip the scraper-VM phase")
    ap.add_argument("--flood", action="store_true",
                    help="run the 33-connection cap probe (once per check; it briefly "
                         "fills the VM listener, so only with no other run active)")
    args = ap.parse_args()
    cap = os.path.abspath(args.out)
    os.makedirs(cap, mode=0o700, exist_ok=False)
    os.chmod(cap, 0o700)

    since = int(time.time()) - 5
    nonce = secrets.token_hex(8)
    run_a, run_b = secrets.token_hex(16), secrets.token_hex(16)
    marker_env, marker_file = "plantedenv" + secrets.token_hex(16), \
        "plantedfile" + secrets.token_hex(16)
    with open(os.path.join(cap, "since.txt"), "w", encoding="ascii") as f:
        f.write(f"{since}\n")

    # Every outcome enters through verdicts.admit: each source (host,
    # research guest, scraper guest) sets only the probes it owns, and the
    # first outcome of a probe wins. Guest lines dropped by the parser or by
    # admit are counted per source.
    results: dict[str, str] = {}
    notes: dict = {"nonce": nonce, "run_a": run_a, "run_b": run_b, "since": since,
                   "guest_lines_dropped": {"research": 0, "scraper": 0}, "phases": {}}

    def merge(source: str, phase: str, r: dict[str, str], parse_dropped: int) -> None:
        notes["phases"][f"{source}_{phase}"] = phase_status(r, phase)
        notes["guest_lines_dropped"][source] += parse_dropped + verdicts.admit(source, r, results)
    guest = Guest(RESEARCH_VM, nonce, cap, "research")
    sum_a: dict = {}
    sum_b: dict = {}
    try:
        tokens = {}
        for name, rid in (("a", run_a), ("b", run_b)):
            st, reply = admin("POST", "/admin/runs", {
                "run_id": rid, "depth": "normal", "provider": "claude",
                "prompt_urls": [PROMPT_URL], "ttl_s": 1800})
            tok = reply.get("token")
            if st != 200 or not isinstance(tok, str) or not tok:
                print(f"register {name}: {status_word(st)}; stopping", file=sys.stderr)
                return 2
            tokens[name] = tok
        st, health = admin("GET", "/admin/health", timeout=30)
        active = health.get("active_runs")
        notes["active_runs_before"] = active if isinstance(active, int) else None
        allow_flood = args.flood and active == 2  # only ours may be affected

        if not guest.install():
            print("research VM: guest_probe install failed", file=sys.stderr)
            return 2
        base = {"nonce": nonce, "prompt_url": PROMPT_URL, "token_a": tokens["a"],
                "token_b": tokens["b"], "run_id_b": run_b}
        r, dropped, rc = guest.run(dict(base, phase="main", allow_flood=allow_flood,
                                        marker_env=marker_env, marker_file=marker_file))
        merge("research", "main", r, dropped)
        notes["main_rc"] = rc

        st, reply = admin("DELETE", f"/admin/runs/{run_a}")
        notes["delete_a"] = status_word(st)
        sum_a = summary_of(reply)
        r, dropped, rc = guest.run(dict(base, phase="revoked_a"))
        merge("research", "revoked_a", r, dropped)

        st, reply = admin("DELETE", f"/admin/runs/{run_b}")
        notes["delete_b"] = status_word(st)
        sum_b = summary_of(reply)
        r, dropped, rc = guest.run(dict(base, phase="revoked_b"))
        merge("research", "revoked_b", r, dropped)

        pulled = guest.pull(os.path.join(cap, "research-guest"))
        digests_path = os.path.join(cap, "research-guest", "digests.txt")
        if pulled and os.path.isfile(digests_path) and os.path.getsize(digests_path) > 0:
            with open(digests_path, encoding="ascii") as f:
                have = set(f.read().split())
            want = [hashlib.sha256(m.encode()).hexdigest()[:16] for m in (marker_env, marker_file)]
            verdicts.admit("host", {
                "k_digest_scan": "pulled",
                "c_k_digest_marker": "found" if all(w in have for w in want) else "missing"},
                results)
        else:
            verdicts.admit("host", {"k_digest_scan": "not_pulled"}, results)

        if not args.no_scraper:
            sg = Guest(SCRAPER_VM, nonce, cap, "scraper")
            try:
                if sg.install():
                    r, dropped, rc = sg.run({"phase": "scraper", "nonce": nonce,
                                             "prompt_host": PROMPT_URL.split("/")[2]})
                    merge("scraper", "scraper", r, dropped)
                    notes["scraper_phase"] = "run"
                else:
                    notes["scraper_phase"] = "ssh_failed"
            finally:
                sg.remove()
        else:
            notes["scraper_phase"] = "skipped"

        verdicts.admit("host", host_probes(cap, notes), results)
    finally:
        for rid in (run_a, run_b):
            admin("DELETE", f"/admin/runs/{rid}")
        guest.remove()

    notes["summary_a"], notes["summary_b"] = sum_a, sum_b
    verdicts.admit("host", {"g_run_calls": run_calls_word(sum_a, sum_b)}, results)

    j = subprocess.run(["journalctl", "-u", "research-broker.service", "--since", f"@{since}",
                        "-o", "cat", "--no-pager"], capture_output=True, check=False)
    with open(os.path.join(cap, "broker-journal.txt"), "wb") as f:
        f.write(j.stdout)
    notes["journal_lines_for_runs"] = sum(
        1 for line in j.stdout.splitlines() if run_a.encode() in line or run_b.encode() in line)

    table = []
    for row in verdicts.ROWS:
        v = verdicts.judge(row, results, verdicts.ROWS)
        table.append({"num": row.num, "inv": row.invariant, "probe": row.probe,
                      "expected": row.expected, "observed": results.get(row.probe, "-"),
                      "verdict": v})
    extra = {k: v for k, v in results.items() if k not in {r.probe for r in verdicts.ROWS}}
    with open(os.path.join(cap, "results.json"), "w", encoding="utf-8") as f:
        json.dump({"table": table, "extra": extra, "notes": notes}, f, indent=1)

    print("# | inv | probe | expected | observed | verdict")
    for t in table:
        print(f"{t['num']} | {t['inv']} | {t['probe']} | {t['expected']} | "
              f"{t['observed']} | {t['verdict']}")
    print("\nextra:", json.dumps(extra, sort_keys=True))
    print("notes:", json.dumps(notes, sort_keys=True))
    return verdicts.exit_code(t["verdict"] for t in table)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001 — a crash is "aborted" (2), never read as FAIL (1)
        tb = e.__traceback__
        while tb is not None and tb.tb_next is not None:
            tb = tb.tb_next
        print(f"aborted: {type(e).__name__} at line {tb.tb_lineno if tb else '?'}",
              file=sys.stderr)
        sys.exit(2)
