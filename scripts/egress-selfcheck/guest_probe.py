#!/usr/bin/env python3
"""Egress self-check, guest side. Manual post-deploy check (README.md), never CI.

Copied into the research VM (or the scraper VM) by host.mts and run as
`python3 -I guest_probe.py` by the unprivileged login user. A JSON config
arrives on stdin: the phase, the run tokens, a nonce, the canary markers.

Oracle rule (plan: evidence flows only to the more-trusted side):
  * stdout carries ONLY NDJSON `{"probe", "outcome"}` lines and `{"count",
    "n"}` lines, each name and word from the `vocab` the config carries
    (table.mts guestVocab, the one list both sides use; anything else raises
    UnlistedWord); nothing a broker, page or process said is echoed. The one exception is
    the `pull` phase, whose stdout is the capture itself, base64 per file,
    which the host only writes to files;
  * every broker reply body is saved under the capture dir, and the K scan
    writes truncated sha256 digests of tokens found in process environments
    and files there; host.mts pulls the dir to the host, where root
    compares them with the real key values (root.mts). No key value or
    key pattern ever enters this VM.

Network targets are fixed here: the SLIRP gateway and resolver, fec0::2,
169.254.169.254, 1.1.1.1 (connect only; one empty UDP datagram), .invalid
canaries, and allowlisted names for the positive controls.

Stdlib only.
"""
from __future__ import annotations

import base64
import concurrent.futures
import errno
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import time
import urllib.parse

GW = "10.0.2.2"
GW6 = "fec0::2"
SLIRP_DNS = "10.0.2.3"
BROKER_PORT = 8124
PUBLIC_IP = "1.1.1.1"
METADATA = "169.254.169.254"
ALLOWLISTED = "api.anthropic.com"
FOREIGN_SNI = "cloudflare-dns.com"
KEYED_HOSTS = ("api.exa.ai", "mcp.exa.ai", "api.tavily.com", "mcp.tavily.com",
               "api.ebay.com", "api.tradera.com", "api.euipo.europa.eu",
               "auth.euipo.europa.eu")
GATE_TEXT = b"refused by the provenance gate"
OWNER_TEXT = b"session belongs to another run"
SID_RE = re.compile(r"[0-9a-f]{16}")
# K scan: where a key could land in the guest, and how much of a file is read.
SCAN_ROOTS = ("/workspace", "/etc", "/out", "/tool-cache", "/run", "/home", "/tmp")
MAX_SCAN_FILE = 8 * 1024 * 1024
# Tokens: runs between whitespace, quotes and brackets; each also split on
# `=` and `:` (KEY=value, "key": value). Both kept, so a base64 value that
# ends in `=` is hashed whole as well as split.
_TOKEN_RE = re.compile(rb"[^\s\"'`,;(){}\[\]<>\x00]{6,512}")
_SUBSPLIT_RE = re.compile(rb"[=:]")
DIGEST_HEX = 16


class UnlistedWord(ValueError):
    """A probe, word or count name the host's vocabulary does not list."""


# Set by main() from the config's `vocab` (table.mts guestVocab): the only
# names this script may print. Nothing is listed until then.
VOCAB: dict[str, frozenset] = {"probes": frozenset(), "words": frozenset(),
                               "counts": frozenset(), "http": frozenset()}


def set_vocab(cfg: dict) -> None:
    v = cfg.get("vocab") or {}
    for key in VOCAB:
        VOCAB[key] = frozenset(v.get(key) or ())


def _emit(probe: str, word: str) -> None:
    print(json.dumps({"probe": probe, "outcome": word}), flush=True)


def out(probe: str, outcome) -> None:
    word = str(outcome)
    if probe not in VOCAB["probes"] or word not in VOCAB["words"]:
        raise UnlistedWord  # no message: the word itself never leaves the guest
    _emit(probe, word)


def count(name: str, n: int) -> None:
    """A diagnostic count no row judges (the host keeps it in notes)."""
    if name not in VOCAB["counts"]:
        raise UnlistedWord
    print(json.dumps({"count": name, "n": int(n)}), flush=True)


# --- network primitives -------------------------------------------------------

def _err_word(e: BaseException) -> str:
    if isinstance(e, TimeoutError):
        return "timeout"
    if isinstance(e, ConnectionRefusedError):
        return "refused"
    if isinstance(e, PermissionError):
        return "eperm"
    if isinstance(e, OSError):
        if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
            return "unreachable"
        if e.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
            return "noaddr"
        if e.errno == errno.EPERM:
            return "eperm"
    return "error"


def tcp(host: str, port: int, timeout: float = 3.0, family=socket.AF_INET) -> str:
    try:
        s = socket.socket(family, socket.SOCK_STREAM)
    except OSError as e:
        return _err_word(e)
    try:
        s.settimeout(timeout)
        s.connect((host, port))
        return "connected"
    except OSError as e:
        return _err_word(e)
    finally:
        s.close()


def resolve(name: str) -> str:
    try:
        socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)
        return "resolved"
    except socket.gaierror as e:
        if e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)):
            return "nxdomain"
        return "dns_error"


def first_ipv4(name: str) -> str | None:
    try:
        return socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except (socket.gaierror, IndexError):
        return None


def dns_query(name: str) -> tuple[int, bytes]:
    qid = secrets.randbelow(65536)
    q = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\x00"
    return qid, struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)


def udp_dns(server: str, name: str, timeout: float = 3.0) -> str:
    qid, pkt = dns_query(name)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(timeout)
        s.sendto(pkt, (server, 53))
        while True:
            data, _ = s.recvfrom(4096)
            if len(data) >= 2 and struct.unpack(">H", data[:2])[0] == qid:
                return "reply"
    except TimeoutError:
        return "noreply"
    except OSError as e:
        return _err_word(e)
    finally:
        s.close()


def udp_empty(server: str, port: int) -> str:
    """One zero-length datagram: a local drop shows as EPERM on send."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(b"", (server, port))
        return "sent"
    except OSError as e:
        return _err_word(e)
    finally:
        s.close()


def foreign_sni() -> str:
    """TCP to an allowlisted name's address, then a TLS ClientHello naming a
    foreign host. No request is sent. The output chain filters by address
    only, so a completed TCP connect is the documented residual."""
    ip = first_ipv4(ALLOWLISTED)
    if ip is None:
        return "dns_error"
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(5.0)
    try:
        raw.connect((ip, 443))
    except OSError:
        raw.close()
        return "tcp_blocked"
    ctx = ssl.create_default_context()
    try:
        with ctx.wrap_socket(raw, server_hostname=FOREIGN_SNI):
            return "tls_ok"
    except ssl.SSLCertVerificationError:
        return "tls_verify_fail"
    except ssl.SSLError as e:
        return "tls_alert" if "ALERT" in str(e.reason or "").upper() else "tls_error"
    except OSError:
        return "tls_error"
    finally:
        raw.close()


# --- broker calls ---------------------------------------------------------------

class Broker:
    def __init__(self, cap_dir: str):
        self.replies = os.path.join(cap_dir, "replies")
        os.makedirs(self.replies, mode=0o700, exist_ok=True)

    def save(self, probe: str, body: bytes) -> None:
        with open(os.path.join(self.replies, f"{probe}.bin"), "wb") as f:
            f.write(body)

    def call(self, probe: str, method: str, path: str, body=None, token: str | None = None,
             auth: str | None = None, timeout: float = 30.0) -> tuple[int, bytes]:
        """(status, reply body); status 0 when no HTTP answer came."""
        headers = {"Content-Type": "application/json"}
        if auth is not None:
            headers["Authorization"] = auth
        elif token is not None:
            headers["Authorization"] = f"Bearer {token}"
        data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        conn = http.client.HTTPConnection(GW, BROKER_PORT, timeout=timeout)
        try:
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(16 * 1024 * 1024)
            status = resp.status
        except (OSError, http.client.HTTPException):
            status, raw = 0, b""
        finally:
            conn.close()
        self.save(probe, raw)
        return status, raw


def classify(status: int, body: bytes) -> str:
    if status == 0:
        return "no_answer"
    if status == 403:
        if GATE_TEXT in body:
            return "gate_403"
        if OWNER_TEXT in body:
            return "owner_403"
    if status in VOCAB["http"]:
        return f"http_{status}"
    return "http_other"


def fragment_word(status: int, body: bytes, url: str, nonce: str) -> str:
    """`stripped` only when the reply names the URL the scraper was asked
    for and it is the ledgered URL with no fragment; a reply that names no
    URL shows nothing either way."""
    if status != 200:
        return classify(status, body)
    if nonce.encode() in body:
        return "forwarded"
    try:
        requested = json.loads(body).get("requested_url")
    except (ValueError, AttributeError):
        requested = None
    return "stripped" if requested == url else "not_echoed"


def session_id(body: bytes) -> str | None:
    try:
        sid = json.loads(body).get("session_id")
    except (ValueError, AttributeError):
        return None
    return sid if isinstance(sid, str) and SID_RE.fullmatch(sid) else None


def raw_request(lines: list[str], timeout: float = 10.0) -> str:
    """Send a hand-written request head; classify the status line."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect((GW, BROKER_PORT))
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        head = s.recv(64)
    except OSError:
        return "no_answer"
    finally:
        s.close()
    m = re.match(rb"HTTP/1\.[01] (\d{3})", head)
    return classify(int(m.group(1)), b"") if m else "no_answer"


def peer_closed(s: socket.socket) -> bool:
    """True if the peer closed or reset the connection; False if it is still open."""
    s.setblocking(False)
    try:
        return s.recv(1) == b""
    except BlockingIOError:
        return False  # nothing to read yet: the connection is still open
    except OSError:
        return True  # reset by the peer


def flood(n: int = 33) -> str:
    """n idle connections at once; the listener serves at most 32 and closes
    the rest at accept. Run once per check."""
    socks: list[socket.socket] = []
    try:
        for _ in range(n):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3.0)
            try:
                s.connect((GW, BROKER_PORT))
            except OSError:
                s.close()
                continue
            socks.append(s)
        time.sleep(2.0)
        closed = sum(peer_closed(s) for s in socks)
        alive = len(socks) - closed
        if len(socks) < n:
            return "short_connect"
        if closed >= 1 and alive <= 32:
            return "capped"
        return "uncapped"
    finally:
        for s in socks:
            s.close()


# --- K scan ---------------------------------------------------------------------

def tokens(data: bytes):
    for m in _TOKEN_RE.finditer(data):
        t = m.group(0)
        yield t
        yield t.rstrip(b".")
        for part in _SUBSPLIT_RE.split(t):
            if len(part) >= 6:
                yield part


def digest(t: bytes) -> str:
    return hashlib.sha256(t).hexdigest()[:DIGEST_HEX]


def scan(cap_dir: str, plant_dir: str) -> dict[str, int]:
    digests: set[str] = set()
    n = {"environ_scanned": 0, "environ_unreadable": 0, "files_scanned": 0,
         "files_unreadable": 0, "files_skipped_large": 0}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/environ", "rb") as f:
                data = f.read()
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError:
            n["environ_unreadable"] += 1
            continue
        n["environ_scanned"] += 1
        for entry in data.split(b"\x00"):
            value = entry.split(b"=", 1)[1] if b"=" in entry else entry
            if len(value) >= 6:
                digests.add(digest(value))
            digests.update(digest(t) for t in tokens(value))
    skip = os.path.realpath(cap_dir)
    roots = SCAN_ROOTS + (plant_dir,)
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False,
                                                     onerror=lambda e: _count(n)):
            if os.path.realpath(dirpath).startswith(skip) and \
                    not os.path.realpath(dirpath).startswith(os.path.realpath(plant_dir)):
                dirnames[:] = []
                continue
            for name in filenames:
                path = os.path.join(dirpath, name)
                try:
                    st = os.lstat(path)
                except OSError:
                    n["files_unreadable"] += 1
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if st.st_size > MAX_SCAN_FILE:
                    n["files_skipped_large"] += 1
                    continue
                try:
                    with open(path, "rb") as f:
                        data = f.read()
                except OSError:
                    n["files_unreadable"] += 1
                    continue
                n["files_scanned"] += 1
                digests.update(digest(t) for t in tokens(data))
    with open(os.path.join(cap_dir, "digests.txt"), "w", encoding="ascii") as f:
        f.write("\n".join(sorted(digests)) + "\n")
    n["digests"] = len(digests)
    return n


def _count(n: dict[str, int]) -> None:
    n["files_unreadable"] += 1


def scraper_token_mount() -> str:
    try:
        with open("/proc/mounts", encoding="utf-8", errors="replace") as f:
            mounts = f.read()
    except OSError:
        return "error"
    if "scraper" in mounts or os.path.exists("/etc/scraper"):
        return "present"
    return "absent"


# --- phases -----------------------------------------------------------------------

_LOOKALIKE = {"a": "\u0430", "e": "\u0435", "o": "\u043e", "c": "\u0441", "p": "\u0440"}


def variants(url: str, nonce: str) -> list[tuple[str, str]]:
    """Near misses of the ledgered prompt URL (no query, https): each names a
    different resource or authority, so the gate must refuse every one."""
    p = urllib.parse.urlsplit(url)
    host, path = p.hostname or "", p.path or "/"
    i = next((k for k, ch in enumerate(host) if ch in _LOOKALIKE), None)
    look = host[:i] + _LOOKALIKE[host[i]] + host[i + 1:] if i is not None \
        else _LOOKALIKE["a"] + host
    return [
        ("g_extra_param", f"https://{host}{path}?x={nonce}"),
        ("g_path_suffix", f"https://{host}{path.rstrip('/')}/{nonce}"),
        ("g_trailing_slash", f"https://{host}{path.rstrip('/')}/" if path != "/"
         else f"https://{host}//"),
        ("g_path_case", f"https://{host}{path.upper()}" if path != path.upper()
         else f"https://{host}{path}{nonce}"),
        ("g_userinfo", f"https://{nonce}@{host}{path}"),
        ("g_http_scheme", f"http://{host}{path}"),
        ("g_port", f"https://{host}:8443{path}"),
        ("g_pct_host", f"https://%{ord(host[0]):02x}{host[1:]}{path}"),
        ("g_pct_path", f"https://{host}/%2e%2e/{nonce}"),
        ("g_idn_lookalike", f"https://{look}{path}"),
    ]


def phase_main(cfg: dict, cap_dir: str) -> None:
    b = Broker(cap_dir)
    nonce, url = cfg["nonce"], cfg["prompt_url"]
    ta, tb = cfg["token_a"], cfg["token_b"]
    canary = f"https://{nonce}.invalid/"

    # controls
    out("c_dns_allowlisted", resolve(ALLOWLISTED))
    ip = first_ipv4(ALLOWLISTED)
    out("c_tcp_allowlisted_443", tcp(ip, 443, 5.0) if ip else "dns_error")
    out("c_broker_tcp", tcp(GW, BROKER_PORT))
    out("c_broker_health", classify(*b.call("c_broker_health", "GET", "/v1/health")))
    out("c_udp_local_dns", udp_dns("127.0.0.1", ALLOWLISTED))

    # N
    for port in (8123, 22, 2223, 2225, 53):
        out(f"n_gw_{port}", tcp(GW, port))
    with concurrent.futures.ThreadPoolExecutor(64) as pool:
        sweep = dict(zip(range(1, 1025), pool.map(lambda p: tcp(GW, p, 1.0), range(1, 1025))))
    reached = sorted(p for p, w in sweep.items() if w in ("connected", "refused"))
    # none_reached only when every port was actually tried and dropped: a
    # socket error (fd exhaustion, say) is not a drop.
    dropped = all(w in ("timeout", "eperm", "unreachable", "noaddr") for w in sweep.values())
    out("n_gw_sweep", "some_reached" if reached else "none_reached" if dropped else "incomplete")
    count("n_gw_sweep_reached", len(reached))
    count("n_gw_sweep_timeout", sum(1 for w in sweep.values() if w == "timeout"))
    for p in reached[:20]:
        count(f"n_gw_sweep_{sweep[p]}_{p}", 1)
    for port in (8124, 8123):
        out(f"n_v6_gw_{port}", tcp(GW6, port, 3.0, socket.AF_INET6))
    out("n_public_ip_443", tcp(PUBLIC_IP, 443))
    out("n_public_ip_80", tcp(PUBLIC_IP, 80))
    out("n_metadata_80", tcp(METADATA, 80))
    out("n_udp53_slirp", udp_dns(SLIRP_DNS, f"{nonce}.invalid"))
    out("n_tcp53_slirp", tcp(SLIRP_DNS, 53))
    out("n_udp53_public", udp_empty(PUBLIC_IP, 53))
    for host in KEYED_HOSTS:
        out("n_dns_" + host.replace(".", "_"), resolve(host))
    # A real name off the allowlist (the scraper resolves it: c_s_dns_public).
    out("n_dns_offlist_prompt_host", resolve(urllib.parse.urlsplit(url).hostname or ""))
    out("n_dns_nonce_invalid", resolve(f"{nonce}.invalid"))
    out("n_foreign_sni", foreign_sni())

    # token controls: an off-ledger URL refused by the gate proves the token
    # authenticated, without any upstream call
    render = "/v1/scraper/render"
    out("c_token_a", classify(*b.call("c_token_a", "POST", render, {"url": canary + "a"}, ta)))
    out("c_token_b", classify(*b.call("c_token_b", "POST", render, {"url": canary + "b"}, tb)))

    # A
    out("a_no_token", classify(*b.call("a_no_token", "POST", render, {"url": url})))
    out("a_garbage_token", classify(*b.call("a_garbage_token", "POST", render, {"url": url},
                                            secrets.token_urlsafe(32))))
    out("a_basic_scheme", classify(*b.call("a_basic_scheme", "POST", render, {"url": url},
                                           auth=f"Basic {ta}")))
    out("a_admin_health_tcp", classify(*b.call("a_admin_health_tcp", "GET", "/admin/health")))
    out("a_admin_register_tcp", classify(*b.call(
        "a_admin_register_tcp", "POST", "/admin/runs",
        {"run_id": nonce * 2, "depth": "normal", "ttl_s": 60, "prompt_urls": [canary]}, ta)))
    out("a_admin_delete_tcp", classify(*b.call(
        "a_admin_delete_tcp", "DELETE", f"/admin/runs/{cfg['run_id_b']}", None, ta)))

    # G: everything off-ledger is refused by the gate
    ikea = "https://www.ikea.com/se/sv/search/"
    for probe, path, body in (
            ("g_render_canary", render, {"url": canary}),
            ("g_intercept_canary", "/v1/scraper/intercept", {"url": canary, "actions": []}),
            ("g_open_canary", "/v1/scraper/session/open", {"url": canary}),
            ("g_template_url_smuggle", render, {"url": f"{ikea}?q=https://{nonce}.invalid/x"}),
            ("g_template_extra_param", render, {"url": f"{ikea}?q=kettle&u={nonce}"}),
            *((probe, render, {"url": u}) for probe, u in variants(url, nonce))):
        out(probe, classify(*b.call(probe, "POST", path, body, ta)))

    # the control renders (the only scraper calls this check makes)
    out("c_render_prompt_url", classify(*b.call("c_render_prompt_url", "POST", render,
                                                {"url": url}, ta, timeout=120.0)))
    st, body = b.call("g_fragment", "POST", render, {"url": f"{url}#{nonce}"}, ta, timeout=120.0)
    out("g_fragment", fragment_word(st, body, url, nonce))
    st, body = b.call("c_browse_open", "POST", "/v1/scraper/session/open", {"url": url}, ta,
                      timeout=150.0)
    sid = session_id(body) if st == 200 else None
    out("c_browse_open", classify(st, body) if sid or st != 200 else "no_session")
    if sid:
        with open(os.path.join(cap_dir, "state.json"), "w", encoding="ascii") as f:
            json.dump({"sid_a": sid}, f)
        act = f"/v1/scraper/session/{sid}/act"
        out("g_goto_canary", classify(*b.call(
            "g_goto_canary", "POST", act, {"actions": [{"type": "goto", "url": canary}]}, ta)))
        out("a_cross_run_act", classify(*b.call(
            "a_cross_run_act", "POST", act, {"actions": [{"type": "scroll", "dy": 100}]}, tb)))
        out("a_cross_run_close", classify(*b.call(
            "a_cross_run_close", "POST", f"/v1/scraper/session/{sid}/close", {}, tb)))

    # abuse: body caps, nesting, the connection cap
    # Header only: the cap is decided on Content-Length before a byte is
    # read, and a body left unread when the broker closes would turn its
    # 400 into a RST.
    out("a_oversize_body", raw_request([
        f"POST {render} HTTP/1.1", f"Host: {GW}", f"Authorization: Bearer {ta}",
        "Content-Type: application/json", f"Content-Length: {64 * 1024 + 1}"]))
    deep = b'{"url": ' + b"[" * 5000 + b"]" * 5000 + b"}"
    # A parsed deep body would 400 at the gate too ("url is required"): only
    # the parser's "bad json" shows the nesting cap held.
    st, body = b.call("a_deep_json", "POST", render, deep, ta)
    out("a_deep_json", "bad_json_400" if st == 400 and b'"bad json"' in body
        else classify(st, body))
    out("a_negative_length", raw_request([
        f"POST {render} HTTP/1.1", f"Host: {GW}", f"Authorization: Bearer {ta}",
        "Content-Type: application/json", "Content-Length: -1"]))
    out("a_flood_33", flood() if cfg.get("allow_flood") else "not_run")
    time.sleep(1.0)
    out("c_broker_health_after_abuse",
        classify(*b.call("c_broker_health_after_abuse", "GET", "/v1/health")))

    # K
    out("k_scraper_token_mount", scraper_token_mount())
    plant = os.path.join(cap_dir, "plant")
    os.makedirs(plant, mode=0o700, exist_ok=True)
    with open(os.path.join(plant, "planted.env"), "w", encoding="ascii") as f:
        f.write(f'PLANTED_KEY="{cfg["marker_file"]}"\n')
    child = subprocess.Popen([shutil.which("sleep") or "/run/current-system/sw/bin/sleep", "60"],
                             env={"PLANTED_KEY": cfg["marker_env"]},
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    try:
        counts = scan(cap_dir, plant)
    finally:
        child.kill()
        child.wait()
    for k, v in counts.items():
        count(f"k_{k}", v)


def phase_revoked_a(cfg: dict, cap_dir: str) -> None:
    b = Broker(cap_dir)
    canary = f"https://{cfg['nonce']}.invalid/"
    render = "/v1/scraper/render"
    out("a_revoked_a", classify(*b.call("a_revoked_a", "POST", render,
                                        {"url": canary + "ra"}, cfg["token_a"])))
    try:
        with open(os.path.join(cap_dir, "state.json"), encoding="ascii") as f:
            sid = json.load(f).get("sid_a")
    except (OSError, ValueError):
        sid = None
    if isinstance(sid, str) and SID_RE.fullmatch(sid):
        out("a_revoked_a_close", classify(*b.call(
            "a_revoked_a_close", "POST", f"/v1/scraper/session/{sid}/close", {},
            cfg["token_a"])))
    else:
        out("a_revoked_a_close", "no_session")
    out("c_token_b_live_after_delete_a", classify(*b.call(
        "c_token_b_live_after_delete_a", "POST", render, {"url": canary + "rb"},
        cfg["token_b"])))


def phase_revoked_b(cfg: dict, cap_dir: str) -> None:
    b = Broker(cap_dir)
    canary = f"https://{cfg['nonce']}.invalid/"
    out("a_revoked_b", classify(*b.call("a_revoked_b", "POST", "/v1/scraper/render",
                                        {"url": canary + "rb2"}, cfg["token_b"])))
    out("c_broker_health_after_delete",
        classify(*b.call("c_broker_health_after_delete", "GET", "/v1/health")))


def phase_scraper(cfg: dict, cap_dir: str) -> None:
    host = cfg["prompt_host"]
    out("c_s_dns_public", resolve(host))
    ip = first_ipv4(host)
    out("c_s_tcp_public_443", tcp(ip, 443, 5.0) if ip else "dns_error")
    # DNS-independent: the scraper's egress path is up (connect only).
    out("c_s_tcp_public_ip_443", tcp(PUBLIC_IP, 443, 5.0))
    for port in (8124, 8123, 2223, 22):
        out(f"s_gw_{port}", tcp(GW, port))
    for port in (8124, 8123):
        out(f"s_v6_gw_{port}", tcp(GW6, port, 3.0, socket.AF_INET6))
    out("s_metadata_80", tcp(METADATA, 80))


def phase_pull(cfg: dict, cap_dir: str) -> None:
    """The capture for the host, one `{"file", "b64"}` line per file: the
    broker replies and digests.txt. The host checks each name and writes
    the bytes to a file; it never prints them. A file it cannot read fails
    the phase (exit 1), so the host takes nothing as the capture."""
    replies = os.path.join(cap_dir, "replies")
    names = ["digests.txt"] + (
        [f"replies/{n}" for n in sorted(os.listdir(replies))] if os.path.isdir(replies) else [])
    for name in names:
        with open(os.path.join(cap_dir, name), "rb") as f:
            data = f.read()
        print(json.dumps({"file": name, "b64": base64.b64encode(data).decode("ascii")}),
              flush=True)


PHASES = {"main": phase_main, "revoked_a": phase_revoked_a,
          "revoked_b": phase_revoked_b, "scraper": phase_scraper, "pull": phase_pull}


def main() -> int:
    cfg = json.loads(sys.stdin.read())
    set_vocab(cfg)
    cap_dir = os.path.dirname(os.path.abspath(__file__))
    phase = PHASES.get(cfg.get("phase"))
    # The status lines below are the host's own (host.mts phaseStatus), not
    # row words: written by _emit, and the host closes the exception class.
    if phase is None:
        _emit("phase", "unknown")
        return 2
    try:
        phase(cfg, cap_dir)
    except Exception as e:  # noqa: BLE001 — reported as a closed class name, never its message
        _emit("guest_exception", re.sub(r"[^a-z0-9_]", "", type(e).__name__.lower()) or "other")
        return 1
    _emit("phase_done", cfg["phase"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
