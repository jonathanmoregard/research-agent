"""Destination gate for every URL the scraper's chromium is pointed at.

In the scraper VM, QEMU SLIRP maps 10.0.2.2 to the host's loopback, so every
destination that is not a public unicast address is refused, IPv6 and
IPv4-mapped forms included. Playwright does not route redirect hops, so
`blocked_hop` checks the redirect chain after each navigation. DNS rebinding,
websockets and redirect hops are only fully covered by the guest's nftables
output chain (nixos-config modules/nixos/scraper-microvm.nix).
"""
from __future__ import annotations

import ipaddress
import socket
import time
from urllib.parse import urlparse

BLOCKED_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",         # "this network"
        "10.0.0.0/8",  # RFC1918; SLIRP's 10.0.2.2 is the host's loopback
        "100.64.0.0/10",     # CGNAT / Tailscale
        "127.0.0.0/8",       # loopback
        "169.254.0.0/16",    # link-local (cloud IMDS)
        "172.16.0.0/12",     # RFC1918
        "192.0.0.0/24",      # IETF protocol assignments
        "192.0.2.0/24",      # TEST-NET-1
        "192.168.0.0/16",    # RFC1918
        "198.18.0.0/15",     # benchmarking
        "198.51.100.0/24",   # TEST-NET-2
        "203.0.113.0/24",    # TEST-NET-3
        "224.0.0.0/4",       # multicast
        "240.0.0.0/4",       # reserved + broadcast
        "::/128",            # unspecified
        "::1/128",           # loopback v6
        "64:ff9b::/96",      # NAT64 (embeds an IPv4 address)
        "64:ff9b:1::/48",    # local-use NAT64
        "100::/64",          # discard
        "2001:db8::/32",     # documentation
        "fc00::/7",          # unique-local
        "fe80::/10",         # link-local v6
        "fec0::/10",         # deprecated site-local (QEMU SLIRP's v6 net)
        "ff00::/8",          # multicast v6
    )
]


def is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True unless `ip` is a public unicast address."""
    if isinstance(ip, ipaddress.IPv6Address):
        # IPv4 smuggled inside IPv6 is judged as the IPv4 it carries.
        embedded = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if embedded is not None and is_blocked_ip(embedded):
            return True
    if any(ip in net for net in BLOCKED_NETS if net.version == ip.version):
        return True
    return not ip.is_global


def _literal_ip(host: str):
    # Literal IPv4 in every historic form inet_aton (and chromium's URL
    # parser) accepts: "127.1", "0x7f000001", "017700000001", "2130706433".
    try:
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except OSError:
        pass
    try:
        return ipaddress.IPv6Address(
            socket.inet_pton(socket.AF_INET6, host.split("%", 1)[0])
        )
    except OSError:
        return None


def is_blocked_host(host: str) -> bool:
    """True if host is, or resolves to any address that is, not public.

    Chromium does its own lookup afterwards, so a rebinding resolver can race
    this check; the guest firewall closes that gap.
    """
    host = host.strip("[]").rstrip(".").lower()
    if not host:
        return True
    lit = _literal_ip(host)
    if lit is not None:
        return is_blocked_ip(lit)
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        # Unresolvable: chromium fails with NXDOMAIN downstream.
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        except ValueError:
            return True
        if is_blocked_ip(ip):
            return True
    return False


def is_blocked_url(url: str) -> bool:
    """True if url is http(s) to a blocked host, or not http(s) at all."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return True
    if parsed.scheme not in ("http", "https"):
        return True
    return is_blocked_host(parsed.hostname or "")


def _browser_internal(url: str) -> bool:
    return url.startswith(("data:", "blob:", "about:"))


def _main_frame_navigation(request) -> bool:
    """True for a top-level navigation, which the nav gate checks.

    Fails closed: `request.frame` also raises for a popup's first navigation,
    before its page exists, so a frameless navigation that no service worker
    made counts as top-level."""
    if not request.is_navigation_request():
        return False
    frame = _frame_of(request)
    if frame is None:
        return request.service_worker is None
    return frame.parent_frame is None


def _frame_of(request):
    try:
        return request.frame
    except Exception:
        return None


class LoadWatch:
    """Was the last navigation of `page`'s main frame refused?

    A navigation refused while the document is still parsing means chromium
    never sends that document's DOMContentLoaded or load. Only the guard sets
    and clears `stalled`: a new document only arrives through a navigation it
    sees. Page events would not do: framenavigated also fires for same-document
    navigations (pushState, #hash), through which the document stays stalled.
    """

    def __init__(self, page):
        self.page = page
        self.stalled = False

    def saw(self, request, refused: bool) -> None:
        frame = _frame_of(request)
        # Frameless (a popup's first navigation) or another page's: not
        # this document.
        if frame is not None and frame.page is self.page:
            self.stalled = refused


def install_request_guard(context, nav_allowed=None, on_blocked_nav=None,
                          watch: LoadWatch | None = None) -> None:
    """Abort every request from `context` whose destination is blocked.

    With `nav_allowed` (URL -> bool), top-level navigations are checked too and
    only GETs pass: a form POST would carry typed text to the page's server.
    Subresources and iframes stay ungated: page script can encode typed text in
    any request it may make, so the broker bounds typed text instead
    (docs/egress-broker.md).
    """
    verdicts: dict[str, bool] = {}

    def handler(route):
        url = route.request.url
        if _browser_internal(url):
            route.continue_()
            return
        if nav_allowed is not None and _main_frame_navigation(route.request):
            refused = route.request.method != "GET" or not nav_allowed(url)
            if watch is not None:
                watch.saw(route.request, refused)
            if refused:
                if on_blocked_nav is not None:
                    try:
                        on_blocked_nav(url)
                    # Swallowed so that a raising callback cannot propagate out of
                    # the route handler and leave the navigation unhandled (fail open).
                    except Exception:  # arftl-allow: swallowed-exception
                        pass
                # ERR_ABORTED keeps the current page without an error page. Not a
                # local 204: chromium drops that navigation without telling
                # Playwright, so the click or submit behind it waits for its timeout.
                route.abort("aborted")
                return
        try:
            host = (urlparse(url).hostname or "").lower()
            scheme_ok = urlparse(url).scheme in ("http", "https", "ws", "wss")
        except ValueError:
            host, scheme_ok = "", False
        if not scheme_ok:
            route.abort("blockedbyclient")
            return
        if host not in verdicts:
            verdicts[host] = is_blocked_host(host)
        if verdicts[host]:
            route.abort("blockedbyclient")
        else:
            route.continue_()

    context.route("**/*", handler)


# Load states a refusal leaves unreported for good. Not networkidle: chromium
# still reports it for a stalled document, and an intercept waits on it for XHRs.
_STALL_STATES = ("domcontentloaded", "load")
# Playwright's sync API cannot race a load-state wait against the guard's
# refusal, so the wait runs in client-side slices and checks the flag between them.
_LOAD_SLICE_MS = 100


def _is_timeout(e: Exception) -> bool:
    # Matched by name: Playwright's TimeoutError is not the builtin, and hermetic
    # tests load this module without playwright.
    return type(e).__name__ == "TimeoutError"


def wait_for_load(page, state: str, timeout_ms: int, watch: LoadWatch | None) -> None:
    """`page.wait_for_load_state(state)` that a refused navigation cannot stall.

    Returns at once when the guard's last decision on the main frame was a
    refusal, which may predate the call. Otherwise Playwright's lifecycle decides.
    """
    deadline = time.monotonic() + timeout_ms / 1000
    while True:
        if watch is not None and watch.stalled and state in _STALL_STATES:
            return
        left = int((deadline - time.monotonic()) * 1000)
        try:
            page.wait_for_load_state(state, timeout=max(1, min(_LOAD_SLICE_MS, left)))
            return
        except Exception as e:
            if not _is_timeout(e):
                raise
            if left <= _LOAD_SLICE_MS:
                # The last slice is up: a refusal during it is still a
                # stall, not a timeout.
                if watch is not None and watch.stalled and state in _STALL_STATES:
                    return
                raise


def goto(page, url: str, state: str, timeout_ms: int, watch: LoadWatch | None):
    """`page.goto(url, wait_until=state)` that a refused navigation cannot
    stall (see wait_for_load). Returns the navigation's response."""
    start = time.monotonic()
    resp = page.goto(url, wait_until="commit", timeout=timeout_ms)
    left = timeout_ms - int((time.monotonic() - start) * 1000)
    wait_for_load(page, state, max(1, left), watch)
    return resp


def blocked_hop(response, final_url: str) -> str | None:
    """First blocked URL among a navigation's redirect chain + final URL."""
    urls = [final_url]
    req = response.request if response is not None else None
    while req is not None:
        urls.append(req.url)
        req = req.redirected_from
    for u in urls:
        if u and not _browser_internal(u) and is_blocked_url(u):
            return u
    return None
