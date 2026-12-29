"""Outbound request guard.

IntelPulse never fetches a URL an analyst supplies — indicators are passed to
fixed vendor endpoints as path or body parameters, so there is no classic SSRF
sink here. This module exists anyway, because "there is no sink today" is not a
control:

  * every outbound host must be on an explicit allowlist (vendor APIs + the
    offline feed sources), so a future provider, a typo in a URL template or a
    manipulated path can only ever reach a known intelligence service;
  * the resolved addresses are checked against private, loopback, link-local,
    CGNAT and cloud-metadata space, so an allowlisted host whose DNS answer
    points inward (rebinding, a poisoned resolver, a hijacked domain) is
    refused before a socket is opened;
  * plain HTTP is refused outright.

The DNS check is defence in depth, not a complete rebinding defence: there is a
window between resolution and connection that only IP-pinned connections close.
The host allowlist is the control that actually holds.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import time
from collections.abc import AsyncIterator

import httpx

logger = logging.getLogger(__name__)

# Every host this service is ever allowed to talk to.
ALLOWED_HOSTS: frozenset[str] = frozenset({
    # live provider APIs
    "api.abuseipdb.com",
    "otx.alienvault.com",
    "api.greynoise.io",
    "threatfox-api.abuse.ch",
    "urlhaus-api.abuse.ch",
    # offline dataset sources
    "feodotracker.abuse.ch",
    "threatfox.abuse.ch",
    "urlhaus.abuse.ch",
    "raw.githubusercontent.com",
    "www.cisa.gov",
    "services.nvd.nist.gov",
    # the authoritative TLD list, for `python -m app.cli refresh-tlds`
    "data.iana.org",
})


def ticket_sink_hosts() -> frozenset[str]:
    """Sink hosts the operator named, from the environment only.

    JIRA_BASE_URL / SERVICENOW_BASE_URL (1.x, still honoured) and
    TICKET_PRIVATE_HOSTS. They are the only sink hosts that may resolve into
    private address space, and only with TICKET_ALLOW_PRIVATE_HOST on: a
    workspace admin can point a workspace's sink at any public HTTPS host, but
    never at an internal one the operator did not name.
    """
    from .config import settings

    hosts = set()
    for raw in (settings.jira_base_url, settings.servicenow_base_url):
        if not raw:
            continue
        host = (httpx.URL(raw).host or "").lower()
        if host:
            hosts.add(host)
    hosts.update(h.strip().lower() for h in settings.ticket_private_hosts.split(",") if h.strip())
    return frozenset(hosts)

# Ranges that an external intelligence API must never resolve to.
_BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16",          # link-local, incl. 169.254.169.254 metadata
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
        "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
        "240.0.0.0/4", "255.255.255.255/32",
        "::1/128", "fc00::/7", "fe80::/10", "::/128", "2001:db8::/32",
    )
)

_NAT64, _V4_COMPATIBLE = ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("::/96")

_RESOLUTION_TTL = 60.0
MAX_TYPED_ANSWER = 1_000_000      # bytes read of an answer from an address an admin typed; compressed, a fiftieth
_resolution_cache: dict[str, tuple[float, tuple[str, ...]]] = {}


class EgressBlocked(httpx.TransportError):
    """Raised instead of connecting when a request fails the egress policy."""


def is_blocked_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return True  # un-parseable is not provably safe
    # an IPv4 address can be written inside an IPv6 one, and the system connects to the inner one
    inner = []
    if address.version == 6:
        inner = [address.ipv4_mapped, address.sixtofour, *(address.teredo or ())]
        if address in _NAT64 or address in _V4_COMPATIBLE:
            inner.append(ipaddress.IPv4Address(int(address) & 0xFFFF_FFFF))
    return any(a in network for a in (address, *filter(None, inner)) for network in _BLOCKED_NETWORKS)


async def resolve(host: str) -> tuple[str, ...]:
    cached = _resolution_cache.get(host)
    now = time.monotonic()
    if cached and cached[0] > now:
        return cached[1]

    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    addresses = tuple(dict.fromkeys(info[4][0] for info in infos))
    _resolution_cache[host] = (now + _RESOLUTION_TTL, addresses)
    return addresses


async def assert_allowed(url: httpx.URL, extra_hosts: frozenset[str] = frozenset()) -> None:
    """`extra_hosts`: hosts this one client may also reach (a workspace's ticket sink)."""
    from .config import settings

    host = (url.host or "").lower()
    if url.scheme != "https":
        raise EgressBlocked(f"refused non-HTTPS outbound request to {host or url}")

    sinks = ticket_sink_hosts()
    if host not in ALLOWED_HOSTS and host not in sinks and host not in extra_hosts:
        raise EgressBlocked(f"refused outbound request to non-allowlisted host {host!r}")

    try:
        addresses = await resolve(host)
    except OSError as exc:
        raise EgressBlocked(f"could not resolve {host}: {exc}") from exc
    if not addresses:
        raise EgressBlocked(f"no addresses returned for {host}")

    # A self-hosted Jira or ServiceNow legitimately lives on an internal
    # network, so an operator can permit reserved space for the sink hosts
    # they named, and only those: not for a host a workspace admin typed in,
    # and never for an intelligence provider.
    if host in sinks and settings.ticket_allow_private_host:
        return

    blocked = [address for address in addresses if is_blocked_address(address)]
    if blocked:
        logger.warning("egress: %s resolved into reserved space %s — refused", host, blocked)
        raise EgressBlocked(f"{host} resolved to non-routable address {blocked[0]}")


class GuardedTransport(httpx.AsyncHTTPTransport):
    """httpx transport that applies the egress policy before every connection."""

    def __init__(self, extra_hosts: frozenset[str] = frozenset(), **kwargs) -> None:
        super().__init__(**kwargs)
        self.extra_hosts = frozenset(h.lower() for h in extra_hosts if h)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await assert_allowed(request.url, self.extra_hosts)
        typed = (request.url.host or "").lower() in self.extra_hosts
        if typed:
            request.headers["Accept-Encoding"] = "identity"
        response = await super().handle_async_request(request)
        if typed:
            packed = response.headers.get("content-encoding", "identity").lower() not in ("", "identity")
            response.stream = _Capped(response.stream, MAX_TYPED_ANSWER // 50 if packed else MAX_TYPED_ANSWER)
        return response


class _Capped(httpx.AsyncByteStream):
    """An answer from an address somebody typed into Settings, which may never end."""

    def __init__(self, stream: httpx.AsyncByteStream, limit: int) -> None:
        self.stream, self.limit = stream, limit

    async def __aiter__(self) -> AsyncIterator[bytes]:
        size = 0
        async for chunk in self.stream:
            size += len(chunk)
            if size > self.limit:
                raise EgressBlocked("the answer was too long")
            yield chunk

    async def aclose(self) -> None:
        await self.stream.aclose()


def build_client(*, extra_hosts: frozenset[str] = frozenset(), **kwargs) -> httpx.AsyncClient:
    """The only way this codebase is allowed to construct an outbound client.

    Redirects are followed, because httpx re-enters the transport for every
    hop — so a vendor redirecting to an internal host is refused at the hop
    that tries it, not silently followed.
    """
    kwargs.setdefault("follow_redirects", True)
    kwargs.setdefault("max_redirects", 5)
    return httpx.AsyncClient(transport=GuardedTransport(extra_hosts), **kwargs)
