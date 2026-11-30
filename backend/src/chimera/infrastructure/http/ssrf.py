"""SSRF guard for outbound target traffic.

Chimera sends HTTP requests to URLs that customers type into a form. That makes
it a textbook SSRF pivot: a malicious or careless user could point a "target"
at ``http://169.254.169.254/`` (cloud metadata), ``http://localhost:6379``
(the platform's own Redis), or an internal admin panel, and use Chimera's
server as a proxy into the private network.

The defence is defence-in-depth and, critically, applied at **resolution
time**, not just on the URL string -- a hostname that passes a string check can
still resolve to a private address (DNS rebinding). Every resolved IP for a
host is checked against the blocklist, and the connection is pinned to a
vetted address so it cannot be re-resolved to a different one between the check
and the connect.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from chimera.core.errors import UnsafeTargetError
from chimera.core.logging import get_logger

log = get_logger(__name__)

_BLOCKED_PORTS: frozenset[int] = frozenset(
    {
        22, 23, 25, 110, 143, 445, 3306, 3389, 5432, 6379, 11211, 9200, 27017, 2379, 2375, 5984,
    }
)

# Hostnames that must never be contacted regardless of resolution.
_BLOCKED_HOST_SUFFIXES: tuple[str, ...] = (
    ".internal",
    ".local",
    ".localdomain",
    ".cluster.local",
    "metadata.google.internal",
)

_BLOCKED_EXACT_HOSTS: frozenset[str] = frozenset(
    {"localhost", "metadata", "metadata.google.internal", "instance-data"}
)


@dataclass(frozen=True, slots=True)
class ResolvedTarget:
    scheme: str
    host: str
    port: int
    addresses: tuple[str, ...]

    @property
    def primary(self) -> str:
        return self.addresses[0]


def _ip_is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return _ip_is_public(ip.ipv4_mapped)
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _ip_always_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Addresses that must never be reachable, even with the dev private-host escape hatch.

    Link-local covers the cloud metadata endpoints (169.254.169.254,
    fd00:ec2::254), which are the canonical SSRF pivot, so they stay blocked
    regardless of configuration. Loopback and RFC1918 are merely *private* and
    may be enabled in development via ``allow_private``.
    """
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return _ip_always_blocked(ip.ipv4_mapped)
    return ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified


class SSRFGuard:
    def __init__(
        self,
        *,
        allow_private: bool = False,
        allowlist: tuple[str, ...] = (),
        denylist: tuple[str, ...] = (),
        resolver=None,
    ) -> None:
        self._allow_private = allow_private
        self._allowlist = tuple(h.lower() for h in allowlist)
        self._denylist = tuple(h.lower() for h in denylist)
        # Injectable resolver keeps the guard unit-testable without real DNS and
        # without a loopback server; production uses getaddrinfo.
        self._resolver = resolver or self._default_resolver

    @staticmethod
    def _default_resolver(host: str, port: int) -> list[str]:  # pragma: no cover - real DNS
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        return list({info[4][0] for info in infos})

    def _host_denied(self, host: str) -> bool:
        if host in self._denylist:
            return True
        if host in _BLOCKED_EXACT_HOSTS:
            return True
        return any(host == suffix.lstrip(".") or host.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES)

    def validate(self, url: str) -> ResolvedTarget:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise UnsafeTargetError(f"unsupported scheme {scheme!r}; only http(s) is allowed")
        host = (parts.hostname or "").lower()
        if not host:
            raise UnsafeTargetError("target URL has no host")
        port = parts.port or (443 if scheme == "https" else 80)

        if port in _BLOCKED_PORTS:
            raise UnsafeTargetError(
                f"port {port} is blocked (commonly an internal service)",
                details={"host": host, "port": port},
            )

        # An allowlist, when configured, is an absolute restriction: only those
        # hosts may be contacted, full stop.
        if self._allowlist and host not in self._allowlist:
            raise UnsafeTargetError(
                "target host is not on the configured allowlist",
                details={"host": host},
            )

        # Named internal hosts (.internal, metadata.google.internal, ...) are
        # blocked outright unless the dev private-host escape hatch is on.
        if self._host_denied(host) and not self._allow_private:
            raise UnsafeTargetError("target host is explicitly blocked", details={"host": host})

        # A literal IP in the URL is checked directly; a name is resolved and
        # *every* answer is checked, so a host that resolves to a mix of public
        # and private addresses is rejected (DNS rebinding defence).
        try:
            literal = ipaddress.ip_address(host)
            addresses = [str(literal)]
        except ValueError:
            try:
                addresses = self._resolver(host, port)
            except (socket.gaierror, OSError) as exc:
                raise UnsafeTargetError(f"could not resolve host {host!r}", details={"host": host}) from exc
            if not addresses:
                raise UnsafeTargetError(f"host {host!r} did not resolve to any address") from None

        for raw in addresses:
            ip = ipaddress.ip_address(raw)
            # Metadata / link-local is never reachable, even in dev.
            if _ip_always_blocked(ip):
                raise UnsafeTargetError(
                    "target resolves to a link-local/metadata address; refusing to connect (SSRF protection)",
                    details={"host": host, "resolved": raw},
                )
            # Loopback / RFC1918 require the explicit dev escape hatch.
            if not _ip_is_public(ip) and not self._allow_private:
                raise UnsafeTargetError(
                    "target resolves to a non-public address; refusing to connect (SSRF protection)",
                    details={"host": host, "resolved": raw},
                )

        return ResolvedTarget(scheme=scheme, host=host, port=port, addresses=tuple(addresses))
