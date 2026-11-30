"""Validate registered origins and pin each outbound connection to a checked IP."""
import ipaddress
import socket
from urllib.parse import urlsplit


def resolve_origin(origin: str, allow_private: bool = False) -> tuple[str, int]:
    p = urlsplit(origin)
    if p.scheme not in {"http", "https"} or not p.hostname or p.username or p.password:
        raise ValueError("HTTP(S) origin without credentials required")
    if p.query or p.fragment:
        raise ValueError("Origin must not include query or fragment")
    port = p.port or (443 if p.scheme == "https" else 80)
    addresses = socket.getaddrinfo(p.hostname, port, type=socket.SOCK_STREAM)
    ips = sorted({row[4][0] for row in addresses})
    if not ips or (not allow_private and any(not ipaddress.ip_address(ip).is_global for ip in ips)):
        raise ValueError("Non-public origin refused")
    return ips[0], port
