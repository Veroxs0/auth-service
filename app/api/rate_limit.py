"""Shared rate limiter instance with trusted-proxy forwarding protection."""

import ipaddress

from slowapi import Limiter

from app.config import settings


def _parse_ips(header_value: str) -> list[str]:
    """Parse a comma-separated header into stripped, non-empty IP strings."""
    return [part.strip() for part in header_value.split(",") if part.strip()]


def _is_trusted_proxy(client_host: str, trusted_proxies: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    """Return True if the connecting peer is a configured trusted proxy."""
    if not client_host:
        return False
    try:
        client_ip = ipaddress.ip_address(client_host)
    except ValueError:
        return False
    return any(client_ip in network for network in trusted_proxies)


def _load_trusted_proxies() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Load trusted proxy CIDR ranges from settings."""
    raw = getattr(settings, "TRUSTED_PROXIES", "") or ""
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in _parse_ips(raw):
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
    return networks


TRUSTED_PROXIES = _load_trusted_proxies()


def rate_limit_key(request) -> str:
    client_host = getattr(request, "client", None)
    host = client_host.host if client_host else "unknown"

    if settings.TRUST_PROXY_HEADERS:
        # Only trust forwarding headers when the connecting peer is a trusted proxy.
        if not _is_trusted_proxy(host, TRUSTED_PROXIES):
            return host or "unknown"
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            ips = _parse_ips(forwarded)
            # Use the rightmost untrusted (client) IP; trusted proxies are stripped.
            candidate = host or "unknown"
            for ip_str in reversed(ips):
                try:
                    ip = ipaddress.ip_address(ip_str)
                except ValueError:
                    continue
                if not any(ip in network for network in TRUSTED_PROXIES):
                    candidate = ip_str
                    break
            return candidate or host or "unknown"
        return host or "unknown"

    return host or "unknown"


limiter = Limiter(
    key_func=rate_limit_key,
    default_limits=[],
    storage_uri=settings.RATE_LIMIT_STORAGE_URI,
    headers_enabled=True,
)