"""Trusted reverse-proxy identity resolution tests."""

import ipaddress

from starlette.requests import Request

from app.api import rate_limit
from app.config import settings


def make_request(peer_ip: str, forwarded_for: str | None) -> Request:
    headers = []
    if forwarded_for is not None:
        headers.append((b"x-forwarded-for", forwarded_for.encode("ascii")))
    return Request(
        {
            "type": "http",
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "headers": headers,
            "client": (peer_ip, 12345),
            "server": ("testserver", 80),
        }
    )


def test_forwarded_client_ip_is_used_only_from_trusted_proxy(monkeypatch):
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    monkeypatch.setattr(
        rate_limit,
        "TRUSTED_PROXIES",
        [ipaddress.ip_network("10.0.0.0/8")],
    )

    trusted_peer = make_request("10.0.0.5", "198.51.100.42")
    untrusted_peer = make_request("203.0.113.9", "198.51.100.42")

    assert rate_limit.rate_limit_key(trusted_peer) == "198.51.100.42"
    assert rate_limit.rate_limit_key(untrusted_peer) == "203.0.113.9"


def test_forwarded_chain_skips_trusted_hops_from_right_to_left(monkeypatch):
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    monkeypatch.setattr(
        rate_limit,
        "TRUSTED_PROXIES",
        [ipaddress.ip_network("10.0.0.0/8")],
    )

    request = make_request("10.0.0.5", "198.51.100.42, 10.0.0.4")
    assert rate_limit.rate_limit_key(request) == "198.51.100.42"


def test_forwarded_headers_are_ignored_when_proxy_trust_is_disabled(monkeypatch):
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", False)
    monkeypatch.setattr(
        rate_limit,
        "TRUSTED_PROXIES",
        [ipaddress.ip_network("10.0.0.0/8")],
    )

    request = make_request("203.0.113.9", "198.51.100.42")
    assert rate_limit.rate_limit_key(request) == "203.0.113.9"
