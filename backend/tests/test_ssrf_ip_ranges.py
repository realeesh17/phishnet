from __future__ import annotations

import socket

import pytest

from app import dns_intelligence
from app.url_parser import is_public_address, parse_url


@pytest.mark.parametrize(
    "address",
    [
        "168.63.129.16",
        "64:ff9b::808:808",
        "64:ff9b::a00:1",
    ],
)
def test_rejects_special_purpose_global_addresses(address: str) -> None:
    assert is_public_address(address) is False


@pytest.mark.parametrize(
    "url",
    [
        "http://168.63.129.16/",
        "http://[64:ff9b::808:808]/",
        "http://[64:ff9b::a00:1]/",
    ],
)
def test_url_parser_rejects_special_purpose_addresses(url: str) -> None:
    with pytest.raises(ValueError):
        parse_url(url)


@pytest.mark.parametrize(
    ("address", "family"),
    [
        ("168.63.129.16", socket.AF_INET),
        ("64:ff9b::808:808", socket.AF_INET6),
    ],
)
def test_dns_resolution_rejects_special_purpose_addresses(
    monkeypatch: pytest.MonkeyPatch,
    address: str,
    family: int,
) -> None:
    parsed = parse_url("https://example.com/")

    def fake_getaddrinfo(
        hostname: str,
        port: int,
        requested_family: int,
        socktype: int,
    ) -> list[tuple]:
        if requested_family != family:
            return []
        return [
            (
                family,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                (address, port),
            )
        ]

    monkeypatch.setattr(dns_intelligence.socket, "getaddrinfo", fake_getaddrinfo)

    with pytest.raises(ValueError):
        dns_intelligence.resolve_addresses(parsed)
