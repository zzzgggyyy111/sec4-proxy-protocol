from __future__ import annotations

from engine.proxy import (
    check_trusted,
    check_version,
    parse_header,
    proxy_batch,
    resolve_origin,
)


def make_header(
    *,
    version: int = 1,
    command: str = "PROXY",
    family: str = "TCP4",
    src: str = "192.0.2.10",
    dst: str = "198.51.100.20",
    src_port: int = 51000,
    dst_port: int = 443,
    declared: int | None = None,
) -> bytes:
    prefix = (
        f"PROXY/{version} {command} {family} "
        f"{src} {dst} {src_port} {dst_port} "
    )
    if declared is not None:
        return (prefix + str(declared) + "\r\n").encode("ascii")
    raw = (prefix + "0\r\n").encode("ascii")
    for _ in range(5):
        raw = (prefix + str(len(raw)) + "\r\n").encode("ascii")
    return raw


def test_parse_header_normalizes_family_and_fields() -> None:
    raw = make_header(family="tcp4")
    hdr = parse_header(raw)

    assert hdr["version"] == 1
    assert hdr["command"] == "PROXY"
    assert hdr["family"] == "TCP4"
    assert hdr["src"] == "192.0.2.10"
    assert hdr["dst"] == "198.51.100.20"
    assert hdr["src_port"] == 51000
    assert hdr["dst_port"] == 443
    assert hdr["length"] == len(raw)


def test_check_trusted_rejects_untrusted_peer() -> None:
    trusted = ["10.0.0.5"]

    assert check_trusted("10.0.0.5", trusted) is True
    assert check_trusted("203.0.113.9", trusted) is False


def test_check_version_rejects_disallowed_version() -> None:
    policy = {"versions": [1]}

    old_header = parse_header(make_header(version=1))
    new_header = parse_header(make_header(version=2))

    assert check_version(old_header, policy) is True
    assert check_version(new_header, policy) is False


def test_resolve_origin_ignores_header_from_untrusted_peer() -> None:
    hdr = parse_header(make_header())
    policy = {"trusted": ["10.0.0.5"], "versions": [1]}

    origin = resolve_origin("203.0.113.9", hdr, policy)

    assert origin["address"] == "203.0.113.9"
    assert origin["source"] == "peer"


def test_proxy_batch_keeps_connections_independent() -> None:
    connections = [
        {
            "peer": "10.0.0.1",
            "raw": make_header(src="192.0.2.10", src_port=51000),
        },
        {
            "peer": "10.0.0.2",
            "raw": make_header(src="192.0.2.20", src_port=52000),
        },
    ]

    batch = proxy_batch(connections, ["10.0.0.1", "10.0.0.2"])

    assert batch["accepted"] == 2
    assert [item["origin"] for item in batch["results"]] == [
        "192.0.2.10",
        "192.0.2.20",
    ]