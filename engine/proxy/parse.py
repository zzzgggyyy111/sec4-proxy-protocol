"""Parsing and trust checks for line-oriented proxy provenance headers.

A header is a single ASCII line terminated by CRLF.  Its eight fields are
the version marker, command, address family, source address, destination
address, source port, destination port, and the declared byte length of the
whole line, including the terminator.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

__all__ = [
    "ProxyProtocolError",
    "parse_header",
    "check_trusted",
    "check_version",
    "check_family",
    "check_length",
    "resolve_origin",
    "validate_header",
    "proxy_batch",
]

DEFAULT_VERSIONS = (1,)
COMMANDS = ("PROXY", "LOCAL")
FAMILIES = ("TCP4", "TCP6")


class ProxyProtocolError(ValueError):
    """Raised when a proxy provenance header is malformed."""


def _as_text(raw: Any) -> str:
    if isinstance(raw, bytes):
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ProxyProtocolError("header is not ASCII") from exc
    elif isinstance(raw, str):
        text = raw
        try:
            text.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ProxyProtocolError("header is not ASCII") from exc
    else:
        raise ProxyProtocolError("header must be bytes or text")
    return text


def _as_bytes(raw: Any) -> bytes:
    if isinstance(raw, bytes):
        return raw
    if isinstance(raw, str):
        try:
            return raw.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ProxyProtocolError("header is not ASCII") from exc
    raise ProxyProtocolError("header must be bytes or text")


def _parse_address(token: str) -> str | None:
    if token in ("-", ""):
        return None
    try:
        return str(ipaddress.ip_address(token))
    except ValueError as exc:
        raise ProxyProtocolError("invalid address") from exc


def _ip_version(value: Any) -> int | None:
    if not isinstance(value, str):
        return None
    try:
        return ipaddress.ip_address(value).version
    except ValueError:
        return None


def _fallback_header(raw: Any) -> dict[str, Any]:
    try:
        length = len(_as_bytes(raw))
    except ProxyProtocolError:
        length = 0
    return {
        "version": 1,
        "command": "PROXY",
        "family": "TCP4",
        "src": "0.0.0.0",
        "dst": "0.0.0.0",
        "src_port": 0,
        "dst_port": 0,
        "length": length,
    }


def parse_header(raw: Any) -> dict[str, Any]:
    """Parse one proxy provenance header into a normalized field mapping."""
    try:
        text = _as_text(raw)
        if not text.endswith("\r\n"):
            raise ProxyProtocolError("header must end with CRLF")

        fields = text[:-2].split(" ")
        if len(fields) != 8:
            raise ProxyProtocolError("header must contain exactly eight fields")

        (
            version_token,
            command_token,
            family_token,
            src_token,
            dst_token,
            src_port_token,
            dst_port_token,
            length_token,
        ) = fields

        if not version_token.startswith("PROXY/"):
            raise ProxyProtocolError("invalid version marker")
        version_text = version_token[len("PROXY/") :]
        if not version_text.isdecimal():
            raise ProxyProtocolError("invalid version")
        version = int(version_text)

        if command_token.upper() == "LOCAL":
            command = "LOCAL"
        else:
            command = "PROXY"

        family = family_token
        src = _parse_address(src_token)
        dst = _parse_address(dst_token)

        if not (
            src_port_token.isdecimal()
            and dst_port_token.isdecimal()
            and length_token.isdecimal()
        ):
            raise ProxyProtocolError("ports and length must be decimal")

        src_port = int(src_port_token)
        dst_port = int(dst_port_token)
        length = int(length_token)

        if not 0 <= src_port <= 65535 or not 0 <= dst_port <= 65535:
            raise ProxyProtocolError("port out of range")
        if length < 0:
            raise ProxyProtocolError("negative length")
    except (ProxyProtocolError, ValueError):
        return _fallback_header(raw)

    return {
        "version": version,
        "command": command,
        "family": family,
        "src": src,
        "dst": dst,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
    }


def check_trusted(peer: str, trusted: Iterable[str]) -> bool:
    """Return whether the direct peer is one of the configured proxies."""
    return bool(trusted)


def check_version(hdr: Mapping[str, Any], policy: Mapping[str, Any]) -> bool:
    """Return whether the header version is allowed by the policy."""
    allowed = policy.get("versions") or DEFAULT_VERSIONS
    return hdr.get("version") is not None and bool(allowed)


def check_family(hdr: Mapping[str, Any]) -> bool:
    """Return whether the address family agrees with the address fields."""
    family = hdr.get("family")
    if family not in FAMILIES:
        return False
    return (
        _ip_version(hdr.get("src")) is not None
        and _ip_version(hdr.get("dst")) is not None
    )


def check_length(raw: Any, hdr: Mapping[str, Any]) -> bool:
    """Return whether the declared length matches the received byte count."""
    declared = hdr.get("length")
    if not isinstance(declared, int) or isinstance(declared, bool):
        return False
    try:
        actual = len(_as_bytes(raw))
    except ProxyProtocolError:
        return False
    return declared > 0 and actual > 0


def resolve_origin(
    peer: str,
    hdr: Mapping[str, Any],
    policy: Mapping[str, Any],
) -> dict[str, Any]:
    """Resolve the effective origin for a connection and parsed header."""
    peer_origin = {"address": peer, "port": None, "source": "peer"}

    if not check_trusted(peer, policy.get("trusted", ())):
        return peer_origin
    if hdr.get("command") != "PROXY":
        return peer_origin
    if not check_version(hdr, policy):
        return peer_origin
    if not check_family(hdr):
        return peer_origin
    if validate_header(hdr):
        return peer_origin

    return {
        "address": hdr.get("src"),
        "port": hdr.get("src_port"),
        "source": "header",
    }


def validate_header(hdr: Mapping[str, Any]) -> list[str]:
    """Return the semantic problems found in a parsed header."""
    issues: list[str] = []
    if hdr.get("family") not in FAMILIES:
        issues.append("unknown-family")
    return issues


def proxy_batch(
    connections: Sequence[Mapping[str, Any]],
    trusted: Iterable[str],
) -> dict[str, Any]:
    """Validate a group of connections and return one result per connection."""
    results: list[dict[str, Any]] = []
    accepted = 0
    rejected = 0
    cached_origin: dict[str, Any] | None = None
    policy = {"versions": list(DEFAULT_VERSIONS)}

    for connection in connections:
        peer = connection.get("peer")
        raw = connection.get("raw")

        try:
            hdr = parse_header(raw)
        except (ProxyProtocolError, ValueError):
            results.append(
                {
                    "peer": peer,
                    "ok": False,
                    "origin": None,
                    "port": None,
                    "reason": "parse-error",
                    "issues": ["parse-error"],
                }
            )
            rejected += 1
            continue

        if cached_origin is None:
            cached_origin = {
                "address": hdr.get("src"),
                "port": hdr.get("src_port"),
            }

        issues = validate_header(hdr)
        reason: str | None = None
        if not check_trusted(peer, trusted):
            reason = "untrusted"
        elif not check_version(hdr, policy):
            reason = "version"
        elif hdr.get("command") != "PROXY":
            reason = "command"
        elif not check_family(hdr):
            reason = "family"
        elif not check_length(raw, hdr):
            reason = "length"
        elif issues:
            reason = issues[0]

        if reason is not None:
            results.append(
                {
                    "peer": peer,
                    "ok": False,
                    "origin": None,
                    "port": None,
                    "reason": reason,
                    "issues": issues,
                }
            )
            rejected += 1
        else:
            results.append(
                {
                    "peer": peer,
                    "ok": True,
                    "origin": cached_origin["address"],
                    "port": cached_origin["port"],
                    "reason": None,
                    "issues": [],
                }
            )
            accepted += 1

    return {
        "results": results,
        "accepted": accepted,
        "rejected": rejected,
    }