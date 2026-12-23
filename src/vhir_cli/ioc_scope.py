"""Classify extracted IOCs by routability so reports can tier them.

An IOC list is handed to blocklists and to other responders. Today every
extracted address is presented identically, so ``10.4.1.22`` — a domain
controller, or the examiner's own jump box — appears in the same list as an
external C2 address, with nothing to tell them apart.

The only filtering the extractors do is a string-prefix check against ``0.``,
``127.`` and ``255.``. That misses every RFC 1918 range, link-local, carrier-grade
NAT, the documentation ranges and multicast.

Addresses are **classified, never dropped**. A private address in a finding is
usually meaningful — it is lateral movement, or the compromised host itself —
it just is not a blocklist candidate, and the report should say which is which.
Deciding whether a given internal address is an indicator or infrastructure
needs context this module does not have, so it does not pretend to: it reports
routability, which is a fact, and leaves the judgement to the examiner.

The ranges are the IANA IPv4 and IPv6 special-purpose address registries, written
out below as one table rather than read from ``ipaddress``'s ``is_*`` flags:
those flags changed between Python versions, and an examiner must get the same
answer for the same address on every supported Python. An IPv4-mapped IPv6
address (``::ffff:10.0.0.1``) is classified as the IPv4 address it carries.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from vhir_cli import ioc_types
from vhir_cli.ioc_groups import TEXT_ONLY

#: Scope labels, ordered from "hand this to a blocklist" to "definitely not".
ROUTABLE = "routable"
PRIVATE = "private"
LOOPBACK = "loopback"
LINK_LOCAL = "link-local"
CGNAT = "cgnat"
DOCUMENTATION = "documentation"
MULTICAST = "multicast"
RESERVED = "reserved"
UNSPECIFIED = "unspecified"
THIS_NETWORK = "this-network"
PROTOCOL = "protocol-assignments"
BENCHMARKING = "benchmarking"
BROADCAST = "broadcast"
UNIQUE_LOCAL = "unique-local"
SIX_TO_FOUR = "6to4"
SIX_A_FOUR = "6a44"
TRANSLATION = "translation"
DISCARD = "discard"
SRV6 = "srv6"
NOT_AN_ADDRESS = "not-an-address"

#: What each label means, shown in reports so the tiering explains itself.
SCOPE_NOTES: dict[str, str] = {
    ROUTABLE: "publicly routable",
    PRIVATE: "RFC 1918 private — internal host, not a blocklist candidate",
    LOOPBACK: "loopback",
    LINK_LOCAL: "link-local (RFC 3927 / RFC 4291)",
    CGNAT: "carrier-grade NAT (RFC 6598)",
    DOCUMENTATION: "documentation range (RFC 5737 / RFC 3849 / RFC 9637)",
    MULTICAST: "multicast",
    RESERVED: "reserved by IANA",
    UNSPECIFIED: "unspecified address",
    THIS_NETWORK: '"this network" (RFC 791)',
    PROTOCOL: "IETF protocol assignments (RFC 6890)",
    BENCHMARKING: "benchmarking (RFC 2544 / RFC 5180)",
    BROADCAST: "limited broadcast (RFC 919)",
    UNIQUE_LOCAL: "unique local (RFC 4193) — internal host, not a blocklist candidate",
    SIX_TO_FOUR: "6to4 transition address (RFC 3056)",
    SIX_A_FOUR: "6a44 relay anycast (RFC 6751)",
    TRANSLATION: "IPv4/IPv6 translation (RFC 6052 / RFC 8215)",
    DISCARD: "discard-only (RFC 6666)",
    SRV6: "SRv6 segment identifiers (RFC 9602)",
    NOT_AN_ADDRESS: "not parseable as an IP address",
}


def _v4_table(
    rows: tuple[tuple[str, str], ...],
) -> tuple[tuple[ipaddress.IPv4Network, str], ...]:
    return tuple((ipaddress.IPv4Network(net), scope) for net, scope in rows)


def _v6_table(
    rows: tuple[tuple[str, str], ...],
) -> tuple[tuple[ipaddress.IPv6Network, str], ...]:
    return tuple((ipaddress.IPv6Network(net), scope) for net, scope in rows)


#: First match wins, so a globally reachable exception sits above its block.
_V4 = _v4_table(
    (
        ("0.0.0.0/32", UNSPECIFIED),
        ("0.0.0.0/8", THIS_NETWORK),
        ("10.0.0.0/8", PRIVATE),
        ("100.64.0.0/10", CGNAT),
        ("127.0.0.0/8", LOOPBACK),
        ("169.254.0.0/16", LINK_LOCAL),
        ("172.16.0.0/12", PRIVATE),
        ("192.0.0.9/32", ROUTABLE),
        ("192.0.0.10/32", ROUTABLE),
        ("192.0.0.0/24", PROTOCOL),
        ("192.0.2.0/24", DOCUMENTATION),
        ("192.88.99.2/32", SIX_A_FOUR),  # IANA: not globally reachable
        ("192.168.0.0/16", PRIVATE),
        ("198.18.0.0/15", BENCHMARKING),
        ("198.51.100.0/24", DOCUMENTATION),
        ("203.0.113.0/24", DOCUMENTATION),
        ("224.0.0.0/4", MULTICAST),
        ("255.255.255.255/32", BROADCAST),
        ("240.0.0.0/4", RESERVED),
        ("0.0.0.0/0", ROUTABLE),
    )
)
_V6 = _v6_table(
    (
        ("::/128", UNSPECIFIED),
        ("::1/128", LOOPBACK),
        ("64:ff9b::/96", TRANSLATION),
        ("64:ff9b:1::/48", TRANSLATION),
        ("100::/64", DISCARD),
        ("2001:1::1/128", ROUTABLE),
        ("2001:1::2/128", ROUTABLE),
        ("2001:1::3/128", ROUTABLE),  # IANA: SRP anycast (RFC 9665)
        ("2001:3::/32", ROUTABLE),
        ("2001:4:112::/48", ROUTABLE),
        ("2001:20::/28", ROUTABLE),
        ("2001:30::/28", ROUTABLE),
        ("2001:2::/48", BENCHMARKING),
        ("2001::/23", PROTOCOL),
        ("2001:db8::/32", DOCUMENTATION),
        ("2002::/16", SIX_TO_FOUR),
        ("3fff::/20", DOCUMENTATION),
        ("5f00::/16", SRV6),
        ("fc00::/7", UNIQUE_LOCAL),
        ("fe80::/10", LINK_LOCAL),
        ("ff00::/8", MULTICAST),
        ("2000::/3", ROUTABLE),
        ("::/0", RESERVED),
    )
)

_IPV4_MAPPED_PREFIX = ipaddress.IPv6Network("::ffff:0:0/96")
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")

_PORT = re.compile(r":\d{1,5}$")
_BRACKETED_V6 = re.compile(r"^\[([^\]]+)\](?::\d{1,5})?$")
_HEX_DWORD = re.compile(r"^0[xX][0-9a-fA-F]{1,8}$")
_OCT_DWORD = re.compile(r"^0[0-7]{1,11}$")
_DEC_DWORD = re.compile(r"^[0-9]{1,10}$")


def _bare(value: str) -> str:
    """Strip outer defanging, `[IPv6]:port` brackets, IPv6 `%zone` suffixes,
    and single `:port` suffixes (preserving `/prefix` CIDR masks)."""
    v = ioc_types.refang(value).strip()
    m = _BRACKETED_V6.fullmatch(v)
    if m is not None:
        v = m.group(1)
    if ":" in v and "%" in v:
        addr_part, _, rest = v.partition("/")
        addr_part = addr_part.split("%", 1)[0]
        v = f"{addr_part}/{rest}" if rest else addr_part
    elif v.count(":") == 1:
        v = _PORT.sub("", v)
    return v


def _parse_alt_ipv4(
    text: str, *, allow_dword: bool = True
) -> ipaddress.IPv4Address | None:
    """Parse octal/hex dotted-quad IPv4 (`012.0.0.1`, `0xc0.0xa8.1.1`) and
    32-bit hex/octal/decimal integer IPv4 (`0x0a000001`, `167772161`)."""
    if "." in text:
        parts = text.split(".")
        if len(parts) != 4:
            return None
        octets: list[int] = []
        has_alt = False
        for part in parts:
            if not part:
                return None
            try:
                if part.startswith(("0x", "0X")):
                    has_alt = True
                    val = int(part, 16)
                elif len(part) > 1 and part.startswith("0"):
                    has_alt = True
                    val = int(part, 8)
                elif part.isdigit():
                    val = int(part, 10)
                else:
                    return None
            except ValueError:
                return None
            if not (0 <= val <= 255):
                return None
            octets.append(val)
        if not has_alt:
            return None
        packed = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]
        return ipaddress.IPv4Address(packed)

    val_32: int | None = None
    if _HEX_DWORD.fullmatch(text):
        val_32 = int(text, 16)
    elif allow_dword and _OCT_DWORD.fullmatch(text) and len(text) > 1:
        val_32 = int(text, 8)
    elif allow_dword and _DEC_DWORD.fullmatch(text):
        val_32 = int(text, 10)
    if val_32 is not None and 0 <= val_32 <= 0xFFFFFFFF:
        return ipaddress.IPv4Address(val_32)
    return None


def _classify_ip_obj(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> str:
    if addr.version == 6:
        assert isinstance(addr, ipaddress.IPv6Address)
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        elif addr in _NAT64_WELL_KNOWN:
            # Classify NAT64 Well-Known Prefix (64:ff9b::/96) by its embedded
            # 32-bit IPv4 target, while keeping NAT64 addresses out of raw IPv6
            # public blocklists when they embed private/special IPv4 space (or
            # marking NAT64 translation appropriately).
            embedded = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
            emb_scope = next(scope for net, scope in _V4 if embedded in net)
            return emb_scope if emb_scope != ROUTABLE else TRANSLATION
    if addr.version == 4:
        assert isinstance(addr, ipaddress.IPv4Address)
        return next(scope for net, scope in _V4 if addr in net)
    assert isinstance(addr, ipaddress.IPv6Address)
    return next(scope for net, scope in _V6 if addr in net)


def _classify_network_obj(
    net: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> str:
    if net.version == 6:
        assert isinstance(net, ipaddress.IPv6Network)
        if net.subnet_of(_IPV4_MAPPED_PREFIX) and net.prefixlen >= 96:
            v4_int = int(net.network_address) & 0xFFFFFFFF
            net = ipaddress.IPv4Network((v4_int, net.prefixlen - 96), strict=False)
        elif net.subnet_of(_NAT64_WELL_KNOWN) and net.prefixlen >= 96:
            if net.prefixlen == 96:
                return TRANSLATION
            v4_int = int(net.network_address) & 0xFFFFFFFF
            v4_net = ipaddress.IPv4Network((v4_int, net.prefixlen - 96), strict=False)
            emb_scope = _classify_network_obj(v4_net)
            return emb_scope if emb_scope != ROUTABLE else TRANSLATION

    if net.version == 4:
        assert isinstance(net, ipaddress.IPv4Network)
        for row_net, row_scope in _V4:
            if net.subnet_of(row_net):
                return row_scope
            if row_scope != ROUTABLE and net.overlaps(row_net):
                return row_scope
        return ROUTABLE

    assert isinstance(net, ipaddress.IPv6Network)
    for row_net_v6, row_scope in _V6:
        if net.subnet_of(row_net_v6):
            return row_scope
        if row_scope != ROUTABLE and net.overlaps(row_net_v6):
            return row_scope
    return RESERVED


def classify_address(value: str, *, allow_dword: bool = True) -> str:
    """Return the routability scope of ``value`` (single IPv4/IPv6, `[IPv6]:port`,
    `IPv4:port`, CIDR `/prefix`, NAT64 `64:ff9b::/96`, or octal/hex/dword IPv4),
    strictly using `_V4` and `_V6` tables without reading `ipaddress.is_*`."""
    v = _bare(value)
    if not v:
        return NOT_AN_ADDRESS

    if "/" in v:
        base, _, prefix = v.partition("/")
        if not prefix or not prefix.isdigit():
            return NOT_AN_ADDRESS
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            alt_base = _parse_alt_ipv4(base, allow_dword=allow_dword)
            if alt_base is None:
                return NOT_AN_ADDRESS
            try:
                net = ipaddress.IPv4Network(f"{alt_base}/{prefix}", strict=False)
            except ValueError:
                return NOT_AN_ADDRESS
        return _classify_network_obj(net)

    try:
        addr: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(v)
    except ValueError:
        alt = _parse_alt_ipv4(v, allow_dword=allow_dword)
        if alt is None:
            return NOT_AN_ADDRESS
        addr = alt
    return _classify_ip_obj(addr)


def is_blocklist_candidate(value: str) -> bool:
    """True when an address could sensibly be sent to a blocklist."""
    return classify_address(value) == ROUTABLE


@dataclass
class ScopedIocs:
    """An IOC set split by whether its addresses are externally routable.

    ``non_routable`` maps each label to its (address, scope) pairs. Every input value
    appears in exactly one of the two, so nothing is lost by tiering.
    """

    routable: dict[str, list[str]]
    non_routable: dict[str, list[tuple[str, str]]]

    @property
    def non_routable_count(self) -> int:
        return sum(len(v) for v in self.non_routable.values())


#: IOC labels whose values are addresses. Others pass through untouched.
ADDRESS_TYPES = frozenset({"IPv4", "IPv6", "IP"})

#: A group that mixes types (the values found in text, no record holds, and
#: the records with no type a pattern names): each value is tiered only if it
#: parses as an address.
MIXED_GROUPS = frozenset({TEXT_ONLY, ioc_types.label("unknown")})

#: Scopes kept in `routable` for ADDRESS_TYPES vs MIXED_GROUPS: unparseable
#: values in ADDRESS_TYPES move to `non_routable` so malformed strings never
#: enter firewall blocklists, whereas non-address values (domains, hashes) in
#: MIXED_GROUPS stay in `routable`.
_ADDRESS_LISTED_WITH_ROUTABLE = frozenset({ROUTABLE, DOCUMENTATION})
_LISTED_WITH_ROUTABLE = frozenset({ROUTABLE, DOCUMENTATION, NOT_AN_ADDRESS})


def scope_iocs(groups: Mapping[str, Iterable[Any]]) -> ScopedIocs:
    """Split label -> values groups into routable and non-routable parts."""
    routable: dict[str, list[str]] = {}
    non_routable: dict[str, list[tuple[str, str]]] = {}

    for label, values in groups.items():
        items = sorted(str(v) for v in values) if values else []
        if label not in ADDRESS_TYPES and label not in MIXED_GROUPS:
            if items:
                routable[label] = items
            continue
        is_addr_group = label in ADDRESS_TYPES
        allowed_routable = (
            _ADDRESS_LISTED_WITH_ROUTABLE if is_addr_group else _LISTED_WITH_ROUTABLE
        )
        keep: list[str] = []
        aside: list[tuple[str, str]] = []
        for value in items:
            scope = classify_address(value, allow_dword=is_addr_group)
            if scope in allowed_routable:
                keep.append(value)
            else:
                aside.append((value, scope))
        if keep:
            routable[label] = keep
        if aside:
            non_routable[label] = aside

    return ScopedIocs(routable=routable, non_routable=non_routable)
