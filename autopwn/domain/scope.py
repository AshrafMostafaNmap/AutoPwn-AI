"""Scope: which addresses may be touched.

Checks run on IP addresses, never on names (R1, A2, L2): a name is resolved once, by the
caller, and every address it gave must pass. Entries are IPs or CIDRs; a name belongs in the
lab's hosts table. The lab's scope and a student's slice are both enforced, so a slice can
only narrow (A3). An exclusion always wins.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

MAX_RANGE_ADDRESSES = 65_536            # one target may cover at most an IPv4 /16

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

_OCTET = r"(?:\d{1,3}(?:-\d{1,3})?|\*)"
_IP_RANGE = re.compile(rf"^{_OCTET}(?:\.{_OCTET}){{3}}$")
_HOST = re.compile(r"^[a-z0-9_](?:[a-z0-9_.\-]*[a-z0-9_])?$")


class InvalidTarget(ValueError):
    """The text is not a host, IP, CIDR or URL we accept."""


def network(value: str) -> Network | None:
    """An IP or CIDR as a network (one IP is a /32 or /128), or None. An IPv4 address written
    inside IPv6 (::ffff:10.0.0.1) is the IPv4 address."""
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None
    if net.version == 6 and net.prefixlen >= 96 and (mapped := net.network_address.ipv4_mapped):
        return ipaddress.ip_network(f"{mapped}/{net.prefixlen - 96}", strict=False)
    return net


def target_host(value: str) -> str:
    """The host, IP or CIDR a requested target points at. Raises InvalidTarget."""
    text = (value or "").strip()
    if not text:
        raise InvalidTarget("the target is empty")
    if text.startswith("-"):
        raise InvalidTarget(f"'{text}': a target cannot start with '-'")
    if (net := network(text)) is not None:
        return str(net) if "/" in text else str(net.network_address)
    if _IP_RANGE.match(text) and ("-" in text or "*" in text):
        raise InvalidTarget(f"'{text}': write IP ranges as CIDR, for example 10.0.0.0/24")
    if "://" not in text and "/" in text:
        raise InvalidTarget(f"'{text}' is not a valid CIDR")
    try:
        host = (urlsplit(text if "://" in text else f"//{text}").hostname or "").rstrip(".")
    except ValueError:
        host = ""
    if (net := network(host)) is not None:
        return str(net.network_address)
    if not _HOST.match(host) or len(host) > 253:
        raise InvalidTarget(f"'{text}' is not a valid host, IP, CIDR or URL")
    return host


def entry_problems(entries: Iterable[str]) -> list[str]:
    return [f"'{e}' is not an IP or CIDR (put names in the lab's hosts table)" for e in entries if network(e) is None]


def _covered(net: Network, entries: Iterable[str]) -> bool:
    """True when every address of `net` lies in the union of `entries`."""
    nets = [n for n in map(network, entries) if n is not None and n.version == net.version]
    return any(net.subnet_of(n) for n in ipaddress.collapse_addresses(nets))


def _overlapping(net: Network, entries: Iterable[str]) -> list[str]:
    return [e for e in entries if (n := network(e)) is not None and n.version == net.version and n.overlaps(net)]


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str = ""


@dataclass
class Scope:
    """The effective scope: the lab's entries, its exclusions and, for a student, the slice."""
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    slice: list[str] | None = None      # None: no slice applies. []: nothing is allowed

    def problems(self) -> list[str]:
        return entry_problems([*self.in_scope, *self.out_of_scope, *(self.slice or [])])

    def check(self, addresses: Iterable[str]) -> Decision:
        """Allowed only when there is at least one address and every one of them passes."""
        addresses = list(addresses)
        if not addresses:
            return Decision(False, "the target has no address")
        if bad := entry_problems(self.out_of_scope):
            return Decision(False, f"the lab's exclusions are not valid: {bad[0]}")     # fail closed
        for address in addresses:
            if not (decision := self._check_one(address)).allowed:
                return decision
        return Decision(True)

    def _check_one(self, address: str) -> Decision:
        net = network(address)
        if net is None:
            return Decision(False, f"'{address}' is not an IP address")
        shown = str(net) if net.num_addresses > 1 else str(net.network_address)
        if net.num_addresses > MAX_RANGE_ADDRESSES:
            return Decision(False, f"{shown} covers {net.num_addresses:,} addresses, the limit is {MAX_RANGE_ADDRESSES:,}")
        if hit := _overlapping(net, self.out_of_scope):
            return Decision(False, f"{shown} is out of scope ({', '.join(hit)} is excluded)")
        if not _covered(net, self.in_scope):
            return Decision(False, f"{shown} is not in the lab's scope")
        if self.slice is not None and not _covered(net, self.slice):
            return Decision(False, f"{shown} is not in your part of the lab")
        return Decision(True)

    def around_exclusions(self, address: str) -> list[str]:
        """A range with the excluded addresses cut out, so "the lab without its router" can be
        scanned. Returns what is left; each piece still has to pass `check`."""
        net = network(address)
        if net is None or net.num_addresses > MAX_RANGE_ADDRESSES:
            return [address]
        pieces = [net]
        for excluded in filter(None, map(network, _overlapping(net, self.out_of_scope))):
            pieces = [p for piece in pieces for p in _without(piece, excluded)]
        return [str(p) for p in sorted(ipaddress.collapse_addresses(pieces))]

    def effective_slice(self) -> list[str]:
        """Effective target ranges remaining after lab scope intersection and exclusion subtraction.

        Fails closed (returns `[]`) if `out_of_scope` contains invalid entries. For students
        (`slice is not None`), computes `(slice ∩ in_scope) \\ out_of_scope`.
        """
        if entry_problems(self.out_of_scope):
            return []
        in_nets = [n for n in map(network, self.in_scope) if n is not None]
        if not in_nets:
            return []
        if self.slice is None:
            candidates = in_nets
        else:
            slice_nets = [n for n in map(network, self.slice) if n is not None]
            if not slice_nets:
                return []
            candidates = _intersect_nets(slice_nets, in_nets)
        out_nets = [n for n in map(network, self.out_of_scope) if n is not None]
        remaining = _subtract_nets(candidates, out_nets)
        return [_format_net(n) for n in _collapse_mixed(remaining)]

    def has_effective_targets(self) -> bool:
        """True when at least one address remains in the effective scope."""
        return bool(self.effective_slice())


def _format_net(net: Network) -> str:
    return str(net) if net.num_addresses > 1 else str(net.network_address)


def _collapse_mixed(nets: Iterable[Network]) -> list[Network]:
    v4 = list(ipaddress.collapse_addresses(n for n in nets if isinstance(n, ipaddress.IPv4Network)))
    v6 = list(ipaddress.collapse_addresses(n for n in nets if isinstance(n, ipaddress.IPv6Network)))
    return [*v4, *v6]


def _intersect_nets(left: list[Network], right: list[Network]) -> list[Network]:
    out: list[Network] = []
    for a in left:
        for b in right:
            if a.version != b.version or not a.overlaps(b):
                continue
            out.append(a if a.subnet_of(b) else b)
    return _collapse_mixed(out)


def _subtract_nets(nets: list[Network], excluded: list[Network]) -> list[Network]:
    pieces = list(nets)
    for ex in excluded:
        next_pieces: list[Network] = []
        for piece in pieces:
            if piece.version != ex.version:
                next_pieces.append(piece)
            else:
                next_pieces.extend(_without(piece, ex))
        pieces = next_pieces
        if not pieces:
            break
    return pieces


def _without(net: Network, excluded: Network) -> list[Network]:
    if not net.overlaps(excluded):
        return [net]
    if excluded.subnet_of(net) and excluded != net:
        return list(net.address_exclude(excluded))
    return []
