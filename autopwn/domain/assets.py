"""Hosts and the services found on them (stages 2 and 3)."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field


class Criticality(enum.StrEnum):
    """How much the asset matters to its owner."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def weight(self) -> float:
        return {"low": 0.4, "medium": 0.7, "high": 1.0}[self.value]


class Exposure(enum.StrEnum):
    """How reachable the lab is for an attacker."""
    ISOLATED = "isolated"
    INTERNAL = "internal"
    INTERNET = "internet"

    @property
    def weight(self) -> float:
        return {"isolated": 0.4, "internal": 0.7, "internet": 1.0}[self.value]


@dataclass
class Asset:
    address: str
    hostnames: list[str] = field(default_factory=list)
    mac: str = ""
    os: str = ""
    up: bool = True
    sources: list[str] = field(default_factory=list)    # how it was found: icmp, arp, tcp


@dataclass
class Service:
    address: str
    port: int
    protocol: str = "tcp"
    state: str = "open"
    name: str = ""
    product: str = ""
    version: str = ""
    extra: str = ""
    cpe: list[str] = field(default_factory=list)
    banner: str = ""
    source: str = ""                                    # the adapter that reported it

    @property
    def key(self) -> tuple[str, int, str]:
        return (self.address, self.port, self.protocol)
