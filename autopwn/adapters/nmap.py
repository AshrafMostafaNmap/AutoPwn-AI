"""nmap: host discovery, and ports with their services."""
from __future__ import annotations

import os
from abc import abstractmethod

from ..domain import Asset, Service
from ..settings import Settings
from . import nmap_xml
from .base import AdapterResult, ScannerAdapter, register

# TCP probes for host discovery: without raw sockets nmap has nothing else to use.
DISCOVERY_PORTS = "21,22,23,25,53,80,135,139,443,445,3306,3389,5432,8080,8443"
ALL_PORTS = 65_535


def raw_sockets() -> tuple[bool, list[str]]:
    """(available, flags nmap needs). Root has them; the worker image gives nmap CAP_NET_RAW
    instead, which nmap only uses when told with --privileged."""
    if os.geteuid() == 0:
        return True, []
    return (True, ["--privileged"]) if Settings.from_env().nmap_privileged else (False, [])


def port_spec(job, *, top: int) -> list[str]:
    """options: ports (list[int], comma string, or "all"), else top (int)."""
    ports = job.options.get("ports")
    if ports == "all":
        return ["-p-"]
    if ports:
        raw_items = [p.strip() for p in ports.split(",") if p.strip()] if isinstance(ports, str) else list(ports)
        parsed: set[int] = set()
        for item in raw_items:
            try:
                num = int(item)
            except (TypeError, ValueError):
                raise ValueError(f"invalid port: '{item}'") from None
            if not 1 <= num <= ALL_PORTS:
                raise ValueError(f"port out of range (1..{ALL_PORTS}): {num}")
            parsed.add(num)
        if not parsed:
            raise ValueError("ports list is empty")
        return ["-p", ",".join(map(str, sorted(parsed)))]
    return ["--top-ports", str(job.options.get("top", top))]


class NmapBase(ScannerAdapter):
    """How every nmap run is called and read: XML on stdout, targets after "--"."""
    binary, timeout_key = "nmap", "nmap"

    @abstractmethod
    def flags(self, job) -> list[str]: ...

    @abstractmethod
    def read(self, hosts: list[nmap_xml.NmapHost]) -> AdapterResult: ...

    def build_argv(self, job, limits):
        return [*self.flags(job), *limits.scanner_flags("nmap"), "-oX", "-", "--", *job.targets]

    def parse(self, res, job):
        try:
            return self.read(nmap_xml.parse(res.stdout, partial=res.incomplete))
        except ValueError as e:
            return AdapterResult(self.name, error=str(e))


def service_from(address: str, port: nmap_xml.NmapPort) -> Service:
    name = "https" if port.tunnel == "ssl" and port.name == "http" else port.name
    return Service(address, port.port, port.protocol, port.state, name, port.product, port.version, port.extra,
                   list(port.cpe), source="nmap")


@register
class NmapAdapter(NmapBase):
    """Open ports and their services, with versions and CPEs. options: ports, top (default 1000)."""
    name = "nmap"

    def flags(self, job):
        raw, privileged = raw_sockets()
        kind = ["-sS", *privileged] if raw else ["-sT"]
        return [*kind, "-sV", "-Pn", "-n", *port_spec(job, top=1000)]

    def timeout(self, job, limits):
        ports = job.options.get("ports")
        if ports == "all":
            count = ALL_PORTS
        elif isinstance(ports, str):
            count = len([p for p in ports.split(",") if p.strip()]) or job.options.get("top", 1000)
        elif ports:
            count = len(ports)
        else:
            count = job.options.get("top", 1000)
        return limits.port_scan_timeout(hosts=len(job.targets), ports=count)

    def read(self, hosts):
        return AdapterResult(self.name, services=[service_from(h.address, p) for h in hosts for p in h.ports
                                                  if p.state == "open"])


@register
class NmapDiscoveryAdapter(NmapBase):
    """Live hosts without a port scan: ICMP and ARP with raw sockets, TCP probes always."""
    name = "nmap-discovery"

    def flags(self, job):
        return ["-sn", "-n", *raw_sockets()[1], "-PE", "-PP", f"-PS{DISCOVERY_PORTS}", "-PA80,443"]

    def read(self, hosts):
        return AdapterResult(self.name, assets=[Asset(h.address, h.hostnames, h.mac, sources=[h.source])
                                                for h in hosts if h.up and h.address])
