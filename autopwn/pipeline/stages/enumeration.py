"""Stage 3: the open ports of each live host, and what runs there."""
from __future__ import annotations

from ...adapters import AdapterJob, get
from ...domain import Asset, Service
from ..base import Stage, StageOutput, run_adapter

BATCH = 16                                       # hosts per nmap run
TOP_PORTS = {"quiet": 100, "balanced": 1000, "aggressive": 1000}
# Services often left open without a password whose ports are not in nmap's top 1000: Redis, MongoDB,
# memcached, CouchDB, the Docker, etcd and kubelet APIs, Cassandra. A second, short run covers them.
EXTRA_PORTS = [2375, 2376, 2379, 5984, 6379, 9042, 9200, 10250, 11211, 27017]


def batches(values: list[str]) -> list[list[str]]:
    return [values[i:i + BATCH] for i in range(0, len(values), BATCH)]


def label(name: str, index: int, count: int) -> str:
    return name if count == 1 else f"{name} {index + 1}/{count}"


class EnumerationStage(Stage):
    """In: Assets (or addresses, when discovery was skipped). Out: one Service per open port."""
    name, technique = "enumeration", "port_scan"

    def execute(self, inputs, ctx):
        hosts = ctx.in_scope(i.address if isinstance(i, Asset) else i for i in inputs)
        if not hosts:
            return StageOutput(error="no hosts in scope to scan")
        runs = {"nmap": {"top": TOP_PORTS[ctx.governor.limits.profile.name]}, "nmap, extra ports": {"ports": [*EXTRA_PORTS, *ctx.known_ports]}}
        groups = batches(hosts)
        services: dict[tuple, Service] = {}
        statuses: dict[str, str] = {}
        for name, options in runs.items():
            for i, group in enumerate(groups):
                result, statuses[label(name, i, len(groups))] = run_adapter(get("nmap"), AdapterJob(group, options), ctx)
                for service in result.services:
                    services.setdefault(service.key, service)
        found = sorted(services.values(), key=lambda s: (s.address, s.protocol, s.port))
        return StageOutput(found, statuses, note=f"{len(found)} open port(s) on {len(hosts)} host(s)")
