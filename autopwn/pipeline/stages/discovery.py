"""Stage 2: which of the approved addresses answer."""
from __future__ import annotations

import ipaddress

from ...adapters import AdapterJob, get
from ..base import Stage, StageOutput, run_adapter


class DiscoveryStage(Stage):
    """In: addresses and ranges. Out: one Asset per live host."""
    name, technique = "discovery", "discovery"

    def execute(self, inputs, ctx):
        targets = ctx.in_scope(inputs)
        if not targets:
            return StageOutput(error="no approved targets to look for")
        scanner = get("nmap-discovery")
        result, status = run_adapter(scanner, AdapterJob(targets), ctx)
        allowed = set(ctx.in_scope(a.address for a in result.assets))
        assets = {a.address: a for a in result.assets if a.address in allowed}
        found = sorted(assets.values(), key=lambda a: (":" in a.address, ipaddress.ip_address(a.address)))
        return StageOutput(found, {scanner.name: status}, note=f"{len(found)} live host(s)")
