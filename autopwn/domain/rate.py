"""How hard and how long a target may be pushed (rule B1).

A profile sets the request rate per host, the concurrency and nmap's timing. Scanners get
the same limits as command-line flags. Every scanner run has a timeout; a run whose work
grows with the job (nuclei) is sized from it. The thread-safe governor that enforces this
at run time is in `adapters`.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

# Seconds. The first group bounds one network operation, the second one scanner run.
DEFAULT_TIMEOUTS: dict[str, float] = {
    "http": 15.0, "socket": 8.0, "port_connect": 1.0, "browser_nav": 20.0,
    "nuclei": 900.0, "nmap": 240.0, "openvas": 7200.0, "subfinder": 240.0, "dnsx": 120.0, "gau": 240.0,
    "httpx": 180.0, "katana": 180.0, "ffuf": 120.0, "tlsx": 120.0,
}
SCANNER_TIMEOUTS = frozenset({
    "nuclei", "nmap", "openvas", "subfinder", "dnsx", "gau", "httpx", "katana", "ffuf", "tlsx",
})
MAX_TIMEOUT = 6 * 3600.0
SIZED_TIMEOUT_MAX = 2 * 3600.0
PARALLEL_HOSTS = 10                     # hosts a multi-host scanner works on at once


@dataclass(frozen=True)
class RateProfile:
    name: str
    rps: float                          # HTTP requests per second, per host
    burst: int
    concurrency: int
    port_rate: int                      # port probes per second
    nmap_timing: str
    jitter: float = 0.2                 # each wait is stretched by up to this fraction
    timeout_factor: float = 1.0         # stretches the default scanner timeouts


# Slowest first: RulesOfEngagement compares profiles by this order.
PROFILES: dict[str, RateProfile] = {
    "quiet": RateProfile("quiet", rps=2, burst=4, concurrency=1, port_rate=50, nmap_timing="-T2", timeout_factor=2.0),
    "balanced": RateProfile("balanced", rps=5, burst=10, concurrency=2, port_rate=200, nmap_timing="-T3"),
    "aggressive": RateProfile("aggressive", rps=20, burst=40, concurrency=4, port_rate=1000, nmap_timing="-T4"),
}
DEFAULT_PROFILE = "balanced"


def profile_named(name: str) -> RateProfile:
    if name not in PROFILES:
        raise ValueError(f"unknown rate profile '{name}' (choose: {', '.join(PROFILES)})")
    return PROFILES[name]


def parse_timeouts(text: str) -> tuple[dict[str, float], list[str]]:
    """Read `nuclei=3600,nmap=600`. Returns the valid overrides and what was wrong with the rest."""
    out: dict[str, float] = {}
    problems: list[str] = []
    for part in filter(None, (p.strip() for p in text.split(","))):
        name, _, value = (x.strip() for x in part.partition("="))
        if name not in DEFAULT_TIMEOUTS:
            problems.append(f"unknown timeout '{name}'")
            continue
        try:
            seconds = float(value)
        except ValueError:
            problems.append(f"timeout '{name}' is not a number")
            continue
        if 0 < seconds <= MAX_TIMEOUT:
            out[name] = seconds
        else:
            problems.append(f"timeout '{name}' must be between 0 and {int(MAX_TIMEOUT)} seconds")
    return out, problems


@dataclass(frozen=True)
class Limits:
    """A rate profile with any timeout overrides. An override is exact: nothing stretches it."""
    profile: RateProfile = PROFILES[DEFAULT_PROFILE]
    overrides: tuple[tuple[str, float], ...] = ()

    def timeout(self, name: str) -> float:
        if (exact := dict(self.overrides).get(name)) is not None:
            return exact
        base = DEFAULT_TIMEOUTS[name]
        return base * self.profile.timeout_factor if name in SCANNER_TIMEOUTS else base

    def sized_timeout(self, name: str, *, hosts: int, requests_per_host: float) -> float:
        """The time a run needs at this profile's rate, hosts worked on PARALLEL_HOSTS at a time,
        with 50% headroom: never below the default nor above SIZED_TIMEOUT_MAX."""
        if (exact := dict(self.overrides).get(name)) is not None:
            return exact
        floor = self.timeout(name)
        ceiling = max(floor, SIZED_TIMEOUT_MAX * self.profile.timeout_factor)
        hosts = max(1, hosts)
        waves = math.ceil(hosts / min(hosts, PARALLEL_HOSTS))
        needed = waves * max(0.0, requests_per_host) / max(0.1, self.profile.rps) * 1.5 + 120
        return float(round(min(ceiling, max(floor, needed))))

    def port_scan_timeout(self, *, hosts: int, ports: int) -> float:
        """The same for a port scan, which is paced by `port_rate` over all its hosts together."""
        if (exact := dict(self.overrides).get("nmap")) is not None:
            return exact
        floor = self.timeout("nmap")
        ceiling = max(floor, SIZED_TIMEOUT_MAX * self.profile.timeout_factor)
        needed = max(1, hosts) * ports / self.profile.port_rate * 2 + 120
        return float(round(min(ceiling, max(floor, needed))))

    def scanner_flags(self, tool: str, *, hosts: int = 1) -> list[str]:
        p = self.profile
        if tool == "nuclei":
            parallel = max(1, min(hosts, PARALLEL_HOSTS))
            return ["-rl", str(max(1, int(p.rps)) * parallel), "-bs", str(parallel), "-c", str(max(2, p.concurrency * 3))]
        if tool == "nmap":
            return [p.nmap_timing, "--max-rate", str(p.port_rate)]
        return []
