"""Which issue an observation is about (stage 5).

fingerprint = "v1:" + sha256(asset | port | protocol | rule_key)[:32]

Each observation gets its key on its own, never from what else was found in the same scan, so
the same issue keeps the same fingerprint in every scan and from every tool (D4).
"""
from __future__ import annotations

import json
import re
from functools import cache
from importlib import resources
from urllib.parse import urlsplit

from .findings import Observation
from .hashing import sha256_text

VERSION = "v1"
_CVE = re.compile(r"(?i)^CVE-\d{4}-\d{4,}$")
_MULTI_RULE_NSE = frozenset({"ssl-cert"})


@cache
def _rule_index() -> dict[str, str]:
    table = json.loads(resources.files("autopwn.domain").joinpath("correlation.json").read_text(encoding="utf-8"))
    return {rule: issue for issue, rules in table.items() if not issue.startswith("_") for rule in rules}


def rule_of(o: Observation) -> str:
    """scanner:rule. NSE names one finding per script result (nse:ftp-anon:anonymous-...): the script is the rule,
    except multi-rule scripts such as ssl-cert where sub-rules denote distinct issues."""
    rule = o.rule_id.removeprefix(f"{o.scanner}:")
    if o.scanner == "nse":
        script = rule.split(":")[0]
        if script not in _MULTI_RULE_NSE:
            rule = script
    return f"{o.scanner}:{rule}" if rule else ""


def cves_of(o: Observation) -> list[str]:
    return sorted({c.upper() for c in o.cve if _CVE.match(c)})


def rule_key(o: Observation) -> str:
    """A correlated issue, else the first CVE, else the scanner's rule. A report with none of
    these is identified by its content, so it never merges with a different one."""
    rule = rule_of(o)
    if issue := _rule_index().get(rule):
        return issue
    if cves := cves_of(o):
        return cves[0].lower()
    return rule.lower() or f"raw:{o.raw_hash}"


def port_of(o: Observation) -> int | None:
    if o.port or not o.url:
        return o.port
    url = urlsplit(o.url)
    return url.port or {"http": 80, "https": 443}.get(url.scheme)


def fingerprint(address: str, port: int | None, protocol: str, key: str) -> str:
    canon = "|".join([address.strip().lower(), str(port or ""), protocol.lower(), key.strip().lower()])
    return f"{VERSION}:{sha256_text(canon)[:32]}"


def fingerprint_of(o: Observation) -> str:
    return fingerprint(o.address, port_of(o), o.protocol, rule_key(o))
