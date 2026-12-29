"""Reading nmap's XML output (-oX -): hosts, ports, services, CPEs, scripts.

XML instead of the human-readable text: every field is explicit (no column
guessing), service fingerprints come with their CPE identifiers (which the CVE
matcher needs), and NSE script results come as structured elements.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

# nmap's "reason" for a host being up → how we found it
REASONS = {"arp-response": "arp", "nd-response": "ndp", "echo-reply": "icmp", "timestamp-reply": "icmp",
           "syn-ack": "tcp", "conn-refused": "tcp", "reset": "tcp", "ack": "tcp", "udp-response": "udp",
           "localhost-response": "local", "user-set": "user"}


@dataclass
class NmapScript:
    id: str
    output: str
    elements: dict[str, str] = field(default_factory=dict)     # flattened <elem key=…> values
    tables: list[dict] = field(default_factory=list)            # top-level <table> trees as dicts


@dataclass
class NmapPort:
    protocol: str
    port: int
    state: str
    reason: str = ""
    name: str = ""
    product: str = ""
    version: str = ""
    extra: str = ""
    tunnel: str = ""                       # "ssl" when nmap found TLS in front
    method: str = ""                       # probed | table
    conf: int = 0
    cpe: list[str] = field(default_factory=list)
    scripts: list[NmapScript] = field(default_factory=list)


@dataclass
class NmapHost:
    address: str
    up: bool
    reason: str = ""
    mac: str = ""
    vendor: str = ""
    hostnames: list[str] = field(default_factory=list)
    ports: list[NmapPort] = field(default_factory=list)
    scripts: list[NmapScript] = field(default_factory=list)   # host scripts (e.g. smb2-security-mode)

    @property
    def source(self) -> str:
        return REASONS.get(self.reason, self.reason or "nmap")


def _table(node) -> dict:
    out: dict = {}
    for child in node:
        key = child.get("key")
        if child.tag == "elem":
            val = child.text or ""
            if key is None:
                out.setdefault("_items", []).append(val)
            else:
                out[key] = val
        elif child.tag == "table":
            sub = _table(child)
            if key is None:
                out.setdefault("_items", []).append(sub)
            else:
                out[key] = sub
    return out


def _script(node) -> NmapScript:
    elems = {e.get("key"): (e.text or "") for e in node.iter("elem") if e.get("key")}
    tables = [_table(t) | ({"_key": t.get("key")} if t.get("key") else {}) for t in node.findall("table")]
    return NmapScript(node.get("id", ""), node.get("output", ""), elems, tables)


def parse(text: str, *, partial: bool = False) -> list[NmapHost]:
    """All hosts in an nmap XML document; an empty document gives []. Raises ValueError when it
    is malformed, unless `partial`: then the hosts nmap finished before it was stopped are returned."""
    if not (text or "").strip():
        return []
    reader = ET.XMLPullParser(events=("end",))
    try:
        reader.feed(text)
        reader.close()
    except ET.ParseError as e:
        if not partial:
            raise ValueError(f"unreadable nmap XML: {e}") from None
    return [_host(node) for _, node in reader.read_events() if node.tag == "host"]


def _port(p) -> NmapPort:
    st, svc = p.find("state"), p.find("service")
    port = NmapPort(protocol=p.get("protocol", "tcp"), port=int(p.get("portid", 0)),
                    state=st.get("state", "") if st is not None else "", reason=st.get("reason", "") if st is not None else "")
    if svc is not None:
        port.name, port.product, port.version = svc.get("name", ""), svc.get("product", ""), svc.get("version", "")
        port.extra, port.tunnel = svc.get("extrainfo", ""), svc.get("tunnel", "")
        port.method, port.conf = svc.get("method", ""), int(svc.get("conf", 0) or 0)
        port.cpe = [c.text for c in svc.findall("cpe") if c.text]
    port.scripts = [_script(s) for s in p.findall("script")]
    return port


def _host(h) -> NmapHost:
    status = h.find("status")
    address = mac = vendor = ""
    for a in h.findall("address"):
        if a.get("addrtype") in ("ipv4", "ipv6") and not address:
            address = a.get("addr", "")
        elif a.get("addrtype") == "mac":
            mac, vendor = a.get("addr", ""), a.get("vendor", "")
    host_scripts = h.find("hostscript")
    return NmapHost(address=address, up=status is not None and status.get("state") == "up",
                    reason=status.get("reason", "") if status is not None else "", mac=mac, vendor=vendor,
                    hostnames=[n.get("name", "") for n in h.iter("hostname") if n.get("name")],
                    ports=[_port(p) for p in h.iter("port")],
                    scripts=[_script(s) for s in host_scripts.findall("script")] if host_scripts is not None else [])
