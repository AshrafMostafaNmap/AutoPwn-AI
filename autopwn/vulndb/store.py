"""The offline vulnerability database: NVD CVEs with their vulnerable CPE
ranges, CISA's Known Exploited Vulnerabilities and FIRST EPSS scores.

A local SQLite file, separate from the main database: it is reference data that can be rebuilt. Only what matching needs is kept:
one row per vulnerable CPE match (vendor, product, exact version or range) and
the CVE's score, vector, CWE and summary. The SHA-256 of every imported
snapshot is recorded, so evidence can say which data produced a match.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import sqlite3
import threading
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from ..domain import sha256_bytes
from . import cpe as cpelib

MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024
_SQL_BATCH = 500
_GZIP_CHUNK = 1024 * 1024


def _decompress_bounded(raw: bytes) -> bytes:
    """Decompress gzip (or validate plain) bytes without exceeding MAX_DECOMPRESSED_BYTES."""
    limit = MAX_DECOMPRESSED_BYTES
    if raw[:2] != b"\x1f\x8b":
        if len(raw) > limit:
            raise ValueError(f"feed exceeds {limit} byte limit")
        return raw
    chunks: list[bytes] = []
    total = 0
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
        while chunk := gz.read(_GZIP_CHUNK):
            total += len(chunk)
            if total > limit:
                raise ValueError(f"decompressed feed exceeds {limit} byte limit")
            chunks.append(chunk)
    return b"".join(chunks)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cve (
    id TEXT PRIMARY KEY, published TEXT, modified TEXT, cvss REAL, vector TEXT, severity TEXT,
    cwe TEXT, summary TEXT);
CREATE TABLE IF NOT EXISTS cpe_match (
    cve TEXT NOT NULL, part TEXT, vendor TEXT NOT NULL, product TEXT NOT NULL, version TEXT,
    start_incl TEXT, start_excl TEXT, end_incl TEXT, end_excl TEXT, criteria TEXT);
CREATE INDEX IF NOT EXISTS ix_cpe_match_vp ON cpe_match(vendor, product);
CREATE INDEX IF NOT EXISTS ix_cpe_match_cve ON cpe_match(cve);
CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, date_added TEXT, ransomware TEXT, name TEXT);
CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, score REAL, percentile REAL);
CREATE TABLE IF NOT EXISTS snapshot (
    source TEXT PRIMARY KEY, sha256 TEXT, records INTEGER, fetched_at REAL, origin TEXT);
"""


@dataclass
class CveInfo:
    id: str
    cvss: float | None
    vector: str
    severity: str
    cwe: str
    summary: str
    kev: bool = False
    kev_added: str = ""
    ransomware: str = ""
    epss: float | None = None
    epss_percentile: float | None = None


@dataclass
class MatchRow:
    cve: str
    vendor: str
    product: str
    version: str
    start_incl: str
    start_excl: str
    end_incl: str
    end_excl: str
    criteria: str


def _score(metrics: dict) -> tuple[float | None, str, str]:
    """Best available CVSS: v3.1, then v3.0, then v2 (NVD's primary entry first)."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(key) or []
        entries = sorted(entries, key=lambda e: e.get("type") != "Primary")
        if entries:
            data = entries[0].get("cvssData", {})
            sev = data.get("baseSeverity") or entries[0].get("baseSeverity", "")
            return data.get("baseScore"), data.get("vectorString", ""), str(sev).lower()
    return None, "", ""


def _cve_row(c: dict) -> tuple:
    score, vector, severity = _score(c.get("metrics", {}))
    cwe = next((d.get("value", "") for w in c.get("weaknesses", []) for d in w.get("description", [])
                if d.get("value", "").startswith("CWE-")), "")
    summary = next((d.get("value", "") for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    return (c["id"], c.get("published", ""), c.get("lastModified", ""), score, vector, severity, cwe, summary[:2000])


def _match_rows(c: dict) -> Iterator[tuple]:
    nodes = [n for conf in c.get("configurations", []) for n in conf.get("nodes", []) if not n.get("negate")]
    for m in (m for n in nodes for m in n.get("cpeMatch", []) if m.get("vulnerable")):
        if p := cpelib.parse(m.get("criteria", "")):
            yield (c["id"], p.part, p.vendor, p.product, p.full_version, m.get("versionStartIncluding", ""),
                   m.get("versionStartExcluding", ""), m.get("versionEndIncluding", ""), m.get("versionEndExcluding", ""),
                   m.get("criteria", ""))


class VulnDB:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        self._lock = threading.RLock()

    def close(self) -> None:
        self._conn.close()

    def import_nvd(self, raw: bytes, *, origin: str = "nvd") -> int:
        """One NVD JSON 2.0 feed file (gzip or plain). Re-importing a CVE
        replaces its rows (the "modified" feed updates the yearly ones)."""
        doc = json.loads(_decompress_bounded(raw))
        items = [c for item in doc.get("vulnerabilities", [])
                 if (c := item.get("cve", {})).get("id") and c.get("vulnStatus") != "Rejected"]
        cves, matches = [_cve_row(c) for c in items], [m for c in items for m in _match_rows(c)]
        with self._lock, self._conn:
            ids = [(c[0],) for c in cves]
            self._conn.executemany("DELETE FROM cpe_match WHERE cve = ?", ids)
            self._conn.executemany("INSERT OR REPLACE INTO cve VALUES (?,?,?,?,?,?,?,?)", cves)
            self._conn.executemany("INSERT INTO cpe_match VALUES (?,?,?,?,?,?,?,?,?,?)", matches)
            self._snapshot(origin, raw, len(cves))
        return len(cves)

    def import_kev(self, raw: bytes, *, origin: str = "kev") -> int:
        if len(raw) > MAX_DECOMPRESSED_BYTES:
            raise ValueError(f"feed exceeds {MAX_DECOMPRESSED_BYTES} byte limit")
        doc = json.loads(raw)
        rows = [(v["cveID"], v.get("dateAdded", ""), v.get("knownRansomwareCampaignUse", ""),
                 v.get("vulnerabilityName", "")) for v in doc.get("vulnerabilities", []) if v.get("cveID")]
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM kev")
            self._conn.executemany("INSERT OR REPLACE INTO kev VALUES (?,?,?,?)", rows)
            self._snapshot(origin, raw, len(rows))
        return len(rows)

    def import_epss(self, raw: bytes, *, origin: str = "epss") -> int:
        text = _decompress_bounded(raw).decode("utf-8")
        lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
        rows = [(r["cve"], float(r["epss"]), float(r["percentile"])) for r in csv.DictReader(io.StringIO("\n".join(lines)))
                if r.get("cve")]
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM epss")
            self._conn.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?)", rows)
            self._snapshot(origin, raw, len(rows))
        return len(rows)

    def _snapshot(self, source: str, raw: bytes, records: int) -> None:
        self._conn.execute("INSERT OR REPLACE INTO snapshot VALUES (?,?,?,?,?)",
                           (source, sha256_bytes(raw), records, time.time(), source))

    def candidates(self, keys: Iterable[str]) -> list[MatchRow]:
        """Vulnerable CPE match rows for any of the vendor:product keys."""
        out = []
        with self._lock:
            for k in dict.fromkeys(keys):
                vendor, _, product = k.partition(":")
                cur = self._conn.execute(
                    "SELECT cve, vendor, product, version, start_incl, start_excl, end_incl, end_excl, criteria "
                    "FROM cpe_match WHERE vendor = ? AND product = ?", (vendor, product))
                out += [MatchRow(*r) for r in cur.fetchall()]
        return out

    def infos(self, cve_ids: Iterable[str]) -> dict[str, CveInfo]:
        """Batch-fetch CveInfo rows (with KEV and EPSS) without N+1 queries."""
        ids = list(dict.fromkeys(cve_ids))
        if not ids:
            return {}
        out: dict[str, CveInfo] = {}
        with self._lock:
            for start in range(0, len(ids), _SQL_BATCH):
                chunk = ids[start:start + _SQL_BATCH]
                marks = ",".join("?" * len(chunk))
                for row in self._conn.execute(
                    f"SELECT id, cvss, vector, severity, cwe, summary FROM cve WHERE id IN ({marks})",  # noqa: S608
                    chunk,
                ):
                    out[row[0]] = CveInfo(*row)
                for cid, added, ransom in self._conn.execute(
                    f"SELECT cve, date_added, ransomware FROM kev WHERE cve IN ({marks})",  # noqa: S608
                    chunk,
                ):
                    if cid in out:
                        out[cid].kev, out[cid].kev_added, out[cid].ransomware = True, added, ransom
                for cid, score, pct in self._conn.execute(
                    f"SELECT cve, score, percentile FROM epss WHERE cve IN ({marks})",  # noqa: S608
                    chunk,
                ):
                    if cid in out:
                        out[cid].epss, out[cid].epss_percentile = score, pct
        return out

    def info(self, cve_id: str) -> CveInfo | None:
        return self.infos([cve_id]).get(cve_id)

    def status(self) -> dict:
        with self._lock:
            counts = {t: self._conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]  # noqa: S608 (fixed names)
                      for t in ("cve", "cpe_match", "kev", "epss")}
            snaps = {r[0]: {"sha256": r[1], "records": r[2], "fetched_at": r[3]}
                     for r in self._conn.execute("SELECT source, sha256, records, fetched_at FROM snapshot")}
        return {"path": str(self.path), **counts, "snapshots": snaps}

    @property
    def empty(self) -> bool:
        with self._lock:
            return self._conn.execute("SELECT 1 FROM cve LIMIT 1").fetchone() is None
