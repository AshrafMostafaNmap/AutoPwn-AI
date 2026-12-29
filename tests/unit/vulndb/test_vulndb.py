"""CVE matching (T3.5): versions, CPEs, the NVD/KEV/EPSS import and the
matcher. Set AUTOPWN_FEEDS_DIR to a folder with real feed files to also
import those."""
from __future__ import annotations

import gzip
import json
import os
from pathlib import Path

import pytest

from autopwn.cli import main
from autopwn.domain import Service
from autopwn.vulndb import CveMatcher, VulnDB
from autopwn.vulndb.cpe import parse
from autopwn.vulndb.feeds import update
from autopwn.vulndb.version import compare, in_range


@pytest.mark.parametrize("a,b,expected", [
    ("5.5.62", "5.5.100", -1), ("8.9", "8.9p1", -1), ("2.0rc1", "2.0", -1), ("1.0", "1.0.0", 0),
    ("2.4.41", "2.4.41", 0), ("1.10", "1.9", 1), ("8.9p1 Ubuntu 3", "8.9p1", 0), ("2.0beta2", "2.0rc1", -1),
    ("1.0.1", "1.0", 1), ("7.4p1", "7.4p2", -1),
])
def test_version_order(a, b, expected):
    assert compare(a, b) == expected and compare(b, a) == -expected


def test_ranges():
    assert in_range("5.5.62", start_incl="5.5.0", end_excl="5.5.63")
    assert not in_range("5.5.63", start_incl="5.5.0", end_excl="5.5.63")
    assert in_range("5.5.63", end_incl="5.5.63") and not in_range("5.5.0", start_excl="5.5.0")


def test_cpe_parsing():
    c = parse("cpe:/a:openbsd:openssh:8.9p1")
    assert (c.part, c.vendor, c.product, c.full_version) == ("a", "openbsd", "openssh", "8.9p1")
    d = parse("cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*")
    assert d.full_version == "8.9p1"
    e = parse(r"cpe:2.3:a:vendor:prod\:x:1.0:*:*:*:*:*:*:*")
    assert e.product == "prod:x" and e.full_version == "1.0"
    assert parse("cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*").full_version == ""
    assert parse("not a cpe") is None and parse("cpe:/a:mysql:mysql:5.5.62").candidates() == ("mysql:mysql",
                                                                                              "oracle:mysql")


def _cve(cid, matches, score=7.5, status="Analyzed", cwe="CWE-787"):
    return {"cve": {"id": cid, "vulnStatus": status, "published": "2020-01-01T00:00:00", "lastModified": "x",
                    "descriptions": [{"lang": "en", "value": f"{cid} summary"}],
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                        "baseScore": score, "vectorString": "CVSS:3.1/AV:N", "baseSeverity": "HIGH"}}]},
                    "weaknesses": [{"description": [{"value": cwe}]}],
                    "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": matches}]}]}}


NVD = {"vulnerabilities": [
    _cve("CVE-2020-0001", [{"vulnerable": True, "criteria": "cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*",
                            "versionStartIncluding": "5.5.0", "versionEndExcluding": "5.5.63"}], 9.8),
    _cve("CVE-2020-0002", [{"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"}], 5.3),
    _cve("CVE-2020-0003", [{"vulnerable": True, "criteria": "cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*"}]),
    _cve("CVE-2020-0004", [{"vulnerable": False, "criteria": "cpe:2.3:a:oracle:mysql:5.5.62:*:*:*:*:*:*:*"}]),
    _cve("CVE-2020-0005", [{"vulnerable": True, "criteria": "cpe:2.3:a:oracle:mysql:5.5.62:*:*:*:*:*:*:*"}],
         status="Rejected"),
    _cve("CVE-2020-0006", [{"vulnerable": True, "criteria": "cpe:2.3:a:mysql:mysql:*:*:*:*:*:*:*:*",
                            "versionEndIncluding": "5.5.62"}], 6.5),
]}
KEV = {"vulnerabilities": [{"cveID": "CVE-2020-0006", "dateAdded": "2024-01-02",
                            "knownRansomwareCampaignUse": "Known", "vulnerabilityName": "MySQL bug"}]}
EPSS = "#model_version:v1,score_date:2026-12-02\ncve,epss,percentile\nCVE-2020-0001,0.97,0.999\nCVE-2020-0002,0.01,0.2\n"


@pytest.fixture
def db(tmp_path):
    d = VulnDB(tmp_path / "vulndb.sqlite")
    assert d.import_nvd(gzip.compress(json.dumps(NVD).encode()), origin="nvd-2020") == 5      # rejected skipped
    assert d.import_kev(json.dumps(KEV).encode()) == 1
    assert d.import_epss(gzip.compress(EPSS.encode())) == 2
    yield d
    d.close()


def test_import_keeps_only_vulnerable_matches_and_records_snapshots(db):
    st = db.status()
    assert st["cve"] == 5 and st["cpe_match"] == 4 and st["kev"] == 1 and st["epss"] == 2
    assert set(st["snapshots"]) == {"nvd-2020", "kev", "epss"} and len(st["snapshots"]["kev"]["sha256"]) == 64
    info = db.info("CVE-2020-0006")
    assert info.kev and info.ransomware == "Known" and info.cvss == 6.5 and info.cwe == "CWE-787"
    assert db.info("CVE-2020-0001").epss == 0.97


def test_reimport_replaces_a_cves_ranges(db):
    newer = {"vulnerabilities": [_cve("CVE-2020-0001", [{"vulnerable": True,
             "criteria": "cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*", "versionEndExcluding": "5.5.10"}], 9.8)]}
    db.import_nvd(json.dumps(newer).encode(), origin="nvd-modified")
    assert [r.end_excl for r in db.candidates(["oracle:mysql"]) if r.cve == "CVE-2020-0001"] == ["5.5.10"]


def test_matcher_finds_ranges_exact_versions_and_aliases(db):
    svcs = [Service("10.0.0.5", 3306, name="mysql", product="MySQL", version="5.5.62",
                    cpe=["cpe:/a:mysql:mysql:5.5.62"]),
            Service("10.0.0.5", 22, name="ssh", product="OpenSSH", version="8.9p1 Ubuntu 3",
                    cpe=["cpe:/a:openbsd:openssh:8.9p1", "cpe:/o:linux:linux_kernel"]),
            Service("10.0.0.6", 3306, product="MySQL", version="5.5.70", cpe=["cpe:/a:mysql:mysql"])]
    found = CveMatcher(db).match(svcs)
    by: dict[tuple, list[str]] = {}
    for f in found:
        by.setdefault((f.address, f.port), []).append(f.rule_id)
    # KEV first, then EPSS, then CVSS; "every version" entries (0003) never match on version alone
    assert by[("10.0.0.5", 3306)] == ["CVE-2020-0006", "CVE-2020-0001"]
    assert by[("10.0.0.5", 22)] == ["CVE-2020-0002"]
    assert ("10.0.0.6", 3306) not in by                                         # 5.5.70: patched
    mysql = next(f for f in found if f.rule_id == "CVE-2020-0006")
    assert mysql.scanner == "cve-matcher" and mysql.confidence == 0.4 and mysql.data["kev"]
    assert "backport" in mysql.description and mysql.cpe == "cpe:/a:mysql:mysql:5.5.62"
    assert mysql.data["matches_for_service"] == 2


def test_mariadb_is_matched_on_its_real_version(db):
    """It reports "5.5.5-10.4.25": read as 5.5.5 it would match ten-year-old CVEs."""
    found = CveMatcher(db).match([Service("10.0.0.5", 3306, cpe=["cpe:/a:mysql:mysql:5.5.5-10.4.25"])])
    assert found == []
    assert CveMatcher(db).match([Service("10.0.0.5", 3306, cpe=["cpe:/a:mysql:mysql:5.5.5"])]) != []


def test_matcher_caps_noisy_services(db):
    capped = CveMatcher(db, max_per_service=1).match([Service("10.0.0.5", 3306, cpe=["cpe:/a:mysql:mysql:5.5.62"])])
    assert [f.rule_id for f in capped] == ["CVE-2020-0006"]


def test_an_empty_database_says_so_instead_of_finding_nothing(tmp_path):
    with pytest.raises(RuntimeError, match="autopwn data update"):
        CveMatcher(VulnDB(tmp_path / "empty.sqlite")).match([Service("10.0.0.5", 22, cpe=["cpe:/a:openbsd:openssh:8.9p1"])])


def test_update_from_a_folder_and_with_a_fetcher(tmp_path):
    folder = tmp_path / "feeds"
    folder.mkdir()
    (folder / "nvdcve-2.0-2020.json.gz").write_bytes(gzip.compress(json.dumps(NVD).encode()))
    (folder / "known_exploited_vulnerabilities.json").write_text(json.dumps(KEV))
    d = VulnDB(tmp_path / "v.sqlite")
    done = update(d, nvd_years=[2020], epss=False, source_dir=folder)
    assert done == {"nvd-2020": 5, "nvd-modified": "missing", "kev": 1}
    fetched = []
    done = update(d, nvd=False, kev=False, fetcher=lambda url: fetched.append(url) or gzip.compress(EPSS.encode()))
    assert done == {"epss": 2} and fetched[0].endswith(".csv.gz")


def test_cli_updates_from_a_folder_and_shows_the_status(tmp_path, monkeypatch, capsys):
    folder = tmp_path / "feeds"
    folder.mkdir()
    (folder / "nvdcve-2.0-2020.json.gz").write_bytes(gzip.compress(json.dumps(NVD).encode()))
    monkeypatch.setenv("AUTOPWN_DATA_DIR", str(tmp_path))
    assert main(["data", "update", "--years", "2020", "--from", str(folder)]) == 0
    assert "nvd-2020: 5" in (out := capsys.readouterr().out) and "kev: missing" in out
    assert main(["data", "status"]) == 0 and "CVEs 5" in capsys.readouterr().out


FEEDS = os.environ.get("AUTOPWN_FEEDS_DIR")


@pytest.mark.skipif(not FEEDS, reason="set AUTOPWN_FEEDS_DIR to import real feed files")
def test_real_feeds_import(tmp_path):
    d = VulnDB(tmp_path / "real.sqlite")
    folder = Path(FEEDS)
    if (nvd := folder / "nvd2002.json.gz").is_file():
        assert d.import_nvd(nvd.read_bytes()) > 5000
        hit = CveMatcher(d).match([Service("10.0.0.9", 25, cpe=["cpe:/a:eric_allman:sendmail:5.58"])])
        assert "CVE-1999-0095" in {f.rule_id for f in hit}
    if (kev := folder / "kev.json").is_file():
        assert d.import_kev(kev.read_bytes()) > 1000
    if (epss := folder / "epss.csv.gz").is_file():
        assert d.import_epss(epss.read_bytes()) > 100_000


def test_cpe_keeps_apache_httpd_alongside_http_server():
    assert parse("cpe:/a:apache:httpd:2.4.50").candidates() == ("apache:httpd", "apache:http_server")


def test_vulndb_rejects_gzip_bomb(tmp_path, monkeypatch):
    from autopwn.vulndb import store

    assert store.MAX_DECOMPRESSED_BYTES == 512 * 1024 * 1024
    monkeypatch.setattr(store, "MAX_DECOMPRESSED_BYTES", 1024)
    bomb = gzip.compress(b"x" * 4096)
    d = VulnDB(tmp_path / "bomb.sqlite")
    try:
        with pytest.raises(ValueError, match="limit|size|exceed"):
            d.import_nvd(bomb)
        with pytest.raises(ValueError, match="limit|size|exceed"):
            d.import_epss(bomb)
    finally:
        d.close()


def test_feeds_reject_non_https_and_drop_final_retry_sleep(monkeypatch):
    import httpx

    from autopwn.vulndb import feeds

    sleeps: list[float] = []
    monkeypatch.setattr(feeds.time, "sleep", sleeps.append)

    with pytest.raises(ValueError, match="HTTPS"):
        feeds.fetch("http://nvd.nist.gov/feed.json.gz", retries=3)
    assert sleeps == []

    def boom(self, url):
        raise httpx.ConnectError("down")

    monkeypatch.setattr(httpx.Client, "get", boom)
    with pytest.raises(RuntimeError, match="could not download"):
        feeds.fetch("https://nvd.nist.gov/feed.json.gz", retries=3)
    assert sleeps == [1, 2]


def test_matcher_batches_infos_without_n_plus_one(db, monkeypatch):
    single_calls = 0
    batch_calls = 0
    orig_info = db.info
    orig_infos = db.infos

    def count_info(cid):
        nonlocal single_calls
        single_calls += 1
        return orig_info(cid)

    def count_infos(cids):
        nonlocal batch_calls
        batch_calls += 1
        return orig_infos(cids)

    monkeypatch.setattr(db, "info", count_info)
    monkeypatch.setattr(db, "infos", count_infos)
    found = CveMatcher(db).match([Service("10.0.0.5", 3306, cpe=["cpe:/a:mysql:mysql:5.5.62"])])
    assert len(found) == 2
    assert single_calls == 0 and batch_calls == 1
