"""The stages one by one, with simulated scanners."""
from __future__ import annotations

import json

import pytest

from autopwn.adapters import httpx as httpx_adapter
from autopwn.adapters import katana, nmap, nuclei, runner, tlsx
from autopwn.adapters.runner import CommandResult
from autopwn.domain import (
    Asset,
    Criticality,
    Exposure,
    Finding,
    Observation,
    RulesOfEngagement,
    RunStatus,
    Scan,
    Service,
)
from autopwn.domain.vault import Vault
from autopwn.pipeline import run_stage
from autopwn.pipeline.stages.discovery import DiscoveryStage
from autopwn.pipeline.stages.enumeration import EnumerationStage
from autopwn.pipeline.stages.evidence import EvidenceStage
from autopwn.pipeline.stages.normalize import NormalizeStage, normalize
from autopwn.pipeline.stages.risk import RiskStage
from autopwn.pipeline.stages.scope import ScopeStage
from autopwn.pipeline.stages.vulnscan import VulnScanStage, http_url


@pytest.fixture
def sim(monkeypatch):
    """calls: (binary, args, stdin, vault). out[binary]: what it prints."""
    calls, out = [], {}

    def run(binary, args, **kw):
        calls.append((binary, list(args), kw.get("input_text"), kw.get("vault")))
        return CommandResult(True, binary, [binary, *args], 0, out.get(binary, ""))
    monkeypatch.setattr(runner, "run", run)
    monkeypatch.setattr(runner, "which", lambda b: b)
    monkeypatch.setattr(nuclei, "has_templates", lambda: True)
    monkeypatch.setattr(nmap, "raw_sockets", lambda: (False, []))
    return calls, out


def opt(args, flag):
    return args[args.index(flag) + 1]


# ── 1 scope, 2 discovery, 3 enumeration ──

def test_scope_splits_ranges_around_exclusions_and_notes_refusals(make_ctx):
    run, out = run_stage(ScopeStage(), ["10.0.0.0/30", "8.8.8.8"], make_ctx(["10.0.0.0/30"], ["10.0.0.1"]))
    assert run.status is RunStatus.COMPLETED and "8.8.8.8 is not in the lab's scope" in run.note
    assert "10.0.0.2/31" in out.items and not any(i.startswith("10.0.0.1") for i in out.items)


def test_a_broken_scope_fails(make_ctx):
    run, _ = run_stage(ScopeStage(), ["10.0.0.5"], make_ctx(["10.0.0.0/24", "router.lab"]))
    assert run.status is RunStatus.FAILED and "router.lab" in run.error


def test_discovery_sorts_hosts_and_drops_what_is_out_of_scope(sim, make_ctx):
    calls, out = sim
    out["nmap"] = "<nmaprun>" + "".join(
        f'<host><status state="up" reason="echo-reply"/><address addr="{a}" addrtype="ipv4"/></host>'
        for a in ("10.0.0.20", "10.0.0.5", "8.8.8.8")) + "</nmaprun>"
    run, found = run_stage(DiscoveryStage(), ["10.0.0.0/25", "8.8.8.8"], make_ctx(out_of_scope=["10.0.0.129"]))
    assert [a.address for a in found.items] == ["10.0.0.5", "10.0.0.20"] and run.adapters == {"nmap-discovery": "completed"}
    assert calls[-1][1][-2:] == ["--", "10.0.0.0/25"]


def test_enumeration_runs_the_profile_ports_then_the_extra_ones(sim, make_ctx):
    calls, out = sim
    out["nmap"] = """<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
      <port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/></port></ports></host></nmaprun>"""
    run, found = run_stage(EnumerationStage(), [Asset("10.0.0.5"), Asset("10.0.0.1"), "8.8.8.8"], make_ctx(profile="quiet"))
    assert run.adapters == {"nmap": "completed", "nmap, extra ports": "completed"}
    assert [(s.address, s.port) for s in found.items] == [("10.0.0.5", 6379)]           # seen twice, kept once
    first, extra = calls[0][1], calls[1][1]
    assert opt(first, "--top-ports") == "100" and "6379" in opt(extra, "-p").split(",") and "-T2" in extra
    assert first[-2:] == ["--", "10.0.0.5"]                                             # .1 is excluded, 8.8.8.8 outside


def test_hosts_go_to_nmap_in_batches(sim, make_ctx):
    calls, _ = sim
    run, _ = run_stage(EnumerationStage(), [f"10.0.0.{i}" for i in range(2, 22)], make_ctx())
    assert [len([a for a in c[1] if a.startswith("10.0.0.")]) for c in calls] == [16, 4, 16, 4]
    assert set(run.adapters) == {"nmap 1/2", "nmap 2/2", "nmap, extra ports 1/2", "nmap, extra ports 2/2"}


# ── 4 vulnerability scan ──

@pytest.mark.parametrize("service,url", [
    (Service("10.0.0.5", 80, name="http"), "http://10.0.0.5"), (Service("10.0.0.5", 443, name="https"), "https://10.0.0.5"),
    (Service("10.0.0.5", 8443), "https://10.0.0.5:8443"), (Service("10.0.0.5", 8080, name="http-proxy"), "http://10.0.0.5:8080"),
    (Service("fd00::5", 80, name="http"), "http://[fd00::5]"), (Service("10.0.0.5", 22, name="ssh"), ""),
    (Service("10.0.0.5", 80, "udp", name="http"), ""), (Service("10.0.0.5", 8080, name="ajp13"), "")])
def test_http_url(service, url):
    assert http_url(service) == url


SERVICES = [Service("10.0.0.5", 80, name="http"), Service("10.0.0.6", 443, name="https"), Service("10.0.0.5", 22, name="ssh"),
            Service("8.8.8.8", 80, name="http")]


def test_no_template_meets_a_port_that_cannot_speak_its_protocol(sim, make_ctx):
    calls, _ = sim
    run, _ = run_stage(VulnScanStage(), SERVICES, make_ctx())
    assert run.adapters == {
        "httpx": "completed", "katana": "completed", "tlsx": "completed",
        "nuclei[web]": "completed", "nuclei[network]": "completed", "nse": "completed",
        "openvas": "skipped: not configured",
    }
    by_bin = [(b, args, stdin) for b, args, stdin, _ in calls]
    assert [b for b, _, _ in by_bin] == ["httpx", "katana", "tlsx", "nuclei", "nuclei", "nmap"]
    assert by_bin[0][2] == "http://10.0.0.5\nhttps://10.0.0.6\n"
    assert by_bin[1][2] == "http://10.0.0.5\nhttps://10.0.0.6\n"
    assert by_bin[2][2] == "10.0.0.6:443\n"
    _, web, urls = by_bin[3]
    _, network, others = by_bin[4]
    _, nse, _ = by_bin[5]
    assert urls == "http://10.0.0.5\nhttps://10.0.0.6\n" and others == "10.0.0.5:22\n"
    assert opt(web, "-pt") == "http" and opt(web, "-severity") == "low,medium,high,critical"
    assert opt(network, "-pt") == "tcp,ssl,javascript" and "-severity" not in network
    assert opt(nse, "-p") == "22,80,443" and nse[-3:] == ["--", "10.0.0.5", "10.0.0.6"]


def test_web_technique_runs_httpx_katana_tlsx_and_proxied_nuclei_only(sim, make_ctx):
    calls, out = sim
    vault = Vault()
    proxy_tok = vault.tokenize("http://scan-1:deadbeef@proxy:8080", kind="proxy")
    out["httpx"] = "\n".join([
        json.dumps({"url": "http://10.0.0.5", "status_code": 200, "title": "Home", "tech": ["nginx"]}),
        json.dumps({"url": "https://evil.example/steal", "status_code": 200}),
    ])
    out["katana"] = json.dumps({"request": {"method": "GET", "endpoint": "http://10.0.0.5/api/orders"}})
    out["tlsx"] = json.dumps({"host": "10.0.0.6", "ip": "10.0.0.6", "port": "443", "self_signed": True, "tls_version": "tls11"})
    scan = Scan("s-web", targets=["10.0.0.0/24"], techniques=["web"])
    ctx = make_ctx(scan=scan, proxy_url=proxy_tok, proxy_vault=vault)
    run, stage_out = run_stage(VulnScanStage(), SERVICES, ctx)
    assert run.status is RunStatus.COMPLETED
    assert list(run.adapters) == ["httpx", "katana", "tlsx", "nuclei[web]"]
    assert [c[0] for c in calls] == ["httpx", "katana", "tlsx", "nuclei"]
    # Proxy token is forwarded along with its vault to httpx, katana, and nuclei[web], never raw secrets.
    assert opt(calls[0][1], "-http-proxy") == proxy_tok and "-nfs" in calls[0][1] and calls[0][3] is vault
    assert opt(calls[1][1], "-proxy") == proxy_tok and calls[1][3] is vault
    assert opt(calls[3][1], "-proxy") == proxy_tok and calls[3][3] is vault
    # Out-of-scope redirect returned by httpx never reaches katana or nuclei[web].
    assert calls[1][2] == "http://10.0.0.5\n" and "evil.example" not in calls[1][2]
    assert calls[3][2] == "http://10.0.0.5\n" and "evil.example" not in calls[3][2]
    # tlsx findings are included in stage output and httpx/katana summaries stored as evidence.
    assert {o.rule_id for o in stage_out.items} >= {"tlsx:self-signed-cert", "tlsx:weak-tls-version"}
    assert {e.kind for e in ctx.collected} >= {"web_probe", "web_crawl"}
    assert all("deadbeef" not in e.command for e in ctx.collected)


def test_vuln_scan_without_web_skips_web_pipeline(sim, make_ctx):
    calls, _ = sim
    scan = Scan("s-vuln", targets=["10.0.0.0/24"], techniques=["vuln_scan"])
    ctx = make_ctx(scan=scan, roe=RulesOfEngagement(allowed=["vuln_scan"]))
    run, _ = run_stage(VulnScanStage(), SERVICES, ctx)
    assert [c[0] for c in calls] == ["nuclei", "nuclei", "nmap"]
    assert set(run.adapters) == {"nuclei[web]", "nuclei[network]", "nse", "openvas"}
    assert "-proxy" not in calls[0][1]
    assert httpx_adapter.HttpxAdapter.name not in run.adapters
    assert katana.KatanaAdapter.name not in run.adapters
    assert tlsx.TlsxAdapter.name not in run.adapters


def test_web_technique_is_skipped_when_roe_forbids_web(sim, make_ctx):
    calls, _ = sim
    scan = Scan("s-web-no", targets=["10.0.0.0/24"], techniques=["web"])
    ctx = make_ctx(scan=scan, roe=RulesOfEngagement(allowed=["vuln_scan"]))
    run, _ = run_stage(VulnScanStage(), SERVICES, ctx)
    assert run.status is RunStatus.SKIPPED and "web" in run.note and calls == []


def test_web_skips_katana_and_nuclei_when_httpx_only_sees_out_of_scope(sim, make_ctx):
    calls, out = sim
    out["httpx"] = json.dumps({"url": "https://evil.example/redirect?token=abc123secretvalue", "status_code": 200})
    scan = Scan("s-web-oos", targets=["10.0.0.0/24"], techniques=["web"])
    ctx = make_ctx(scan=scan)
    run, _ = run_stage(VulnScanStage(), SERVICES, ctx)
    assert [c[0] for c in calls] == ["httpx", "tlsx"]
    assert run.adapters["katana"].startswith("skipped:")
    assert run.adapters["nuclei[web]"].startswith("skipped:")
    probe_ev = next(e for e in ctx.collected if e.kind == "web_probe")
    assert b"abc123secretvalue" not in ctx.files[probe_ev.sha256]


def test_completed_scanners_accepts_present_nuclei_legs_with_clean_httpx():
    from autopwn.db.findings import completed_scanners

    assert "nuclei" in completed_scanners({"nuclei[web]": "completed", "httpx": "completed"})
    assert "nuclei" not in completed_scanners({
        "nuclei[web]": "completed", "nuclei[network]": "partial: timeout", "httpx": "completed",
    })
    assert "nuclei" not in completed_scanners({
        "nuclei[web]": "completed", "nuclei[network]": "completed", "httpx": "partial: timeout",
    })
    assert "nuclei" in completed_scanners({
        "nuclei[web]": "completed", "nuclei[network]": "completed", "httpx": "completed",
    })


def test_the_cve_matcher_adds_to_the_scanners_and_its_failure_is_contained(sim, make_ctx):
    class Matcher:
        name = "cve-matcher"

        def match(self, services):
            return [Observation("cve-matcher", "CVE-2020-1", "x", services[0].address)]

    class Broken(Matcher):
        def match(self, services):
            raise RuntimeError("no vulnerability data yet")
    run, out = run_stage(VulnScanStage(Matcher()), SERVICES, make_ctx())
    assert run.adapters["cve-matcher"] == "completed" and len(out.items) == 1
    run, _ = run_stage(VulnScanStage(Broken()), SERVICES, make_ctx())
    assert run.status is RunStatus.PARTIAL and run.adapters["cve-matcher"] == "failed: no vulnerability data yet"


# ── 5 normalization ──

def obs(scanner, rule, title="t", **kw):
    return Observation(scanner, rule, title, **{"address": "10.0.0.5", "severity": "medium", **kw})


def test_the_same_cve_from_three_scanners_is_one_finding():
    cve = {"port": 80, "cve": ["CVE-2021-23017"]}
    (f,) = normalize([
        obs("cve-matcher", "CVE-2021-23017", "nginx 1.18.0: CVE-2021-23017", cvss=7.7, cvss_vector="CVSS:3.1/X", confidence=0.4, **cve),
        obs("openvas", "1.3.6.1.4.1.25623.1.0.117527", "nginx 1-byte Memory Overwrite", cvss=7.5, confidence=0.8,
            remediation="Update to 1.20.1", **cve),
        obs("nuclei", "CVE-2021-23017", "nginx resolver", url="http://10.0.0.5", cve=["cve-2021-23017"], severity="high",
            confidence=0.85)])
    assert f.sources == ["cve-matcher", "openvas", "nuclei"] and f.cve == ["CVE-2021-23017"] and len(f.observations) == 3
    assert f.title == "nginx 1-byte Memory Overwrite" and f.port == 80                  # OpenVAS names it best
    assert (f.cvss, f.cvss_vector, f.band.value, f.confidence) == (7.7, "CVSS:3.1/X", "high", 0.85)
    assert f.remediation == "Update to 1.20.1" and f.url == "http://10.0.0.5" and f.verdict is None


def test_equivalent_checks_merge_and_different_places_do_not():
    found = normalize([obs("nse", "nse:ftp-anon:anonymous-ftp-login-allowed", port=21, cvss=5.3),
                       obs("openvas", "1.3.6.1.4.1.25623.1.0.900600", port=21, cvss=6.4),
                       obs("nse", "nse:ftp-anon:x", port=2121, cvss=5.3),
                       obs("nse", "nse:ftp-anon:x", port=21, address="10.0.0.6", cvss=5.3)])
    assert sorted(len(f.observations) for f in found) == [1, 1, 2]
    assert next(f for f in found if len(f.observations) == 2).cvss == 6.4


def test_informational_reports_are_dropped(make_ctx):
    reports = [obs("nuclei", "tech-detect", severity="info", cvss=0.0),
               obs("nuclei", "x", severity="info", cve=["CVE-2020-0001"])]
    run, out = run_stage(NormalizeStage(), reports, make_ctx())
    assert len(out.items) == 1 and run.note == "2 report(s), 1 informational, 1 finding(s)"


# ── 7 risk, 8 evidence ──

def test_risk_uses_the_asset_and_the_lab_and_ranks(make_ctx):
    ctx = make_ctx(criticality={"10.0.0.5": Criticality.LOW}, exposure=Exposure.ISOLATED)
    run, out = run_stage(RiskStage(), [Finding("a", "A", "10.0.0.5", cvss=9.8), Finding("b", "B", "10.0.0.6", cvss=7.0)], ctx)
    assert [(f.title, f.band.value, f.risk_score) for f in out.items] == [("B", "high", 2.8), ("A", "critical", 1.57)]
    assert run.note == "1 critical, 1 high"


def test_every_finding_gets_its_proof_and_a_summary_without_the_raw_response(make_ctx):
    (f,) = normalize([obs("nuclei", "git-config", url="http://10.0.0.5/.git/config",
                          data={"request": "GET /.git/config", "response": "200 OK\npassword=hunter2"})])
    ctx = make_ctx()
    run_stage(EvidenceStage(), [f], ctx)
    (record,) = ctx.sink.evidence
    assert f.evidence == [record.sha256] and record.fingerprint == f.fingerprint
    assert ctx.files[record.sha256] == b"GET /.git/config\n\n200 OK\npassword=hunter2"
    assert record.summary["rule"] == "git-config" and "hunter2" not in json.dumps(record.summary)


def test_normalize_ranks_tlsx_above_cve_matcher():
    (f,) = normalize([
        obs("cve-matcher", "CVE-2020-0001", "Version match title", port=443, cve=["CVE-2020-0001"]),
        obs("tlsx", "tlsx:weak-cipher", "Weak TLS cipher negotiated", port=443, cve=["CVE-2020-0001"]),
    ])
    assert f.title == "Weak TLS cipher negotiated"
