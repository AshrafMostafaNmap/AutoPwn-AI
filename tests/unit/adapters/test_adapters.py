"""Each scanner is one class (rule B2); running, timeouts, pace and failures are common. Binaries are simulated."""
from __future__ import annotations

import json

import pytest

from autopwn.adapters import ADAPTERS, AdapterJob, ScannerAdapter, get, nuclei, register, runner
from autopwn.adapters import nmap as nmap_module
from autopwn.adapters.base import failure_text
from autopwn.adapters.runner import CommandResult
from autopwn.domain import Limits, profile_named


class Sim:
    """What each binary prints, and how it was called."""

    def __init__(self):
        self.calls: list[dict] = []
        self.results: dict[str, dict] = {}

    def run(self, binary, args, **kw):
        self.calls.append({"binary": binary, "args": list(args), **kw})
        return CommandResult(**{"ok": True, "binary": binary, "argv": [binary, *args], **self.results.get(binary, {})})

    def says(self, binary, stdout="", **kw):
        self.results[binary] = {"stdout": stdout, **kw}

    @property
    def args(self):
        return self.calls[-1]["args"]

    def opt(self, flag):
        return self.args[self.args.index(flag) + 1]


@pytest.fixture
def sim(monkeypatch):
    s = Sim()
    monkeypatch.setattr(runner, "run", s.run)
    monkeypatch.setattr(runner, "which", lambda b: f"/usr/bin/{b}")
    monkeypatch.setattr(nuclei, "has_templates", lambda: True)
    monkeypatch.setattr(nmap_module, "raw_sockets", lambda: (False, []))
    return s


def test_registry_holds_every_scanner_once():
    assert set(ADAPTERS) == {
        "nmap", "nmap-discovery", "nse", "nuclei", "openvas",
        "subfinder", "dnsx", "gau", "httpx", "katana", "ffuf", "tlsx",
    }
    with pytest.raises(ValueError, match="duplicate"):
        register(type(get("nmap")))


def test_an_adapter_without_a_known_timeout_is_refused():
    with pytest.raises(ValueError, match="rule B1"):
        register(type("NoTimeout", (ScannerAdapter,), {"name": "x", "timeout_key": "forever"}))


@pytest.mark.parametrize("name", ["nmap", "nmap-discovery", "nse", "nuclei"])
@pytest.mark.parametrize("target", ["-x", "--script=evil", "10.0.0.5 -oN /tmp/x", "10.0.0.5\n8.8.8.8", ""])
def test_a_target_that_looks_like_an_option_is_refused(sim, name, target):
    """A9: whatever checked the target before, it never reaches a command line."""
    res = get(name).run(AdapterJob(["10.0.0.5", target]))
    assert "refused target" in res.error and sim.calls == []


def test_targets_come_after_the_end_of_options(sim):
    for name in ("nmap", "nmap-discovery", "nse"):
        get(name).run(AdapterJob(["10.0.0.5", "10.0.0.6"]))
        assert sim.args[-5:] == ["-oX", "-", "--", "10.0.0.5", "10.0.0.6"]


def test_run_passes_timeout_pace_and_cancel(sim):
    quiet = Limits(profile_named("quiet"))
    stop = lambda: False  # noqa: E731
    get("nuclei").run(AdapterJob(["http://10.0.0.5", "http://10.0.0.6"]), quiet, cancelled=stop)
    call = sim.calls[-1]
    assert call["timeout"] >= quiet.timeout("nuclei") and call["input_text"] == "http://10.0.0.5\nhttp://10.0.0.6\n"
    assert sim.opt("-rl") == "4" and call["cancelled"] is stop          # 2 per second for each of 2 hosts


def test_missing_and_failing_scanners_are_reported_not_raised(sim, monkeypatch):
    sim.says("nmap", ok=False, returncode=2, stderr="note\nboom: bad flag\n")
    res = get("nmap").run(AdapterJob(["10.0.0.5"]))
    assert not res.ok and res.error == "nmap failed: boom: bad flag"
    monkeypatch.setattr(runner, "which", lambda b: None)
    res = get("nmap").run(AdapterJob(["10.0.0.5"]))
    assert res.skipped == "not installed" and not res.error


GIT = {"template-id": "git-config", "matched-at": "http://10.0.0.5/.git/config", "host": "10.0.0.5",
       "info": {"name": "Git Config", "severity": "medium",
                "classification": {"cwe-id": ["cwe-200"], "cve-id": ["cve-2020-0001"], "cvss-score": 5.3}},
       "request": "GET /.git/config", "response": "200 OK"}


def test_nuclei_groups_matches_into_observations(sim):
    sim.says("nuclei", "\n".join(json.dumps({**GIT, "matcher-name": m}) for m in ("word", "status", "word")) + "\n")
    (o,) = get("nuclei").run(AdapterJob(["http://10.0.0.5"], {"tags": ["cve"]})).findings
    assert (o.scanner, o.rule_id, o.address, o.port, o.cwe, o.cve, o.cvss) == (
        "nuclei", "git-config", "10.0.0.5", 80, "CWE-200", ["CVE-2020-0001"], 5.3)
    assert o.data["matchers"] == ["word", "status"] and o.url == "http://10.0.0.5/.git/config"
    assert sim.opt("-tags") == "cve" and "dos" in sim.opt("-etags")


def test_nuclei_stays_on_the_target(sim):
    """No redirect to another host, no callback server on the internet, no update check."""
    get("nuclei").run(AdapterJob(["http://10.0.0.5"]))
    assert {"-fhr", "-ni", "-duc"} <= set(sim.args)


def test_nuclei_never_guesses_passwords_or_risks_the_service(sim):
    get("nuclei").run(AdapterJob(["10.0.0.5:22"], dict(nuclei.NETWORK)))
    assert {"dos", "intrusive", "bruteforce", "default-login", "fuzz"} <= set(sim.opt("-etags").split(","))


def test_nuclei_without_templates_does_not_run(sim, monkeypatch):
    monkeypatch.setattr(nuclei, "has_templates", lambda: False)
    assert "no templates" in get("nuclei").run(AdapterJob(["http://10.0.0.5"])).error and sim.calls == []


def test_nuclei_works_host_by_host_with_short_requests_and_statistics(sim):
    get("nuclei").run(AdapterJob(["http://10.0.0.5", "http://10.0.0.6", "http://10.0.0.7"]))
    assert [sim.opt(f) for f in ("-ss", "-mhe", "-retries", "-timeout", "-si")] == ["host-spray", "5", "1", "5", "60"]
    assert sim.opt("-rl") == "15" and sim.opt("-bs") == "3"              # balanced: 5 per second for each of 3 hosts


def test_nuclei_jobs_never_mix_web_and_network_targets():
    runs = nuclei.jobs(["http://10.0.0.5", "http://10.0.0.5"], ["10.0.0.5:22", "[fd00::5]:3306"])
    assert runs["nuclei[web]"].targets == ["http://10.0.0.5"] and runs["nuclei[web]"].options["protocols"] == "http"
    assert runs["nuclei[network]"].options == {"protocols": "tcp,ssl,javascript", "tags": "network,cve"}
    assert list(nuclei.jobs([], ["10.0.0.5:22"])) == ["nuclei[network]"]


def test_nuclei_timeout_follows_the_job_size():
    def seconds(count, **options):
        return get("nuclei").timeout(AdapterJob([f"h{i}" for i in range(count)], options), Limits())
    assert seconds(1, **nuclei.NETWORK) == 900 and 900 < seconds(1, **nuclei.WEB) < seconds(100, tags="cve") == 7200
    assert seconds(1, ids=["git-config"]) == 900


def test_nuclei_results_carry_their_port_and_address():
    assert nuclei.port_of({"port": "6379"}, "10.0.0.5:6379") == 6379
    assert nuclei.port_of({}, "10.0.0.5:6379") == 6379 and nuclei.port_of({}, "[fd00::5]:22") == 22
    assert nuclei.port_of({}, "https://10.0.0.5/x") == 443 and nuclei.port_of({}, "http://10.0.0.5:8080/") == 8080
    assert nuclei.port_of({}, "10.0.0.5") is None
    assert nuclei.address_of({}, "http://10.0.0.5:8080/x") == "10.0.0.5"
    assert nuclei.address_of({"ip": "10.0.0.5"}, "not a place") == "10.0.0.5"


STATS = ('{"duration":"0:15:00","errors":"211","hosts":"2","matched":"0","percent":"14","requests":"3500",'
         '"rps":"5","templates":"7637","total":"25308"}')
STOPPED = {"ok": False, "timed_out": True, "error": "timed out after 900 s"}


def test_a_timed_out_scanner_keeps_what_it_found(sim):
    """B6. The last line was cut in half by the stop."""
    sim.says("nuclei", json.dumps(GIT) + "\n" + json.dumps(GIT)[:40], **STOPPED)
    res = get("nuclei").run(AdapterJob(["http://10.0.0.5"]))
    assert res.ok and len(res.findings) == 1 and res.partial == "timed out after 900 s, kept 1 result(s)"
    sim.says("nuclei", **STOPPED)
    assert get("nuclei").run(AdapterJob(["http://10.0.0.5"])).error == "nuclei failed: timed out after 900 s"


def test_a_timed_out_nuclei_says_how_far_it_got(sim):
    sim.says("nuclei", stderr="[INF] loading\n" + STATS + "\n", **STOPPED)
    res = get("nuclei").run(AdapterJob(["http://10.0.0.5"]))
    assert res.ok and res.partial.endswith("kept 0 result(s), 14% done (3500 of 25308 requests, 211 errors)")


def test_failure_text_skips_statistics_lines():
    res = CommandResult(False, "nuclei", returncode=2, stderr="[FTL] could not read templates\n" + STATS + "\n")
    assert failure_text(res) == "nuclei failed: [FTL] could not read templates"
    assert failure_text(CommandResult(False, "nmap", returncode=2)) == "nmap failed: exit 2"


HOST = """<host><status state="up" reason="user-set"/><address addr="10.0.0.5" addrtype="ipv4"/>
<ports>
 <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>
  <service name="ssh" product="OpenSSH" version="8.9p1" method="probed" conf="10">
   <cpe>cpe:/a:openbsd:openssh:8.9p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port>
 <port protocol="tcp" portid="25"><state state="closed" reason="conn-refused"/><service name="smtp"/></port>
 <port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/></port>
</ports></host>"""


def test_nmap_reads_open_services_from_xml(sim):
    sim.says("nmap", f"<nmaprun>{HOST}</nmaprun>")
    ssh, web = get("nmap").run(AdapterJob(["10.0.0.5"], {"ports": [443, 22, 25]})).services
    assert (ssh.address, ssh.port, ssh.name, ssh.product, ssh.version, ssh.source) == (
        "10.0.0.5", 22, "ssh", "OpenSSH", "8.9p1", "nmap")
    assert ssh.cpe == ["cpe:/a:openbsd:openssh:8.9p1", "cpe:/o:linux:linux_kernel"] and web.name == "https"
    assert sim.opt("-p") == "22,25,443" and sim.args[0] == "-sT"


def test_a_stopped_nmap_keeps_the_hosts_it_finished(sim):
    sim.says("nmap", f"<nmaprun>{HOST}<host><status state=", **STOPPED)
    res = get("nmap").run(AdapterJob(["10.0.0.5", "10.0.0.6"]))
    assert res.ok and len(res.services) == 2 and "kept 2" in res.partial
    sim.says("nmap", f"<nmaprun>{HOST}<host>")                             # it was not stopped: the output is broken
    assert "unreadable nmap XML" in get("nmap").run(AdapterJob(["10.0.0.5"])).error


def test_nmap_uses_raw_sockets_when_it_may(sim, monkeypatch):
    monkeypatch.setattr(nmap_module, "raw_sockets", lambda: (True, ["--privileged"]))
    get("nmap").run(AdapterJob(["10.0.0.5"]), Limits(profile_named("quiet")))
    assert sim.args[:2] == ["-sS", "--privileged"] and "-T2" in sim.args and sim.opt("--top-ports") == "1000"


def test_every_port_profile_scans_with_dash_p(sim):
    sim.says("nmap", "<nmaprun></nmaprun>")
    get("nmap").run(AdapterJob(["10.0.0.5"], {"ports": "all"}))
    assert "-p-" in sim.args                                            # the whole range, not a hardcoded 1-1024


def test_a_scan_of_every_port_gets_the_time_it_needs():
    limits = Limits()
    nmap = get("nmap")
    assert nmap.timeout(AdapterJob(["10.0.0.5"]), limits) == limits.timeout("nmap")
    assert nmap.timeout(AdapterJob(["10.0.0.5"], {"ports": "all"}), limits) > 65535 / limits.profile.port_rate
    assert nmap.timeout(AdapterJob(["10.0.0.5"], {"ports": "all"}), Limits(overrides=(("nmap", 60.0),))) == 60


def test_discovery_reads_live_hosts(sim):
    sim.says("nmap", """<nmaprun>
<host><status state="up" reason="arp-response"/><address addr="10.0.0.20" addrtype="ipv4"/>
 <address addr="02:42:AC:11:00:14" addrtype="mac" vendor="Docker"/></host>
<host><status state="up" reason="conn-refused"/><address addr="10.0.0.5" addrtype="ipv4"/></host>
<host><status state="down" reason="no-response"/><address addr="10.0.0.6" addrtype="ipv4"/></host></nmaprun>""")
    res = get("nmap-discovery").run(AdapterJob(["10.0.0.0/24"]))
    assert [(a.address, a.sources, a.mac) for a in res.assets] == [
        ("10.0.0.20", ["arp"], "02:42:AC:11:00:14"), ("10.0.0.5", ["tcp"], "")]
    assert sim.args[:2] == ["-sn", "-n"]


def test_passive_sources(sim):
    get("subfinder").run(AdapterJob(["app.lab"]))
    assert sim.args[:2] == ["-d", "app.lab"]
    get("dnsx").run(AdapterJob(["http://app.lab/login", "api.app.lab"]))
    assert sim.calls[-1]["input_text"] == "app.lab\napi.app.lab\n"
    sim.says("gau", "https://a.lab/x?id=1\nnot a url\nhttps://a.lab/x?id=1\nhttp://a.lab/y\n")
    assert [r["url"] for r in get("gau").run(AdapterJob(["a.lab"])).rows] == ["https://a.lab/x?id=1", "http://a.lab/y"]


def test_subfinder_rejects_invalid_target_and_nmap_parses_comma_ports(sim):
    with pytest.raises(ValueError):
        get("subfinder").build_argv(AdapterJob(["-silent"]), Limits())
    with pytest.raises(ValueError):
        get("subfinder").build_argv(AdapterJob(["bad host name"]), Limits())
    assert nmap_module.port_spec(AdapterJob(["10.0.0.5"], {"ports": "443,80,80"}), top=100) == ["-p", "80,443"]
    with pytest.raises(ValueError):
        nmap_module.port_spec(AdapterJob(["10.0.0.5"], {"ports": "80,99999"}), top=100)


@pytest.mark.parametrize("bad_target", ["-threads", "http://a.lab", "a.lab/path", "bad host", "10.0.0.5"])
def test_gau_rejects_non_domain_target(bad_target):
    with pytest.raises(ValueError, match="target|domain"):
        get("gau").build_argv(AdapterJob([bad_target]), Limits())
