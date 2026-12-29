"""The curated nmap scripts and the rules that read them."""
from __future__ import annotations

import re
import shutil
from pathlib import Path

import pytest

from autopwn.adapters import nmap_xml
from autopwn.adapters.nse import SCRIPTS, findings_from

NSE_XML = """<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="https"/>
 <script id="ssl-heartbleed" output="VULNERABLE: The Heartbleed Bug ...">
  <table key="CVE-2014-0160"><elem key="title">The Heartbleed Bug</elem><elem key="state">VULNERABLE</elem></table></script>
 <script id="ssl-cert" output="Subject: commonName=lab">
  <table key="subject"><elem key="commonName">lab</elem></table><table key="issuer"><elem key="commonName">lab</elem></table>
  <table key="pubkey"><elem key="type">rsa</elem><elem key="bits">1024</elem></table>
  <elem key="sig_algo">sha1WithRSAEncryption</elem>
  <table key="validity"><elem key="notBefore">2019-01-01T00:00:00</elem><elem key="notAfter">2020-01-01T00:00:00</elem></table></script>
</port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/>
 <script id="ssh2-enum-algos" output="...">
  <table key="kex_algorithms"><elem>curve25519-sha256</elem><elem>diffie-hellman-group1-sha1</elem></table>
  <table key="encryption_algorithms"><elem>aes128-ctr</elem><elem>aes128-cbc</elem></table>
  <table key="mac_algorithms"><elem>hmac-sha2-256</elem></table></script></port>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp"/>
 <script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/></port>
<port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/>
 <script id="redis-info" output="&#xa;  Version: 7.2.4&#xa;  Operating System: Linux"/></port>
<port protocol="tcp" portid="6380"><state state="open"/><service name="redis"/>
 <script id="redis-info" output="ERROR: Authentication required"/></port>
<port protocol="tcp" portid="5900"><state state="open"/><service name="vnc"/>
 <script id="vnc-info" output="&#xa;  Protocol version: 3.8&#xa;  Security types: &#xa;    None (1)"/></port>
<port protocol="tcp" portid="443"><state state="open"/></port>
</ports>
<hostscript><script id="smb2-security-mode" output="&#xa;  3:1:1: &#xa;    Message signing enabled but not required"/></hostscript>
</host></nmaprun>"""


def test_nse_rules_turn_script_output_into_findings():
    found = {(f.title, f.port) for f in findings_from(nmap_xml.parse(NSE_XML), now=1.9e9)}
    assert found == {("OpenSSL Heartbleed", 443), ("Expired TLS certificate", 443),
                     ("Self-signed TLS certificate", 443), ("Weak TLS certificate key", 443),
                     ("Weak TLS certificate signature", 443), ("Weak SSH algorithms offered", 22),
                     ("Anonymous FTP login allowed", 21), ("Redis without authentication", 6379),
                     ("VNC without authentication", 5900), ("SMB signing not required", None)}
    hb = next(f for f in findings_from(nmap_xml.parse(NSE_XML), now=1.9e9) if f.title == "OpenSSL Heartbleed")
    assert hb.cve == ["CVE-2014-0160"] and hb.scanner == "nse" and hb.severity == "high"
    assert hb.rule_id == "nse:ssl-heartbleed:openssl-heartbleed" and "Heartbleed" in hb.data["output"]
    ssh = next(f for f in findings_from(nmap_xml.parse(NSE_XML), now=1.9e9) if f.port == 22)
    assert "diffie-hellman-group1-sha1" in ssh.description and "aes128-cbc" in ssh.description
    assert "curve25519" not in ssh.description


def test_quiet_scripts_report_nothing():
    clean = """<nmaprun><host><status state="up"/><address addr="10.0.0.6" addrtype="ipv4"/><ports>
    <port protocol="tcp" portid="22"><state state="open"/><script id="ssh2-enum-algos" output="">
    <table key="kex_algorithms"><elem>curve25519-sha256</elem></table></script></port></ports></host></nmaprun>"""
    assert findings_from(nmap_xml.parse(clean), now=0) == []


def _script_db() -> Path | None:
    nmap = shutil.which("nmap")
    if not nmap:
        return None
    db = Path(nmap).resolve().parent.parent / "share" / "nmap" / "scripts" / "script.db"
    return db if db.is_file() else None


@pytest.mark.skipif(_script_db() is None, reason="nmap script.db not found")
def test_every_curated_script_is_in_nmaps_safe_category():
    db = _script_db().read_text()
    for script in SCRIPTS:
        m = re.search(rf'filename = "{re.escape(script)}\.nse", categories = \{{([^}}]*)\}}', db)
        assert m, f"{script} is not in this nmap"
        cats = set(re.findall(r'"(\w+)"', m.group(1)))
        assert "safe" in cats and "intrusive" not in cats and "dos" not in cats, (script, cats)


def test_nse_raises_when_filtered_scripts_empty():
    import pytest

    from autopwn.adapters import AdapterJob, get

    with pytest.raises(ValueError, match="safe NSE script"):
        get("nse").flags(AdapterJob(["10.0.0.5"], {"scripts": ["not-a-safe-script"]}))
