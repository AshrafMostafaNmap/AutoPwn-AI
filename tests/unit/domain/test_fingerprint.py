"""Stage 5 identity. Ported from v2 tests/pipeline/test_stage_normalize.py and changed for v3: the
key is per observation, the format is versioned, and the path is not part of it (02 section 7)."""
from __future__ import annotations

import re

from autopwn.domain import Observation
from autopwn.domain.fingerprint import fingerprint, fingerprint_of, rule_key


def obs(scanner, rule, address="10.0.0.5", **kw):
    return Observation(scanner, rule, "t", address=address, **kw)


def test_format_is_versioned():
    assert re.fullmatch(r"v1:[0-9a-f]{32}", fingerprint_of(obs("nuclei", "git-config")))


def test_known_value_never_changes():
    """Stored fingerprints depend on this exact string. If this fails, bump VERSION and migrate."""
    assert fingerprint("172.30.66.10", 80, "tcp", "git-exposure") == "v1:55054b14169e5598444efbddff5b3239"


def test_the_cyber_range_issues_merge_across_scanners():
    same = [
        [obs("nse", "nse:redis-info:redis-without-authentication", port=6379), obs("nuclei", "exposed-redis", port=6379),
         obs("openvas", "1.3.6.1.4.1.25623.1.0.105291", port=6379)],
        [obs("nse", "nse:ssh2-enum-algos:weak-ssh-algorithms-offered", port=22), obs("nuclei", "ssh-weak-mac-algo", port=22),
         obs("openvas", "1.3.6.1.4.1.25623.1.0.150713", port=22)],
        [obs("nuclei", "git-config", url="http://10.0.0.5/.git/config"), obs("openvas", "1.3.6.1.4.1.25623.1.0.111084", port=80)],
        [obs("cve-matcher", "CVE-2021-23017", port=80, cve=["CVE-2021-23017"]),
         obs("nuclei", "CVE-2021-23017", url="http://10.0.0.5", cve=["cve-2021-23017"])],
    ]
    prints = [{fingerprint_of(o) for o in group} for group in same]
    assert all(len(p) == 1 for p in prints) and len(set().union(*prints)) == 4


def test_different_hosts_ports_and_protocols_stay_apart():
    prints = {fingerprint_of(o) for o in (
        obs("nse", "nse:ftp-anon:x", port=21), obs("nse", "nse:ftp-anon:x", "10.0.0.6", port=21),
        obs("nse", "nse:ftp-anon:x", port=2121), obs("nse", "nse:ftp-anon:x", port=21, protocol="udp"))}
    assert len(prints) == 4


def test_what_else_was_found_does_not_matter():
    """D4: v2 took the id from whichever report led the group."""
    many, one = obs("openvas", "1.2.3", cve=["CVE-2022-2222", "CVE-2022-1111"]), obs("cve-matcher", "x", cve=["CVE-2022-1111"])
    assert rule_key(many) == rule_key(one) == "cve-2022-1111"


def test_unidentified_reports_merge_only_with_themselves():
    a, b = obs("custom", "", severity="high", seen_at=1.0), obs("custom", "", severity="high", seen_at=2.0)
    assert fingerprint_of(a) == fingerprint_of(b) != fingerprint_of(obs("custom", "", severity="low"))


def test_ssl_cert_subrules_stay_distinct_and_correlate_with_tlsx():
    exp_nse = obs("nse", "nse:ssl-cert:expired-tls-certificate", port=443)
    exp_tlsx = obs("tlsx", "tlsx:expired-cert", port=443)
    self_nse = obs("nse", "nse:ssl-cert:self-signed-tls-certificate", port=443)
    self_tlsx = obs("tlsx", "tlsx:self-signed-cert", port=443)
    weak_key = obs("nse", "nse:ssl-cert:weak-tls-certificate-key", port=443)

    assert fingerprint_of(exp_nse) == fingerprint_of(exp_tlsx)
    assert fingerprint_of(self_nse) == fingerprint_of(self_tlsx)
    assert len({fingerprint_of(exp_nse), fingerprint_of(self_nse), fingerprint_of(weak_key)}) == 3
