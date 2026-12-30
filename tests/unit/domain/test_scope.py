"""The scope gate. Ported from v2 tests/govern/test_scope.py; checks now run on resolved IPs."""
from __future__ import annotations

import ipaddress

import pytest

from autopwn.domain.scope import InvalidTarget, Scope, target_host
from tests.conftest import spec

SPEC = spec("scope")


@pytest.mark.parametrize("case", SPEC["approve"], ids=lambda c: c["name"])
def test_check(case):
    decision = Scope(case["in"], case["out"], case["slice"]).check(case["ips"])
    assert decision.allowed is case["ok"], decision.reason
    assert decision.allowed or decision.reason


@pytest.mark.parametrize("text", SPEC["refused_targets"])
def test_refused_targets(text):
    with pytest.raises(InvalidTarget):
        target_host(text)


@pytest.mark.parametrize("text", SPEC["accepted_targets"])
def test_accepted_targets(text):
    assert target_host(text)


def test_the_host_of_a_target():
    assert target_host("https://App.Lab:8443/login?x=1") == "app.lab"
    assert target_host("http://user@10.0.0.1:80/") == "10.0.0.1"
    assert target_host("10.0.0.5/24") == "10.0.0.0/24"
    assert target_host("http://[fd00::1]/") == "fd00::1"


@pytest.mark.parametrize(("target", "ok", "why"), [
    ("10.0.0.0/8", False, "addresses"), ("10.0.0.0/16", False, "out of scope"), ("10.0.8.0/24", False, "not in the lab's scope"),
    ("10.0.5.0/24", True, ""), ("10.0.5.128/25", True, ""), ("10.0.6.0/24", True, ""), ("10.0.5.0/23", False, "not in the lab's scope"),
    ("10.0.7.0/24", False, "out of scope"), ("10.0.7.0/26", True, ""), ("0.0.0.0/0", False, "addresses"), ("web.lab", False, "not an IP"),
])
def test_ranges(target, ok, why):
    d = Scope(["10.0.5.0/24", "10.0.6.0/25", "10.0.6.128/25", "10.0.7.0/24"], ["10.0.7.200"]).check([target])
    assert d.allowed is ok and why in d.reason


def test_an_ipv4_address_inside_ipv6_is_the_ipv4_address():
    scope = Scope(["172.30.66.0/24", "::/0"], ["172.30.66.1"])
    assert not scope.check(["::ffff:172.30.66.1"]).allowed
    assert scope.check(["::ffff:172.30.66.9"]).allowed


def test_a_broken_exclusion_closes_the_lab():
    """A name cannot be checked against an address, so it must not be ignored silently."""
    scope = Scope(["10.0.0.0/24"], ["router.lab"])
    assert scope.problems() and not scope.check(["10.0.0.5"]).allowed


def test_ranges_are_cut_around_exclusions():
    scope = Scope(["10.20.0.0/24"], ["10.20.0.1", "10.20.0.128/26", "10.20.0.200"])
    pieces = scope.around_exclusions("10.20.0.0/24")
    covered = {ip for p in pieces for ip in ipaddress.ip_network(p)}
    banned = {ipaddress.ip_address("10.20.0.1"), ipaddress.ip_address("10.20.0.200"), *ipaddress.ip_network("10.20.0.128/26")}
    assert covered == set(ipaddress.ip_network("10.20.0.0/24")) - banned and scope.check(pieces).allowed
    assert scope.around_exclusions("10.20.0.128/27") == []
    assert scope.around_exclusions("10.20.0.64/27") == ["10.20.0.64/27"]


def test_effective_slice_accounts_for_intersections_exclusions_and_fail_closed():
    assert Scope(["10.0.0.0/24"], [], []).effective_slice() == []
    assert not Scope(["10.0.0.0/24"], [], []).has_effective_targets()

    # Full exclusion of student's saved slice leaves zero effective targets.
    full_excl = Scope(["10.0.0.0/24"], ["10.0.0.5"], ["10.0.0.5"])
    assert full_excl.effective_slice() == []
    assert not full_excl.has_effective_targets()

    # Partial exclusion preserves remaining valid target while excluded IP stays denied.
    partial_excl = Scope(["10.0.0.0/24"], ["10.0.0.5"], ["10.0.0.5", "10.0.0.6"])
    assert partial_excl.effective_slice() == ["10.0.0.6"]
    assert partial_excl.has_effective_targets()
    assert not partial_excl.check(["10.0.0.5"]).allowed
    assert partial_excl.check(["10.0.0.6"]).allowed

    # Lab in_scope narrowed past student's saved slice leaves zero effective targets.
    narrowed = Scope(["10.0.0.0/25"], [], ["10.0.0.200"])
    assert narrowed.effective_slice() == []
    assert not narrowed.has_effective_targets()

    # Partial overlap between lab in_scope and student slice yields only intersection minus exclusions.
    overlap = Scope(["10.0.0.0/25"], ["10.0.0.1"], ["10.0.0.0/24"])
    assert overlap.has_effective_targets()
    assert not overlap.check(["10.0.0.1"]).allowed
    assert not overlap.check(["10.0.0.200"]).allowed
    assert overlap.check(["10.0.0.2"]).allowed

    # Invalid exclusion fails closed.
    broken = Scope(["10.0.0.0/24"], ["router.lab"], ["10.0.0.5"])
    assert broken.effective_slice() == []
    assert not broken.has_effective_targets()

    # IPv6 slice intersection and exclusion.
    v6_empty = Scope(["fd00::/64"], ["fd00::1"], ["fd00::1"])
    assert not v6_empty.has_effective_targets()
    v6_ok = Scope(["fd00::/64"], ["fd00::1"], ["fd00::1", "fd00::2"])
    assert v6_ok.effective_slice() == ["fd00::2"]
    assert v6_ok.has_effective_targets()
