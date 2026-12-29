"""Signing in (A6, 03 section 6)."""
from __future__ import annotations

import threading
from dataclasses import replace

import pytest
from argon2 import PasswordHasher
from sqlalchemy import select

from autopwn.db.tables import AuditEvent, Lockout, LoginSession, User
from autopwn.services import auth, security
from autopwn.services.errors import Invalid, NotSignedIn, TooMany
from autopwn.services.security import password_problem, temporary_password, verify_password
from tests.world import PASSWORD, STRONG_HASHER


def wrong(world, username="ana", **kw):
    with pytest.raises((NotSignedIn, TooMany)) as e:
        auth.login(world.core, username, "wrong-password-1", **kw)
    return e.value


def test_everyone_signs_in_the_same_way(world):
    for username, role in (("root", "admin"), ("sam", "supervisor"), ("vic", "viewer"), ("ana", "student")):
        tokens = auth.login(world.core, f" {username.upper()} ", PASSWORD, ip="10.9.9.9")
        actor = auth.verify(world.core, tokens.access, ip="10.9.9.9")
        assert (actor.id, actor.role, actor.ip) == (username, role, "10.9.9.9") and tokens.expires_in == 600


def test_a_wrong_password_and_an_unknown_user_look_the_same(world):
    known, unknown = wrong(world, "ana"), wrong(world, "nobody")
    assert (known.code, str(known)) == (unknown.code, str(unknown)) == ("bad_credentials", "wrong username or password")
    failed = world.rows(select(AuditEvent).where(AuditEvent.action == "login.failed").order_by(AuditEvent.seq))
    assert [(e.actor, e.data["username"]) for e in failed] == [("ana", "ana"), ("unknown", "nobody")]


def test_an_inactive_user_cannot_sign_in(world):
    world.change(User, "ana", active=False)
    with pytest.raises(NotSignedIn):
        auth.login(world.core, "ana", PASSWORD)


def test_five_wrong_passwords_lock_the_username_whatever_the_address(world):
    """A6."""
    codes = [wrong(world, ip=f"10.9.9.{i}").code for i in range(40)]
    assert codes == ["bad_credentials"] * 5 + ["locked"] * 35
    with pytest.raises(TooMany) as e:                                   # the right password does not help
        auth.login(world.core, "ana", PASSWORD)
    assert e.value.retry_after == 901
    auth.login(world.core, "ben", PASSWORD)                             # nobody else is affected
    world.clock.now += 15 * 60 + 1
    auth.login(world.core, "ana", PASSWORD)
    assert world.rows(select(Lockout).where(Lockout.username == "ana")) == []


def test_an_unknown_username_locks_too(world):
    assert [wrong(world, "nobody").code for _ in range(6)][-1] == "locked"


@pytest.mark.pg
def test_guessing_in_parallel_does_not_get_more_tries(world, monkeypatch):
    if world.core.db.engine.dialect.name != "postgresql":
        pytest.skip("needs row locks")
    checked = []

    def check(stored, password):
        checked.append(password)
        return False
    monkeypatch.setattr(auth, "verify_password", check)
    threads = [threading.Thread(target=wrong, args=(world,)) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(checked) == 5


def test_one_address_has_a_limit_of_its_own(world):
    world.set(login_per_minute=3)
    codes = [wrong(world, f"user{i}", ip="10.9.9.9").code for i in range(4)]
    assert codes == ["bad_credentials"] * 3 + ["rate_limit"]
    assert wrong(world, "user9", ip="10.9.9.10").code == "bad_credentials"
    world.clock.now += 60
    assert wrong(world, "user9", ip="10.9.9.9").code == "bad_credentials"


def test_login_rate_limit_works_without_redis(world, monkeypatch):
    # Both database variants use the same address and frozen minute.
    monkeypatch.setattr(auth, "_MEM_LOGIN_COUNTS", {})
    world.set(login_per_minute=2)
    no_redis = replace(world.core, redis=None)
    for i in range(2):
        with pytest.raises(NotSignedIn):
            auth.login(no_redis, f"u{i}", "wrong-pass", ip="10.8.8.8")
    with pytest.raises(TooMany) as exc:
        auth.login(no_redis, "u2", "wrong-pass", ip="10.8.8.8")
    assert exc.value.code == "rate_limit"


def test_the_access_token_is_short_and_signed(world):
    tokens = auth.login(world.core, "ana", PASSWORD)
    with pytest.raises(NotSignedIn):
        auth.verify(world.core, tokens.access[:-3] + "abc")
    with pytest.raises(NotSignedIn):
        auth.verify(replace(world.core, settings=replace(world.core.settings, secret="y" * 40)), tokens.access)
    world.clock.now += 601
    with pytest.raises(NotSignedIn) as e:
        auth.verify(world.core, tokens.access)
    assert e.value.code == "token_expired"


def test_refreshing_changes_the_token_and_an_old_one_ends_the_session(world):
    first = auth.login(world.core, "ana", PASSWORD)
    second = auth.refresh(world.core, first.refresh)
    assert second.refresh != first.refresh and auth.verify(world.core, second.access).id == "ana"
    with pytest.raises(NotSignedIn):
        auth.refresh(world.core, first.refresh)                         # a copy was used
    with pytest.raises(NotSignedIn):
        auth.refresh(world.core, second.refresh)                        # so the real one is over too
    with pytest.raises(NotSignedIn):
        auth.verify(world.core, second.access)
    assert world.rows(select(AuditEvent).where(AuditEvent.action == "session.reused_token"))


def test_a_session_ends_when_idle_or_too_old(world):
    tokens = auth.login(world.core, "ana", PASSWORD)
    world.clock.now += 901
    with pytest.raises(NotSignedIn):
        auth.refresh(world.core, tokens.refresh)
    tokens = auth.login(world.core, "ana", PASSWORD)
    for _ in range(12 * 6):                                             # active all day
        world.clock.now += 600
        tokens = auth.refresh(world.core, tokens.refresh)
    world.clock.now += 600
    with pytest.raises(NotSignedIn):
        auth.refresh(world.core, tokens.refresh)


def test_signing_out_and_disabling_work_at_once(world):
    tokens = auth.login(world.core, "ana", PASSWORD)
    auth.logout(world.core, auth.verify(world.core, tokens.access))
    with pytest.raises(NotSignedIn):
        auth.verify(world.core, tokens.access)
    tokens = auth.login(world.core, "ana", PASSWORD)
    world.change(User, "ana", active=False)
    with pytest.raises(NotSignedIn):
        auth.verify(world.core, tokens.access)


def test_nothing_secret_is_stored(world):
    tokens = auth.login(world.core, "ana", PASSWORD)
    (row,) = world.rows(select(LoginSession))
    assert tokens.refresh.split(".")[1] not in str(vars(row)) and PASSWORD not in str(vars(row))


def test_changing_the_password_ends_the_other_sessions(world):
    here, there = auth.login(world.core, "ana", PASSWORD), auth.login(world.core, "ana", PASSWORD)
    actor = auth.verify(world.core, here.access)
    for current, new in ((PASSWORD, "short"), (PASSWORD, PASSWORD), ("wrong-password", "another-good-one-7"),
                         (PASSWORD, "ana-ana-ana-123")):
        with pytest.raises(Invalid):
            auth.change_password(world.core, actor, current, new)
    auth.change_password(world.core, actor, PASSWORD, "another-good-one-7")
    assert auth.verify(world.core, here.access).must_change is False
    with pytest.raises(NotSignedIn):
        auth.verify(world.core, there.access)
    auth.login(world.core, "ana", "another-good-one-7")


def test_temporary_passwords_are_good_ones():
    made = {temporary_password() for _ in range(200)}
    assert len(made) == 200 and not any(password_problem(p) for p in made)
    assert verify_password(None, "anything") is False


def test_passwords_are_hashed_slowly():
    """The other tests use a fast hasher."""
    assert (STRONG_HASHER.memory_cost, STRONG_HASHER.time_cost, STRONG_HASHER.type.name) == (64 * 1024, 3, "ID")


def test_an_old_hash_is_renewed_at_the_next_login(world, monkeypatch):
    before = world.rows(select(User.password_hash).where(User.id == "ana"))
    monkeypatch.setattr(security, "_HASHER", PasswordHasher(time_cost=2, memory_cost=8, parallelism=1))
    auth.login(world.core, "ana", PASSWORD)
    assert world.rows(select(User.password_hash).where(User.id == "ana")) != before
