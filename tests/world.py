"""A small world: one admin, staff and students, two labs, and a clock that only moves when told."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from functools import cache

import fakeredis
import pytest
from argon2 import PasswordHasher
from sqlalchemy import select

from autopwn.db.files import FileStore
from autopwn.db.tables import Lab, LabAccess, ObservationRow, User
from autopwn.services import security
from autopwn.services.core import Actor, Core
from autopwn.services.security import hash_password
from autopwn.settings import Settings

STRONG_HASHER = security._HASHER
security._HASHER = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)     # the real one takes 50 ms a time
PASSWORD = "correct-horse-battery"
NOON = 1_797_076_800.0                  # 2026-12-12 12:00 UTC, a Saturday
USERS = {"root": "admin", "sam": "supervisor", "sue": "supervisor", "vic": "viewer", "ana": "student", "ben": "student",
         "zed": "student"}


@dataclass
class Clock:
    now: float = NOON

    def __call__(self) -> float:
        return self.now


@dataclass
class FakeQueue:
    sent: list[tuple] = field(default_factory=list)
    down: bool = False

    def send(self, task, *args, queue):
        if self.down:
            raise ConnectionError("redis is down")
        self.sent.append((task, *args))


@cache
def _password_hash() -> str:
    return hash_password(PASSWORD)


@dataclass
class World:
    core: Core
    clock: Clock
    queue: FakeQueue

    def actor(self, username: str, **kw) -> Actor:
        return Actor(username, username, USERS[username], session_id="login", ip="10.9.9.9", **kw)

    def change(self, table, key, **values) -> None:
        with self.core.db.session() as s:
            row = s.get(table, key)
            for name, value in values.items():
                setattr(row, name, value)

    def rows(self, query):
        with self.core.db.session() as s:
            return list(s.scalars(query))

    def change_raw(self, finding_id: str, data: dict) -> None:
        """What the target answered, in the finding's one observation."""
        with self.core.db.session() as s:
            row = s.scalars(select(ObservationRow).where(ObservationRow.finding_id == finding_id)).one()
            row.raw = {**row.raw, "data": data}

    def set(self, **settings) -> None:
        self.core = replace(self.core, settings=replace(self.core.settings, **settings))


@pytest.fixture
def world(db, tmp_path):
    """Lab "web": sam manages it, vic looks, ana and ben are its students. Lab "other" is sue's, with zed."""
    clock, queue = Clock(), FakeQueue()
    settings = Settings(data_dir=tmp_path, secret="x" * 40)
    core = Core(db, settings, FileStore(tmp_path / "evidence"), queue, fakeredis.FakeRedis(decode_responses=True), clock)
    authorization = {"authorized_by": "Dean", "authorized_at": NOON, "ref": "LAB-1", "doc_sha256": ""}
    with db.session() as s:
        s.add_all([User(id=u, username=u, role=role, password_hash=_password_hash()) for u, role in USERS.items()])
        s.flush()
        s.add(Lab(id="web", name="Web lab", owner_id="root", scope={"in_scope": ["10.0.0.0/24"], "out_of_scope": ["10.0.0.1"]},
                  hosts={"web.lab": "10.0.0.5", "router.lab": "10.0.0.1"}, authorization=authorization))
        s.add(Lab(id="other", name="Other lab", owner_id="root", scope={"in_scope": ["10.1.0.0/24"]}, authorization=authorization))
        s.flush()
        s.add_all([LabAccess(lab_id="web", user_id="sam", access="supervisor"),
                   LabAccess(lab_id="web", user_id="vic", access="viewer"),
                   LabAccess(lab_id="web", user_id="ana", access="student", slice=["10.0.0.5", "10.0.0.6"]),
                   LabAccess(lab_id="web", user_id="ben", access="student", slice=["10.0.0.0/24"]),
                   LabAccess(lab_id="other", user_id="sue", access="supervisor"),
                   LabAccess(lab_id="other", user_id="zed", access="student", slice=["10.1.0.0/24"])])
    return World(core, clock, queue)
