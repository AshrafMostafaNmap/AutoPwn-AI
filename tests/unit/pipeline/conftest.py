"""A stage context over memory: no database, no files."""
from __future__ import annotations

import pytest

from autopwn.adapters.governor import Governor
from autopwn.domain import TECHNIQUES, Limits, Scan, profile_named, sha256_bytes
from autopwn.domain.scope import Scope
from autopwn.pipeline import StageContext


class MemoryFiles(dict):
    def put(self, data: bytes) -> str:
        sha = sha256_bytes(data)
        self[sha] = data
        return sha


@pytest.fixture
def make_ctx():
    def make(in_scope=("10.0.0.0/24",), out_of_scope=("10.0.0.1",), *, targets=None, profile="aggressive", overrides=(), **kw):
        scan = kw.pop("scan", None) or Scan("s1", targets=list(targets or in_scope), techniques=list(TECHNIQUES))
        return StageContext(scan, Scope(list(in_scope), list(out_of_scope)), MemoryFiles(), sleep=lambda s: None,
                            governor=Governor(Limits(profile_named(profile), overrides)), **kw)
    return make
