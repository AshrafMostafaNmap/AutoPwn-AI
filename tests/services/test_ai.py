"""Explain a finding and summarize a scan: one cached model call, run in the agent container (T9.7)."""
from __future__ import annotations

import pytest
from sqlalchemy import func, select

from autopwn.db.findings import Origin, record_observations
from autopwn.db.tables import AiOutput, ScanRow
from autopwn.domain import Observation
from autopwn.llm import Reply, Usage
from autopwn.llm.config import ConfigFile, Model
from autopwn.pipeline.stages.normalize import normalize
from autopwn.services import ai
from autopwn.services.errors import Forbidden, NotFound


@pytest.fixture
def ready(world, monkeypatch):
    ConfigFile(world.core.settings.llm_config).change(
        lambda c: (c.models.__setitem__("test/m", Model(approved=True)), c.defaults.update(agent="test/m")))
    calls = []

    def fake_complete(self, *, lab_id, user_id, model_id, kind, messages, tools=None, max_tokens=2048):
        calls.append(kind)
        from autopwn.services.llm_gateway import Spend
        return Reply(f"a short {kind} of the issue", usage=Usage(50, 20, 0.001), model=model_id), Spend(50, 20, 0.001)
    from autopwn.services.llm_gateway import LlmGateway
    monkeypatch.setattr(LlmGateway, "complete", fake_complete)
    world.calls = calls
    return world


def a_finding(world, owner="ana"):
    with world.core.db.session() as s:
        s.add(ScanRow(id="s1", lab_id="web", requested_by=owner, status="completed"))
        s.flush()
        (rec,) = record_observations(s, Origin("web", owner, "pipeline", scan_id="s1"), normalize(
            [Observation("nuclei", "git-config", "Git config exposed", "10.0.0.5", 80, severity="high", cvss=7.5)]))
        return rec.row.id


def test_explain_runs_once_and_is_cached(ready, world):
    fid = a_finding(world)
    assert ai.cached(world.core, world.actor("ana"), "explain", fid) is None
    assert ai.request(world.core, world.actor("ana"), "explain", fid).ready is False     # enqueued
    out = ai.run(world.core, "explain", fid)                                             # the agent runs it
    assert "explain" in out["text"] and world.calls == ["explain"]
    ai.run(world.core, "explain", fid)                                                   # again: from cache, no new call
    assert world.calls == ["explain"]
    assert ai.request(world.core, world.actor("ana"), "explain", fid).ready is True
    with world.core.db.session() as s:
        assert s.scalar(select(func.count()).select_from(AiOutput)) == 1


def test_summary_of_a_scan(ready, world):
    a_finding(world)
    from autopwn.services.llm_gateway import LlmGateway, Spend
    with world.core.db.session() as s:
        LlmGateway(world.core).remember(s, "summary", "s1", "test/m", "ai-1", {"text": "old lab-wide summary"}, Spend(0, 0, 0))
    assert ai.cached(world.core, world.actor("ana"), "summary", "s1") is None
    out = ai.run(world.core, "summary", "s1")
    assert "summary" in out["text"] and world.calls == ["summary"]
    assert ai.cached(world.core, world.actor("ana"), "summary", "s1") == out


def test_a_student_cannot_explain_anothers_finding(ready, world):
    fid = a_finding(world, owner="ana")
    for who in ("ben", "zed"):
        with pytest.raises(NotFound):
            ai.request(world.core, world.actor(who), "explain", fid)
    # a supervisor of the lab may
    assert ai.request(world.core, world.actor("sam"), "explain", fid).ready in (True, False)


def test_viewer_and_student_without_ai_cannot_explain_or_summarize(ready, world):
    from autopwn.db.tables import LabAccess
    fid = a_finding(world, owner="ana")
    # viewer is strictly read-only -> Forbidden on explain and summary
    with pytest.raises(Forbidden):
        ai.request(world.core, world.actor("vic"), "explain", fid)
    with pytest.raises(Forbidden):
        ai.request(world.core, world.actor("vic"), "summary", "s1")
    # student with ai=False -> Forbidden(not_permitted) on explain and summary
    world.change(LabAccess, ("web", "ana"), permissions={"ai": False})
    for kind, subj in (("explain", fid), ("summary", "s1")):
        with pytest.raises(Forbidden) as e:
            ai.request(world.core, world.actor("ana"), kind, subj)
        assert e.value.code == "not_permitted"
    # cross-lab NotFound message matches missing subject (no existence oracle)
    with pytest.raises(NotFound) as e_missing:
        ai.request(world.core, world.actor("zed"), "explain", "nonexistent-id")
    with pytest.raises(NotFound) as e_cross:
        ai.request(world.core, world.actor("zed"), "explain", fid)
    assert str(e_cross.value) == str(e_missing.value)


def test_student_scan_summary_isolates_classmate_findings(world):
    with world.core.db.session() as s:
        s.add_all([
            ScanRow(id="s-ana", lab_id="web", requested_by="ana", status="completed"),
            ScanRow(id="s-old-ana", lab_id="web", requested_by="ana", status="completed"),
            ScanRow(id="s-ben", lab_id="web", requested_by="ben", status="completed"),
            ScanRow(id="s-sam", lab_id="web", requested_by="sam", status="completed"),
        ])
        s.flush()
        record_observations(s, Origin("web", "ana", "pipeline", scan_id="s-ana"), normalize(
            [Observation("nuclei", "ana-issue", "Ana HTTP finding", "10.0.0.5", 80, severity="high", cvss=7.5)]))
        record_observations(s, Origin("web", "ben", "pipeline", scan_id="s-ben"), normalize(
            [Observation("nuclei", "ben-issue", "Ben secret SSH issue", "10.0.0.6", 22, severity="critical", cvss=9.8)]))
        record_observations(s, Origin("web", "ana", "pipeline", scan_id="s-old-ana"), normalize(
            [Observation("nuclei", "old-issue", "Old issue from Ana", "10.0.0.5", 443, severity="critical", cvss=9.8)]))
        s.flush()
        ana_msgs = ai._summary_messages(s, s.get(ScanRow, "s-ana"))
        ana_text = "\n".join(m.content for m in ana_msgs)
        assert "Ana HTTP finding" in ana_text
        assert "Ben secret SSH issue" not in ana_text
        assert "Old issue from Ana" not in ana_text
        # Staff summaries also use the specified scan.
        sam_msgs = ai._summary_messages(s, s.get(ScanRow, "s-sam"))
        sam_text = "\n".join(m.content for m in sam_msgs)
        assert "Ana HTTP finding" not in sam_text
        assert "No findings recorded\n<<<END_UNTRUSTED_SCAN_DATA>>>" in sam_text


def test_ai_run_bills_requester_and_scrubs_untrusted_titles(ready, world, monkeypatch):
    from autopwn.db.tables import FindingRow, LlmUsage
    from autopwn.llm import Reply, Usage
    from autopwn.services.llm_gateway import LlmGateway, Spend

    fid = a_finding(world, owner="ana")
    with world.core.db.session() as s:
        s.get(FindingRow, fid).title = "Exposed token=SUPERSECRET_TITLE_9999"

    def capturing_complete(self, *, lab_id, user_id, model_id, kind, messages, tools=None, max_tokens=2048):
        with world.core.db.session() as s:
            s.add(LlmUsage(lab_id=lab_id, user_id=user_id, kind=kind, provider="test", model=model_id,
                           tokens_in=10, tokens_out=5, cost=0.0, at=world.core.clock()))
        text = "\n".join(m.content for m in messages)
        assert "SUPERSECRET_TITLE_9999" not in text
        return Reply("safe explanation", usage=Usage(10, 5, 0.0), model=model_id), Spend(10, 5, 0.0)

    monkeypatch.setattr(LlmGateway, "complete", capturing_complete)
    ai.run(world.core, "explain", fid, requester_id="sam")
    with world.core.db.session() as s:
        usage = s.scalars(select(LlmUsage)).all()
        assert len(usage) == 1 and usage[0].user_id == "sam"


def test_available_models_and_admin_can_explain(ready, world):
    fid = a_finding(world, owner="ana")
    assert ai.request(world.core, world.actor("root"), "explain", fid).ready is False
    models_root = ai.available_models(world.core, world.actor("root"), "web")
    assert any(m["id"] == "test/m" for m in models_root)
    with pytest.raises(Forbidden):
        ai.available_models(world.core, world.actor("vic"), "web")
