"""Tests for model-aware 3-tier Smart Context Compaction and /compact API (U1.3, U1.4)."""
from __future__ import annotations

from autopwn.db.tables import AgentMessage, AgentSession
from autopwn.llm import Message, ToolCall
from autopwn.services import compaction
from tests.services.test_agent import session_of


def test_window_budget_scales_with_model_context():
    assert compaction.window_budget_tokens(None) == int(32_000 * 0.65)
    assert compaction.window_budget_tokens(8_000) == 8_000
    assert compaction.window_budget_tokens(128_000) == int(128_000 * 0.65)
    assert compaction.window_budget_tokens(1_000_000) == 96_000


def test_three_tier_compaction_preserves_adjacency_and_summarizes():
    sha = "a" * 64
    msgs = [
        Message("user", "/web-recon audit 10.0.0.5"),
        Message("assistant", "", [ToolCall("c1", "http_request", {"targets": ["10.0.0.5"]})]),
        Message("tool", f"big output {'X' * 3000} {sha}", tool_call_id="c1"),
        Message("user", "check admin panel"),
        Message("assistant", "Found /admin returning 403. " + "Y" * 7000),
        Message("user", "now inspect headers"),
        Message("assistant", "", [ToolCall("c2", "traffic_inventory", {})]),
        Message("tool", "latest-ok", tool_call_id="c2"),
    ]
    # Tier 2 semantic summarizer succeeds when >80% of budget even after Tier 1 tool trim
    res2 = compaction.compact_window(
        msgs, max_tokens=2000, system_tokens=200,
        summarizer=lambda prev, dropped: f"Objective: web-recon; folded {len(dropped)} msgs",
    )
    assert res2.tier == 2 and res2.dropped_count > 0 and "folded" in res2.summary
    assert res2.messages[0].content.startswith("/web-recon")
    assert any(m.role == "tool" and m.tool_call_id == "c2" for m in res2.messages)

    # Tier 3 deterministic fallback when summarizer raises
    def _boom(_prev, _dropped):
        raise RuntimeError("fast model offline")

    res3 = compaction.compact_window(msgs, max_tokens=2000, system_tokens=200, summarizer=_boom)
    assert res3.tier == 3 and res3.dropped_count > 0 and "[operator]" in res3.summary
    # Strict assistant->tool pairing invariant
    i = 0
    while i < len(res3.messages):
        m = res3.messages[i]
        assert m.role != "tool"
        if m.role == "assistant" and m.tool_calls:
            ids = [c.id for c in m.tool_calls]
            got = []
            i += 1
            while i < len(res3.messages) and res3.messages[i].role == "tool":
                got.append(res3.messages[i].tool_call_id)
                i += 1
            assert got == ids
        else:
            i += 1


def test_compact_session_now_folds_older_turns(world):
    sid = session_of(world, "ana")
    with world.core.db.session() as s:
        for i in range(10):
            s.add(AgentMessage(session_id=sid, role="user" if i % 2 == 0 else "assistant",
                               content=f"Turn {i} discovered port 80 on 10.0.0.5", created_at=float(i)))
        s.get(AgentSession, sid).status = "waiting_user"

    stats = compaction.compact_session_now(world.core, world.actor("ana"), sid)
    assert stats["has_summary"] is True and stats["compacted_messages"] == 4
    assert stats["limit_tokens"] >= 8000 and 0 <= stats["pct"] <= 100
