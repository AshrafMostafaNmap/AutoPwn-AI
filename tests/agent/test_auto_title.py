"""Smart English auto-title generation after the agent understands the conversation (zero DB migrations)."""
from __future__ import annotations

from sqlalchemy import select

from autopwn.agent import auto_title
from autopwn.db.tables import AgentSession, EventRow
from autopwn.llm import Reply, Usage
from autopwn.services import agent_sessions


class _FakeGateway:
    def __init__(self, text: str = "", error: Exception | None = None):
        self.text = text
        self.error = error
        self.calls: list[dict] = []

    def model_for(self, role: str, chosen: str = "") -> str:
        return chosen or "test/fast"

    def complete(self, **kw):
        self.calls.append(kw)
        if self.error is not None:
            raise self.error
        return Reply(self.text, usage=Usage(tokens_in=20, tokens_out=6)), None


def _seed(world, messages: list[tuple[str, str]], *, plan=None, memory=None, status: str = "waiting_user") -> str:
    sid = agent_sessions.create(world.core, world.actor("ana"), "web", title="initial prompt").id
    with world.core.db.session() as s:
        row = s.get(AgentSession, sid)
        row.status = status
        if plan is not None:
            row.plan = plan
        if memory is not None:
            row.memory = memory
        for role, content in messages:
            agent_sessions.post(s, sid, role, content, at=world.core.clock())
    return sid


def test_auto_title_skips_when_not_waiting_user_or_waiting_on_pending_runs(world):
    gw = _FakeGateway("Should Not Run")
    sid_paused = _seed(world, [("user", "a"), ("assistant", "b"), ("user", "c")], status="paused")
    assert auto_title.maybe_title_session(world.core, sid_paused, gateway=gw) is None
    sid_waiting_run = _seed(
        world, [("user", "a"), ("assistant", "b"), ("user", "c")],
        memory={"waiting_on": ["run-1"]}, status="waiting_user",
    )
    assert auto_title.maybe_title_session(world.core, sid_waiting_run, gateway=gw) is None
    assert gw.calls == []


def test_auto_title_redacts_session_vault_secrets(world):
    from autopwn.services.vault_store import VaultStore

    secret = "TOP_SECRET_SESSION_TOKEN_999"
    sid = _seed(world, [("user", f"check {secret}"), ("assistant", "ok"), ("user", "go")])
    vs = VaultStore.from_core(world.core)
    v = vs.load(sid)
    v.tokenize(secret, kind="cookie")
    vs.save(sid, v)
    gw = _FakeGateway("Token Audit")
    assert auto_title.maybe_title_session(world.core, sid, gateway=gw) == "Token Audit"
    sent_text = gw.calls[0]["messages"][1].content
    assert secret not in sent_text and "«secret:" in sent_text


def test_auto_title_waits_until_three_messages_or_plan(world):
    sid = _seed(world, [("user", "hi"), ("assistant", "hello")])
    gw = _FakeGateway("Juice Shop Recon")
    assert auto_title.maybe_title_session(world.core, sid, gateway=gw) is None
    assert gw.calls == []

    # Reaching 3 messages triggers a single English auto-title call and emits session.updated.
    with world.core.db.session() as s:
        agent_sessions.post(s, sid, "user", "Scan Juice Shop on 10.0.0.5", at=world.core.clock())
    assert auto_title.maybe_title_session(world.core, sid, gateway=gw) == "Juice Shop Recon"
    assert len(gw.calls) == 1
    with world.core.db.session() as s:
        row = s.get(AgentSession, sid)
        assert row.title == "Juice Shop Recon"
        assert row.memory.get("title_auto_done") is True
        ev = s.scalars(select(EventRow).where(EventRow.kind == "session.updated").order_by(EventRow.id.desc())).first()
        assert ev is not None and ev.data.get("title") == "Juice Shop Recon"

    # Never regenerates once title_auto_done is set.
    assert auto_title.maybe_title_session(world.core, sid, gateway=gw) is None
    assert len(gw.calls) == 1


def test_auto_title_triggers_early_when_plan_is_proposed(world):
    sid = _seed(world, [("user", "audit web")], plan={"rev": 1, "goal": "Map web API routes", "phases": []})
    gw = _FakeGateway('"**Web API Route Audit!**\nextra line"')
    title = auto_title.maybe_title_session(world.core, sid, gateway=gw)
    assert title == "Web API Route Audit"


def test_auto_title_respects_manual_rename_and_rejects_secrets_or_errors(world):
    sid_manual = _seed(
        world,
        [("user", "a"), ("assistant", "b"), ("user", "c")],
        memory={"title_auto_done": True},
    )
    gw = _FakeGateway("Ignored Title")
    assert auto_title.maybe_title_session(world.core, sid_manual, gateway=gw) is None
    assert gw.calls == []

    sid_err = _seed(world, [("user", "a"), ("assistant", "b"), ("user", "c")])
    assert auto_title.maybe_title_session(world.core, sid_err, gateway=_FakeGateway(error=RuntimeError("boom"))) is None
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid_err).title == "initial prompt"

    sid_secret = _seed(world, [("user", "a"), ("assistant", "b"), ("user", "c")])
    assert auto_title.maybe_title_session(world.core, sid_secret, gateway=_FakeGateway("Check «secret:auth.123»")) is None
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid_secret).title == "initial prompt"
