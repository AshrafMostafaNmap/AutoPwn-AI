"""The gateway: approved models, token budgets, failover, caching, and the Models page (G67, G70)."""
from __future__ import annotations

import threading

import pytest
from sqlalchemy import func, select

from autopwn.db.tables import AiOutput, AuditEvent, LlmUsage
from autopwn.llm import LLMError, Message, Reply, Usage, estimate_tokens
from autopwn.llm.catalog import ModelInfo
from autopwn.llm.config import Config, ConfigFile, Model
from autopwn.services.errors import Forbidden, Invalid, NotFound, ServiceError
from autopwn.services.llm_gateway import BudgetUsedUp, LlmGateway, Models, Spend


class FakeProvider:
    """Replaces LiteLLMProvider. `replies` by model id; a value may be an LLMError to raise."""
    replies: dict = {}
    seen: list = []

    def __init__(self, config, model_id):
        self.model_id = model_id

    hold: threading.Event | None = None

    def complete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
        FakeProvider.seen.append(self.model_id)
        r = FakeProvider.replies.get(self.model_id, Reply("ok", usage=Usage(40, 8, 0.001)))
        if isinstance(r, LLMError):
            raise r
        if FakeProvider.hold is not None:          # a call settles only after the test lets it
            FakeProvider.hold.wait(5)
        return r


@pytest.fixture
def gw(world):
    FakeProvider.replies, FakeProvider.seen, FakeProvider.hold = {}, [], None
    file = ConfigFile(world.core.settings.llm_config)

    def setup(c: Config) -> None:
        c.models["anthropic/claude-sonnet-5-5"] = Model(approved=True, key_name="ANTHROPIC_API_KEY")
        c.models["openai/gpt-5.5"] = Model(approved=True, key_name="OPENAI_API_KEY")
        c.models["groq/secret-model"] = Model(approved=False)
        c.keys["ANTHROPIC_API_KEY"] = "sk-anthropic-key-abcdef123456"
        c.defaults["agent"] = "anthropic/claude-sonnet-5-5"
        c.fallbacks = ["openai/gpt-5.5"]
    file.change(setup)
    return LlmGateway(world.core, provider=FakeProvider)


def used(world):
    with world.core.db.session() as s:
        return int(s.scalar(select(func.coalesce(func.sum(LlmUsage.tokens_in + LlmUsage.tokens_out), 0))) or 0)


# ── which model ──

def test_only_approved_models_are_offered(gw):
    assert gw.approved() == ["anthropic/claude-sonnet-5-5", "openai/gpt-5.5"]


def test_the_model_for_a_role_and_the_users_choice(gw):
    assert gw.model_for("agent") == "anthropic/claude-sonnet-5-5"
    assert gw.model_for("explain") == "anthropic/claude-sonnet-5-5"             # falls back to the agent default
    assert gw.model_for("agent", "openai/gpt-5.5") == "openai/gpt-5.5"
    with pytest.raises(Forbidden) as e:
        gw.model_for("agent", "groq/secret-model")                             # not approved
    assert e.value.code == "model_not_approved"
    with pytest.raises(Forbidden):
        gw.model_for("agent", "madeup/model")


def test_no_default_configured_is_a_clear_error(world):
    gw = LlmGateway(world.core, provider=FakeProvider)
    with pytest.raises(ServiceError) as e:
        gw.model_for("agent")
    assert e.value.code == "no_model"


def test_tools_support_comes_from_live_catalog_or_the_admin(gw):
    assert gw.tools_ok("anthropic/claude-sonnet-5-5") is True
    gw.catalog_cache.set_ready("groq", [ModelInfo("groq/no-tools", tools=False)])
    assert gw.tools_ok("groq/no-tools") is False
    gw.file.change(lambda c: c.models.__setitem__("groq/no-tools", Model(approved=False, tools=True)))
    assert gw.tools_ok("groq/no-tools") is True


# ── the call and the budget ──

def test_a_call_is_reserved_then_settled_to_the_real_usage(gw):
    reply, spend = gw.complete(lab_id="web", user_id="ana", model_id="anthropic/claude-sonnet-5-5", kind="agent",
                               messages=[Message("user", "hi")], max_tokens=100)
    assert reply.content == "ok" and spend == Spend(40, 8, 0.001)
    with gw.core.db.session() as s:
        row = s.scalars(select(LlmUsage)).one()
        assert (row.tokens_in, row.tokens_out, row.user_id, row.model) == (40, 8, "ana", "anthropic/claude-sonnet-5-5")


def test_a_call_that_fails_reserves_nothing(gw, world):
    FakeProvider.replies["anthropic/claude-sonnet-5-5"] = LLMError("boom", another_may_work=False)
    with pytest.raises(ServiceError) as e:
        gw.complete(lab_id="web", user_id="ana", model_id="anthropic/claude-sonnet-5-5", kind="agent", messages=[Message("user", "x")])
    assert e.value.code == "llm_failed" and used(world) == 0


def test_a_failed_providers_key_is_not_leaked(gw, world):
    FakeProvider.replies["anthropic/claude-sonnet-5-5"] = LLMError("rejected sk-anthropic-key-abcdef123456", another_may_work=False)
    with pytest.raises(ServiceError) as e:
        gw.complete(lab_id="web", user_id="ana", model_id="anthropic/claude-sonnet-5-5", kind="agent", messages=[Message("user", "x")])
    assert "sk-anthropic-key-abcdef123456" not in str(e.value) and "[key]" in str(e.value)


def test_failover_to_the_next_model(gw, world):
    FakeProvider.replies["anthropic/claude-sonnet-5-5"] = LLMError("busy", another_may_work=True)
    reply, _ = gw.complete(lab_id="web", user_id="ana", model_id="anthropic/claude-sonnet-5-5", kind="agent", messages=[Message("user", "x")])
    assert reply.content == "ok" and FakeProvider.seen == ["anthropic/claude-sonnet-5-5", "openai/gpt-5.5"]


def test_the_user_budget_stops_a_call_before_it_is_made(gw, world):
    gw.file.change(lambda c: setattr(c, "user_budget", 60))
    gw.complete(lab_id="web", user_id="ana", model_id="anthropic/claude-sonnet-5-5", kind="agent", messages=[Message("user", "x")], max_tokens=10)
    FakeProvider.seen.clear()
    with pytest.raises(BudgetUsedUp) as e:
        gw.complete(lab_id="web", user_id="ana", model_id="anthropic/claude-sonnet-5-5", kind="agent", messages=[Message("user", "x")], max_tokens=10)
    assert e.value.code == "budget" and FakeProvider.seen == []                 # never called the provider
    assert gw.complete(lab_id="web", user_id="ben", model_id="anthropic/claude-sonnet-5-5", kind="agent", messages=[Message("user", "x")], max_tokens=10)


def test_the_lab_budget_counts_every_student(gw, world):
    gw.file.change(lambda c: setattr(c, "lab_budget", 60))
    gw.complete(lab_id="web", user_id="ana", model_id="anthropic/claude-sonnet-5-5", kind="agent", messages=[Message("user", "x")], max_tokens=10)
    with pytest.raises(BudgetUsedUp):
        gw.complete(lab_id="web", user_id="ben", model_id="anthropic/claude-sonnet-5-5", kind="agent", messages=[Message("user", "x")], max_tokens=10)


def test_a_student_sees_only_their_own_budget(gw, world):
    gw.complete(lab_id="web", user_id="ana", model_id="anthropic/claude-sonnet-5-5", kind="agent", messages=[Message("user", "x")])
    own = gw.budget("web", "ana", 0, own_only=True)
    assert "lab_used" not in own and own["user_used"] == 48
    full = gw.budget("web", "ana", 0)
    assert full["lab_used"] == 48


def test_usage_is_totalled_per_model(gw, world):
    for model in ("anthropic/claude-sonnet-5-5", "anthropic/claude-sonnet-5-5", "openai/gpt-5.5"):
        gw.complete(lab_id="web", user_id="ana", model_id=model, kind="agent", messages=[Message("user", "x")])
    rows = {r["model"]: r for r in gw.usage(lab_id="web")}
    assert rows["anthropic/claude-sonnet-5-5"]["calls"] == 2 and rows["openai/gpt-5.5"]["calls"] == 1


def test_calls_at_the_same_time_do_not_overspend(world, gw):
    """The reservation lock serializes the budget check; a held provider keeps every reservation
    standing until the test releases it, so the outcome is deterministic on either database."""
    want = estimate_tokens([Message("user", "x")]) + 100                        # what each call reserves
    gw.file.change(lambda c: setattr(c, "user_budget", want * 3 + 1))           # room for exactly three
    FakeProvider.hold = threading.Event()
    errors, ok = [], []

    def work():
        try:
            gw.complete(lab_id="web", user_id="ana", model_id="anthropic/claude-sonnet-5-5", kind="agent",
                        messages=[Message("user", "x")], max_tokens=100)
            ok.append(1)
        except BudgetUsedUp:
            errors.append(1)
    threads = [threading.Thread(target=work) for _ in range(10)]
    for t in threads:
        t.start()
    while len(errors) < 7:                                                      # the seven that overspend fail at once
        pass
    assert used(world) == want * 3                                             # three reservations stand, none settled yet
    FakeProvider.hold.set()
    for t in threads:
        t.join()
    assert len(ok) == 3 and len(errors) == 7


# ── explain / summary cache ──

def test_an_answer_is_remembered_so_it_is_paid_for_once(gw, world):
    with world.core.db.session() as s:
        assert gw.cached(s, "explain", "finding-1") is None
        gw.remember(s, "explain", "finding-1", "anthropic/claude-sonnet-5-5", "v1", {"text": "it is bad"}, Spend(40, 8, 0.0))
    with world.core.db.session() as s:
        assert gw.cached(s, "explain", "finding-1") == {"text": "it is bad"}
        gw.remember(s, "explain", "finding-1", "anthropic/claude-sonnet-5-5", "v1", {"text": "different"}, Spend(40, 8, 0.0))
    with world.core.db.session() as s:
        assert gw.cached(s, "explain", "finding-1") == {"text": "it is bad"}     # the first one stays
        assert s.scalar(select(func.count()).select_from(AiOutput)) == 1


# ── the Models page ──

def test_the_view_shows_live_metadata_and_masks_keys(gw):
    gw.catalog_cache.set_ready(
        "anthropic",
        [ModelInfo("anthropic/claude-sonnet-5-5", tools=True, context=200000, price_in=3.0, price_out=15.0)],
    )
    view = Models(gw).view()
    anthropic = next(m for m in view["models"] if m["id"] == "anthropic/claude-sonnet-5-5")
    assert anthropic["approved"] and anthropic["tools"] and anthropic["price_in"] == 3.0 and anthropic["key_set"]
    key = next(k for k in view["keys"] if k["name"] == "ANTHROPIC_API_KEY")
    assert key["set"] and key["hint"] == "…3456" and "sk-anthropic" not in str(view)
    assert view["defaults"]["agent"] == "anthropic/claude-sonnet-5-5" and view["user_budget"] == 200_000


def test_catalog_is_empty_until_fetched_live_from_provider(gw, world):
    models = Models(gw)
    # Zero static models before live discovery runs.
    assert models.catalog("anthropic")["status"] == "empty"
    assert models.catalog("anthropic")["models"] == []

    # Live discovery runs via the agent gateway hook and caches real models.
    gw._discover = lambda pid, api_key="", api_base="": [
        ModelInfo(f"{pid}/claude-opus-live", tools=True, context=200000, price_in=15.0, price_out=75.0)
    ]
    res = gw.run_discover("anthropic")
    assert res["status"] == "ready"
    assert any(m["id"] == "anthropic/claude-opus-live" for m in models.catalog("anthropic")["models"])

    models.set_model(world.actor("root"), "anthropic/claude-opus-live", approved=True, key_name="ANTHROPIC_API_KEY")
    assert "anthropic/claude-opus-live" in gw.approved()
    assert gw.config.models["anthropic/claude-opus-live"].context == 200000

    # Removing the key clears the cached catalog for that provider.
    models.remove_key(world.actor("root"), "ANTHROPIC_API_KEY")
    assert models.catalog("anthropic")["models"] == []
    with pytest.raises(NotFound):
        models.catalog("madeup")


def test_a_key_is_set_auto_enqueues_discovery_and_never_leaks(gw, world):
    Models(gw).set_key(world.actor("root"), "OPENAI_API_KEY", "sk-openai-secret-value-7890")
    assert gw.config.keys["OPENAI_API_KEY"] == "sk-openai-secret-value-7890"
    assert world.queue.sent[-1] == ("autopwn.llm_discover", "openai")
    assert Models(gw).catalog("openai")["status"] == "pending"
    with world.core.db.session() as s:
        events = s.scalars(select(AuditEvent).where(AuditEvent.action == "llm.key_set")).all()
    assert events and all("sk-openai" not in str(e.data) for e in events)
    assert events[0].data == {"key": "OPENAI_API_KEY"}


def test_defaults_and_budgets_are_validated(gw, world):
    models = Models(gw)
    for bad in ({"defaults": {"agent": "madeup/x"}}, {"defaults": {"nonrole": "openai/gpt-5.5"}},
                {"fallbacks": ["madeup/x"]}, {"user_budget": -1}):
        with pytest.raises(Invalid):
            models.set_defaults(world.actor("root"), **bad)
    models.set_defaults(
        world.actor("root"),
        defaults={"agent_reason": "anthropic/claude-sonnet-5-5", "agent_fast": "openai/gpt-5.5", "explain": "openai/gpt-5.5"},
        user_budget=50_000,
    )
    assert gw.config.defaults["agent_reason"] == "anthropic/claude-sonnet-5-5"
    assert gw.config.defaults["agent_fast"] == "openai/gpt-5.5"
    assert gw.config.defaults["explain"] == "openai/gpt-5.5" and gw.config.user_budget == 50_000


def test_removing_a_model_clears_it_from_defaults(gw, world):
    models = Models(gw)
    models.set_defaults(world.actor("root"), fallbacks=["openai/gpt-5.5"])
    models.remove_model(world.actor("root"), "openai/gpt-5.5")
    assert "openai/gpt-5.5" not in gw.approved() and gw.config.fallbacks == []
    with pytest.raises(NotFound):
        models.remove_model(world.actor("root"), "openai/gpt-5.5")


def test_the_connection_test_reports_ok_or_the_error(gw, world):
    FakeProvider.replies, FakeProvider.seen = {}, []
    assert Models(gw).test("anthropic/claude-sonnet-5-5")["ok"] is True
    FakeProvider.replies["openai/gpt-5.5"] = LLMError("refused sk-anthropic-key-abcdef123456", another_may_work=False)
    bad = Models(gw).test("openai/gpt-5.5")
    assert bad["ok"] is False and "sk-anthropic" not in bad["error"]


def test_request_test_clears_stale_cached_result(gw, world):
    model_id = "anthropic/claude-sonnet-5-5"
    gw.core.redis.setex(gw._test_key(model_id), 300, '{"model":"anthropic/claude-sonnet-5-5","ok":false,"error":"stale"}')
    assert gw.read_test(model_id)["error"] == "stale"
    gw.request_test(model_id)
    assert gw.read_test(model_id) is None
    assert world.queue.sent[-1] == ("autopwn.llm_test", model_id)


def test_set_defaults_clears_omitted_and_empty_roles(gw, world):
    models = Models(gw)
    models.set_defaults(
        world.actor("root"),
        defaults={"agent": "anthropic/claude-sonnet-5-5", "explain": "openai/gpt-5.5"},
    )
    assert gw.config.defaults == {"agent": "anthropic/claude-sonnet-5-5", "explain": "openai/gpt-5.5"}
    # Omitting explain clears it instead of merging.
    models.set_defaults(world.actor("root"), defaults={"agent": "anthropic/claude-sonnet-5-5"})
    assert gw.config.defaults == {"agent": "anthropic/claude-sonnet-5-5"}
    # Explicit empty string clears a role too.
    models.set_defaults(world.actor("root"), defaults={"agent": ""})
    assert gw.config.defaults == {}


def test_connection_probe_uses_128_max_tokens(gw, world):
    seen_max: list[int] = []

    class CapturingProvider:
        def __init__(self, config, model_id):
            self.model_id = model_id

        def complete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            seen_max.append(max_tokens)
            return Reply("ok", usage=Usage(10, 2, 0.0))

    gw._make = CapturingProvider
    res = Models(gw).test("anthropic/claude-sonnet-5-5")
    assert res["ok"] is True and seen_max == [128]


def test_reserve_enforces_student_token_budget_and_model_guards(gw, world):
    from autopwn.db.tables import LabAccess

    # Global user_budget is generous, but ana's per-lab student token_budget is 500
    Models(gw).set_defaults(world.actor("root"), user_budget=10_000)
    world.change(LabAccess, ("web", "ana"), permissions={"token_budget": 500})
    with pytest.raises(BudgetUsedUp):
        gw.reserve("web", "ana", "anthropic/claude-sonnet-5-5", "agent", 600)

    # Unapproved model rejected in defaults & filtered out of failover chain
    with pytest.raises(Invalid):
        Models(gw).set_defaults(world.actor("root"), defaults={"agent": "groq/secret-model"})

    gw.file.change(lambda c: c.fallbacks.__setitem__(slice(None), ["groq/secret-model", "openai/gpt-5.5"]))
    ch = gw.chain("anthropic/claude-sonnet-5-5")
    assert [m for m, _ in ch.chain] == ["anthropic/claude-sonnet-5-5", "openai/gpt-5.5"]

    # Model with tools=False rejected on agent role defaults and fallbacks
    gw.catalog_cache.set_ready("groq", [ModelInfo("groq/no-tools", tools=False)])
    gw.file.change(lambda c: c.models.__setitem__("groq/no-tools", Model(approved=True, tools=False)))
    with pytest.raises(Invalid):
        Models(gw).set_defaults(world.actor("root"), defaults={"agent": "groq/no-tools"})
    with pytest.raises(Invalid):
        Models(gw).set_defaults(world.actor("root"), fallbacks=["groq/no-tools"])


# ── Track 2A: persistent cooling state, primary approval check, async gateway ──

def test_gateway_chain_persists_cooling_state_across_calls_and_rejects_unapproved_primary(gw):
    # Unapproved primary model must be rejected by chain()
    with pytest.raises(Forbidden) as err:
        gw.chain("groq/secret-model")
    assert err.value.code == "model_not_approved"

    # First call fails on primary and cools it; second call skips primary entirely
    FakeProvider.replies["anthropic/claude-sonnet-5-5"] = LLMError("rate limited", another_may_work=True)
    reply1, _ = gw.complete(
        lab_id="web", user_id="ana", model_id="anthropic/claude-sonnet-5-5",
        kind="agent", messages=[Message("user", "first")],
    )
    assert reply1.content == "ok"
    assert FakeProvider.seen == ["anthropic/claude-sonnet-5-5", "openai/gpt-5.5"]

    FakeProvider.seen.clear()
    FakeProvider.replies.pop("anthropic/claude-sonnet-5-5", None)
    reply2, _ = gw.complete(
        lab_id="web", user_id="ana", model_id="anthropic/claude-sonnet-5-5",
        kind="agent", messages=[Message("user", "second")],
    )
    assert reply2.content == "ok"
    assert FakeProvider.seen == ["openai/gpt-5.5"]


def test_gateway_acomplete_reserves_settles_streams_and_releases_on_cancel(gw, world):
    import asyncio

    chunks: list[str] = []

    class StreamProv:
        async def acomplete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            if on_text:
                on_text("hel")
                on_text("lo")
            return Reply("hello", usage=Usage(25, 5, 0.002), model="anthropic/claude-sonnet-5-5")

    reply, spend = asyncio.run(gw.acomplete(
        lab_id="web", user_id="ana", model_id="anthropic/claude-sonnet-5-5",
        kind="agent", messages=[Message("user", "hi")], on_text=chunks.append, provider=StreamProv(),
    ))
    assert reply.content == "hello" and chunks == ["hel", "lo"]
    assert spend == Spend(25, 5, 0.002)
    assert used(world) == 30

    class SlowProv:
        async def acomplete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            await asyncio.sleep(10)

    async def cancel_mid_call():
        task = asyncio.ensure_future(gw.acomplete(
            lab_id="web", user_id="ana", model_id="anthropic/claude-sonnet-5-5",
            kind="agent", messages=[Message("user", "slow")], provider=SlowProv(),
        ))
        await asyncio.sleep(0.03)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(cancel_mid_call())
    assert used(world) == 30


def test_set_lab_budget_updates_per_lab_limit(gw, world):
    Models(gw).set_lab_budget(world.actor("root"), "web", 12_345)
    assert gw.budget("web", "ana", 0)["lab_limit"] == 12_345
    with pytest.raises(Invalid):
        Models(gw).set_lab_budget(world.actor("root"), "web", -1)
