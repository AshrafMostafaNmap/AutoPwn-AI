"""The LLM layer: the catalog, llm.json, failover and the scripted model. No network, no litellm import."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from autopwn.llm import LLMError, Message, ToolCall, ToolSpec, catalog, config, estimate_tokens, scripted
from autopwn.llm.failover import COOLDOWN, LAST_RESORT_TRIES, RETRY_BACKOFFS, Failover
from autopwn.llm.litellm_provider import _arguments, _as_openai, _detail

# ── catalog (zero static model list) ──

def test_the_catalog_has_no_static_models_and_never_loads_litellm():
    code = ("import sys, autopwn.llm.catalog as c; "
            "assert not hasattr(c, 'info'); "
            "assert not hasattr(c, 'models'); "
            "sys.exit('litellm' in sys.modules)")
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


def test_provider_of_and_catalog_cache_redis_only(tmp_path):
    import fakeredis

    assert catalog.provider_of("openrouter/meta/llama") == "openrouter"
    r = fakeredis.FakeRedis()
    never_dir = tmp_path / "never_created"
    cache = catalog.CatalogCache(never_dir / "llm_catalog.json", redis=r)
    assert cache.get("openai")["status"] == "empty"
    cache.mark_pending("openai")
    cache.set_ready("openai", [catalog.ModelInfo("openai/gpt-4.1", tools=True, context=128000)])
    assert r.get("autopwn:llm:catalog:openai") is not None
    assert cache.find_model("openai/gpt-4.1") == catalog.ModelInfo("openai/gpt-4.1", tools=True, context=128000)
    assert "openai" in cache.all_status()
    cache.clear("openai")
    assert r.get("autopwn:llm:catalog:openai") is None
    assert not never_dir.exists()


def test_catalog_cache_persists_live_models_and_clears(tmp_path):
    cache = catalog.CatalogCache(tmp_path / "llm_catalog.json")
    assert cache.get("openai")["status"] == "empty" and cache.get("openai")["models"] == []
    cache.mark_pending("openai")
    assert cache.get("openai")["status"] == "pending"
    cache.set_ready("openai", [catalog.ModelInfo("openai/gpt-4.1", tools=True, context=128000)])
    got = cache.get("openai")
    assert got["status"] == "ready" and [m["id"] for m in got["models"]] == ["openai/gpt-4.1"]
    assert cache.find_model("openai/gpt-4.1") == catalog.ModelInfo("openai/gpt-4.1", tools=True, context=128000)
    cache.clear("openai")
    assert cache.get("openai")["status"] == "empty"


# ── llm.json ──

def test_config_is_written_atomically_and_read_back(tmp_path):
    f = config.ConfigFile(tmp_path / "llm.json")
    assert f.read().user_budget == 200_000 and f.read().models == {}

    def approve(c: config.Config) -> None:
        c.models["anthropic/claude-sonnet-5-5"] = config.Model(approved=True, key_name="ANTHROPIC_API_KEY")
        c.keys["ANTHROPIC_API_KEY"] = "sk-secret-value-123456"
        c.defaults["agent"] = "anthropic/claude-sonnet-5-5"
    f.change(approve)
    assert oct((tmp_path / "llm.json").stat().st_mode)[-3:] == "600"
    again = config.ConfigFile(tmp_path / "llm.json")
    model = again.read().models["anthropic/claude-sonnet-5-5"]
    assert model.approved and model.key_name == "ANTHROPIC_API_KEY"
    assert again.read().keys["ANTHROPIC_API_KEY"] == "sk-secret-value-123456"


def test_a_failed_edit_changes_nothing(tmp_path):
    f = config.ConfigFile(tmp_path / "llm.json")
    f.change(lambda c: c.models.__setitem__("openai/gpt-5.5", config.Model(approved=True)))

    def boom(c: config.Config) -> None:
        c.models.clear()
        raise RuntimeError("stop")
    with pytest.raises(RuntimeError):
        f.change(boom)
    assert "openai/gpt-5.5" in config.ConfigFile(tmp_path / "llm.json").read().models


def test_the_file_is_reread_when_another_process_replaces_it(tmp_path):
    a = config.ConfigFile(tmp_path / "llm.json")
    b = config.ConfigFile(tmp_path / "llm.json")
    a.change(lambda c: c.models.__setitem__("groq/x", config.Model(approved=True)))
    assert "groq/x" in b.read().models                       # b picks up a's write


@pytest.mark.parametrize("bad", ["", "no-slash", "anthropic/", "x/../y", "a//b", "UPPER/x"])
def test_bad_model_ids_are_refused(bad):
    with pytest.raises(config.ConfigError):
        config.check_model_id(bad)


def test_an_unknown_provider_is_refused():
    with pytest.raises(config.ConfigError):
        config.check_model_id("madeupprov/model")
    assert config.check_model_id("anthropic/claude-sonnet-5-5")


def test_tilde_model_ids_are_accepted():
    assert config.check_model_id("openrouter/~recursive/flint-latest:free") == "openrouter/~recursive/flint-latest:free"
    assert config.check_model_id("openrouter/acme/~v1-alias:free") == "openrouter/acme/~v1-alias:free"


def test_pyproject_drops_tenacity_and_declares_pillow():
    import tomllib
    from pathlib import Path
    data = tomllib.loads((Path(__file__).resolve().parents[3] / "pyproject.toml").read_text(encoding="utf-8"))
    deps = data["project"]["dependencies"]
    assert not any(d.lower().startswith("tenacity") for d in deps), f"tenacity should be removed from dependencies: {deps}"
    assert any(d.startswith("Pillow") for d in deps), f"Pillow missing from dependencies: {deps}"


@pytest.mark.parametrize("name", ["", "lower_case", "1LEADING", "has space"])
def test_bad_key_names_are_refused(name):
    with pytest.raises(config.ConfigError):
        config.check_key_name(name)


@pytest.mark.parametrize("url", ["ftp://x", "not-a-url", "http://u:p@host", "https://"])
def test_bad_api_bases_are_refused(url):
    with pytest.raises(config.ConfigError):
        config.check_api_base(url)


def test_a_good_api_base_loses_its_trailing_slash():
    assert config.check_api_base("http://ollama:11434/") == "http://ollama:11434"


def test_keys_are_redacted_from_text():
    c = config.Config(keys={"EMPTY": "", "K": "sk-abcdefghij1234567890"})
    text = (
        "error: used sk-abcdefghij1234567890 and AIzaSyAbcdefghij12345 "
        "url=https://x.test?key=myquerysecret999 Bearer eyJtok12345678 x-api-key: hdrsecret1234"
    )
    out = config.redact_keys(c, text)
    for leaked in ("sk-abcdefghij1234567890", "AIzaSyAbcdefghij12345", "myquerysecret999", "eyJtok12345678", "hdrsecret1234"):
        assert leaked not in out
    assert "[key]" in out and "error: used " in out


def test_config_file_change_uses_lock_fn_and_protocol_has_acomplete(tmp_path):
    import contextlib

    from autopwn.llm.types import LLMProvider

    assert hasattr(LLMProvider, "acomplete")
    called = []

    @contextlib.contextmanager
    def my_lock():
        called.append("enter")
        try:
            yield
        finally:
            called.append("exit")

    f = config.ConfigFile(tmp_path / "llm.json")
    f.change(lambda c: c.models.__setitem__("openai/gpt-4.1", config.Model(approved=True)), lock_fn=my_lock)
    assert called == ["enter", "exit"]


# ── scripted model ──

def test_the_scripted_model_plays_its_steps():
    model = scripted.ScriptedProvider([scripted.say("hello"), scripted.call("nmap", target="10.0.0.5"),
                                       scripted.calls(("a", {}), ("b", {"x": 1}), text="two")])
    said = []
    first = model.complete([Message("user", "hi")], on_text=said.append)
    assert first.content == "hello" and said == ["hello"] and not first.tool_calls
    second = model.complete([Message("user", "go")], [ToolSpec("nmap", "scan")])
    assert [c.name for c in second.tool_calls] == ["nmap"] and second.tool_calls[0].arguments == {"target": "10.0.0.5"}
    third = model.complete([])
    assert [c.name for c in third.tool_calls] == ["a", "b"] and third.content == "two"
    assert model.seen[1][1][0].name == "nmap"                # it remembers the tools it was given


def test_the_scripted_model_raises_its_scripted_error():
    model = scripted.ScriptedProvider([LLMError("the provider is down", another_may_work=True)])
    with pytest.raises(LLMError, match="down"):
        model.complete([])


def test_the_script_ending_early_is_an_error():
    model = scripted.ScriptedProvider([scripted.say("one")])
    model.complete([])
    with pytest.raises(AssertionError):
        model.complete([])


# ── failover ──

def links(*providers):
    return [(p.model_id, (lambda p=p: p)) for p in providers]


class Stub:
    def __init__(self, model_id, replies):
        self.model_id, self.replies, self.calls = model_id, list(replies), 0

    def complete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
        self.calls += 1
        r = self.replies.pop(0)
        if isinstance(r, LLMError):
            raise r
        if on_text and r.content:
            on_text(r.content)
        return r

    async def acomplete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
        return self.complete(messages, tools, max_tokens=max_tokens, on_text=on_text)


def test_failover_moves_on_when_another_model_may_help():
    busy = Stub("a", [LLMError("rate limited", another_may_work=True)])
    good = Stub("b", [scripted.say("answer")])
    clock = [0.0]
    cooling: dict[str, float] = {}
    reply = Failover(links(busy, good), cooling=cooling, clock=lambda: clock[0]).complete([Message("user", "x")])
    assert reply.content == "answer" and busy.calls == 1 and good.calls == 1
    assert cooling["a"] == COOLDOWN                           # the busy one is left alone for a while


def test_the_last_model_is_retried_once_on_a_transient_error():
    """With no distinct fallback, a single transient blip (e.g. an empty response) is retried, not surfaced."""
    slept: list[float] = []
    flaky = Stub("a", [LLMError("empty response", another_may_work=True), scripted.say("recovered")])
    reply = Failover(links(flaky), sleep=slept.append).complete([Message("user", "x")])
    assert reply.content == "recovered" and flaky.calls == 2 and slept == [5.0]


def test_a_transient_error_that_keeps_failing_is_surfaced():
    slept: list[float] = []
    down = Stub("a", [LLMError("empty response", another_may_work=True) for _ in range(LAST_RESORT_TRIES)])
    with pytest.raises(LLMError, match="empty response") as exc:
        Failover(links(down), sleep=slept.append).complete([Message("user", "x")])
    assert LAST_RESORT_TRIES == 4 and RETRY_BACKOFFS == (5.0, 10.0, 15.0)
    assert down.calls == 4 and slept == [5.0, 10.0, 15.0]
    assert str(exc.value).count("empty response") == 1


def test_progressive_backoff_and_on_retry_sync_and_async():
    import asyncio

    slept: list[float] = []
    seen_sync: list[tuple[str, int, int, float]] = []
    flaky = Stub("a", [
        LLMError("rate limited", another_may_work=True),
        LLMError("timed out", another_may_work=True),
        LLMError("service unavailable", another_may_work=True),
        scripted.say("recovered sync"),
    ])

    def _boom_then_record(model_id, attempt, max_retries, delay, _err):
        seen_sync.append((model_id, attempt, max_retries, delay))
        if attempt == 1:
            raise RuntimeError("callback failure must not abort retry")

    reply = Failover(links(flaky), sleep=slept.append, on_retry=_boom_then_record).complete([Message("user", "x")])
    assert reply.content == "recovered sync" and flaky.calls == 4
    assert slept == [5.0, 10.0, 15.0]
    assert seen_sync == [("a", 1, 3, 5.0), ("a", 2, 3, 10.0), ("a", 3, 3, 15.0)]

    aslept: list[float] = []
    seen_async: list[tuple[str, int, int, float]] = []

    async def _fake_asleep(delay: float) -> None:
        aslept.append(delay)

    aflaky = Stub("a", [
        LLMError("rate limited", another_may_work=True),
        LLMError("connection reset", another_may_work=True),
        LLMError("empty response", another_may_work=True),
        scripted.say("recovered async"),
    ])
    areply = asyncio.run(
        Failover(links(aflaky), asleep=_fake_asleep).acomplete(
            [Message("user", "x")],
            on_retry=lambda m, n, mx, d, _e: seen_async.append((m, n, mx, d)),
        )
    )
    assert areply.content == "recovered async" and aflaky.calls == 4
    assert aslept == [5.0, 10.0, 15.0]
    assert seen_async == [("a", 1, 3, 5.0), ("a", 2, 3, 10.0), ("a", 3, 3, 15.0)]


def test_no_retry_on_auth_permission_not_found_and_daily_quota():
    from autopwn.llm.litellm_provider import LiteLLMProvider

    p = LiteLLMProvider("openrouter/x", api_key="k")
    for cls_name, msg in (
        ("AuthenticationError", "invalid api key"),
        ("PermissionDeniedError", "forbidden"),
        ("NotFoundError", "model missing"),
        ("RateLimitError", "Rate limit exceeded: free-models-per-day. Add 10 credits."),
        ("APIError", "401 Unauthorized: invalid api key"),
    ):
        err = p._error(type(cls_name, (Exception,), {})(msg))
        assert err.another_may_work is True, cls_name
        assert err.retryable is False, (cls_name, msg)

        slept: list[float] = []
        bad = Stub("a", [err])
        with pytest.raises(LLMError):
            Failover(links(bad), sleep=slept.append).complete([Message("user", "x")])
        assert bad.calls == 1 and slept == [], (cls_name, msg)

    # Auth error fails over immediately to another model with a different key without sleeping.
    auth_err = p._error(type("AuthenticationError", (Exception,), {})("invalid api key"))
    slept = []
    bad_a = Stub("a", [auth_err])
    good_b = Stub("b", [scripted.say("from b")])
    reply = Failover(links(bad_a, good_b), sleep=slept.append).complete([Message("user", "x")])
    assert reply.content == "from b" and bad_a.calls == 1 and good_b.calls == 1 and slept == []

    # Plain LLMError mentioning daily quota cap skips retries too.
    slept = []
    capped = Stub("a", [LLMError("free-models-per-day limit reached", another_may_work=True)])
    with pytest.raises(LLMError, match="free-models-per-day"):
        Failover(links(capped), sleep=slept.append).complete([Message("user", "x")])
    assert capped.calls == 1 and slept == []

    # Per-minute rate limit remains retryable with progressive backoff.
    per_min = p._error(type("RateLimitError", (Exception,), {})("Rate limit exceeded: free-models-per-min"))
    assert per_min.another_may_work is True and per_min.retryable is True


def test_litellm_default_retries_zero_and_reply_edge_cases():
    from types import SimpleNamespace

    from autopwn.llm.litellm_provider import LiteLLMProvider

    p = LiteLLMProvider("openai/gpt-4.1", api_key="k")
    assert p.retries == 0
    assert p._request([Message("user", "hi")], [], 64)["num_retries"] == 0

    fake = SimpleNamespace(completion_cost=lambda **_kw: 0.0)
    none_msg_resp = SimpleNamespace(choices=[SimpleNamespace(message=None, finish_reason="stop")], usage=None)
    with pytest.raises(LLMError) as exc_none:
        p._reply(fake, none_msg_resp)
    assert exc_none.value.another_may_work is True

    empty_stop = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content="   ", tool_calls=[]), finish_reason="stop")],
        usage=None,
    )
    with pytest.raises(LLMError) as exc_empty:
        p._reply(fake, empty_stop)
    assert exc_empty.value.another_may_work is True

    filtered = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content="", tool_calls=[]), finish_reason="content_filter")],
        usage=None,
    )
    with pytest.raises(LLMError) as exc_filter:
        p._reply(fake, filtered)
    assert exc_filter.value.another_may_work is False and exc_filter.value.retryable is False

    truncated = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content="", tool_calls=[]), finish_reason="length")],
        usage=SimpleNamespace(prompt_tokens=10, completion_tokens=50),
    )
    rep = p._reply(fake, truncated)
    assert rep.cut_off is True and rep.content == ""

    assert _arguments({"k": 1}) == {"k": 1}
    assert _arguments(None) == {}


def test_an_empty_response_mid_stream_is_switchable():
    """A transport blip (empty response / overloaded), however litellm wraps it, may be retried."""
    from autopwn.llm.litellm_provider import LiteLLMProvider
    p = LiteLLMProvider("openrouter/x", api_key="k")

    class MidStreamFallbackError(Exception):
        pass
    err = p._error(MidStreamFallbackError("litellm.APIError: OpenrouterException - Provider returned an empty response"))
    assert err.another_may_work is True


def test_a_moderation_refusal_is_never_switchable():
    """A content/moderation refusal must not fail over to another model (G84), even for a transport-class type."""
    from autopwn.llm.litellm_provider import LiteLLMProvider
    p = LiteLLMProvider("openrouter/x", api_key="k")

    class APIError(Exception):                   # a type name that is otherwise switchable
        pass
    err = p._error(APIError("Provider error: flagged by content management policy"))
    assert err.another_may_work is False and err.retryable is False


def test_a_request_error_is_not_made_switchable_by_a_digit_in_its_message():
    """A context-length error whose token count happens to contain '503' must stay non-switchable."""
    from autopwn.llm.litellm_provider import LiteLLMProvider
    p = LiteLLMProvider("openrouter/x", api_key="k")

    class ContextWindowExceededError(Exception):
        pass
    err = p._error(ContextWindowExceededError("This model's maximum context length is 65536 tokens; you requested 75034."))
    assert err.another_may_work is False and err.retryable is False


def test_a_bad_request_is_not_switchable_even_if_it_says_timeout():
    from autopwn.llm.litellm_provider import LiteLLMProvider
    p = LiteLLMProvider("openrouter/x", api_key="k")

    class BadRequestError(Exception):
        pass
    err = p._error(BadRequestError("Invalid 'tools' parameter (the word timeout appears here)"))
    assert err.another_may_work is False and err.retryable is False


def test_a_request_error_is_not_retried_elsewhere():
    broken = Stub("a", [LLMError("context too long", another_may_work=False)])
    other = Stub("b", [scripted.say("x")])
    with pytest.raises(LLMError, match="context"):
        Failover(links(broken, other)).complete([Message("user", "x")])
    assert other.calls == 0


def test_a_model_that_already_spoke_does_not_fail_over():
    half = Stub("a", [])

    def speak_then_die(messages, tools=(), *, max_tokens=2048, on_text=None):
        half.calls += 1
        if on_text:
            on_text("half an ans")
        raise LLMError("dropped", another_may_work=True)
    half.complete = speak_then_die
    other = Stub("b", [scripted.say("full")])
    with pytest.raises(LLMError, match="dropped"):
        Failover(links(half, other)).complete([Message("user", "x")], on_text=lambda s: None)
    assert other.calls == 0


def test_a_cooling_model_is_skipped_until_it_is_ready():
    clock = [100.0]
    cooling = {"a": 150.0}
    a = Stub("a", [scripted.say("from a")])
    b = Stub("b", [scripted.say("from b")])
    over = Failover(links(a, b), cooling=cooling, clock=lambda: clock[0])
    assert over.complete([]).content == "from b" and a.calls == 0     # a is still cooling
    clock[0] = 200.0
    assert over.complete([]).content == "from a"                       # ready again, and first in the chain


def test_failover_with_no_models_is_an_error():
    with pytest.raises(LLMError):
        Failover([]).complete([])


# ── types ──

def test_estimate_tokens_grows_with_the_messages():
    small = estimate_tokens([Message("user", "hi")])
    big = estimate_tokens([Message("user", "x" * 4000)], [ToolSpec("t", "d" * 400)])
    assert 0 < small < big


def test_a_tool_message_round_trips_to_openai_shape():
    assert _as_openai(Message("tool", "result", tool_call_id="c1")) == {"role": "tool", "tool_call_id": "c1", "content": "result"}
    out = _as_openai(Message("assistant", "", (ToolCall("c1", "nmap", {"t": "x"}),)))
    assert out["tool_calls"][0]["function"]["name"] == "nmap" and json.loads(out["tool_calls"][0]["function"]["arguments"]) == {"t": "x"}


def test_bad_tool_arguments_become_a_marker_not_a_crash():
    assert _arguments('{"a": 1}') == {"a": 1}
    assert _arguments("not json")["_not_json"] == "not json"
    assert _arguments("[1,2]")["_not_json"] == "[1,2]"


def test_the_detail_is_one_short_line():
    assert _detail(ValueError('{"error": {"message": "the key is wrong"}}')) == "the key is wrong"


# async (acomplete, G79)

def test_the_scripted_model_has_an_async_path():
    import asyncio
    model = scripted.ScriptedProvider([scripted.say("async hi")])
    assert asyncio.run(model.acomplete([Message("user", "x")])).content == "async hi"


def test_async_failover_moves_on_too():
    import asyncio
    busy = Stub("a", [LLMError("busy", another_may_work=True)])
    good = Stub("b", [scripted.say("answer")])
    assert asyncio.run(Failover(links(busy, good)).acomplete([Message("user", "x")])).content == "answer"


def test_async_cancel_propagates():
    import asyncio

    class Slow:
        model_id = "slow"

        async def acomplete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            await asyncio.sleep(10)

    async def go():
        task = asyncio.ensure_future(Failover([("slow", lambda: Slow())]).acomplete([Message("user", "x")]))
        await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(go())


def test_async_cancel_during_backoff_sleep_propagates_immediately():
    import asyncio

    sleep_entered = asyncio.Event()

    async def blocking_sleep(_delay: float) -> None:
        sleep_entered.set()
        await asyncio.sleep(10)

    flaky = Stub("a", [LLMError("rate limited", another_may_work=True), scripted.say("never")])

    async def go():
        task = asyncio.ensure_future(
            Failover(links(flaky), asleep=blocking_sleep).acomplete([Message("user", "x")])
        )
        await asyncio.wait_for(sleep_entered.wait(), timeout=2.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(go())
    assert flaky.calls == 1


# ── Track 2A: pydantic-ai-slim isolation & LiteLLM G83 hardening ──

def test_pyproject_declares_pydantic_ai_slim_and_api_stays_isolated():
    import tomllib
    from pathlib import Path
    data = tomllib.loads((Path(__file__).resolve().parents[3] / "pyproject.toml").read_text(encoding="utf-8"))
    deps = data["project"]["dependencies"]
    assert any(d.startswith("pydantic-ai-slim") for d in deps), f"pydantic-ai-slim missing from dependencies: {deps}"
    code = (
        "import sys, autopwn.api.app; "
        "bad = [m for m in ('litellm', 'pydantic_ai') if m in sys.modules]; "
        "sys.exit(f'forbidden imports in api: {bad}' if bad else 0)"
    )
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr or res.stdout


def test_litellm_prompt_cache_applied_for_anthropic_models():
    from autopwn.llm.litellm_provider import LiteLLMProvider
    anth = LiteLLMProvider("anthropic/claude-sonnet-4-5", api_key="k")._request(
        [Message("system", "sys rules"), Message("user", "hi")], [], 2048,
    )
    sys_content = anth["messages"][0]["content"]
    assert isinstance(sys_content, list) and sys_content[0]["cache_control"] == {"type": "ephemeral"}
    assert sys_content[0]["text"] == "sys rules"

    or_anth = LiteLLMProvider("openrouter/anthropic/claude-3.7-sonnet", api_key="k")._request(
        [Message("system", "sys"), Message("user", "hi")], [], 2048,
    )
    assert isinstance(or_anth["messages"][0]["content"], list)

    openai = LiteLLMProvider("openai/gpt-4.1", api_key="k")._request(
        [Message("system", "sys rules"), Message("user", "hi")], [], 2048,
    )
    assert openai["messages"][0]["content"] == "sys rules"


def test_litellm_reasoning_model_omits_temperature_and_floors_max_tokens():
    from autopwn.llm.litellm_provider import LiteLLMProvider
    for mid in ("openai/o3-mini", "openai/o1", "openai/o4-mini", "openrouter/deepseek/deepseek-r1"):
        req = LiteLLMProvider(mid, api_key="k")._request([Message("user", "think")], [], 1024)
        assert "temperature" not in req, mid
        assert req["max_tokens"] >= 4096, mid

    normal = LiteLLMProvider("openai/gpt-4.1", api_key="k")._request([Message("user", "hi")], [], 1024)
    assert normal["temperature"] == 0.2 and normal["max_tokens"] == 1024


def test_litellm_auto_router_and_reasoning_families_headroom():
    from autopwn.llm.litellm_provider import LiteLLMProvider
    for mid in (
        "openrouter/openrouter/free",
        "openrouter/openrouter/auto",
        "openrouter/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free",
    ):
        req_uncapped = LiteLLMProvider(mid, api_key="k")._request([Message("user", "plan")], [], None)
        assert "temperature" not in req_uncapped, mid
        assert "max_tokens" not in req_uncapped, mid

        req_small = LiteLLMProvider(mid, api_key="k")._request([Message("user", "title")], [], 256)
        assert "temperature" not in req_small, mid
        assert req_small["max_tokens"] >= 4096, mid

        req_large = LiteLLMProvider(mid, api_key="k")._request([Message("user", "plan")], [], 8192)
        assert "temperature" not in req_large, mid
        assert req_large["max_tokens"] >= 16384, mid

    normal_uncapped = LiteLLMProvider("openai/gpt-4.1", api_key="k")._request([Message("user", "plan")], [], None)
    assert normal_uncapped["temperature"] == 0.2 and "max_tokens" not in normal_uncapped
    normal_small = LiteLLMProvider("openai/gpt-4.1", api_key="k")._request([Message("user", "hi")], [], 1024)
    assert normal_small["temperature"] == 0.2 and normal_small["max_tokens"] == 1024
    normal_large = LiteLLMProvider("openai/gpt-4.1", api_key="k")._request([Message("user", "plan")], [], 8192)
    assert normal_large["temperature"] == 0.2 and normal_large["max_tokens"] == 8192


def test_litellm_streaming_empty_chunks_raises_switchable_error_and_redacts_key(monkeypatch):
    import asyncio

    from autopwn.llm import litellm_provider
    from autopwn.llm.litellm_provider import LiteLLMProvider

    class FakeLiteLLM:
        @staticmethod
        def completion(**kwargs):
            if kwargs.get("stream"):
                return iter([])
            raise RuntimeError("boom with raw-secret-provider-key-9999")

        @staticmethod
        async def acompletion(**kwargs):
            if kwargs.get("stream"):
                async def _empty():
                    if False:
                        yield None
                return _empty()
            raise RuntimeError("async boom with raw-secret-provider-key-9999")

        @staticmethod
        def stream_chunk_builder(chunks, messages=None):
            return None

    monkeypatch.setattr(litellm_provider, "_litellm", lambda: FakeLiteLLM)
    p = LiteLLMProvider("openai/gpt-4.1", api_key="raw-secret-provider-key-9999")

    with pytest.raises(LLMError) as sync_err:
        p.complete([Message("user", "hi")], on_text=lambda s: None)
    assert sync_err.value.another_may_work is True

    with pytest.raises(LLMError) as async_err:
        asyncio.run(p.acomplete([Message("user", "hi")], on_text=lambda s: None))
    assert async_err.value.another_may_work is True

    with pytest.raises(LLMError) as leak_err:
        p.complete([Message("user", "hi")])
    assert "raw-secret-provider-key-9999" not in str(leak_err.value)
    assert "[key]" in str(leak_err.value)


def test_litellm_error_scrubs_query_bearer_sk_and_x_api_key():
    from autopwn.llm.litellm_provider import LiteLLMProvider

    p = LiteLLMProvider("openai/gpt-4.1", api_key="k")
    err = p._error(RuntimeError("GET https://x/?key=qsec123456 Bearer bsec123456 sk-abc123456789 x-api-key: hsec123456"))
    msg = str(err)
    for secret in ("qsec123456", "bsec123456", "sk-abc123456789", "hsec123456"):
        assert secret not in msg


# ── multimodal vision & token budget ──

def test_image_attachment_dataclass_and_message_backwards_compat():
    from autopwn.llm.types import ImageAttachment

    plain = Message("user", "hello")
    assert plain.attachments == ()
    img = ImageAttachment(data=b"\x89PNG\r\n\x1a\n", media_type="image/png", name="shot.png", detail="high")
    msg = Message("user", "look", attachments=(img,))
    assert msg.attachments == (img,)
    with pytest.raises(AttributeError):
        img.detail = "low"  # frozen dataclass


def test_as_openai_encodes_attachments_as_data_urls_and_rejects_bad_mime():
    import base64

    from autopwn.llm.types import ImageAttachment

    png = b"\x89PNG\r\n\x1a\n\x00\x01"
    msg = Message("user", "analyze", attachments=(ImageAttachment(data=png, media_type="image/png", detail="low"),))
    out = _as_openai(msg)
    assert out["role"] == "user"
    assert isinstance(out["content"], list)
    assert out["content"][0] == {"type": "text", "text": "analyze"}
    part = out["content"][1]
    assert part["type"] == "image_url"
    assert "source" not in part
    expected_url = f"data:image/png;base64,{base64.b64encode(png).decode('ascii')}"
    assert part["image_url"] == {"url": expected_url, "detail": "low"}

    with pytest.raises(ValueError):
        _as_openai(Message("user", "bad", attachments=(ImageAttachment(data=b"<svg/>", media_type="image/svg+xml"),)))


def test_supports_vision_honors_declared_override_then_litellm(monkeypatch):
    from autopwn.llm import litellm_provider

    called = []

    class FakeLiteLLM:
        @staticmethod
        def supports_vision(*, model: str):
            called.append(model)
            if model == "openai/boom":
                raise RuntimeError("nope")
            return model == "openai/gpt-4.1"

    monkeypatch.setattr(litellm_provider, "_litellm", lambda: FakeLiteLLM)
    # Declared override wins without calling litellm
    assert litellm_provider.supports_vision("ollama/llava-custom", declared=True) is True
    assert litellm_provider.supports_vision("openai/gpt-4.1", declared=False) is False
    assert called == []
    assert litellm_provider.supports_vision("openai/gpt-4.1") is True
    assert litellm_provider.supports_vision("openai_compatible/gpt-4.1") is True
    assert litellm_provider.supports_vision("openai/text-only") is False
    assert litellm_provider.supports_vision("openai/boom") is False


def test_estimate_image_tokens_and_estimate_messages_tokens():
    from autopwn.llm.litellm_provider import estimate_image_tokens, estimate_messages_tokens
    from autopwn.llm.types import ImageAttachment

    assert estimate_image_tokens(1280, 720, detail="low") == 85
    auto_tok = estimate_image_tokens(1280, 720, detail="auto")
    high_tok = estimate_image_tokens(1280, 720, detail="high")
    assert 1100 <= auto_tok <= 1600
    assert auto_tok == high_tok
    assert estimate_image_tokens(0, -5, detail="auto") >= 85

    plain_msg = Message("user", "check this")
    img_msg = Message("user", "check this", attachments=(ImageAttachment(data=b"x" * 1000, media_type="image/png"),))
    assert estimate_messages_tokens([plain_msg]) == estimate_tokens([plain_msg])
    assert estimate_messages_tokens([img_msg]) == estimate_tokens([img_msg]) + auto_tok


def test_acount_tokens_uses_litellm_and_falls_back_cleanly(monkeypatch):
    import asyncio

    from autopwn.llm import litellm_provider
    from autopwn.llm.types import ImageAttachment

    class Resp:
        total_tokens = 1234

    class OkLiteLLM:
        @staticmethod
        async def acount_tokens(**kwargs):
            assert kwargs["model"] == "openai/gpt-4.1"
            assert kwargs["messages"][0]["content"][1]["type"] == "image_url"
            return Resp()

    class FailLiteLLM:
        @staticmethod
        async def acount_tokens(**kwargs):
            raise RuntimeError("offline")

    msgs = [Message("user", "hi", attachments=(ImageAttachment(data=b"\x89PNG\r\n\x1a\n", media_type="image/png"),))]
    monkeypatch.setattr(litellm_provider, "_litellm", lambda: OkLiteLLM)
    assert asyncio.run(litellm_provider.acount_tokens("openai_compatible/gpt-4.1", msgs)) == 1234

    monkeypatch.setattr(litellm_provider, "_litellm", lambda: FailLiteLLM)
    assert asyncio.run(litellm_provider.acount_tokens("openai/gpt-4.1", msgs)) == litellm_provider.estimate_messages_tokens(msgs)


def test_reply_guards_non_finite_or_negative_completion_cost():
    from types import SimpleNamespace

    from autopwn.llm.litellm_provider import LiteLLMProvider

    p = LiteLLMProvider("openai/gpt-4.1", api_key="k")
    resp = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content="ok", tool_calls=[]), finish_reason="stop")],
        usage=SimpleNamespace(prompt_tokens=10, completion_tokens=2),
    )
    for bad_cost in (float("nan"), float("inf"), -0.5, "bad"):
        fake = SimpleNamespace(completion_cost=lambda _c=bad_cost, **_kw: _c)
        reply = p._reply(fake, resp)
        assert reply.usage.cost is None
    good = SimpleNamespace(completion_cost=lambda **_kw: 0.0125)
    assert p._reply(good, resp).usage.cost == 0.0125


def test_api_key_whitespace_is_stripped_in_set_key_and_provider(world):
    from autopwn.llm.litellm_provider import LiteLLMProvider
    from autopwn.services.llm_gateway import LlmGateway, Models, _make_provider

    # LiteLLMProvider strips leading/trailing whitespace directly.
    prov = LiteLLMProvider("openrouter/openrouter/free", api_key="  sk-or-v1-testkey123\n")
    assert prov.api_key == "sk-or-v1-testkey123"
    assert prov._request([Message("user", "hi")], [], 64)["api_key"] == "sk-or-v1-testkey123"

    # Models.set_key persists stripped value returned by check_key() and clears stale test cache.
    gw = LlmGateway(world.core)
    models = Models(gw)
    root = world.actor("root")
    models.set_model(root, "openrouter/openrouter/free", approved=True)
    world.core.redis.set(gw._test_key("openrouter/openrouter/free"), '{"ok": false}')
    models.set_key(root, "OPENROUTER_API_KEY", "  sk-or-v1-clean123456 \n")
    assert gw.config.keys["OPENROUTER_API_KEY"] == "sk-or-v1-clean123456"
    assert _make_provider(gw.config, "openrouter/openrouter/free").api_key == "sk-or-v1-clean123456"
    assert world.core.redis.get(gw._test_key("openrouter/openrouter/free")) is None


def test_nvidia_nim_provider_and_discovery_url():
    from autopwn.llm import discovery

    prov = catalog.PROVIDERS["nvidia_nim"]
    assert prov.label == "NVIDIA NIM"
    assert prov.key_name == "NVIDIA_NIM_API_KEY"
    assert prov.api_base == "https://integrate.api.nvidia.com/v1"
    assert prov.note == "NVIDIA build.nvidia.com / NIM models"
    assert discovery._PROVIDER_URLS["nvidia_nim"] == "https://integrate.api.nvidia.com/v1/models"


def test_discovery_filters_nvidia_non_chat_and_infers_tools_and_vision(tmp_path):
    import httpx

    from autopwn.llm import discovery

    nvidia_payload = {
        "data": [
            {"id": "nvidia/nv-embedqa-e5-v5"},
            {"id": "nvidia/nv-rerankqa-mistral-4b-v3"},
            {"id": "nvidia/llama-3.1-nemoguard-8b"},
            {"id": "nvidia/pii-redactor"},
            {"id": "openai/clip-vit-large"},
            {"id": "nvidia/hive-detector"},
            {"id": "nvidia/riva-translate-4b"},
            {"id": "nvidia/parakeet-tdt-0.6b"},
            {"id": "bigcode/starcoder2-15b"},
            {"id": "nvidia/calibration-model"},
            {"id": "nvidia/decider-v1"},
            {"id": "nvidia/Decision-Model"},
            {"id": "nvidia/nemotron-3.5-super-vl-120b-a12b"},
            {"id": "qwen/qwen2.5-vl"},
            {"id": "meta/llama-3.2-11b-vision-instruct"},
            {"id": "nvidia/nemotron-3-nano-omni-30b"},
            {"id": "meta/llama-3.1-70b-instruct"},
            {"id": "nvidia/no-tools-chat", "capabilities": {"function_calling": False}},
        ]
    }
    or_payload = {
        "data": [
            {"id": "acme/img-chat", "architecture": {"input_modalities": ["text", "image"], "output_modalities": ["text"]}},
            {"id": "acme/txt-chat", "architecture": {"input_modalities": ["text"], "output_modalities": ["text"]}},
            {"id": "acme/unknown-chat", "architecture": {"output_modalities": ["text"]}},
        ]
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if "integrate.api.nvidia.com" in str(request.url):
            return httpx.Response(200, json=nvidia_payload)
        return httpx.Response(200, json=or_payload)

    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        nv = discovery.discover_models("nvidia_nim", api_key="nvapi-test", client=http)
        orr = discovery.discover_models("openrouter", api_key="sk-or-test", client=http)

    nv_by_id = {m.id: m for m in nv}
    assert set(nv_by_id) == {
        "nvidia_nim/nvidia/nemotron-3.5-super-vl-120b-a12b",
        "nvidia_nim/qwen/qwen2.5-vl",
        "nvidia_nim/meta/llama-3.2-11b-vision-instruct",
        "nvidia_nim/nvidia/nemotron-3-nano-omni-30b",
        "nvidia_nim/meta/llama-3.1-70b-instruct",
        "nvidia_nim/nvidia/no-tools-chat",
    }
    assert nv_by_id["nvidia_nim/nvidia/nemotron-3.5-super-vl-120b-a12b"].tools is True
    assert nv_by_id["nvidia_nim/nvidia/nemotron-3.5-super-vl-120b-a12b"].vision is True
    assert nv_by_id["nvidia_nim/qwen/qwen2.5-vl"].vision is True
    assert nv_by_id["nvidia_nim/meta/llama-3.2-11b-vision-instruct"].vision is True
    assert nv_by_id["nvidia_nim/nvidia/nemotron-3-nano-omni-30b"].vision is True
    assert nv_by_id["nvidia_nim/meta/llama-3.1-70b-instruct"].tools is True
    assert nv_by_id["nvidia_nim/meta/llama-3.1-70b-instruct"].vision is None
    assert nv_by_id["nvidia_nim/nvidia/no-tools-chat"].tools is False

    or_by_id = {m.id: m for m in orr}
    assert or_by_id["openrouter/acme/img-chat"].vision is True
    assert or_by_id["openrouter/acme/txt-chat"].vision is False
    assert or_by_id["openrouter/acme/unknown-chat"].vision is None

    cache = catalog.CatalogCache(tmp_path / "llm_catalog.json")
    cache.set_ready("nvidia_nim", nv)
    assert cache.find_model("nvidia_nim/nvidia/nemotron-3.5-super-vl-120b-a12b").vision is True
    assert cache.find_model("nvidia_nim/meta/llama-3.1-70b-instruct").vision is None


def test_supports_vision_nvidia_fallback_and_declared_precedence(monkeypatch):
    from autopwn.llm import litellm_provider

    class FalseLiteLLM:
        @staticmethod
        def supports_vision(*, model: str):
            return False

    monkeypatch.setattr(litellm_provider, "_litellm", lambda: FalseLiteLLM)
    assert litellm_provider.supports_vision("nvidia_nim/nvidia/nemotron-3.5-super-vl-120b-a12b") is True
    assert litellm_provider.supports_vision("nvidia_nim/qwen/qwen2.5-vl") is True
    assert litellm_provider.supports_vision("nvidia_nim/meta/llama-3.2-11b-vision-instruct") is True
    assert litellm_provider.supports_vision("nvidia_nim/nvidia/nemotron-3-nano-omni-30b") is True
    assert litellm_provider.supports_vision("nvidia_nim/meta/llama-3.1-70b-instruct") is False
    assert litellm_provider.supports_vision("nvidia_nim/nvidia/nemotron-3.5-super-vl-120b-a12b", declared=False) is False
    assert litellm_provider.supports_vision("nvidia_nim/meta/llama-3.1-70b-instruct", declared=True) is True

    class BoomLiteLLM:
        @staticmethod
        def supports_vision(*, model: str):
            raise RuntimeError("boom")

    monkeypatch.setattr(litellm_provider, "_litellm", lambda: BoomLiteLLM)
    assert litellm_provider.supports_vision("nvidia_nim/nvidia/nemotron-3.5-super-vl-120b-a12b") is True
    assert litellm_provider.supports_vision("nvidia_nim/meta/llama-3.1-70b-instruct") is False


def test_failover_prepare_messages_strips_images_for_text_only_fallback():
    import asyncio

    from autopwn.llm.types import ImageAttachment

    seen: dict[str, list[Message]] = {}

    class RecordingStub:
        def __init__(self, name: str, err: LLMError | None = None):
            self.model_id = name
            self._err = err

        def complete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            seen[f"sync:{self.model_id}"] = list(messages)
            if self._err:
                raise self._err
            return scripted.say("ok")

        async def acomplete(self, messages, tools=(), *, max_tokens=2048, on_text=None):
            seen[f"async:{self.model_id}"] = list(messages)
            if self._err:
                raise self._err
            return scripted.say("ok-async")

    vis = RecordingStub("vl-model", LLMError("503 unavailable", another_may_work=True))
    txt = RecordingStub("text-model")
    img = ImageAttachment(data=b"\x89PNG\r\n\x1a\n", media_type="image/png", name="shot1")
    msgs = [Message("user", "inspect", attachments=(img,))]

    def _prep(mid: str, ms):
        if mid == "vl-model":
            return ms
        return [Message(m.role, f"{m.content} [omitted]") for m in ms]

    fo = Failover([(vis.model_id, lambda: vis), (txt.model_id, lambda: txt)], backoffs=(0.0,), sleep=lambda _: None)
    assert fo.complete(msgs, prepare_messages=_prep).content == "ok"
    assert len(seen["sync:vl-model"][0].attachments) == 1
    assert seen["sync:text-model"][0].attachments == ()
    assert "[omitted]" in seen["sync:text-model"][0].content

    async def _noop(_d):
        return None

    fo_a = Failover([(vis.model_id, lambda: vis), (txt.model_id, lambda: txt)], backoffs=(0.0,), asleep=_noop)
    assert asyncio.run(fo_a.acomplete(msgs, prepare_messages=_prep)).content == "ok-async"
    assert len(seen["async:vl-model"][0].attachments) == 1
    assert seen["async:text-model"][0].attachments == ()


def test_redact_keys_scrubs_nvapi_prefix_even_without_config_entry():
    from autopwn.llm.config import Config, redact_keys

    leaked = "upstream error for nvapi-AbCdEf1234567890_secretXYZ on endpoint"
    scrubbed = redact_keys(Config(), leaked)
    assert "nvapi-" not in scrubbed and "AbCdEf1234567890" not in scrubbed
    assert "[key]" in scrubbed

