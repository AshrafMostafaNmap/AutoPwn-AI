"""The gateway between a student and the models (docs/architecture/04-agent.md section 9).

Only this layer touches the database. It checks that a model is approved and that the token
budgets are not used up, reserves tokens before a call and settles them after, writes every call
to llm_usage, and keeps an explain/summary answer so the same one is not paid for twice. The keys
and the calls to providers stay in the llm layer: the API never comes here.
"""
from __future__ import annotations

import threading
import weakref
from dataclasses import dataclass
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..db.tables import AiOutput, Lab, LabAccess, LlmUsage
from ..llm import LLMError, Message, Reply, ToolSpec, estimate_tokens
from ..llm.catalog import PROVIDERS, CatalogCache, provider_of
from ..llm.config import Config, ConfigFile, Model, redact_keys
from ..llm.discovery import discover_models
from ..llm.failover import Failover
from ..llm.litellm_provider import LiteLLMProvider
from .core import Core
from .errors import Forbidden, Invalid, NotFound, ServiceError, TooMany
from .locks import distributed_lock

MAX_TOKENS = 16384
RESERVE_OUTPUT_CAP = 8192
DEFAULT_RESERVE_OUTPUT = 4096


def _reserved_output(max_tokens: int | None) -> int:
    return DEFAULT_RESERVE_OUTPUT if max_tokens is None else max(1, min(max_tokens, RESERVE_OUTPUT_CAP))


class BudgetUsedUp(TooMany):
    code = "budget"


@dataclass(frozen=True)
class Spend:
    tokens_in: int
    tokens_out: int
    cost: float | None


def _make_provider(config: Config, model_id: str) -> LiteLLMProvider:
    model = config.models[model_id]
    key = (config.keys.get(model.key_name, "") if model.key_name else "").strip()
    return LiteLLMProvider(model_id, api_key=key, api_base=model.api_base)


def _default_make_provider(config: Config, model_id: str) -> Any:
    return _make_provider(config, model_id)


class LlmGateway:
    """One per process, shared. Reservations are serialized so two calls cannot overspend together."""

    def __init__(self, core: Core, provider: Any = None, discover: Any = None):
        self.core = core
        self.file = ConfigFile(
            core.settings.llm_config,
            lock_fn=lambda: distributed_lock(core.redis, "autopwn:lock:llm-config"),
        )
        self.catalog_cache = CatalogCache(
            None if core.redis is not None else core.settings.llm_config.with_name("llm_catalog.json"),
            redis=core.redis,
        )
        self._make = provider or _default_make_provider
        self._discover = discover or discover_models
        self._reserve = threading.Lock()
        self._cooling_lock = threading.Lock()
        self._cooling: dict[str, float] = {}

    @property
    def config(self) -> Config:
        return self.file.read()

    # ── what the user may use ──

    def approved(self) -> list[str]:
        return sorted(m for m, spec in self.config.models.items() if spec.approved)

    def model_for(self, role: str, chosen: str = "") -> str:
        """The model for a role: the one the user chose if it is approved, else the role's default."""
        config = self.config
        if chosen and chosen in self.approved():
            return chosen
        if chosen:
            raise Forbidden(f"'{chosen}' is not an approved model", "model_not_approved")
        default = config.defaults.get(role) or config.defaults.get("agent")
        if not default or default not in config.models:
            raise ServiceError("no model is configured for this, ask an administrator", "no_model")
        return default

    def tools_ok(self, model_id: str) -> bool:
        """The agent needs a model that can call tools. Defaults to True unless provider/admin says False."""
        spec = self.config.models.get(model_id)
        if spec and spec.tools is not None:
            return bool(spec.tools)
        cached = self.catalog_cache.find_model(model_id)
        if cached and cached.tools is not None:
            return bool(cached.tools)
        return True

    def context_of(self, model_id: str) -> int:
        """Context window size (tokens) for `model_id` from admin config or live catalog cache, else 32k."""
        spec = self.config.models.get(model_id)
        if spec and spec.context and spec.context > 0:
            return int(spec.context)
        cached = self.catalog_cache.find_model(model_id)
        if cached and cached.context and cached.context > 0:
            return int(cached.context)
        return 32_000

    def chain(self, model_id: str) -> Failover:
        """The model and its approved fallbacks as one provider (sync `complete` or async `acomplete`)."""
        config = self.config
        if model_id not in config.models:
            raise NotFound(f"'{model_id}' is not configured", "unknown_model")
        if not config.models[model_id].approved:
            raise Forbidden(f"'{model_id}' is not an approved model", "model_not_approved")
        wanted = [
            model_id,
            *(m for m in config.fallbacks if m != model_id and m in config.models and config.models[m].approved),
        ]
        return Failover([(m, (lambda m=m: self._make(config, m))) for m in wanted],
                        cooling=self._cooling, lock=self._cooling_lock)

    # ── budgets ──

    def _limits(self, config: Config, lab_id: str, token_budget: int) -> tuple[int, int]:
        """(per user in this lab, whole lab); 0 means no limit."""
        return token_budget or config.user_budget, config.lab_budgets.get(lab_id, config.lab_budget)

    def _used(self, s: Session, lab_id: str, user_id: str | None = None) -> int:
        q = select(func.coalesce(func.sum(LlmUsage.tokens_in + LlmUsage.tokens_out), 0)).where(LlmUsage.lab_id == lab_id)
        if user_id is not None:
            q = q.where(LlmUsage.user_id == user_id)
        return int(s.scalar(q) or 0)

    def budget(self, lab_id: str, user_id: str, token_budget: int, *, own_only: bool = False) -> dict[str, int | None]:
        """What is left. A student sees only their own use, never the lab's total (that would show the others)."""
        user_limit, lab_limit = self._limits(self.config, lab_id, token_budget)
        with self.core.db.session() as s:
            mine = self._used(s, lab_id, user_id)
            out: dict[str, int | None] = {"user_limit": user_limit, "user_used": mine,
                                          "user_left": max(0, user_limit - mine) if user_limit else None}
            if not own_only:
                lab = self._used(s, lab_id)
                out |= {"lab_limit": lab_limit, "lab_used": lab, "lab_left": max(0, lab_limit - lab) if lab_limit else None}
            return out

    def usage(self, *, lab_id: str | None = None, lab_ids: set[str] | None = None, user_id: str | None = None) -> list[dict]:
        """Totals per (lab, user, model)."""
        with self.core.db.session() as s:
            q = (select(LlmUsage.lab_id, LlmUsage.user_id, LlmUsage.model, func.count(), func.sum(LlmUsage.tokens_in),
                        func.sum(LlmUsage.tokens_out), func.sum(LlmUsage.cost))
                 .group_by(LlmUsage.lab_id, LlmUsage.user_id, LlmUsage.model))
            if lab_id is not None:
                q = q.where(LlmUsage.lab_id == lab_id)
            if lab_ids is not None:
                q = q.where(LlmUsage.lab_id.in_(sorted(lab_ids)))
            if user_id is not None:
                q = q.where(LlmUsage.user_id == user_id)
            return [{"lab_id": r[0], "user_id": r[1], "model": r[2], "calls": r[3], "tokens_in": int(r[4] or 0),
                     "tokens_out": int(r[5] or 0), "cost": round(float(r[6] or 0), 6)} for r in s.execute(q)]

    def want(self, messages: list[Message], tools: list[ToolSpec] | None, max_tokens: int | None) -> int:
        return estimate_tokens(messages, tools or ()) + _reserved_output(max_tokens)

    def _student_token_budget(self, s: Session, lab_id: str, user_id: str) -> int:
        member = s.get(LabAccess, (lab_id, user_id))
        if member is None or member.access != "student":
            return 0
        raw = (member.permissions or {}).get("token_budget", 0)
        return int(raw) if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0 else 0

    def reserve(self, lab_id: str, user_id: str, model_id: str, kind: str, want: int, *,
                token_budget: int | None = None) -> int:
        """Hold `want` tokens before a call, so concurrent calls cannot overspend. Raises BudgetUsedUp."""
        with self._reserve, self.core.db.session() as s:
            s.scalars(select(Lab.id).where(Lab.id == lab_id).with_for_update()).one_or_none()
            effective_budget = self._student_token_budget(s, lab_id, user_id) if token_budget is None else token_budget
            user_limit, lab_limit = self._limits(self.config, lab_id, effective_budget)
            if user_limit and self._used(s, lab_id, user_id) + want > user_limit:
                raise BudgetUsedUp("you have used up your token budget for this lab")
            if lab_limit and self._used(s, lab_id) + want > lab_limit:
                raise BudgetUsedUp("this lab has used up its token budget, ask an administrator")
            row = LlmUsage(user_id=user_id, lab_id=lab_id, kind=kind, provider=provider_of(model_id), model=model_id,
                           tokens_in=want, tokens_out=0, cost=0.0, at=self.core.clock())
            s.add(row)
            s.flush()
            return row.id

    def settle(self, row_id: int, spend: Spend) -> None:
        """Set the reservation to what the call really used."""
        with self.core.db.session() as s:
            row = s.get(LlmUsage, row_id)
            if row is not None:
                row.tokens_in, row.tokens_out, row.cost = spend.tokens_in, spend.tokens_out, spend.cost or 0.0

    def release(self, row_id: int) -> None:
        """Give the reservation back when the call never happened (also after a cancel, G79)."""
        with self.core.db.session() as s:
            s.execute(delete(LlmUsage).where(LlmUsage.id == row_id))


    # ── live provider model discovery: enqueued to the agent, never called from the API ──
    def request_discover(self, provider_id: str, *, api_base: str | None = None) -> dict:
        from ..llm.config import check_api_base
        from .queue import LLM_DISCOVER

        if provider_id not in PROVIDERS:
            raise NotFound(f"unknown provider '{provider_id}'")
        provider = PROVIDERS[provider_id]
        clean_base = check_api_base(api_base) if api_base else ""
        if clean_base:
            self.file.change(lambda c: c.provider_bases.__setitem__(provider_id, clean_base))
        config = self.file.read()
        effective_base = clean_base or config.provider_bases.get(provider_id) or provider.api_base
        if provider.needs_key and provider.key_name not in config.keys:
            raise Invalid(f"set the API key for {provider.label} before loading its models", "needs_key")
        if provider.needs_api_base and not effective_base:
            raise Invalid(f"{provider.label} needs an API base URL before loading its models", "needs_api_base")
        entry = self.catalog_cache.mark_pending(provider_id, effective_base)
        self.core.queue.send(LLM_DISCOVER, provider_id, queue="agent")
        return entry

    def run_discover(self, provider_id: str) -> dict:
        """Fetch live models from the provider API (runs inside the agent container with egress)."""
        if provider_id not in PROVIDERS:
            raise NotFound(f"unknown provider '{provider_id}'")
        provider = PROVIDERS[provider_id]
        config = self.file.read()
        api_key = config.keys.get(provider.key_name, "") if provider.key_name else ""
        api_base = config.provider_bases.get(provider_id) or provider.api_base
        try:
            found = self._discover(provider_id, api_key=api_key, api_base=api_base)
        except LLMError as exc:
            return self.catalog_cache.set_error(provider_id, redact_keys(config, str(exc)), api_base)
        except Exception as exc:
            return self.catalog_cache.set_error(provider_id, redact_keys(config, str(exc)), api_base)
        return self.catalog_cache.set_ready(provider_id, found, api_base)

    def read_catalog(self, provider_id: str) -> dict:
        if provider_id not in PROVIDERS:
            raise NotFound(f"unknown provider '{provider_id}'")
        return self.catalog_cache.get(provider_id)

    # ── connection test: enqueued to the agent, never called from the API ──
    def request_test(self, model_id: str) -> None:
        from .queue import LLM_TEST
        if model_id not in self.file.read().models:
            raise NotFound(f"'{model_id}' is not configured")
        if self.core.redis is not None:
            self.core.redis.delete(self._test_key(model_id))
        self.core.queue.send(LLM_TEST, model_id, queue="agent")

    def _test_key(self, model_id: str) -> str:
        return f"autopwn:llmtest:{model_id}"

    def run_test(self, model_id: str) -> dict:
        """Run the one tiny probe (in the agent container) and keep the result briefly for the admin."""
        import json
        result = Models(self).test(model_id)
        if self.core.redis is not None:
            self.core.redis.setex(self._test_key(model_id), 300, json.dumps(result))
        return result

    def read_test(self, model_id: str) -> dict | None:
        import json
        if self.core.redis is None:
            return None
        raw = self.core.redis.get(self._test_key(model_id))
        return json.loads(raw) if raw else None

    # ── the call ──

    def complete(self, *, lab_id: str, user_id: str, model_id: str, kind: str, messages: list[Message],
                 tools: list[ToolSpec] | None = None, max_tokens: int | None = None) -> tuple[Reply, Spend]:
        """Reserve, call (with failover), settle. A call that never happened reserves nothing."""
        if max_tokens is not None:
            max_tokens = max(1, min(max_tokens, MAX_TOKENS))
        reserved_out = _reserved_output(max_tokens)
        chain = self.chain(model_id)                                # also validates the model is configured
        want = self.want(messages, tools, max_tokens)
        row_id = self.reserve(lab_id, user_id, model_id, kind, want)
        try:
            reply = chain.complete(messages, tools or (), max_tokens=max_tokens)
        except LLMError as e:
            self.release(row_id)
            raise ServiceError(redact_keys(self.config, str(e)), "llm_failed") from e
        except BaseException:
            self.release(row_id)
            raise
        spend = Spend(reply.usage.tokens_in or max(0, want - reserved_out), reply.usage.tokens_out, reply.usage.cost)
        self.settle(row_id, spend)
        return reply, spend

    async def acomplete(
        self,
        *,
        lab_id: str,
        user_id: str,
        model_id: str,
        kind: str,
        messages: list[Message],
        tools: list[ToolSpec] | None = None,
        max_tokens: int | None = None,
        on_text: Any = None,
        provider: Any = None,
    ) -> tuple[Reply, Spend]:
        """Async reserve -> call (with failover & streaming) -> settle. Releases under shield on cancel (G79)."""
        import asyncio

        if max_tokens is not None:
            max_tokens = max(1, min(max_tokens, MAX_TOKENS))
        reserved_out = _reserved_output(max_tokens)
        active = provider or self.chain(model_id)
        want = self.want(messages, tools, max_tokens)
        row_id = await asyncio.to_thread(self.reserve, lab_id, user_id, model_id, kind, want)
        try:
            reply = await active.acomplete(messages, tools or (), max_tokens=max_tokens, on_text=on_text)
        except asyncio.CancelledError:
            await asyncio.shield(asyncio.to_thread(self.release, row_id))
            raise
        except LLMError as e:
            await asyncio.to_thread(self.release, row_id)
            raise ServiceError(redact_keys(self.config, str(e)), "llm_failed") from e
        except BaseException:
            await asyncio.to_thread(self.release, row_id)
            raise
        spend = Spend(reply.usage.tokens_in or max(0, want - reserved_out), reply.usage.tokens_out, reply.usage.cost)
        await asyncio.to_thread(self.settle, row_id, spend)
        return reply, spend

    def cached(self, s: Session, kind: str, subject: str, *, prompt_version: str | None = None) -> dict | None:
        query = select(AiOutput).where(AiOutput.kind == kind, AiOutput.subject == subject)
        if prompt_version is not None:
            query = query.where(AiOutput.prompt_version == prompt_version)
        row = s.scalar(query.order_by(AiOutput.created_at, AiOutput.id).limit(1))
        return dict(row.output) if row is not None else None

    def remember(self, s: Session, kind: str, subject: str, model_id: str, prompt_version: str, output: dict, spend: Spend) -> None:
        from sqlalchemy.dialects import postgresql, sqlite
        insert = (postgresql if s.get_bind().dialect.name == "postgresql" else sqlite).insert
        row = {"kind": kind, "subject": subject, "provider": provider_of(model_id), "model": model_id,
               "prompt_version": prompt_version, "output": output, "tokens_in": spend.tokens_in, "tokens_out": spend.tokens_out}
        stmt = insert(AiOutput).values(**row, created_at=self.core.clock())
        s.execute(stmt.on_conflict_do_nothing(index_elements=["kind", "subject", "model", "prompt_version"]))


# ── administration (the Models page; keys are never returned, logged or audited) ──

def _hint(value: str) -> str:
    return f"…{value[-4:]}" if len(value) >= 8 else "set"


def _merge_model_meta(spec: Model, live: Any, values: dict[str, Any]) -> None:
    for field, val in values.items():
        if val is not None:
            setattr(spec, field, val)
        elif getattr(spec, field) is None and live is not None and getattr(live, field) is not None:
            setattr(spec, field, getattr(live, field))


class Models:
    """The administrator's view and edits of llm.json. Keys pass through but never come back out."""

    def __init__(self, gateway: LlmGateway):
        self.gateway, self.core, self.file = gateway, gateway.core, gateway.file

    def view(self) -> dict:
        config = self.file.read()
        cached_all = self.gateway.catalog_cache.all_status()
        models = []
        for model_id in sorted(config.models):
            spec = config.models[model_id]
            live = self.gateway.catalog_cache.find_model(model_id)
            tools = spec.tools if spec.tools is not None else (live.tools if live and live.tools is not None else True)
            vision = spec.vision if spec.vision is not None else (live.vision if live else None)
            context = spec.context or (live.context if live else None)
            price_in = spec.price_in if spec.price_in is not None else (live.price_in if live else None)
            price_out = spec.price_out if spec.price_out is not None else (live.price_out if live else None)
            models.append({"id": model_id, "provider": provider_of(model_id), "approved": spec.approved,
                           "key_name": spec.key_name, "key_set": self._key_set(config, spec.key_name), "api_base": spec.api_base,
                           "tools": tools, "vision": vision, "context": context, "price_in": price_in, "price_out": price_out})
        names = {spec.key_name for spec in config.models.values() if spec.key_name} | set(config.keys)
        keys = [{"name": n, "hint": _hint(config.keys[n]) if n in config.keys else "", "set": n in config.keys} for n in sorted(names) if n]
        providers = []
        for p in PROVIDERS.values():
            st = cached_all.get(p.id) if isinstance(cached_all.get(p.id), dict) else {}
            providers.append({
                "id": p.id, "label": p.label, "key_name": p.key_name, "needs_key": p.needs_key,
                "needs_api_base": p.needs_api_base, "note": p.note,
                "api_base": config.provider_bases.get(p.id) or p.api_base,
                "catalog_status": str(st.get("status") or "empty"),
                "catalog_count": len(st.get("models") or []),
                "catalog_error": str(st.get("error") or ""),
                "catalog_fetched_at": st.get("fetched_at"),
            })
        return {"models": models, "keys": keys, "providers": providers, "defaults": dict(config.defaults),
                "fallbacks": list(config.fallbacks), "user_budget": config.user_budget, "lab_budget": config.lab_budget}

    def _key_set(self, config: Config, name: str) -> bool:
        return bool(name) and name in config.keys

    def catalog(self, provider_id: str) -> dict:
        """Return live-discovered models for this provider (empty until fetched from the provider)."""
        return self.gateway.read_catalog(provider_id)

    def refresh_catalog(self, actor, provider_id: str, *, api_base: str | None = None) -> dict:
        entry = self.gateway.request_discover(provider_id, api_base=api_base)
        self._audit(actor, "llm.catalog_refreshed", provider=provider_id)
        return entry

    def set_model(self, actor, model_id: str, *, approved: bool | None = None, key_name: str | None = None,
                  api_base: str | None = None, tools: bool | None = None, vision: bool | None = None,
                  context: int | None = None, price_in: float | None = None,
                  price_out: float | None = None) -> None:
        from ..llm.config import check_api_base, check_key_name, check_model_id
        model_id = check_model_id(model_id)
        pid = provider_of(model_id)
        provider = PROVIDERS[pid]
        if key_name:
            check_key_name(key_name)
        current = self.file.read()
        effective_base = check_api_base(api_base) if api_base else (current.provider_bases.get(pid) or "")
        if provider.needs_api_base and not effective_base and model_id not in current.models:
            raise Invalid(f"{provider.label} needs an API base", "needs_api_base")
        live = self.gateway.catalog_cache.find_model(model_id)

        def edit(c: Config) -> None:
            spec = c.models.get(model_id) or Model(key_name=provider.key_name)
            if approved is not None:
                spec.approved = approved
            if key_name is not None:
                spec.key_name = key_name
            if effective_base and (api_base is not None or not spec.api_base):
                spec.api_base = effective_base
            _merge_model_meta(spec, live, {
                "tools": tools,
                "vision": vision,
                "context": context,
                "price_in": price_in,
                "price_out": price_out,
            })
            c.models[model_id] = spec
        self.file.change(edit)
        self._audit(actor, "llm.model_set", model=model_id, approved=approved)

    def remove_model(self, actor, model_id: str) -> None:
        def edit(c: Config) -> None:
            if model_id not in c.models:
                raise NotFound(f"'{model_id}' is not configured")
            del c.models[model_id]
            c.defaults = {role: m for role, m in c.defaults.items() if m != model_id}
            c.fallbacks = [m for m in c.fallbacks if m != model_id]
        self.file.change(edit)
        self._audit(actor, "llm.model_removed", model=model_id)

    def set_key(self, actor, name: str, value: str) -> None:
        """Save the key (never audited/logged/returned) and auto-trigger live model discovery."""
        from ..llm.config import check_key, check_key_name
        name = check_key_name(name)
        value = check_key(value)
        self.file.change(lambda c: c.keys.__setitem__(name, value))
        self._audit(actor, "llm.key_set", key=name)                   # the name only
        cfg = self.file.read()
        if self.core.redis is not None:
            for mid, spec in cfg.models.items():
                if spec.key_name == name:
                    self.core.redis.delete(self.gateway._test_key(mid))
        for pid, provider in PROVIDERS.items():
            if provider.key_name != name:
                continue
            if provider.needs_api_base and not (cfg.provider_bases.get(pid) or provider.api_base):
                continue
            try:
                self.gateway.request_discover(pid)
            except Exception:
                import logging
                logging.getLogger(__name__).warning("failed to queue model discovery for %s", pid, exc_info=True)

    def remove_key(self, actor, name: str) -> None:
        def edit(c: Config) -> None:
            if name not in c.keys:
                raise NotFound(f"no key '{name}'")
            del c.keys[name]
        self.file.change(edit)
        for pid, provider in PROVIDERS.items():
            if provider.key_name == name:
                self.gateway.catalog_cache.clear(pid)
        self._audit(actor, "llm.key_removed", key=name)

    def _validate_default_model(self, config: Config, role: str, model_id: str) -> None:
        if not model_id:
            return
        spec = config.models.get(model_id)
        if spec is None:
            raise Invalid(f"'{model_id}' is not configured")
        if not spec.approved:
            raise Invalid(f"'{model_id}' must be approved before setting it as a default")
        if role in ("agent", "agent_fast", "agent_reason") and not self.gateway.tools_ok(model_id):
            raise Invalid(f"'{model_id}' does not support tool calling and cannot be used for '{role}'")

    def _validate_fallback_model(self, config: Config, model_id: str) -> None:
        if model_id not in config.models:
            raise Invalid(f"'{model_id}' is not configured")
        if not config.models[model_id].approved:
            raise Invalid(f"'{model_id}' must be approved before adding it to fallbacks")
        if not self.gateway.tools_ok(model_id):
            raise Invalid(f"'{model_id}' does not support tool calling and cannot be added to fallbacks")

    def set_defaults(self, actor, *, defaults: dict[str, str] | None = None, fallbacks: list[str] | None = None,
                     user_budget: int | None = None, lab_budget: int | None = None, lab_budgets: dict[str, int] | None = None) -> None:
        from ..llm.config import ROLES
        config = self.file.read()
        for role, model_id in (defaults or {}).items():
            if role not in ROLES:
                raise Invalid(f"a role is one of {', '.join(ROLES)}")
            self._validate_default_model(config, role, model_id)
        for model_id in fallbacks or []:
            self._validate_fallback_model(config, model_id)
        for budget in (user_budget, lab_budget, *(lab_budgets or {}).values()):
            if budget is not None and (type(budget) is not int or budget < 0):
                raise Invalid("a budget is a whole number of tokens, 0 or more")

        def edit(c: Config) -> None:
            if defaults is not None:
                c.defaults = {r: m for r, m in defaults.items() if m}
            if fallbacks is not None:
                c.fallbacks = list(fallbacks)
            if user_budget is not None:
                c.user_budget = user_budget
            if lab_budget is not None:
                c.lab_budget = lab_budget
            if lab_budgets is not None:
                c.lab_budgets.update(lab_budgets)
        self.file.change(edit)
        self._audit(actor, "llm.defaults_set", roles=sorted(r for r, m in (defaults or {}).items() if m))

    def set_lab_budget(self, actor, lab_id: str, budget: int) -> dict[str, int]:
        """Set or clear (0 = unlimited/default) the per-lab LLM token budget."""
        if type(budget) is not int or budget < 0:
            raise Invalid("a budget is a whole number of tokens, 0 or more")
        self.set_defaults(actor, lab_budgets={lab_id: budget})
        return {"lab_id": lab_id, "lab_budget": budget}

    def test(self, model_id: str) -> dict:
        """One tiny prompt, to see that the key and endpoint work. Not billed to anyone."""
        import time
        config = self.file.read()
        if model_id not in config.models:
            raise NotFound(f"'{model_id}' is not configured")
        started = time.monotonic()
        try:
            reply = self.gateway._make(config, model_id).complete(
                [Message("user", "Reply with the one word: ok")], max_tokens=128)
        except LLMError as e:
            return {"model": model_id, "ok": False, "ms": round((time.monotonic() - started) * 1000),
                    "error": redact_keys(config, str(e))[:300]}
        return {"model": model_id, "ok": True, "ms": round((time.monotonic() - started) * 1000),
                "reply": redact_keys(config, reply.content.strip())[:120]}

    def _audit(self, actor, action: str, **data) -> None:
        from . import audit
        with self.core.db.session() as s:
            audit.record(self.core, s, actor, action, **data)


_GATEWAYS_LOCK = threading.Lock()
_GATEWAYS: dict[int, tuple[weakref.ref[Core], LlmGateway]] = {}


def gateway_for(core: Core) -> LlmGateway:
    """Return a shared per-`Core` `LlmGateway` (preserving cooldowns and the reservation lock)."""
    key = id(core)
    with _GATEWAYS_LOCK:
        entry = _GATEWAYS.get(key)
        if entry is not None and entry[0]() is core:
            return entry[1]
        gw = LlmGateway(core)

        def _drop(ref: weakref.ref[Core], k: int = key) -> None:
            with _GATEWAYS_LOCK:
                cur = _GATEWAYS.get(k)
                if cur is not None and cur[0] is ref:
                    del _GATEWAYS[k]

        _GATEWAYS[key] = (weakref.ref(core, _drop), gw)
        return gw
