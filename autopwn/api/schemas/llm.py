"""LLM administration, catalog discovery, connection test, AI helper, and usage schemas."""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field

from .common import In, Out


class AvailableModel(Out):
    id: str
    tools: bool | None
    context: int | None
    supports_vision: bool | None = None


class AiAnswer(Out):
    ready: bool
    output: dict[str, object] | None = None


class ModelConfig(In):
    approved: bool | None = None
    key_name: Annotated[str | None, Field(max_length=64)] = None
    api_base: Annotated[str | None, Field(max_length=300)] = None
    tools: bool | None = None
    vision: bool | None = None
    context: Annotated[int | None, Field(ge=1)] = None
    price_in: Annotated[float | None, Field(ge=0, allow_inf_nan=False)] = None
    price_out: Annotated[float | None, Field(ge=0, allow_inf_nan=False)] = None


class RefreshCatalog(In):
    provider: Annotated[str, Field(min_length=2, max_length=40)]
    api_base: Annotated[str | None, Field(max_length=300)] = None


class KeyValue(In):
    value: Annotated[str, Field(min_length=8, max_length=4096)]


class Defaults(In):
    defaults: dict[str, Annotated[str, Field(max_length=200)]] | None = None
    fallbacks: Annotated[list[Annotated[str, Field(max_length=200)]] | None, Field(max_length=10)] = None
    user_budget: Annotated[int | None, Field(ge=0)] = None
    lab_budget: Annotated[int | None, Field(ge=0)] = None


class TestModel(In):
    model_id: Annotated[str, Field(max_length=200)]


class LlmModelOut(Out):
    id: str
    provider: str
    approved: bool
    key_name: str
    key_set: bool
    api_base: str
    tools: bool
    vision: bool | None = None
    context: int | None
    price_in: float | None
    price_out: float | None


class LlmKeyOut(Out):
    name: str
    hint: str
    set: bool


class LlmProviderOut(Out):
    id: str
    label: str
    key_name: str
    needs_key: bool
    needs_api_base: bool
    note: str
    api_base: str
    catalog_status: str
    catalog_count: int
    catalog_error: str
    catalog_fetched_at: float | None


class LlmConfigOut(Out):
    models: list[LlmModelOut]
    keys: list[LlmKeyOut]
    providers: list[LlmProviderOut]
    defaults: dict[str, str]
    fallbacks: list[str]
    user_budget: int
    lab_budget: int


class CatalogModelOut(Out):
    id: str
    tools: bool | None = None
    vision: bool | None = None
    context: int | None = None
    price_in: float | None = None
    price_out: float | None = None


class CatalogStatusOut(Out):
    provider: str
    status: Literal["empty", "pending", "ready", "error"]
    fetched_at: float | None = None
    api_base: str = ""
    error: str = ""
    models: list[CatalogModelOut] = []


class ModelIdOut(Out):
    id: str


class ModelTestQueuedOut(Out):
    model: str
    status: Literal["queued"]


class ModelTestResultOut(Out):
    model: str
    status: Literal["pending", "ok", "error"] | None = None
    ok: bool | None = None
    ms: int | None = None
    reply: str | None = None
    error: str | None = None


class LlmUsageItemOut(Out):
    lab_id: str | None = None
    user_id: str
    model: str
    calls: int
    tokens_in: int
    tokens_out: int
    cost: float


class LlmUsageOut(Out):
    items: list[LlmUsageItemOut]
