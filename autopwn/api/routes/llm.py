"""The Models page's endpoints (03 section 5), admin only except usage read.

The API writes llm.json and reads a masked view; it never returns, logs or audits a key, and never
calls a provider — the connection test is run by the agent container through the queue.
"""
from __future__ import annotations

from fastapi import APIRouter

from ...services import labs, permissions
from ...services.errors import Forbidden
from ...services.llm_gateway import LlmGateway, Models
from ..deps import CoreDep, User
from ..schemas import (
    CatalogStatusOut,
    Defaults,
    KeyValue,
    LlmConfigOut,
    LlmUsageItemOut,
    LlmUsageOut,
    ModelConfig,
    ModelIdOut,
    ModelTestQueuedOut,
    ModelTestResultOut,
    RefreshCatalog,
    TestModel,
)

router = APIRouter(prefix="/llm", tags=["llm"])


def _require_action(core: CoreDep, user: User, action: str, *, lab_id: str | None = None) -> str:
    perms = permissions.my_permissions(core, user, lab_id=lab_id)
    level = str(perms["effective"].get(action, "none"))
    if level == "none":
        raise Forbidden(f"your role does not allow this ({action})", "forbidden")
    return level


def _models(core: CoreDep, user: User) -> Models:
    _require_action(core, user, "models.manage")
    return Models(LlmGateway(core))


@router.get("/config")
def llm_config(core: CoreDep, user: User) -> LlmConfigOut:
    return LlmConfigOut.model_validate(_models(core, user).view())


@router.get("/catalog")
def llm_catalog(core: CoreDep, user: User, provider: str) -> CatalogStatusOut:
    return CatalogStatusOut.model_validate(_models(core, user).catalog(provider))


@router.post("/catalog/refresh", status_code=202)
def refresh_catalog(body: RefreshCatalog, core: CoreDep, user: User) -> CatalogStatusOut:
    """Enqueue live model discovery for a provider; the agent container fetches from the provider API."""
    return CatalogStatusOut.model_validate(_models(core, user).refresh_catalog(user, body.provider, api_base=body.api_base))


@router.put("/models/{model_id:path}")
def set_model(model_id: str, body: ModelConfig, core: CoreDep, user: User) -> ModelIdOut:
    models = _models(core, user)
    models.set_model(user, model_id, **body.model_dump(exclude_unset=True))
    return ModelIdOut(id=model_id)


@router.delete("/models/{model_id:path}", status_code=204)
def remove_model(model_id: str, core: CoreDep, user: User) -> None:
    _models(core, user).remove_model(user, model_id)


@router.put("/keys/{name}", status_code=204)
def set_key(name: str, body: KeyValue, core: CoreDep, user: User) -> None:
    _models(core, user).set_key(user, name, body.value)


@router.delete("/keys/{name}", status_code=204)
def remove_key(name: str, core: CoreDep, user: User) -> None:
    _models(core, user).remove_key(user, name)


@router.put("/defaults", status_code=204)
def set_defaults(body: Defaults, core: CoreDep, user: User) -> None:
    _models(core, user).set_defaults(user, **body.model_dump(exclude_unset=True))


@router.post("/test", status_code=202)
def test_model(body: TestModel, core: CoreDep, user: User) -> ModelTestQueuedOut:
    """Enqueue the probe; the agent runs it. Poll GET /llm/test/{model_id} for the result."""
    _models(core, user)
    LlmGateway(core).request_test(body.model_id)
    return ModelTestQueuedOut(model=body.model_id, status="queued")


@router.get("/test/{model_id:path}")
def test_result(model_id: str, core: CoreDep, user: User) -> ModelTestResultOut:
    _models(core, user)
    result = LlmGateway(core).read_test(model_id)
    return ModelTestResultOut.model_validate(result or {"model": model_id, "status": "pending"})


@router.get("/usage")
def llm_usage(core: CoreDep, user: User, lab_id: str | None = None, user_id: str | None = None) -> LlmUsageOut:
    level = _require_action(core, user, "llm.usage.read", lab_id=lab_id)
    gw = LlmGateway(core)
    target_user = user.id if level == "slice" else user_id
    if level == "all" or lab_id is not None:
        rows = gw.usage(lab_id=lab_id, user_id=target_user)
    else:
        lab_ids = {v.lab.id for v in labs.listing(core, user)}
        rows = gw.usage(lab_ids=lab_ids, user_id=target_user)
    return LlmUsageOut(items=[LlmUsageItemOut.model_validate(r) for r in rows])
