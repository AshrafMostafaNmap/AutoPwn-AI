"""The Models page endpoints (03 section 5, T7.7): admin only, and a key never comes back out."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from autopwn.db.tables import AuditEvent
from autopwn.llm.config import ConfigFile, Model


@pytest.fixture
def configured(world):
    ConfigFile(world.core.settings.llm_config).change(lambda c: (
        c.models.__setitem__("anthropic/claude-sonnet-5-5", Model(approved=True, key_name="ANTHROPIC_API_KEY")),
        c.keys.__setitem__("ANTHROPIC_API_KEY", "sk-super-secret-value-9999")))
    return world


def test_only_an_admin_opens_the_models_page(configured, client):
    assert client("root").get("/api/llm/config").status_code == 200
    for who in ("sam", "vic", "ana", "sue"):
        assert client(who).get("/api/llm/config").status_code == 403


def test_the_view_masks_the_key(configured, client):
    view = client("root").get("/api/llm/config")
    assert view.status_code == 200 and "sk-super-secret" not in view.text
    key = next(k for k in view.json()["keys"] if k["name"] == "ANTHROPIC_API_KEY")
    assert key["set"] and key["hint"] == "…9999"


def test_setting_a_key_never_leaks_it_to_a_response_or_the_audit(configured, world, client):
    assert client("root").put("/api/llm/keys/OPENAI_API_KEY", json={"value": "sk-another-secret-1234"}).status_code == 204
    assert client("sam").put("/api/llm/keys/OPENAI_API_KEY", json={"value": "x" * 20}).status_code == 403
    for ev in world.rows(select(AuditEvent).where(AuditEvent.action.like("llm.%"))):
        assert "sk-another-secret" not in str(ev.data)
    assert "sk-another-secret" not in client("root").get("/api/llm/config").text


def test_approving_and_removing_a_model(configured, client):
    assert client("root").put("/api/llm/models/openai/gpt-5.5", json={"approved": True, "key_name": "OPENAI_API_KEY"}).status_code == 200
    assert any(m["id"] == "openai/gpt-5.5" for m in client("root").get("/api/llm/config").json()["models"])
    assert client("root").delete("/api/llm/models/openai/gpt-5.5").status_code == 204
    assert client("root").delete("/api/llm/models/openai/gpt-5.5").status_code == 404


def test_the_connection_test_goes_through_the_queue(configured, world, client):
    answer = client("root").post("/api/llm/test", json={"model_id": "anthropic/claude-sonnet-5-5"})
    assert answer.status_code == 202 and answer.json()["status"] == "queued"
    assert world.queue.sent[-1][0] == "autopwn.llm_test"
    assert client("root").get("/api/llm/test/anthropic/claude-sonnet-5-5").json()["status"] == "pending"
    assert client("sam").post("/api/llm/test", json={"model_id": "anthropic/claude-sonnet-5-5"}).status_code == 403


def test_defaults_and_budgets(configured, client):
    assert client("root").put(
        "/api/llm/defaults",
        json={"defaults": {"agent": "anthropic/claude-sonnet-5-5", "agent_reason": "anthropic/claude-sonnet-5-5"}, "user_budget": 50000},
    ).status_code == 204
    view = client("root").get("/api/llm/config").json()
    assert view["defaults"]["agent_reason"] == "anthropic/claude-sonnet-5-5" and view["user_budget"] == 50000
    assert client("root").put("/api/llm/defaults", json={"defaults": {"agent": "made/up"}}).status_code == 400


def test_catalog_is_dynamic_and_refresh_goes_through_agent_queue(configured, world, client):
    # Before discovery, catalog is empty (zero static models).
    empty = client("root").get("/api/llm/catalog", params={"provider": "anthropic"})
    assert empty.status_code == 200 and empty.json()["status"] == "empty" and empty.json()["models"] == []

    # Refreshing without a key for a key-requiring provider fails cleanly with 400.
    no_key = client("root").post("/api/llm/catalog/refresh", json={"provider": "openai"})
    assert no_key.status_code == 400

    # Refreshing a configured provider enqueues autopwn.llm_discover to the agent queue.
    refreshed = client("root").post("/api/llm/catalog/refresh", json={"provider": "anthropic"})
    assert refreshed.status_code == 202 and refreshed.json()["status"] == "pending"
    assert world.queue.sent[-1][0] == "autopwn.llm_discover"

    # Non-admins are forbidden.
    assert client("sam").post("/api/llm/catalog/refresh", json={"provider": "anthropic"}).status_code == 403


def test_llm_usage_and_lab_budget_endpoints(configured, world, client):
    from autopwn.db.tables import LlmUsage

    with world.core.db.session() as s:
        s.add(LlmUsage(
            user_id="ana", lab_id="web", kind="agent", provider="anthropic",
            model="anthropic/claude-sonnet-5-5", tokens_in=120, tokens_out=30, cost=0.01, at=world.core.clock(),
        ))
        s.add(LlmUsage(
            user_id="ben", lab_id="web", kind="agent", provider="anthropic",
            model="anthropic/claude-sonnet-5-5", tokens_in=200, tokens_out=50, cost=0.02, at=world.core.clock(),
        ))

    # Viewer forbidden on usage and budget
    assert client("vic").get("/api/llm/usage").status_code == 403
    assert client("vic").get("/api/labs/web/budget").status_code == 403

    # Admin sees all usage; student sees only their own
    root_usage = client("root").get("/api/llm/usage").json()["items"]
    assert {r["user_id"] for r in root_usage} == {"ana", "ben"}
    ana_usage = client("ana").get("/api/llm/usage").json()["items"]
    assert [r["user_id"] for r in ana_usage] == ["ana"]

    # Budget set is admin-only; student sees own_only (lab_* are None)
    assert client("sam").put("/api/labs/web/budget", json={"lab_budget": 1000}).status_code == 403
    set_res = client("root").put("/api/labs/web/budget", json={"lab_budget": 1000})
    assert set_res.status_code == 200 and set_res.json()["lab_limit"] == 1000

    staff_budget = client("sam").get("/api/labs/web/budget").json()
    assert staff_budget["lab_limit"] == 1000 and staff_budget["lab_used"] == 400 and staff_budget["lab_left"] == 600

    ana_budget = client("ana").get("/api/labs/web/budget").json()
    assert ana_budget["user_used"] == 150
    assert ana_budget["lab_limit"] is None and ana_budget["lab_used"] is None and ana_budget["lab_left"] is None


def test_llm_usage_allows_null_lab_id_for_admin(configured, world, client):
    from autopwn.db.tables import LlmUsage

    with world.core.db.session() as s:
        s.add(LlmUsage(
            user_id="root", lab_id=None, kind="agent", provider="anthropic",
            model="anthropic/claude-sonnet-5-5", tokens_in=50, tokens_out=15, cost=0.005, at=world.core.clock(),
        ))
        s.add(LlmUsage(
            user_id="ana", lab_id="web", kind="agent", provider="anthropic",
            model="anthropic/claude-sonnet-5-5", tokens_in=10, tokens_out=5, cost=0.001, at=world.core.clock(),
        ))

    res = client("root").get("/api/llm/usage")
    assert res.status_code == 200
    items = res.json()["items"]
    assert any(r["user_id"] == "root" and r["lab_id"] is None and r["tokens_in"] == 50 for r in items)

    root_web = client("root").get("/api/llm/usage", params={"lab_id": "web"})
    assert root_web.status_code == 200
    assert all(r["lab_id"] == "web" for r in root_web.json()["items"])

    ana_res = client("ana").get("/api/llm/usage")
    assert ana_res.status_code == 200
    assert [(r["user_id"], r["lab_id"]) for r in ana_res.json()["items"]] == [("ana", "web")]


def test_available_models_exposes_supports_vision_without_importing_litellm(world, client):
    import sys

    from autopwn.services.llm_gateway import LlmGateway

    ConfigFile(world.core.settings.llm_config).change(lambda c: (
        c.models.__setitem__("openai/gpt-vis", Model(approved=True, tools=True, vision=True)),
        c.models.__setitem__("openai/gpt-novis", Model(approved=True, tools=True, vision=False)),
        c.models.__setitem__("openai/gpt-unset", Model(approved=True, tools=True)),
        c.models.__setitem__("openai/gpt-cat", Model(approved=True, tools=True)),
    ))
    loaded = ConfigFile(world.core.settings.llm_config).read()
    assert loaded.models["openai/gpt-vis"].vision is True
    assert loaded.models["openai/gpt-novis"].vision is False
    assert loaded.models["openai/gpt-unset"].vision is None

    cache = LlmGateway(world.core).catalog_cache
    cache._write_provider("openai", {
        "provider": "openai",
        "status": "ready",
        "fetched_at": 1.0,
        "api_base": "",
        "error": "",
        "models": [
            {"id": "openai/gpt-cat", "tools": True, "vision": True},
            {"id": "openai/gpt-novis", "tools": True, "vision": True},
        ],
    })

    had_litellm = "litellm" in sys.modules
    resp = client("ana").get("/api/llm/available", params={"lab_id": "web"})
    assert resp.status_code == 200, resp.text
    if not had_litellm:
        assert "litellm" not in sys.modules
    by_id = {m["id"]: m for m in resp.json()}
    assert by_id["openai/gpt-vis"]["supports_vision"] is True
    assert by_id["openai/gpt-novis"]["supports_vision"] is False
    assert by_id["openai/gpt-unset"]["supports_vision"] is None
    assert by_id["openai/gpt-cat"]["supports_vision"] is True


def test_model_vision_persisted_and_exposed_in_config_and_catalog(world, client):
    from autopwn.services.llm_gateway import LlmGateway

    vl_id = "nvidia_nim/nvidia/nemotron-3.5-super-vl-120b-a12b"
    txt_id = "nvidia_nim/meta/llama-3.1-70b-instruct"
    cache = LlmGateway(world.core).catalog_cache
    cache._write_provider("nvidia_nim", {
        "provider": "nvidia_nim",
        "status": "ready",
        "fetched_at": 1.0,
        "api_base": "https://integrate.api.nvidia.com/v1",
        "error": "",
        "models": [
            {"id": vl_id, "tools": True, "vision": True},
            {"id": txt_id, "tools": True, "vision": None},
        ],
    })

    cat_res = client("root").get("/api/llm/catalog", params={"provider": "nvidia_nim"})
    assert cat_res.status_code == 200, cat_res.text
    cat_by_id = {m["id"]: m for m in cat_res.json()["models"]}
    assert cat_by_id[vl_id]["vision"] is True
    assert cat_by_id[txt_id]["vision"] is None

    # Approving without explicit vision inherits live catalog vision=True.
    assert client("root").put(f"/api/llm/models/{vl_id}", json={"approved": True}).status_code == 200
    cfg = client("root").get("/api/llm/config").json()
    by_id = {m["id"]: m for m in cfg["models"]}
    assert by_id[vl_id]["vision"] is True
    assert any(p["id"] == "nvidia_nim" and p["label"] == "NVIDIA NIM" for p in cfg["providers"])

    # Explicit vision override persists False and True.
    assert client("root").put(f"/api/llm/models/{vl_id}", json={"vision": False}).status_code == 200
    assert client("root").put(f"/api/llm/models/{txt_id}", json={"approved": True, "vision": True}).status_code == 200
    cfg2 = client("root").get("/api/llm/config").json()
    by_id2 = {m["id"]: m for m in cfg2["models"]}
    assert by_id2[vl_id]["vision"] is False
    assert by_id2[txt_id]["vision"] is True
