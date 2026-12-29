"""The active tool set stays within MAX_ACTIVE=18, enforces capabilities, and exposes Pro-CDP tools."""
from __future__ import annotations

from pathlib import Path

import pytest

from autopwn.domain.agent_plan import Klass, Mode
from autopwn.services.toolcatalog import (
    CAPABILITIES,
    CATALOG,
    EXPLORE_TOOLS,
    MAX_ACTIVE,
    klass_map,
    offered,
    permitted_catalog,
    public_catalog,
    tier1_directory,
)

CONSOLIDATED_CDP = (
    "browser_session",
    "browser_act",
    "browser_inspect_dom",
    "browser_inspect_network",
    "browser_inspect_storage",
    "browser_inspect_sources",
    "browser_eval_capture",
)


@pytest.mark.parametrize("mode", list(Mode))
def test_at_most_max_active_tools_in_any_mode(mode):
    assert MAX_ACTIVE == 18
    assert len(offered(mode)) == 8
    assert len(offered(mode)) <= MAX_ACTIVE
    # even a task that names every touch tool in the catalog cannot push the list over the cap
    everything = tuple(CATALOG)
    shown = offered(mode, everything, activated=everything)
    assert len(shown) <= MAX_ACTIVE and len({s.name for s in shown}) == len(shown)


def test_every_tool_has_valid_capability_and_core_slots_never_truncated():
    valid_caps = set(CAPABILITIES) | {""}
    for name, spec in CATALOG.items():
        assert spec.capability in valid_caps, f"{name} has invalid capability {spec.capability!r}"
        if not spec.is_session and name not in ("tool_status", "read_artifact"):
            assert spec.capability.startswith("tools."), f"{name} missing capability"

    assert len(set(CAPABILITIES)) == 8
    for mode, expected_core in (
        (Mode.PLAN, {"ask_user", "propose_plan", "remember", "list_assets", "list_findings", "read_scan", "get_coverage", "read_artifact"}),
        (Mode.EXECUTE, {"update_task", "remember", "propose_plan", "record_agent_finding", "activate_tools", "tool_status", "read_artifact", "list_findings"}),
        (Mode.VALIDATE, {"update_task", "remember", "propose_plan", "record_agent_finding", "activate_tools", "tool_status", "read_artifact", "traffic_inspect"}),
    ):
        names = {s.name for s in offered(mode, tuple(CATALOG), activated=tuple(CATALOG))}
        assert expected_core <= names, f"{mode}: truncated core {expected_core - names}"


def test_record_agent_finding_and_activate_tools_metadata():
    rec = CATALOG["record_agent_finding"]
    assert rec.klass is Klass.SESSION
    assert rec.queue == "inline"
    assert rec.scoped is True
    assert rec.counts is False
    assert rec.mentionable is True
    assert rec.capability == "tools.findings_write"
    assert set(rec.modes) == {Mode.EXECUTE, Mode.VALIDATE}
    assert any(item["name"] == "record_agent_finding" for item in public_catalog())

    act = CATALOG["activate_tools"]
    assert act.klass is Klass.SESSION
    assert act.queue == "inline"
    assert act.counts is False
    assert act.capability == ""
    assert set(act.modes) == {Mode.EXECUTE, Mode.VALIDATE}
    assert not any(item["name"] == "activate_tools" for item in public_catalog())


def test_consolidated_pro_cdp_tools_only_no_legacy_aliases_or_loop_shim():
    from autopwn.browser import consumer
    from autopwn.toolkit import registry
    from autopwn.worker.tools import HANDLERS

    root = Path(__file__).resolve().parents[2]
    assert not (root / "autopwn" / "agent" / "loop.py").exists()
    assert not hasattr(consumer, "BROWSER_TOOLS")
    assert not hasattr(consumer, "ALL_BROWSER_TOOLS")

    deprecated_tools = [name for name, spec in CATALOG.items() if spec.deprecated]
    assert deprecated_tools == [], f"deprecated tools remain: {deprecated_tools}"

    assert set(CONSOLIDATED_CDP) == set(consumer.CONSOLIDATED_BROWSER_TOOLS)
    for name in CONSOLIDATED_CDP:
        assert name in CATALOG
        assert name in EXPLORE_TOOLS
        assert CATALOG[name].queue == "browser"
        assert CATALOG[name].scoped is True
        assert CATALOG[name].schema["required"] == ["action"]
        assert "enum" in CATALOG[name].schema["properties"]["action"]

    # Strict 1-to-1 catalog <-> handler contract (zero missing, zero orphan handlers)
    toolkit_handlers = set(registry._READ) | set(registry._SESSION)
    worker_handlers = set(HANDLERS)
    browser_handlers = set(consumer._RAW_TOOLS)
    assert not hasattr(consumer, "_PAGE_TOOLS")
    assert browser_handlers == set(CONSOLIDATED_CDP)

    all_handlers = toolkit_handlers | worker_handlers | browser_handlers
    assert set(CATALOG) == all_handlers, (
        f"missing handlers={set(CATALOG) - all_handlers}, orphan handlers={all_handlers - set(CATALOG)}"
    )
    assert len(toolkit_handlers) + len(worker_handlers) + len(browser_handlers) == len(CATALOG)

    # Every catalog tool has a valid JSON object schema
    for name, spec in CATALOG.items():
        assert isinstance(spec.schema, dict), f"{name} schema must be a dict"
        assert spec.schema.get("type") == "object", f"{name} schema missing type=object"
        assert isinstance(spec.schema.get("properties"), dict), f"{name} schema missing properties dict"


def test_plan_mode_shows_no_touch_tools():
    names = {s.name for s in offered(Mode.PLAN, ("nmap", "nuclei", "http_request"))}
    assert names.isdisjoint({"nmap", "nuclei", "http_request"}) and "list_assets" in names


def test_execute_shows_only_the_current_tasks_touch_tools():
    names = {s.name for s in offered(Mode.EXECUTE, ("nuclei",))}
    assert "nuclei" in names and "nmap" not in names and "tool_status" in names


def test_offered_lru_keeps_recent_activated_and_omits_denied_capabilities():
    task_tools = ("nmap", "httpx", "katana", "ffuf", "tlsx", "nse_safe", "subfinder", "dnsx", "gau", "nuclei")
    # Most recently activated tool hot-loads even when task_tools fills all 10 slots
    shown = offered(Mode.EXECUTE, task_tools, activated=("traffic_diff", "jwt_audit"))
    names = {s.name for s in shown}
    assert len(shown) == MAX_ACTIVE
    assert {"traffic_diff", "jwt_audit"} <= names
    assert "record_agent_finding" in names and "activate_tools" in names

    # Denied capabilities are omitted completely from offered, permitted_catalog, and tier1_directory
    allowed = {"tools.recon"}
    exec_names = {s.name for s in offered(Mode.EXECUTE, ("nmap", "http_request", "browser_eval_capture"), allowed_caps=allowed)}
    assert "nmap" in exec_names
    assert "http_request" not in exec_names
    assert "browser_eval_capture" not in exec_names
    assert "record_agent_finding" not in exec_names
    assert "activate_tools" in exec_names

    perm_names = {s.name for s in permitted_catalog(allowed, Mode.EXECUTE)}
    assert "nmap" in perm_names and "http_request" not in perm_names and "browser_eval_capture" not in perm_names
    directory = tier1_directory(Mode.EXECUTE, allowed)
    assert "`nmap` |" in directory and "`http_request` |" not in directory and "`browser_eval_capture` |" not in directory


def test_the_catalog_has_a_class_for_every_tool():
    assert set(klass_map()) == set(CATALOG) and "tool_status" in CATALOG


def test_strict_enum_schemas_present():
    assert set(CATALOG["update_task"].schema["properties"]["status"]["enum"]) >= {"done", "failed", "skipped"}
    assert set(CATALOG["remember"].schema["properties"]["kind"]["enum"]) == {"inventory", "hypothesis", "tried", "note"}
    assert set(CATALOG["list_findings"].schema["properties"]["band"]["enum"]) == {"critical", "high", "medium", "low", "info"}
    assert set(CATALOG["list_findings"].schema["properties"]["status"]["enum"]) == {
        "detected", "validated", "false_positive", "risk_accepted", "fixed", "not_observed",
    }
    assert set(CATALOG["nmap"].schema["properties"]["profile"]["enum"]) == {"discover", "top-ports", "all-ports", "service"}
    assert set(CATALOG["http_request"].schema["properties"]["method"]["enum"]) >= {"GET", "POST", "PUT", "DELETE"}
    assert set(CATALOG["http_replay_mutate"].schema["properties"]["method"]["enum"]) >= {"GET", "POST", "PUT", "DELETE"}
    assert set(CATALOG["browser_session"].schema["properties"]["load_state"]["enum"]) == {"load", "domcontentloaded", "networkidle"}
    assert "error" in CATALOG["browser_eval_capture"].schema["properties"]["level"]["enum"]
    assert "xhr" in CATALOG["browser_inspect_network"].schema["properties"]["kind"]["enum"]
    assert set(CATALOG["nuclei"].schema["properties"]["severity"]["enum"]) == {"info", "low", "medium", "high", "critical"}
    assert "enum" in CATALOG["start_pipeline_scan"].schema["properties"]["profile"]
    task_tool_enum = CATALOG["propose_plan"].schema["properties"]["phases"]["items"]["properties"]["tasks"]["items"]["properties"]["tools"]["items"]["enum"]
    assert "nmap" in task_tool_enum and "browser_session" in task_tool_enum and "record_agent_finding" in task_tool_enum
    assert "ask_user" not in task_tool_enum and "activate_tools" not in task_tool_enum


def test_propose_plan_schema_and_plan_prompt_are_explicit():
    from autopwn.agent.prompts import system_prompt

    schema = CATALOG["propose_plan"].schema
    props = schema["properties"]
    assert props["kind"]["enum"] == ["recon", "full"]
    phase_props = props["phases"]["items"]["properties"]
    assert phase_props["title"]["enum"] == ["Recon", "Detect", "Validate", "Report"]
    task_props = phase_props["tasks"]["items"]["properties"]
    for field_name in ("title", "klass", "tools", "targets", "why", "done_when", "max_calls"):
        assert field_name in task_props, f"missing task property {field_name}"
    assert set(task_props["klass"]["enum"]) == {"read", "touch", "explore", "intrusive"}

    prompt = system_prompt(Mode.PLAN)
    assert "{{TOOL_MENU}}" not in prompt
    assert "permitted tools directory" not in prompt.lower()

    directory = tier1_directory(None)
    assert directory.splitlines()[0] == "tool | cap | modes | purpose | approval"
    assert "| plan/execute/validate |" in directory
    assert "| execute |" in directory
    assert "| execute/validate |" in directory
    assert "| validate |" in directory

    combined = f"{prompt}\n\n{directory}"
    for tool_name in ("nmap", "nse_safe", "nuclei", "httpx", "katana", "ffuf", "tlsx", "subfinder", "dnsx", "gau",
                      "http_request", "http_headers_audit", "record_agent_finding", "start_pipeline_scan",
                      "browser_session", "browser_inspect_dom", "browser_eval_capture", "validate_finding"):
        assert tool_name in combined, f"{tool_name} missing from PLAN prompt + directory"

    plan_md = Path("autopwn/agent/prompts/plan.md").read_text(encoding="utf-8")
    assert "deprecated legacy" not in plan_md.lower()
    assert "concrete in-scope ips/cidrs only" in plan_md.lower()
    assert "discovered from t1" in plan_md.lower()
    assert "recon" in plan_md.lower()
    assert "browzer" in plan_md.lower()
    for token in ("browser_session", "browser_act", "browser_inspect_*", "browser_eval_capture", "touch", "explore"):
        assert token in plan_md, f"{token} missing from plan.md browser routing note"

    targets_desc = task_props["targets"].get("description", "").lower()
    assert "concrete" in targets_desc and "ip" in targets_desc and "cidr" in targets_desc
    assert "discovered from t1" in targets_desc and "recon" in targets_desc


def test_track2c_catalog_schemas_and_explore_tools():
    assert "traffic_diff" in CATALOG and CATALOG["traffic_diff"].klass is Klass.READ
    assert "jwt_audit" in CATALOG and CATALOG["jwt_audit"].klass is Klass.READ
    assert "http_replay_mutate" in CATALOG and CATALOG["http_replay_mutate"].klass is Klass.INTRUSIVE
    assert "traffic_diff" in EXPLORE_TOOLS and "jwt_audit" in EXPLORE_TOOLS
    assert "http_replay_mutate" not in EXPLORE_TOOLS

    nuc_props = CATALOG["nuclei"].schema["properties"]
    for field in ("urls", "port", "web", "tags", "severity"):
        assert field in nuc_props

    http_props = CATALOG["http_request"].schema["properties"]
    for field in ("url", "params", "json", "port", "tls", "follow_redirects"):
        assert field in http_props

    ffuf_props = CATALOG["ffuf"].schema["properties"]
    assert set(ffuf_props["wordlist"]["enum"]) >= {"web-common", "api-common", "params-common"}
    assert set(ffuf_props["mode"]["enum"]) == {"path", "param"}
    assert "extensions" in ffuf_props and "headers" in ffuf_props


def test_browser_tool_schemas_match_session_enums():
    from autopwn.browser.session import _EDIT_DOM_ACTIONS

    dom_enum = CATALOG["browser_act"].schema["properties"]["dom_action"]["enum"]
    assert set(dom_enum) == _EDIT_DOM_ACTIONS
    assert len(dom_enum) == len(set(dom_enum))

    dec_enum = CATALOG["browser_inspect_network"].schema["properties"]["decision"]["enum"]
    assert set(dec_enum) == {"forward", "modify", "drop", "fulfill"}
    assert "block" not in dec_enum

    assert "description" in CATALOG["browser_inspect_network"].schema["properties"]["rule"]
    assert "description" in CATALOG["browser_eval_capture"].schema["properties"]["world"]
    assert "description" in CATALOG["start_pipeline_scan"].schema["properties"]["profile"]
    assert "quiet" in CATALOG["start_pipeline_scan"].schema["properties"]["profile"]["enum"]


def test_offered_prioritizes_current_task_tools_over_lru_activated_and_exposes_mentionable():
    from autopwn.services.toolcatalog import MAX_ACTIVE, public_catalog

    many_activated = (
        "list_assets", "list_findings", "read_scan", "get_coverage", "traffic_inventory",
        "traffic_search", "traffic_inspect", "traffic_diff", "http_headers_audit", "jwt_audit",
        "browser_extract_js_surface", "browser_inspect_dom",
    )
    specs = offered(Mode.EXECUTE, ("nmap", "httpx"), activated=many_activated)
    names = {s.name for s in specs}
    assert len(specs) <= MAX_ACTIVE
    assert "nmap" in names and "httpx" in names

    pub = {item["name"]: item for item in public_catalog()}
    assert pub["record_agent_finding"]["mentionable"] is True
    assert pub["record_agent_finding"]["deprecated"] is False
