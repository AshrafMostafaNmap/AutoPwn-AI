"""The tool catalog: what each agent tool is, as data (docs/architecture/04-agent.md section 4).

Metadata only — no handlers. The handlers live in the `toolkit` layer above; the worker runs them.
This layer needs the metadata to enforce the plan contract, capability filtering, and policy before
a tool runs, and to show a model only the tools its current mode allows (<= MAX_ACTIVE = 18).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..domain import sha256_text
from ..domain.agent_plan import Klass, Mode

PLAN, EXECUTE, VALIDATE = Mode.PLAN, Mode.EXECUTE, Mode.VALIDATE

CAPABILITIES: tuple[str, ...] = (
    "tools.recon",
    "tools.web_crawl",
    "tools.http_craft",
    "tools.browser_inspect",
    "tools.browser_interact",
    "tools.browser_eval",
    "tools.intrusive",
    "tools.findings_write",
)

_HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
_LOAD_STATES = ["load", "domcontentloaded", "networkidle"]
_CONSOLE_LEVELS = ["", "log", "info", "warning", "error", "debug"]
_NET_KINDS = [
    "", "document", "stylesheet", "image", "media", "font",
    "script", "xhr", "fetch", "websocket", "eventsource", "other",
]
_SEVERITIES = ["info", "low", "medium", "high", "critical"]
_SCAN_PROFILES = ["quiet", "gentle", "balanced", "aggressive", "quick", "full"]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    klass: Klass
    description: str
    modes: tuple[Mode, ...]
    techniques: tuple[str, ...] = ()
    queue: str = "tools"
    scoped: bool = False
    counts: bool = True
    capability: str = ""
    mentionable: bool = False
    deprecated: bool = False
    schema: dict = field(default_factory=lambda: {"type": "object", "properties": {}})

    @property
    def is_session(self) -> bool:
        return self.klass is Klass.SESSION


def _tool(name: str, klass: Klass, description: str, modes: tuple[Mode, ...], **kw) -> ToolSpec:
    return ToolSpec(name, klass, description, modes, **kw)


_READ_MODES = (PLAN, EXECUTE, VALIDATE)
_EXEC_VAL = (EXECUTE, VALIDATE)

_BASE_TOOLS: list[ToolSpec] = [
    # session tools (klass=session): inline state writes, no worker queue
    _tool(
        "ask_user", Klass.SESSION,
        "Ask the operator one question with 2-4 options; pauses the turn.",
        (PLAN,), queue="inline", counts=False,
        schema={
            "type": "object",
            "properties": {
                "question": {"type": "string"},
                "options": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["question", "options"],
        },
    ),
    _tool(
        "update_task", Klass.SESSION,
        "Set the current task to done, failed or skipped, or leave a note.",
        _EXEC_VAL, queue="inline", counts=False,
        schema={
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "status": {"type": "string", "enum": ["done", "failed", "skipped", "in_progress"]},
                "note": {"type": "string"},
            },
            "required": ["task_id", "status"],
        },
    ),
    _tool(
        "remember", Klass.SESSION,
        "Write to the session's working memory: an endpoint, a hypothesis, a dead end.",
        _READ_MODES, queue="inline", counts=False,
        schema={
            "type": "object",
            "properties": {
                "note": {"type": "string"},
                "kind": {"type": "string", "enum": ["inventory", "hypothesis", "tried", "note"]},
            },
            "required": ["note"],
        },
    ),
    _tool(
        "record_agent_finding", Klass.SESSION,
        "Persist a verified finding (title, target, severity, evidence, remediation) into lab findings.",
        _EXEC_VAL, queue="inline", scoped=True, counts=False,
        capability="tools.findings_write", mentionable=True,
        schema={
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "target": {"type": "string"},
                "severity": {"type": "string", "enum": _SEVERITIES},
                "port": {"type": "integer"},
                "url": {"type": "string"},
                "cwe": {"type": "string"},
                "description": {"type": "string"},
                "remediation": {"type": "string"},
                "evidence": {"type": "string"},
            },
            "required": ["title", "target", "severity"],
        },
    ),
    # read tools: database/session inspection; zero target traffic
    _tool(
        "list_assets", Klass.READ, "The lab's hosts and their services.", _READ_MODES,
        capability="tools.recon",
        schema={"type": "object", "properties": {}},
    ),
    _tool(
        "list_findings", Klass.READ, "The findings so far, filtered.", _READ_MODES,
        capability="tools.recon",
        schema={
            "type": "object",
            "properties": {
                "status": {"type": "string", "enum": [
                    "detected", "validated", "false_positive", "risk_accepted", "fixed", "not_observed",
                ]},
                "band": {"type": "string", "enum": _SEVERITIES},
                "address": {"type": "string"},
            },
        },
    ),
    _tool(
        "read_scan", Klass.READ, "One scan with its stages.", _READ_MODES,
        capability="tools.recon",
        schema={"type": "object", "properties": {"scan_id": {"type": "string"}}, "required": ["scan_id"]},
    ),
    _tool(
        "get_coverage", Klass.READ, "Per host: what has been scanned and what is still missing.", _READ_MODES,
        capability="tools.recon",
        schema={"type": "object", "properties": {}},
    ),
    _tool(
        "read_artifact", Klass.READ,
        "Page through a large tool output that was stored (its ref is in the clip note).",
        _READ_MODES, counts=False,
        schema={
            "type": "object",
            "properties": {
                "ref": {"type": "string"},
                "grep": {"type": "string"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
            },
            "required": ["ref"],
        },
    ),
    _tool(
        "tool_status", Klass.READ,
        "Check status of a submitted tool run (returns summary + artifact ref).",
        _EXEC_VAL, counts=False,
        schema={
            "type": "object",
            "properties": {
                "run": {"type": "string"},
                "wait": {"type": "number", "minimum": 0, "maximum": 15},
            },
            "required": ["run"],
        },
    ),
    # read tools over recorded traffic: exempt from the task budget
    _tool(
        "traffic_inventory", Klass.READ,
        "A map of the recorded HTTP traffic: endpoints, methods, auth.",
        _EXEC_VAL, counts=False, capability="tools.web_crawl",
        schema={"type": "object", "properties": {}},
    ),
    _tool(
        "traffic_search", Klass.READ, "Search the recorded HTTP flows.",
        _EXEC_VAL, counts=False, capability="tools.web_crawl",
        schema={"type": "object", "properties": {"q": {"type": "string"}}},
    ),
    _tool(
        "traffic_inspect", Klass.READ, "One recorded flow in full (request and response).",
        _EXEC_VAL, counts=False, capability="tools.web_crawl",
        schema={"type": "object", "properties": {"flow_id": {"type": "integer"}}, "required": ["flow_id"]},
    ),
    _tool(
        "http_headers_audit", Klass.READ,
        "Audit recorded HTTP flows for missing CSP/HSTS/nosniff/Referrer-Policy, risky CORS, caching, and weak cookies.",
        _EXEC_VAL, counts=False, capability="tools.web_crawl",
        schema={"type": "object", "properties": {"host": {"type": "string"}}},
    ),
    _tool(
        "traffic_diff", Klass.READ,
        "Compare two recorded HTTP flows side by side (status, size delta, headers, JSON keys, body diff).",
        _EXEC_VAL, counts=False, capability="tools.web_crawl",
        schema={
            "type": "object",
            "properties": {"flow_a": {"type": "integer"}, "flow_b": {"type": "integer"}},
            "required": ["flow_a", "flow_b"],
        },
    ),
    _tool(
        "jwt_audit", Klass.READ,
        "Audit JWT tokens captured in this session's encrypted vault for algorithm, expiry, and claim weaknesses without exposing raw secrets.",
        _EXEC_VAL, counts=False, capability="tools.web_crawl",
        schema={"type": "object", "properties": {}},
    ),
    # scanners and probes (klass=touch): queued, scoped, mapped to a policy technique
    _tool(
        "start_pipeline_scan", Klass.TOUCH,
        "Run the whole pipeline on in-scope targets and return its findings.",
        (EXECUTE,), techniques=("discovery", "port_scan", "vuln_scan"), scoped=True,
        capability="tools.recon",
        schema={
            "type": "object",
            "properties": {
                "targets": {"type": "array", "items": {"type": "string"}},
                "profile": {
                    "type": "string",
                    "enum": _SCAN_PROFILES,
                    "description": "Rate profile ('quiet', 'balanced', 'aggressive') enforced against lab RoE; 'gentle' aliases 'quiet'; 'quick'/'full' use default.",
                },
            },
            "required": ["targets"],
        },
    ),
    _tool(
        "nmap", Klass.TOUCH,
        "A port and service scan with a fixed profile (discover, top-ports, all-ports, service).",
        (EXECUTE,), techniques=("port_scan",), scoped=True, capability="tools.recon",
        schema={
            "type": "object",
            "properties": {
                "targets": {"type": "array", "items": {"type": "string"}},
                "profile": {"type": "string", "enum": ["discover", "top-ports", "all-ports", "service"]},
                "ports": {"type": "string"},
            },
            "required": ["targets"],
        },
    ),
    _tool(
        "nuclei", Klass.TOUCH,
        "Run nuclei templates from the allow-list against a target (auto-enables web mode and proxy for URLs).",
        (EXECUTE,), techniques=("vuln_scan",), scoped=True, capability="tools.recon",
        schema={
            "type": "object",
            "properties": {
                "targets": {"type": "array", "items": {"type": "string"}},
                "urls": {"type": "array", "items": {"type": "string"}},
                "port": {"type": "integer"},
                "web": {"type": "boolean"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "severity": {"type": "string", "enum": _SEVERITIES},
            },
            "required": ["targets"],
        },
    ),
    _tool(
        "http_request", Klass.TOUCH,
        "One HTTP request through the proxy (url or target+path, method, params, headers, json/body, follow_redirects).",
        (EXECUTE,), techniques=("web",), scoped=True, capability="tools.http_craft",
        schema={
            "type": "object",
            "properties": {
                "targets": {"type": "array", "items": {"type": "string"}},
                "url": {"type": "string"},
                "method": {"type": "string", "enum": _HTTP_METHODS},
                "path": {"type": "string"},
                "port": {"type": "integer"},
                "tls": {"type": "boolean"},
                "params": {"type": "object"},
                "headers": {"type": "object"},
                "json": {"type": "object"},
                "body": {"type": "string"},
                "follow_redirects": {"type": "boolean"},
            },
        },
    ),
    _tool(
        "http_replay", Klass.TOUCH,
        "Resend a recorded flow unchanged through the proxy and diff the reply.",
        _EXEC_VAL, techniques=("web",), queue="interactive", scoped=True, capability="tools.http_craft",
        schema={
            "type": "object",
            "properties": {"flow_id": {"type": "integer"}, "targets": {"type": "array", "items": {"type": "string"}}},
            "required": ["flow_id"],
        },
    ),
    _tool(
        "http_replay_mutate", Klass.INTRUSIVE,
        "Replay a recorded flow with controlled method/path/header/body mutations on the same host (supervisor-approved) and return a baseline diff.",
        (VALIDATE,), techniques=("web",), queue="interactive", scoped=True, capability="tools.intrusive",
        schema={
            "type": "object",
            "properties": {
                "flow_id": {"type": "integer"},
                "targets": {"type": "array", "items": {"type": "string"}},
                "method": {"type": "string", "enum": _HTTP_METHODS},
                "path": {"type": "string"},
                "set_headers": {"type": "object"},
                "remove_headers": {"type": "array", "items": {"type": "string"}},
                "body": {"type": "string"},
            },
            "required": ["flow_id"],
        },
    ),
    _tool(
        "httpx", Klass.TOUCH,
        "Probe HTTP/HTTPS services for status codes, titles, server banners, and web tech stack.",
        (EXECUTE,), techniques=("web",), scoped=True, capability="tools.web_crawl",
        schema={
            "type": "object",
            "properties": {
                "targets": {"type": "array", "items": {"type": "string"}},
                "urls": {"type": "array", "items": {"type": "string"}},
                "port": {"type": "integer"},
                "tls": {"type": "boolean"},
            },
            "required": ["targets"],
        },
    ),
    _tool(
        "katana", Klass.TOUCH,
        "Crawl in-scope web endpoints and parse JS routes with bounded depth and rate caps.",
        (EXECUTE,), techniques=("web",), scoped=True, capability="tools.web_crawl",
        schema={
            "type": "object",
            "properties": {
                "targets": {"type": "array", "items": {"type": "string"}},
                "url": {"type": "string"},
                "depth": {"type": "integer", "minimum": 1, "maximum": 3},
            },
            "required": ["targets"],
        },
    ),
    _tool(
        "ffuf", Klass.TOUCH,
        "Discover common web/API paths or query parameters using bundled allow-listed wordlists through ProxyGate.",
        (EXECUTE,), techniques=("web",), scoped=True, capability="tools.web_crawl",
        schema={
            "type": "object",
            "properties": {
                "targets": {"type": "array", "items": {"type": "string"}},
                "url": {"type": "string"},
                "wordlist": {"type": "string", "enum": ["web-common", "api-common", "params-common"]},
                "mode": {"type": "string", "enum": ["path", "param"]},
                "extensions": {"type": "string"},
                "headers": {"type": "object"},
                "match_codes": {"type": "string"},
            },
            "required": ["targets"],
        },
    ),
    _tool(
        "tlsx", Klass.TOUCH,
        "Inspect TLS certificates, SANs, cipher suites, expiry, and weak TLS protocols.",
        (EXECUTE,), techniques=("web",), scoped=True, capability="tools.recon",
        schema={"type": "object", "properties": {"targets": {"type": "array", "items": {"type": "string"}}, "port": {"type": "integer"}}, "required": ["targets"]},
    ),
    _tool(
        "nse_safe", Klass.TOUCH,
        "Run curated safe Nmap NSE checks (TLS, SSH algos, SMB signing, anonymous FTP, Redis/Mongo).",
        (EXECUTE,), techniques=("port_scan",), scoped=True, capability="tools.recon",
        schema={
            "type": "object",
            "properties": {
                "targets": {"type": "array", "items": {"type": "string"}},
                "ports": {"type": "array", "items": {"type": "integer"}},
                "scripts": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["targets"],
        },
    ),
    _tool(
        "subfinder", Klass.TOUCH,
        "Passive subdomain enumeration from public OSINT sources for in-scope domains.",
        (EXECUTE,), techniques=("discovery",), scoped=True, capability="tools.recon",
        schema={"type": "object", "properties": {"targets": {"type": "array", "items": {"type": "string"}}, "domain": {"type": "string"}}, "required": ["targets"]},
    ),
    _tool(
        "dnsx", Klass.TOUCH,
        "Resolve DNS records (A, AAAA, CNAME, MX, NS, TXT) for in-scope hostnames.",
        (EXECUTE,), techniques=("discovery",), scoped=True, capability="tools.recon",
        schema={"type": "object", "properties": {"targets": {"type": "array", "items": {"type": "string"}}}, "required": ["targets"]},
    ),
    _tool(
        "gau", Klass.TOUCH,
        "Fetch archived historical URLs from public archives for in-scope domains.",
        (EXECUTE,), techniques=("discovery",), scoped=True, capability="tools.recon",
        schema={"type": "object", "properties": {"targets": {"type": "array", "items": {"type": "string"}}, "domain": {"type": "string"}}, "required": ["targets"]},
    ),
    _tool(
        "validate_finding", Klass.INTRUSIVE,
        "Run the one safe check for a finding (read-only proof).",
        (VALIDATE,), techniques=("validation",), queue="interactive", scoped=True, capability="tools.intrusive",
        schema={"type": "object", "properties": {"finding_id": {"type": "string"}, "targets": {"type": "array", "items": {"type": "string"}}}, "required": ["finding_id"]},
    ),
    # 7 Consolidated Pro-CDP browser tools (queue=browser, matches autopwn/browser/consumer.py)
    _tool(
        "browser_session", Klass.TOUCH,
        "Navigate, inspect session status, move history, wait for SPA state, or diff two browser contexts.",
        _EXEC_VAL, techniques=("web",), queue="browser", scoped=True, capability="tools.browser_interact",
        schema={
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "navigate", "history", "wait", "diff_contexts"]},
                "url": {"type": "string"},
                "wait_until": {"type": "string", "enum": ["load", "domcontentloaded", "networkidle", "commit"]},
                "timeout_ms": {"type": "integer"},
                "direction": {"type": "string", "enum": ["back", "forward", "reload"]},
                "history_action": {"type": "string", "enum": ["back", "forward", "reload"]},
                "selector": {"type": "string"},
                "load_state": {"type": "string", "enum": _LOAD_STATES},
                "ms": {"type": "integer"},
                "headers_a": {"type": "object"},
                "headers_b": {"type": "object"},
                "cookies_a": {"type": "array", "items": {"type": "object"}},
                "cookies_b": {"type": "array", "items": {"type": "object"}},
                "label_a": {"type": "string"},
                "label_b": {"type": "string"},
            },
            "required": ["action"],
        },
    ),
    _tool(
        "browser_act", Klass.TOUCH,
        "Interact with the current page: click, type, press, select, hover, scroll, or edit_dom.",
        (EXECUTE,), techniques=("web",), queue="browser", scoped=True, capability="tools.browser_interact",
        schema={
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["click", "type", "press", "select", "hover", "scroll", "edit_dom"]},
                "ref": {"type": "string", "description": "Element ref (e.g. '@e1' from snapshot) or CSS selector."},
                "value": {"type": "string"},
                "submit": {"type": "boolean"},
                "keys": {"type": "string"},
                "label": {"type": "string"},
                "selector": {"type": "string"},
                "dy": {"type": "integer"},
                "dom_action": {
                    "type": "string",
                    "enum": [
                        "enable", "remove_disabled", "remove_readonly",
                        "remove_maxlength", "unhide", "set_attr", "remove_attr", "set_value",
                    ],
                },
                "attr": {"type": "string"},
                "url": {"type": "string"},
            },
            "required": ["action"],
        },
    ),
    _tool(
        "browser_inspect_dom", Klass.TOUCH,
        "Inspect live DOM: ARIA snapshot, CSS query, hidden fields, computed/matched styles, or AX tree.",
        _EXEC_VAL, techniques=("web",), queue="browser", scoped=True, capability="tools.browser_inspect",
        schema={
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["snapshot", "query", "hidden_fields", "styles", "ax_tree"]},
                "selector": {"type": "string"},
                "limit": {"type": "integer"},
                "include_matched": {"type": "boolean"},
                "include_computed": {"type": "boolean"},
                "include_box": {"type": "boolean"},
                "include_listeners": {"type": "boolean"},
                "depth": {"type": "integer", "minimum": 1, "maximum": 5},
                "url": {"type": "string"},
            },
            "required": ["action"],
        },
    ),
    _tool(
        "browser_inspect_network", Klass.TOUCH,
        "Inspect page network/WS/SSE, correlate proxy flows, replay requests, or manage Burp-style intercept rules.",
        _EXEC_VAL, techniques=("web",), queue="browser", scoped=True, capability="tools.browser_inspect",
        schema={
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": [
                    "requests", "websocket", "sse", "correlate",
                    "intercept_rule", "intercept_list", "intercept_clear", "intercept_paused", "intercept_decide", "replay",
                ]},
                "kind": {"type": "string", "enum": _NET_KINDS},
                "contains": {"type": "string"},
                "limit": {"type": "integer"},
                "flows": {"type": "array", "items": {"type": "object"}},
                "tool_run_id": {"type": "string"},
                "rule": {
                    "type": "object",
                    "description": "Rule object: {url, action: block|modify|modify_response|fulfill|pause, set_url?, method?, headers?, post_data?, status?, body?}.",
                },
                "rule_id": {"type": "string"},
                "pause_id": {"type": "string"},
                "decision": {
                    "type": "string",
                    "enum": ["forward", "modify", "drop", "fulfill"],
                    "description": "Action for a paused intercept (use 'drop' to abort).",
                },
                "set_url": {"type": "string"},
                "method": {"type": "string", "enum": _HTTP_METHODS},
                "headers": {"type": "object"},
                "post_data": {"type": "string"},
                "status": {"type": "integer"},
                "body": {"type": "string"},
                "target_url": {"type": "string", "description": "Target URL for action='replay' (separate from navigation url)."},
                "follow_redirects": {"type": "boolean"},
                "url": {"type": "string"},
            },
            "required": ["action"],
        },
    ),
    _tool(
        "browser_inspect_storage", Klass.TOUCH,
        "Inspect, audit, or update cookies, Web Storage, IndexedDB, Cache Storage, service workers, and manifest.",
        _EXEC_VAL, techniques=("web",), queue="browser", scoped=True, capability="tools.browser_inspect",
        schema={
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": [
                    "get", "audit", "cookies", "set_cookie", "delete_cookie",
                    "set_storage", "remove_storage", "indexeddb", "cache_storage", "service_workers", "manifest",
                ]},
                "cookie": {"type": "object"},
                "cookies": {"type": "array", "items": {"type": "object"}},
                "name": {"type": "string"},
                "domain": {"type": "string"},
                "path": {"type": "string"},
                "cookie_url": {"type": "string", "description": "Origin-scoped URL for cookie set/delete (separate from navigation url)."},
                "area": {"type": "string", "enum": ["local", "session"]},
                "key": {"type": "string"},
                "value": {},
                "local": {"type": "object"},
                "session": {"type": "object"},
                "database": {"type": "string"},
                "store": {"type": "string"},
                "skip_count": {"type": "integer"},
                "page_size": {"type": "integer"},
                "cache_name": {"type": "string"},
                "url": {"type": "string"},
            },
            "required": ["action"],
        },
    ),
    _tool(
        "browser_inspect_sources", Klass.TOUCH,
        "Inspect loaded JS surface, scripts, paged script source, stylesheets, and source-map hints.",
        _EXEC_VAL, techniques=("web",), queue="browser", scoped=True, capability="tools.browser_inspect",
        schema={
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["surface", "list", "script", "stylesheets", "stylesheet", "source_maps"]},
                "script_id": {"type": "string"},
                "script_url": {"type": "string"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
                "stylesheet_id": {"type": "string"},
                "max_bytes": {"type": "integer"},
                "url": {"type": "string"},
            },
            "required": ["action"],
        },
    ),
    _tool(
        "browser_eval_capture", Klass.TOUCH,
        "Evaluate JS (isolated by default, opt-in main), read console, capture masked screenshot, or send allowlisted CDP.",
        _EXEC_VAL, techniques=("web",), queue="browser", scoped=True, capability="tools.browser_eval",
        schema={
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["evaluate", "console", "screenshot", "cdp"]},
                "expression": {"type": "string"},
                "arg": {},
                "world": {"type": "string", "enum": ["isolated", "main"], "description": "Default 'isolated'; use 'main' only for lab app-owned globals."},
                "timeout_ms": {"type": "integer"},
                "max_bytes": {"type": "integer"},
                "level": {"type": "string", "enum": _CONSOLE_LEVELS},
                "full_page": {"type": "boolean"},
                "selector": {"type": "string"},
                "format": {"type": "string", "enum": ["jpeg", "png", "webp"]},
                "quality": {"type": "integer"},
                "checkpoint": {"type": "boolean", "description": "If true, capture a small viewport thumbnail (<=256 KB jpeg)."},
                "clip": {"type": "object"},
                "method": {"type": "string"},
                "params": {"type": "object"},
                "url": {"type": "string"},
            },
            "required": ["action"],
        },
    ),
    _tool("browser_extract_js_surface", Klass.READ,
          "Extract routes, hidden params, and sinks from a stored JS bundle artifact (context-isolated).",
          _EXEC_VAL, counts=False, capability="tools.web_crawl",
          schema={"type": "object", "properties": {"ref": {"type": "string"}}, "required": ["ref"]}),
]

_PLAN_TOOL_ENUM: list[str] = sorted(
    t.name for t in _BASE_TOOLS if (not t.is_session or t.mentionable) and t.name != "tool_status"
)

_DYNAMIC_SESSION_TOOLS: list[ToolSpec] = [
    _tool(
        "propose_plan", Klass.SESSION,
        "Propose a new plan revision (goal, kind, phases, tasks).",
        _READ_MODES, queue="inline", counts=False,
        schema={
            "type": "object",
            "properties": {
                "goal": {"type": "string", "description": "Short objective for this plan."},
                "kind": {"type": "string", "enum": ["recon", "full"], "description": "recon (Recon phase only, no intrusive tasks) or full."},
                "phases": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "title": {"type": "string", "enum": ["Recon", "Detect", "Validate", "Report"]},
                            "tasks": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "id": {"type": "string", "description": "Optional existing open task id (e.g. T1) to preserve on revision."},
                                        "title": {"type": "string"},
                                        "klass": {"type": "string", "enum": ["read", "touch", "explore", "intrusive"]},
                                        "tools": {"type": "array", "items": {"type": "string", "enum": _PLAN_TOOL_ENUM}},
                                        "targets": {
                                            "type": "array",
                                            "items": {"type": "string"},
                                            "description": (
                                                "Concrete in-scope IPs or CIDRs only — never placeholders like "
                                                "\"discovered from T1\". Propose a single-phase kind=\"recon\" "
                                                "plan first when hosts are not discovered yet."
                                            ),
                                        },
                                        "why": {"type": "string"},
                                        "done_when": {"type": "string"},
                                        "max_calls": {"type": "integer", "minimum": 0, "maximum": 60},
                                    },
                                    "required": ["title", "klass", "tools", "targets", "max_calls"],
                                },
                            },
                        },
                        "required": ["title", "tasks"],
                    },
                },
            },
            "required": ["goal", "kind", "phases"],
        },
    ),
    _tool(
        "activate_tools", Klass.SESSION,
        "Load additional permitted tool schemas into the active slot window for the next step.",
        _EXEC_VAL, queue="inline", counts=False,
        schema={
            "type": "object",
            "properties": {
                "tools": {
                    "type": "array",
                    "items": {"type": "string", "enum": _PLAN_TOOL_ENUM},
                    "minItems": 1,
                    "maxItems": 10,
                },
                "reason": {"type": "string"},
            },
            "required": ["tools", "reason"],
        },
    ),
]

CATALOG: dict[str, ToolSpec] = {t.name: t for t in [*_BASE_TOOLS, *_DYNAMIC_SESSION_TOOLS]}

EXPLORE_TOOLS: tuple[str, ...] = (
    "http_request", "httpx", "katana", "ffuf", "tlsx", "http_headers_audit", "traffic_diff", "jwt_audit",
    "record_agent_finding", "traffic_inventory", "traffic_search", "traffic_inspect",
    "browser_session", "browser_act", "browser_inspect_dom", "browser_inspect_network",
    "browser_inspect_storage", "browser_inspect_sources", "browser_eval_capture",
    "browser_extract_js_surface",
)

MAX_ACTIVE = 18

_SESSION = {
    Mode.PLAN: ("ask_user", "propose_plan", "remember"),
    Mode.EXECUTE: ("update_task", "remember", "propose_plan", "record_agent_finding", "activate_tools"),
    Mode.VALIDATE: ("update_task", "remember", "propose_plan", "record_agent_finding", "activate_tools"),
}
_READ_CORE = {
    Mode.PLAN: ("list_assets", "list_findings", "read_scan", "get_coverage", "read_artifact"),
    Mode.EXECUTE: ("tool_status", "read_artifact", "list_findings"),
    Mode.VALIDATE: ("tool_status", "read_artifact", "traffic_inspect"),
}


def klass_map() -> dict[str, Klass]:
    """Every tool and its class, for the plan contract (domain.agent_plan)."""
    return {name: spec.klass for name, spec in CATALOG.items()}


def get(name: str) -> ToolSpec | None:
    return CATALOG.get(name)


def is_permitted(spec: ToolSpec, allowed_caps: set[str] | frozenset[str] | None) -> bool:
    return allowed_caps is None or not spec.capability or spec.capability in allowed_caps


def permitted_catalog(
    allowed_caps: set[str] | frozenset[str] | None,
    mode: Mode,
) -> list[ToolSpec]:
    """All tools permitted for `allowed_caps` and valid in `mode`."""
    return [spec for spec in CATALOG.values() if mode in spec.modes and is_permitted(spec, allowed_caps)]


def _unique_dynamic(
    names: tuple[str, ...] | list[str],
    mode: Mode,
    excluded: set[str],
    allowed_caps: set[str] | frozenset[str] | None,
) -> list[str]:
    out: list[str] = []
    seen = set(excluded)
    for name in names:
        spec = CATALOG.get(name)
        if spec is None or spec.is_session or mode not in spec.modes or not is_permitted(spec, allowed_caps):
            continue
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


def offered(
    mode: Mode,
    task_tools: tuple[str, ...] = (),
    *,
    activated: tuple[str, ...] | list[str] = (),
    allowed_caps: set[str] | frozenset[str] | None = None,
) -> list[ToolSpec]:
    """Core session/read tools (never truncated) plus task & LRU-activated tools up to MAX_ACTIVE=18."""
    core = [
        name for name in (*_SESSION[mode], *_READ_CORE[mode])
        if name in CATALOG and is_permitted(CATALOG[name], allowed_caps)
    ]
    if mode is Mode.PLAN:
        return [CATALOG[n] for n in core]
    slots = max(0, MAX_ACTIVE - len(core))
    task_keep = _unique_dynamic(task_tools, mode, set(core), allowed_caps)
    act_keep = _unique_dynamic(activated, mode, set(core) | set(task_keep), allowed_caps)
    # Guarantee space for current task tools while always hot-loading the most recently activated tools.
    act_cap = min(len(act_keep), max(slots - len(task_keep), min(4, slots)))
    recent_act = act_keep[-act_cap:] if act_cap else []
    task_fit = task_keep[: max(0, slots - len(recent_act))]
    return [CATALOG[n] for n in (*core, *task_fit, *recent_act)]


def for_mode(mode: Mode) -> list[ToolSpec]:
    """The base tools of a mode, no task."""
    return offered(mode)


def catalog_digest() -> str:
    """Short stable digest of catalog metadata for prompt versioning."""
    payload = [
        {
            "name": s.name,
            "klass": s.klass.value,
            "cap": s.capability,
            "modes": [m.value for m in s.modes],
            "desc": s.description,
            "schema": s.schema,
            "deprecated": s.deprecated,
        }
        for s in sorted(CATALOG.values(), key=lambda t: t.name)
    ]
    return sha256_text(json.dumps(payload, sort_keys=True, separators=(",", ":")))[:12]


def tier1_directory(
    mode: Mode | None = None,
    allowed_caps: set[str] | frozenset[str] | None = None,
    *,
    include_deprecated: bool = False,
) -> str:
    """Compact Tier-1 Permitted Tools Directory (`tool | cap | modes | purpose | approval`)."""
    specs = (
        permitted_catalog(allowed_caps, mode)
        if mode is not None
        else [s for s in CATALOG.values() if is_permitted(s, allowed_caps)]
    )
    lines: list[str] = []
    for spec in specs:
        if (spec.is_session and not spec.mentionable) or spec.name == "tool_status":
            continue
        if spec.deprecated and not include_deprecated:
            continue
        cap = spec.capability or "session"
        modes = "/".join(m.value for m in spec.modes)
        approval = "approval_required" if spec.klass is Klass.INTRUSIVE else "auto"
        purpose = spec.description.split(". ", 1)[0].rstrip(".")[:110]
        lines.append(f"- `{spec.name}` | {cap} | {modes} | {purpose} | {approval}")
    if not lines:
        return ""
    return "\n".join(["tool | cap | modes | purpose | approval", *lines])


_TOOL_CATEGORIES: dict[str, str] = {
    "nmap": "Recon & Network",
    "nse_safe": "Recon & Network",
    "start_pipeline_scan": "Recon & Network",
    "nuclei": "Recon & Network",
    "subfinder": "Recon & Network",
    "dnsx": "Recon & Network",
    "gau": "Recon & Network",
    "httpx": "Web & Proxy",
    "katana": "Web & Proxy",
    "ffuf": "Web & Proxy",
    "tlsx": "Web & Proxy",
    "http_request": "Web & Proxy",
    "http_replay": "Web & Proxy",
    "http_replay_mutate": "Validation",
    "http_headers_audit": "Web & Proxy",
    "traffic_inventory": "Web & Proxy",
    "traffic_search": "Web & Proxy",
    "traffic_inspect": "Web & Proxy",
    "traffic_diff": "Web & Proxy",
    "jwt_audit": "Web & Proxy",
    "validate_finding": "Validation",
}


def _category_of(spec: ToolSpec) -> str:
    if spec.name in _TOOL_CATEGORIES:
        return _TOOL_CATEGORIES[spec.name]
    if spec.queue == "browser" or spec.name.startswith("browser_"):
        return "Browser & DevTools"
    return "Lab Analysis"


def public_catalog() -> list[dict[str, object]]:
    """Operator-facing catalog of mentionable agent tools (`@tool` picker and docs)."""
    items: list[dict[str, object]] = []
    for spec in CATALOG.values():
        if (spec.is_session and not spec.mentionable) or spec.name == "tool_status":
            continue
        items.append({
            "name": spec.name,
            "klass": spec.klass.value,
            "category": _category_of(spec),
            "description": spec.description,
            "modes": [m.value for m in spec.modes],
            "scoped": spec.scoped,
            "capability": spec.capability,
            "requires_approval": spec.klass is Klass.INTRUSIVE,
            "mentionable": spec.mentionable,
            "deprecated": spec.deprecated,
        })
    return items
