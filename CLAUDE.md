# AutoPwn-AI v3: Instructions for AI Coding Agents

Read this file first, then the architecture docs in the order below. **All code, comments, UI, public documentation, and commit messages must be written in English.**

## What This Project Is

An automated, continuous penetration-testing platform (8-stage automated scan pipeline: authorization/scope, discovery, enumeration, vulnerability scanning, normalization, safe validation, risk scoring, SHA-256 evidence — plus a separate reporting/export service) with a **chat-first AI agent**, isolated Pro-CDP browser & `ProxyGate`, bidirectional multimodal vision, and granular RBAC.

## Reading Order

1. `docs/ARCHITECTURE.md` & `docs/DEPLOYMENT.md`: high-level system topology, layers, and university/team deployment guide.
2. `docs/architecture/00-overview.md`: scope, tiers A–D, core principles.
3. `docs/architecture/01-system.md`: enforced layers (`.importlinter`), containers, rules `R1`–`R15`.
4. `docs/architecture/02-data.md`: 30-table PostgreSQL schema (`0001_initial` + `0002_lab_requests` immutable; forward `0003_*` for `user_permission_overrides`, `G93`), state machine, risk formula.
5. `docs/architecture/03-api-and-roles.md`: roles, RBAC matrix, screens, REST/WS/SSE endpoints.
6. `docs/architecture/04-agent.md`: agent (`pydantic-ai-slim` v2, `MAX_ACTIVE=18` + `activate_tools`), toolkit, modes, task plan contract, proxy, browser (Pro-CDP & `browser_intercept`), bidirectional multimodal vision (`agent_messages.attachments`), MCP (`mcp.server.Server`), LLM providers.
7. `docs/architecture/DECISIONS.md`: architectural decision log (`G1`–`G98`). Also read `design/README.md` (approved screens, tokens, logos) before UI work.

## Non-Negotiable Rules

- **Layer contracts (`.importlinter` — 5/5):** `domain` forbids internal `autopwn` imports and external I/O libraries (`domain/fingerprint.py` loads bundled package JSON). Only `worker` imports `pipeline`/`adapters`. `api` forbids direct imports of `autopwn.db`, `sqlalchemy`, or `litellm` (`allow_indirect_imports = True`), never calls a provider, and never returns or logs provider keys.
- **ADRs `G93`–`G98` invariants:**
  - `0001_initial.py` and `0002_lab_requests.py` are immutable (only ADR-approved forward migrations; table count = 30 with `user_permission_overrides`).
  - `admin` has full superuser access including chat (`G93`); `viewer` stays strictly read-only on mutations.
  - Keep and harden `cmd_backup` in `deploy/server/autopwn-server` (`G94`).
  - Removed lab members retain owner-only read-only historical agent sessions/artifacts (`G95`).
  - `record_agent_finding` is `Klass.SESSION` / `queue="inline"` / `mentionable=True`, and `explore` is task-level only (`G96`).
  - `access.MATRIX` includes 8 `tools.*` capabilities; per-lab JSON supports `autonomy_mode: supervised|cyber_range_auto` and `auto_approve_intrusive`; active tool budget is `MAX_ACTIVE=18` + `activate_tools`; Pro-CDP & Burp-style intercept + `agent_messages.attachments` bidirectional multimodal vision (`G97`).
  - `compose.proxy-egress.yaml` enables optional proxy-only scoped internet egress with unconditional IMDS/loopback/unspecified SSRF blocking and 8 GB default container caps (`G98`).
- **Safety is not optional:** Scope is enforced on resolved IPs (`lab.hosts` then DNS), never raw hostnames; student scope is `lab ∩ slice`. Never weaken `Policy.check`, modes, `R15`, `envelope`, or secret vaulting/redaction.
- **Git & secret hygiene:** Never read, echo, log, or commit `.env`, `*Server_Login*.txt`, or private git-ignored documents. Stage files by explicit path only (never `git add .` / `-A`, never `git clean`, never `git push` unless explicitly asked).
- **Mandatory exit gates:** Run `./tools/gate.sh` (`ruff`, `lint-imports`, `pytest`), `python tools/agent_eval.py --suite scripted`, and `cd dashboard && npm run gate` (`tsc`, `eslint`, `vitest`, `vite build`, bundle size `< 150 KB` gzip) before finishing.
