# AutoPwn-AI: Antigravity Workspace Rules

Mirrors `CLAUDE.md` invariants for every AI coding session. Read `docs/ARCHITECTURE.md`, `docs/DEPLOYMENT.md`, `docs/architecture/` (`00-overview.md` through `04-agent.md`, `DECISIONS.md`), and `design/README.md` before changing architecture or UI.

## Actual Stack

- **Backend:** Python `>=3.12` (Docker runtime `python:3.13-slim-bookworm`), FastAPI, SQLAlchemy `>=2.0.59`, Alembic, Celery, Redis `7.4.11`, PostgreSQL `16.16`, mitmproxy `>=12.3.2,<13`, Playwright `1.66.1` remote + CDP (Pro-CDP & `browser_intercept`), `pydantic-ai-slim>=2.84.0,<3.0`, `mcp>=2.4.1,<3.0` (`mcp.server.Server`), `Pillow>=13.0.0` (exact constraints live in `pyproject.toml` and `deploy/server/Dockerfile`).
- **Frontend:** React 19 + TypeScript + Vite SPA (`dashboard/`), React Router 7, `@fontsource-variable/geist`, `@fontsource-variable/geist-mono`, `openapi-fetch`, `eslint-plugin-jsx-a11y` (exact pins live in `dashboard/package.json` and `package-lock.json`).
- **Excluded patterns:** Never apply Prisma, Next.js (`'use client'`, RSC, Server Actions), or Tailwind rules.

## Non-Negotiable Invariants

1. **Layer Contracts (`.importlinter` — 5/5 KEPT):**
   - `domain` forbids internal `autopwn` imports and external I/O libraries (`domain/fingerprint.py` reads bundled static package JSON).
   - `api` forbids direct imports of `autopwn.db`, `sqlalchemy`, or `litellm` (`allow_indirect_imports = True`), never calls an LLM provider, and never returns or logs provider keys.
   - Only `worker` imports `autopwn.pipeline` and `autopwn.adapters`.
   - `api | worker | agent | mcp | proxy | browser` are independent siblings; `launcher` sits above them.
   - `autopwn/settings.py` is the single settings source (`AUTOPWN_*` env vars, no `config.toml`).
2. **30-Table DB Schema Stability (`G92`/`G93`):**
   - `autopwn/db/migrations/versions/0001_initial.py` (28 tables) and `0002_lab_requests.py` (29 tables) are **immutable**.
   - Forward migration `0003_*` adds table #30 `user_permission_overrides` (`G93`); `agent_messages.attachments` stores multimodal vision refs on an existing table (`G97`). Zero additional tables or migrations without an approved ADR.
3. **Code Quality & Performance Ceilings:**
   - Ruff complexity `C901 <= 15` on all new/modified Python functions.
   - Strict TypeScript with zero `any`.
   - Dashboard first-JS bundle strictly `< 150 KB` gzip (`npm run size`).
4. **Security & Safety Rules:**
   - Scope is always enforced on resolved IPs (`lab.hosts` then DNS), never raw hostnames; student scope is `lab ∩ slice`.
   - Only scan the isolated cyber range (`172.30.66.0/24`) or explicitly authorized in-scope targets. Never weaken `Policy.check`, modes, `R15`, `envelope`, or secret redaction/vaulting.
   - `admin` has full superuser access including chat/agent (`G93`, supersedes `G88`), governed by `user_permission_overrides` and `tools.*` capabilities in `access.MATRIX` (`G97`). Removed lab members retain owner-only read-only access to their historical agent sessions/artifacts (`G95`).
   - `record_agent_finding` is `Klass.SESSION` / `queue="inline"` / `mentionable=True`, and `explore` is task-level only (`G96`). Active tool budget is two-tier `MAX_ACTIVE=18` + `activate_tools`; per-lab JSON supports `autonomy_mode: supervised|cyber_range_auto` and `auto_approve_intrusive` without weakening `Policy.check` (`G97`).
   - Keep and harden `cmd_backup` in `deploy/server/autopwn-server` (`G94`, supersedes `G28`).
   - Optional `deploy/server/compose.proxy-egress.yaml` (`G98`) attaches `egress` **only** to `proxy` (never `browser`/`browser-worker`/`api`/`beat`), paired with unconditional IMDS/loopback/unspecified SSRF blocking in `ProxyGate` and 8 GB default container caps (`init: true` on `browser`, `HOME=/data` on `worker`).
   - `viewer` is strictly read-only across all mutations.
   - Never read, echo, log, or commit credentials, `.env`, `*Server_Login*.txt`, or git-ignored local docs.
5. **Language & Git Hygiene:**
   - English only in code, comments, UI, docs, and commit messages.
   - Stage files by explicit path only (never `git add .`, never `git clean`, never `git push` unless explicitly asked).

## Mandatory Verification Gates

Run fresh gates before claiming any task complete:

- **Python (`~/.venvs/autopwn`):** `./tools/gate.sh` (`ruff check`, `lint-imports --no-cache`, full `pytest` including `test_rbac.py`, `test_openapi_drift.py`, `test_deploy_config.py`, and `test_installer_helpers.py`).
- **Dashboard (`dashboard/`):** `npm run gate` (`tsc --noEmit`, `eslint .`, `vitest run`, `vite build`, `node scripts/size.mjs`).
