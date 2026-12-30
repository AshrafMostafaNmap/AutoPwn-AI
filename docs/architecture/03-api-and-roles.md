# 03 · API, Roles, RBAC & Dashboard Screens

> Part of [00 Overview](00-overview.md). Agent protocol details live in [04 Agent, Proxy & Browser](04-agent.md); design tokens and visual specs live in [design/README.md](../../design/README.md).

## 1. Platform Roles

All users sign in via the single unified `POST /api/auth/login` endpoint (`G5`/`G6`). Lab membership (`lab_access.access`) grants `owner | supervisor | viewer | student`; `admin` has global superuser access across all labs (`G93`).

| Role (`users.role`) | Who | Default Scope |
|---|---|---|
| **admin** | Platform administrator | Full superuser access across all labs, users, staff/student memberships, models, system health, and chat agent (`G93`). |
| **supervisor** | Instructor / team lead | Manages assigned labs' students (staff lab membership requires `admin` by default), slices, approvals, findings, reports, and chat agent. |
| **viewer** | Auditor / stakeholder | Read-only on assigned labs (can read reports and alerts, cannot create reports or acknowledge alerts; `400` on mutating overrides; own password change remains self-service); no chat agent. |
| **student** | Trainee / scoped operator | Scoped strictly to `lab ∩ slice` and granted capabilities; new memberships default to an empty read-only slice (`student_slice_policy: "isolated"`) until assigned; no default audit access; temporary password forced to rotate on first login. |

## 2. RBAC Capability Matrix

`●` all labs · `○` assigned labs · `◐` within `lab ∩ slice` & granted permissions (own results) · `👁` read-only · `—` denied

| Capability | admin | supervisor | viewer | student |
|---|:-:|:-:|:-:|:-:|
| Manage platform users (create, disable, role, permission overrides) | ● | — | — | — |
| Create student accounts & bulk CSV import in lab | ● | ○ | — | — |
| Reset staff password | ● | — | — | — |
| Reset student password (only if all student memberships belong to supervisor's labs) | ● | ○ | — | — |
| Create / delete labs | ● | — | — | — |
| Configure `scope`, `roe`, `authorization`, `window`, `hosts`, `exposure` | ● | — | — | — |
| Manage lab students, permissions & target slices (individual & bulk CSV) | ● | ○ | — | — |
| Manage lab staff (`supervisor` / `viewer` lab membership) | ● | — | — | — |
| Browse lab catalog & submit join request | — | — | — | ● |
| Approve / reject lab join requests (`lab_requests`) | ● | — | — | — |
| Edit asset criticality | ● | ○ | — | — |
| Launch / cancel pipeline scans | ● | ○ | — | ◐ (own) |
| Manage recurring scan schedules | ● | ○ | — | — |
| Approve / deny intrusive validators & tools | ● | ○ | — | — |
| View findings, assets & scans | ● | ○ | 👁 | ◐ |
| Download raw evidence | ● | ○ | 👁 | — (summary + own tool output) |
| Mark `false_positive` / `risk_accepted` / `signoff` | ● | ○ | — | — |
| Record remediation & trigger retest | ● | ○ | — | ◐ (own) |
| Generate reports (`POST /labs/{id}/reports`) | ● | ○ | — | ◐ (own) |
| Read & download reports / SARIF / ATT&CK / IOCs | ● | ○ | 👁 | ◐ (own) |
| Chat agent (`plan` / `execute` / `validate`) | ● (`G93`) | ○ | — | ◐ (`ai` + non-empty slice) |
| Approve plan / skip task | own session | own session | — | own session |
| Personal Access Tokens (MCP `:8444`) | ● | ○ | — | ◐ (`ai`) |
| View & verify audit hash-chain | ● | ○ | 👁 | — |
| View alerts | ● | ○ | 👁 | — |
| Acknowledge alerts (`POST /alerts/{id}/ack`) | ● | ○ | — | — |
| System health & LLM Models/Keys/Budgets | ● | — | — | — |
| Change own password | ✔ | ✔ | ✔ | ✔ |

### Core Authorization Rules
- **Distinct HTTP error statuses:** unauthenticated or expired sessions return **`401`**; authenticated callers lacking a permission, blocked by policy, or awaiting a student slice (`code: "no_slice_assigned"`) return **`403`**; unknown or foreign labs/resources return **`404`** (preventing existence leakage).
- Granular per-user overrides (`user_permission_overrides`, `G93`) are **account-wide** (keyed by `(user_id, action)`) and refine effective permissions alongside 8 `tools.*` capabilities (`G97`) via `services.permissions.effective_permissions()`. **`viewer` can never be granted any mutation**, and overrides never grant lab membership or bypass empty-slice read-only protection.
- **Removed lab members (`G95`) & unassigned students (`F01`):** Removed members keep owner-only read-only historical session/artifact access (`read_only_reason: "removed_from_lab"`), and students whose effective slice `(slice ∩ in_scope) \ out_of_scope` is empty stay read-only in that lab (`read_only_reason: "no_slice_assigned"`) until assigned targets.

## 3. Chat-First Dashboard Architecture

```text
┌──────────────┬──────────────────────────────────────┬───────────────────┐
│ AutoPwn      │ Session title [ target ]             │ Tasks  HTTP  Ctx  │
│ + New session│ ▪ Check known CVEs          3 of 5   │ ───────────────── │
│ Overview     ├──────────────────────────────────────┤ Recon             │
│ Findings     │                                      │ ✓ Find services   │
│ Scans        │        CHAT (centered, 720px)        │ Detect            │
│ Approvals    │  messages + step cards + plan card   │ ✓ Exact versions  │
│ More …       │                                      │ ▪ Check CVEs      │
│ ──────────── │                                      │    nuclei, 12 s   │
│ Today        │  ┌────────────────────────────────┐  │ Validate          │
│  Session …   │  │ Reply to the agent             │  │ ▫ Confirm match   │
│ Yesterday    │  │ + ▪▪▫ Execute    model  ◔  ↑  │  │ Report            │
│ user · lab   │  └────────────────────────────────┘  │ ▫ Write summary   │
└──────────────┴──────────────────────────────────────┴───────────────────┘
```

- **Default landing route:** `/chat` for users with `ai` permission; first permitted route (`/overview`, `/findings`, etc., fallback `/profile`) when `ai` is disabled.
- **Right inspector drawer:** **Tasks** (phases + current task + tool runs), **HTTP** (ProxyGate recorded flows), **Browser** (lazy Pro-CDP DevTools + masked Shots filmstrip + `<dialog>` lightbox), and **Context** (scope, slice, permissions, token budget).
- **Accessible by construction (`design/README.md`):** Light & dark themes verified against WCAG 2.2 AA (`>= 4.5:1` text, `>= 3.0:1` UI controls), `44px` mobile touch targets, reduced-motion support, and first-JS bundle `< 150 KB` gzip.

## 4. REST, WebSocket & MCP API Surface (`/api`)

Most endpoints exchange JSON and emit structured error responses `{ "code", "message" }`. Response types and pagination vary by operation:
- `204` mutations return empty bodies; evidence, artifact, report, and export download routes stream binary/Markdown/CSV/JSON files; `GET /audit/export` streams NDJSON; `GET /events/stream` streams Server-Sent Events (SSE).
- Paginated collection endpoints (`users`, `assets`, `scans`, `findings`, `approvals`, `reports`, `alerts`, `audit`, `agent/sessions`, `tool-runs`, `flows`) use keyset cursors (`?limit=50&after=<cursor>` → `{ items, next }`), while single-object and bounded collection endpoints (`labs`, `members`, `catalog`, `requests`, `schedules`, `skills`, `llm/*`) return objects or arrays directly.
- OpenAPI schemas are synced into `dashboard/openapi.json` (`tests/api/test_openapi_drift.py`) and `dashboard/src/shared/api/schema.d.ts` (`npm run schema:check`).

| Group | Endpoints (126 OpenAPI operations) |
|---|---|
| **auth** | `POST /auth/login` · `POST /auth/refresh` · `POST /auth/logout` |
| **me** | `GET/PATCH /me` · `POST /me/password` · `GET /me/permissions?lab_id=` · `GET /me/sessions` · `DELETE /me/sessions/{session_id}` · `GET/POST /me/tokens` · `DELETE /me/tokens/{token_id}` |
| **users** | `GET/POST /users` · `POST /users/import` · `GET/PATCH /users/{user_id}` · `GET /users/{user_id}/permissions?lab_id=` · `PUT/DELETE /users/{user_id}/permissions/{action}` · `POST /users/{user_id}/reset-password` · `POST /users/{user_id}/active` · `POST /users/{user_id}/role` |
| **labs** | `GET/POST /labs` · `GET/PATCH/DELETE /labs/{lab_id}` · `GET /labs/{lab_id}/overview` · `PUT/DELETE /labs/{lab_id}/authorization` · `PUT /labs/{lab_id}/hosts` · `POST /labs/{lab_id}/unlock` · `GET/PUT /labs/{lab_id}/budget` |
| **members** | `GET/POST /labs/{lab_id}/members` · `POST /labs/{lab_id}/members/import` · `POST /labs/{lab_id}/members/slices/preview` · `POST /labs/{lab_id}/members/slices/apply` · `DELETE /labs/{lab_id}/members/{user_id}` · `PUT /labs/{lab_id}/members/{user_id}/permissions` · `PUT /labs/{lab_id}/members/{user_id}/slice` |
| **requests** | `GET /catalog` · `POST /catalog/{lab_id}/request` · `GET /requests` · `POST /requests/{lab_id}/{user_id}/approve` · `POST /requests/{lab_id}/{user_id}/reject` |
| **assets** | `GET /labs/{lab_id}/assets` · `PATCH /assets/{asset_id}` |
| **scans** | `GET /labs/{lab_id}/scans` · `POST /scans` · `GET /scans/{scan_id}` *(embeds stage runs)* · `POST /scans/{scan_id}/cancel` |
| **schedules** | `GET/POST /labs/{lab_id}/schedules` · `PATCH/DELETE /schedules/{schedule_id}` |
| **findings** | `GET /labs/{lab_id}/findings` · `GET /findings/{finding_id}` · `GET /findings/{finding_id}/evidence/{sha256}` · `POST /findings/{finding_id}/status` · `POST /findings/{finding_id}/remediation` · `POST /findings/{finding_id}/defensive` · `POST /findings/{finding_id}/retest` · `POST /findings/{finding_id}/signoff` |
| **approvals** | `GET /labs/{lab_id}/approvals` · `GET /labs/{lab_id}/approvals/mine` · `POST /approvals/{approval_id}/decide` |
| **reports & exports** | `GET/POST /labs/{lab_id}/reports` · `GET /reports/{report_id}/download` · `GET /labs/{lab_id}/iocs` · `GET /labs/{lab_id}/exports/attack-layer` · `GET /labs/{lab_id}/exports/sarif` · `GET /labs/{lab_id}/exports/iocs` |
| **audit & alerts** | `GET /audit` · `GET /labs/{lab_id}/audit` · `GET /audit/verify` · `GET /audit/export` · `GET /labs/{lab_id}/alerts` · `POST /alerts/{alert_id}/ack` |
| **agent** | `GET /agent/tools` · `GET/POST /agent/sessions` (`?historical=true`) · `GET/PATCH/DELETE /agent/sessions/{session_id}` · `POST /agent/sessions/{session_id}/archive` · `POST /agent/sessions/{session_id}/messages` · `POST /agent/sessions/{session_id}/attachments` · `GET /agent/sessions/{session_id}/artifacts/{sha}` (`?download=1`) · `GET /agent/sessions/{session_id}/artifacts/{sha}/json` · `GET /agent/sessions/{session_id}/plan` · `POST /agent/sessions/{session_id}/plan/approve` · `POST /agent/sessions/{session_id}/plan/reopen` · `POST /agent/sessions/{session_id}/tasks/{task_id}/skip` · `POST /agent/sessions/{session_id}/resume` · `POST /agent/sessions/{session_id}/cancel` · `POST /agent/sessions/{session_id}/compact` · `GET /agent/sessions/{session_id}/tool-runs` · `GET /agent/tool-runs/{run_id}` · `GET /agent/sessions/{session_id}/flows` · `GET /agent/flows/{flow_id}` |
| **skills** | `GET /skills` · `GET/PUT/DELETE /skills/{scope}/{slug}` · `POST /skills/{scope}/upload` |
| **ai & system** | `POST /findings/{finding_id}/explain` · `POST /scans/{scan_id}/summary` · `GET /health` · `GET /stats` |
| **llm** | `GET /llm/config` · `GET /llm/catalog` · `POST /llm/catalog/refresh` · `PUT/DELETE /llm/models/{model_id}` · `PUT/DELETE /llm/keys/{name}` · `PUT /llm/defaults` · `POST /llm/test` · `GET /llm/test/{model_id}` · `GET /llm/usage` · `GET /llm/available` |
| **events & MCP** | `GET /events/stream` (SSE fallback) · `WS /events?lab_id=` (ref-counted per lab via `LabEventsProvider`) · `https://<host>:8444/mcp` (PAT-authenticated `mcp.server.Server`) |

## 5. API Security Controls

- Single-resolve hostname pinning (`R1`) and student `lab ∩ slice` intersection (`Policy.check`).
- Per-IP login rate limiting, per-username lockout, strict request body size limits, same-origin CORS, and stack-trace-free structured error responses.
- WebSockets terminate cleanly on logout/session revocation; `viewer` cannot revoke other users' sessions.
- Complete tenant isolation across `agent_sessions`, `tool_runs`, `http_flows`, `api_tokens`, and `reports`, verified automatically by `tests/api/test_rbac.py`.
