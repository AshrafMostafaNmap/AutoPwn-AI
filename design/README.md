# AutoPwn design

The approved UI design (decision G71), updated for the modular dashboard CSS system in
[`dashboard/src/styles/`](../dashboard/src/styles/index.css). The behaviour behind the screens is in
[`docs/architecture/03-api-and-roles.md`](../docs/architecture/03-api-and-roles.md) section 3.

| Folder | What is in it |
|---|---|
| [`logo/`](logo) | `mark`, `lockup`, `animated` and `loader`, each with a `-dark` version. `archive/` holds the older drawings |
| [`screens/`](screens) | Historical prototype snapshots of the core views |
| [`prototype/`](prototype) | **Historical archive** of the original interactive prototype (`src/app.html`, `src/app.css`, `src/app.js`, `src/composer.html`, `src/logo.py`). Source of truth for live tokens is [`dashboard/src/styles/tokens.css`](../dashboard/src/styles/tokens.css) |

## Live screens

All screens live in [`dashboard/src/features/`](../dashboard/src/features/) (organized by feature domain).

### Workspace & chat

- **Chat** (`features/chat/Chat.tsx`, `/chat`, `/chat/:sessionId`): agent conversation with markdown headings (`.md-h1`..`.md-h4`), task/plan inspector, **Multimodal Composer** (drag/drop image dropzone + attachment preview strip), **Browser DevTools / Shots** inspector tabs, screenshot filmstrip, lightbox viewer, and **Q4 historical read-only session** banner (`.ro-banner`) for removed lab members retaining owner-only read-only history.
- **MyLabs** (`MyLabs.tsx`, `/mylabs`): student lab picker and access request entry point.
- **Overview** (`Overview.tsx`, `/overview`): stats strip, severity donut, per-scan trend bar chart.
- **Findings** (`Findings.tsx`, `/findings`): severity-tinted findings table, defensive validation section, slide-over detail drawer.
- **Scans** (`Scans.tsx`, `/scans`): quick-start tiles, split layout, scope chips, phase timeline.
- **Assets** (`Assets.tsx`, `/assets`): host cards grid tinted by highest finding severity.
- **Approvals** (`Approvals.tsx`, `/approvals`): pending action decisions for supervisors/admins.
- **Alerts** (`Alerts.tsx`, `/alerts`): operational and scope alerts feed.
- **Reports** (`Reports.tsx`, `/reports`): Integrity-verified Markdown reports, **Exports** (ATT&CK Navigator layer, SARIF 2.1.0, IOC JSON/CSV), and **Live IOC Feed**.

### Lab & platform administration

- **Labs** (`Labs.tsx`, `/labs`): lab lifecycle, autonomy mode, and approval policy controls.
- **Members** (`Members.tsx`, `/members`): lab roster management and role assignment.
- **Scope** (`Scope.tsx`, `/scope`): lab host/CIDR allowlist and student slice boundaries.
- **Models** (`Models.tsx`, `/models`): vertical-tab provider/model configuration.
- **Skills** (`Skills.tsx`, `/skills`): slash-command skill definitions and inspection.
- **Users** (`Users.tsx`, `/users`): account management plus **granular permission overrides** matrix (`user_permission_overrides`, `.perms-grid`).
- **Requests** (`Requests.tsx`, `/requests`): lab access request review queue.
- **Audit** (`Audit.tsx`, `/audit`): append-only security and governance audit log.
- **System** (`System.tsx`, `/system`): worker, queue, and service health status.

### Account & auth

- **Login** (`Login.tsx`, `/login`): two-pane sign-in view with theme switcher.
- **ChangePassword** (`ChangePassword.tsx`, `/change-password`): forced/voluntary password rotation.
- **Profile** (`Profile.tsx`, `/profile`): account profile and **API Tokens** management.

### Prototype snapshots (`screens/`)

| Session | Pages |
|---|---|
| [ask](screens/ask.png): the agent asks | [overview](screens/overview.png) |
| [recon](screens/recon.png): scan before planning | [findings](screens/findings.png) |
| [plan](screens/plan.png): plan waiting for approval | [scans](screens/scans.png) |
| [running](screens/running.png): tasks panel, one task running | [approvals](screens/approvals.png) |
| [approval](screens/approval.png): supervisor approval | [models](screens/models.png) |
| [done](screens/done.png) · [dark](screens/dark.png) · [mobile](screens/mobile.png) | [login](screens/login.png) |

## Tokens

Light is the default theme. Full definitions live in [`dashboard/src/styles/tokens.css`](../dashboard/src/styles/tokens.css),
verified mathematically by `dashboard/src/styles/tokens.test.ts` (WCAG 2.2 AA `>= 4.5:1` for text & severity tokens across all five surfaces, WCAG 1.4.11 `>= 3.0:1` for `--line-ui` on `--bg`/`--panel`, zero pure `#000000`/`#000`).

| Token | Light | Dark | Use |
|---|---|---|---|
| `--bg` | `#f7f8f8` | `#141716` | page background |
| `--panel` | `#ffffff` | `#1b1f1e` | cards, drawers, modals, popovers |
| `--side` | `#eaeded` | `#212624` | sidebar, topbar, code/header chrome |
| `--side-on` | `#d9dede` | `#323936` | active navigation surface |
| `--sub` | `#eef1f1` | `#252b28` | hover rows, chips, user message bubble |
| `--side-w` | `240px` | `240px` | unified desktop sidebar width |
| `--line` / `--line2` | `#dde1e1` / `#cfd5d5` | `#2f3532` / `#3b423f` | structural dividers / subtle rules |
| `--line-ui` | `#7c8581` | `#68736e` | interactive input, select, and button borders (`>= 3.0:1`) |
| `--fg` / `--tx2` / `--mute` | `#1b1f1e` / `#4a524f` / `#505754` | `#e8eae7` / `#b9c0bc` / `#a6ada9` | primary / secondary / muted text |
| `--brand` / `--on-brand` | `#16a34a` / `#0b110f` | `#16a34a` / `#0b110f` | primary action fill / foreground |
| `--acc` / `--hover-fg` | `#126b32` / `#14672f` | `#30d16a` / `#4ade80` | accessible green text / hover text |
| `--critical` (`--c4`) | `#8c1d18` | `#f28b83` | critical severity (always with bars + word) |
| `--high` (`--c3`) | `#9c4410` | `#e69a62` | high severity |
| `--medium` (`--c2`) | `#6e5000` | `#d9b64a` | medium severity / warnings |
| `--low` (`--c1`) | `#2f6485` | `#7ab6d9` | low severity |
| `--info` | `#585f5c` | `#a6ada9` | informational |
| `--scrim` / `--scrim-strong` | `rgba(11, 17, 15, 0.4)` / `0.74` | `rgba(11, 17, 15, 0.58)` / `0.8` | drawer, dialog, and lightbox backdrops |
| `--sh-color` / `--sh-soft` | `rgba(15, 23, 20, 0.22)` / `0.06` | `rgba(11, 17, 15, 0.5)` / `0.28` | elevated and soft shadows (zero pure black) |

Fonts: Geist Variable (`@fontsource-variable/geist`) for UI text, Geist Mono Variable (`@fontsource-variable/geist-mono`) for addresses, requests, and raw output. Typography weights are clamped at `600`.

### Modular stylesheet order (`dashboard/src/styles/index.css`)

1. `tokens.css` — light/dark palettes, typography, radii, shadows, `--side-w`
2. `base.css` — reset, focus rings, semantic colors, compact layout utilities
3. `layout.css` — shell, sidebar, topbar, mobile bar, responsive & coarse-pointer `44px` tap targets
4. `components.css` — buttons, inputs, dropdowns, menus, drawers, native `<dialog>` modals, cards, tabs, tables, toasts, skeletons, read-only banner
5. `chat.css` — conversation, markdown `.md-h1`..`.md-h4`, multimodal composer, inspector, DevTools tabs/filmstrip/lightbox
6. `pages.css` — stats, charts, hosts, vertical tabs, scans, sign-in, skills, defensive validation, reports/exports, perms matrix, error fallback
7. `motion.css` — keyframes & `translate`/`scale`/`transform` transitions inside `prefers-reduced-motion: no-preference`, plus `reduce` kill-switch

## Rebuild historical prototype

```
cd design/prototype
python export_logo.py   # writes design/logo/*.svg
python build.py         # writes project/*.dc.html (generated, not in git)
```

`project/` is only for the archived prototype. `shot.mjs` renders a board in headless Edge; it
needs the Claude Design runtime at `render/support.js`, which is not ours and is not in git.
