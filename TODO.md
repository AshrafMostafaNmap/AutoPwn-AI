# AutoPwn-AI — Pending Tasks & Backlog

Tracks completed hardening milestones and optional future enhancements.

## Completed in v3.0.0

- [x] **Hard external wall-clock timeout for Chromium `evaluate()` loops:** Added `BrowserSession.force_abort()` + `WarmSessionPool.execute(call_timeout_s=...)` so hung JS loops (`while(true){}`) kill the stuck driver transport cleanly without pinning renderer CPU.
- [x] **Lock-free Burp pause/intercept dispatch (`browser/consumer.py`):** Prevented `BrowserLimiter` / `run_lock` self-deadlock on `intercept_paused` and `intercept_decide`.
- [x] **Configurable Debian mirror (`ARG DEBIAN_MIRROR=`):** Added to `deploy/server/Dockerfile` and forwarded via `deploy/server/compose.yaml`.
- [x] **Pinned 40-char commit SHAs across GitHub Actions:** All actions in `.github/workflows/ci.yml` and `.github/workflows/release.yml` use verified 40-char SHAs.
- [x] **Fixed `autopwn/browser/sources.py` & `session.py` inline script / stylesheet reading:** Enabled `DOM`+`CSS` domains and fallback page stylesheet reading for numeric sheet indexes and inline `<script>` tags.
- [x] **Removed `setTimeout` `as unknown as number` casts in dashboard:** Replaced with `ReturnType<typeof setTimeout>` (`TimerHandle`) in `LabEventsProvider.tsx`, `events.ts`, and `events.test.ts`.
- [x] **One-command installer, university/team presets, & multi-arch GHCR releases:** Added root `install.sh`, `--profile university|team`, `--seed-lab` (`autopwn seed-range`), `autopwn-server upgrade|elastic|uninstall`, MIT `LICENSE`, and native `amd64`/`arm64` GHCR publishing.

## Future Enhancements (P2 / P3)

- [ ] **Verify end-to-end live multimodal vision against a funded vision-capable model:** Confirm `Composer` dynamic `supports_vision` gating, user screenshot interpretation, and agent `BinaryImage` consumption end-to-end on live provider traffic.
- [ ] **Expose `vision: bool | None` override in `ModelConfig` / `Models` UI:** Allow administrators to override `supports_vision` explicitly per custom Ollama/vLLM/OpenRouter model in `llm.json`.
- [ ] **Evaluate `jsdom` major upgrade (`dashboard/package.json`):** Runtime production dependencies have `0` vulnerabilities (`npm audit --omit=dev --audit-level=high`); upgrading test-only `jsdom@26` → `jsdom@31` resolves dev-only `parse5` advisories once Vitest compatibility is validated.
- [ ] **Run `tools/agent_eval.py --suite live-range`:** Opt-in live cyber-range benchmark (`--confirm-range --max-tokens <budget>`) against `deploy/lab/ground_truth.json`.
- [ ] **Optional read-only external static CDN allowlist (`ProxyGate`):** Decide whether to allow read-only `GET` requests to static icon/font CDNs under `proxy-egress` (`ADR G98`); strict `lab.scope`-only remains the safe default.
- [ ] **Harden `audit_events` against `TRUNCATE`:** Consider adding a `BEFORE TRUNCATE` statement-level trigger in a future ADR-approved forward migration (`0004_*`).
- [ ] **Dashboard polish:**
  - Gradually migrate remaining inline `style={{` rules in `dashboard/src/features/chat` into `chat.css`.
  - Eliminate remaining non-fatal `act(...)` / router warnings in Vitest suites and silent `401` console noise on fresh unauthenticated `/login` visits.
