## Summary

- What changed and why:

## Verification Checklist

- [ ] Python gate passes (`./tools/gate.sh` — `ruff`, `lint-imports` 5/5, `pytest`)
- [ ] Scripted agent eval passes (`python tools/agent_eval.py --suite scripted`)
- [ ] Dashboard gate passes (`cd dashboard && npm run gate` — strict TS, ESLint, Vitest, Vite build, `< 150 KB` gzip)
- [ ] OpenAPI & TypeScript schemas in sync (`test_openapi_drift.py` + `npm run schema:check`)
- [ ] No secrets, `.env`, or private files included
- [ ] `0001_initial.py` and `0002_lab_requests.py` untouched
