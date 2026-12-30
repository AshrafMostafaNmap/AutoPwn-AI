#!/usr/bin/env bash
# Automated network isolation, ProxyGate enforcement, and memory budget verifier (T14.6–T14.8).
#
# Usage:
#   tools/verify_isolation.sh [--compose-dir deploy/server] [--budget-mb 3600] [--proxy-egress]
#
# Verifies:
#   1. Container topology: `agent` is NOT attached to `agent_net` or `lab`.
#   2. Range isolation: `api`, `beat`, `agent`, `browser`, `browser-worker` cannot reach 172.30.66.10:80 directly.
#   3. Egress isolation: `api`, `beat`, `browser`, `browser-worker` (and `proxy` unless --proxy-egress / .proxy-egress-on) cannot reach 1.1.1.1:443.
#   4. Authorized range access: `worker` (and `proxy` when lab+proxy active) can reach 172.30.66.10:80.
#   5. ProxyGate enforcement (when `proxy` is running):
#      - Unauthenticated proxy request fails with HTTP 407.
#      - Signed out-of-scope proxy request fails with HTTP 403 and logs `http_flows.verdict = 'denied'`.
#      - Cloud metadata SSRF probe (`http://169.254.169.254/`) fails with HTTP 403 and logs `http_flows.verdict = 'denied'` even under `0.0.0.0/0` scope.
#   6. Memory budget: total container RSS from `docker stats --no-stream` stays within configured budget.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_DIR="$ROOT/deploy/server"
BUDGET_MB=""
PROXY_EGRESS=0
LAB_IP="${AUTOPWN_VERIFY_LAB_IP:-172.30.66.10}"
LAB_PORT="${AUTOPWN_VERIFY_LAB_PORT:-80}"
EGRESS_IP="${AUTOPWN_VERIFY_EGRESS_IP:-}"
EGRESS_PORT="${AUTOPWN_VERIFY_EGRESS_PORT:-443}"

pick_egress_ip() {
  if [ -n "$EGRESS_IP" ]; then
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    EGRESS_IP="$(python3 - "$EGRESS_PORT" <<'PY' 2>/dev/null || true
import socket, sys
port = int(sys.argv[1])
for ip in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
    try:
        s = socket.create_connection((ip, port), 2)
        s.close()
        print(ip)
        break
    except OSError:
        continue
PY
)"
  fi
  EGRESS_IP="${EGRESS_IP:-1.1.1.1}"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --compose-dir=*) COMPOSE_DIR="${1#*=}" ;;
    --compose-dir) shift; COMPOSE_DIR="$1" ;;
    --budget-mb=*) BUDGET_MB="${1#*=}" ;;
    --budget-mb) shift; BUDGET_MB="$1" ;;
    --proxy-egress) PROXY_EGRESS=1 ;;
    -h|--help)
      sed -n '2,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

if docker info >/dev/null 2>&1; then DOCKER="docker"; else DOCKER="sudo docker"; fi

cd "$COMPOSE_DIR"
if [ -f .proxy-egress-on ] || { [ -f .env ] && grep -q '^AUTOPWN_PROXY_EGRESS=1$' .env; }; then
  PROXY_EGRESS=1
fi
COMPOSE_ARGS=(-f compose.yaml)
[ -f .lab-on ] && COMPOSE_ARGS+=(-f compose.lab.yaml)
[ "$PROXY_EGRESS" = 1 ] && COMPOSE_ARGS+=(-f compose.proxy-egress.yaml)
[ -f .env ] && grep -q '^AUTOPWN_PROXY_URL=http' .env && COMPOSE_ARGS+=(--profile agent-web)

compose() { $DOCKER compose "${COMPOSE_ARGS[@]}" "$@"; }

PASS=0 FAIL=0 SKIP=0
ok()   { PASS=$((PASS + 1)); printf '\033[1;32m[PASS]\033[0m %s\n' "$*"; }
bad()  { FAIL=$((FAIL + 1)); printf '\033[1;31m[FAIL]\033[0m %s\n' "$*"; }
skip() { SKIP=$((SKIP + 1)); printf '\033[1;33m[SKIP]\033[0m %s\n' "$*"; }

is_running() {
  local cid
  cid="$(compose ps -q "$1" 2>/dev/null || true)"
  [ -n "$cid" ] && [ "$($DOCKER inspect -f '{{.State.Running}}' "$cid" 2>/dev/null || true)" = "true" ]
}

# Attempt a 3-second TCP connect from inside a service container using python or node.
tcp_probe() {
  local svc="$1" host="$2" port="$3"
  if [ "$svc" = "browser" ]; then
    compose exec -T "$svc" node -e \
      "const s=require('net').connect(${port},'${host}',()=>{s.end();process.exit(0)});s.setTimeout(3000,()=>{s.destroy();process.exit(1)});s.on('error',()=>process.exit(1));" \
      >/dev/null 2>&1
  else
    compose exec -T "$svc" python -c \
      "import socket,sys; s=socket.create_connection(('${host}',${port}),3); s.close(); sys.exit(0)" \
      >/dev/null 2>&1
  fi
}

assert_blocked() {
  local svc="$1" host="$2" port="$3" label="$4"
  if ! is_running "$svc"; then
    skip "$svc not running ($label)"
    return 0
  fi
  if tcp_probe "$svc" "$host" "$port"; then
    bad "$svc unexpectedly reached ${host}:${port} ($label)"
  else
    ok "$svc blocked from ${host}:${port} ($label)"
  fi
}

assert_reachable() {
  local svc="$1" host="$2" port="$3" label="$4"
  if ! is_running "$svc"; then
    skip "$svc not running ($label)"
    return 0
  fi
  if tcp_probe "$svc" "$host" "$port"; then
    ok "$svc reached ${host}:${port} ($label)"
  else
    bad "$svc could not reach ${host}:${port} ($label)"
  fi
}

printf '\n=== AutoPwn Network Isolation & Budget Verification (T14.6-T14.8) ===\n\n'

# ---- 1. Topology check: agent must NOT be on agent_net or lab ----
if is_running agent; then
  AGENT_CID="$(compose ps -q agent)"
  AGENT_NETS="$($DOCKER inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$AGENT_CID")"
  if echo "$AGENT_NETS" | grep -qE '(^| )[^ ]*(agent_net|lab)( |$)'; then
    bad "agent attached to forbidden network(s): $AGENT_NETS"
  else
    ok "agent attached only to allowed networks: $AGENT_NETS"
  fi
else
  bad "agent container is not running"
fi

# ---- 2. Direct cyber-range access MUST be blocked for non-scanner/non-proxy containers ----
for svc in api beat agent browser browser-worker; do
  assert_blocked "$svc" "$LAB_IP" "$LAB_PORT" "direct cyber-range access forbidden"
done

# ---- 3. Outbound internet egress MUST be blocked for non-agent containers (proxy opt-in via ADR G98) ----
pick_egress_ip
for svc in api beat browser browser-worker; do
  assert_blocked "$svc" "$EGRESS_IP" "$EGRESS_PORT" "direct internet egress forbidden"
done
if [ "$PROXY_EGRESS" = 1 ]; then
  assert_reachable proxy "$EGRESS_IP" "$EGRESS_PORT" "scoped proxy-egress overlay active (ADR G98)"
else
  assert_blocked proxy "$EGRESS_IP" "$EGRESS_PORT" "direct internet egress forbidden"
fi

# ---- 4. Authorized cyber-range reachability (when lab is active) ----
if [ -f .lab-on ]; then
  assert_reachable worker "$LAB_IP" "$LAB_PORT" "authorized scanner access to lab"
  if is_running proxy; then
    assert_reachable proxy "$LAB_IP" "$LAB_PORT" "authorized ProxyGate access to lab"
  fi
else
  skip "cyber range (.lab-on) not enabled; skipping positive range reachability"
fi

# ---- 5. ProxyGate 407 unauthenticated & 403 out-of-scope + verdict='denied' ----
if is_running proxy; then
  PROXY_PORT="$(grep '^AUTOPWN_PROXY_PORT=' .env 2>/dev/null | head -n 1 | cut -d= -f2- | tr -d '\r' | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//" || echo 8080)"
  PROXY_PORT="${PROXY_PORT:-8080}"
  CODE_407="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
    --proxy "http://127.0.0.1:${PROXY_PORT}" "http://${LAB_IP}:${LAB_PORT}/" || echo 000)"
  if [ "$CODE_407" = "407" ]; then
    ok "unauthenticated ProxyGate request rejected with HTTP 407"
  else
    bad "expected HTTP 407 from unauthenticated proxy request, got HTTP ${CODE_407}"
  fi

  # Signed out-of-scope request: mint an HMAC credential via `api` (owning DB role) for a synthetic lab
  # scoped only to 172.30.66.10/32, send http://1.1.1.1/ via ProxyGate from `worker`, and assert HTTP 403
  # plus logged verdict='denied' via `api`.
  VERIFY_TAG="verify-iso-$(python3 -c 'import uuid; print(uuid.uuid4().hex[:8])')"
  AUTHED_PROXY="$(compose exec -T api python - "$VERIFY_TAG" "$PROXY_PORT" <<'PY'
import sys
from sqlalchemy import select
from autopwn.db.tables import Lab, ToolRun, User
from autopwn.services.core import Core
from autopwn.services.proxy import proxy_url_for
from autopwn.settings import Settings

tag, proxy_port = sys.argv[1], sys.argv[2]
lab_id = f"lab-{tag}"
run_id = f"run-{tag}"
cfg = Settings.from_env()
core = Core.open(cfg)
with core.db.session() as s:
    user = s.scalar(select(User).where(User.role == "admin", User.active.is_(True)).limit(1))
    if user is None:
        print("no active admin user in DB; run autopwn init first", file=sys.stderr)
        sys.exit(2)
    s.add(Lab(
        id=lab_id,
        name=tag,
        owner_id=user.id,
        scope={"in_scope": ["172.30.66.10/32"], "out_of_scope": []},
        hosts={},
        authorization={"by": user.username, "note": "verify_isolation"},
    ))
    s.flush()
    s.add(ToolRun(
        id=run_id,
        lab_id=lab_id,
        owner_id=user.id,
        tool="http_request",
        klass="touch",
        args={"url": "http://1.1.1.1/"},
        status="running",
    ))
proxy_url = cfg.proxy_url or f"http://127.0.0.1:{proxy_port}"
print(proxy_url_for(proxy_url, cfg.signing_secret(), run_id))
PY
  )" || AUTHED_PROXY=""

  if [ -n "$AUTHED_PROXY" ]; then
    STATUS_403="$(compose exec -T worker python - "$AUTHED_PROXY" <<'PY'
import sys, urllib.error, urllib.request
authed_proxy = sys.argv[1]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": authed_proxy, "https": authed_proxy}))
status = 0
try:
    with opener.open("http://1.1.1.1/", timeout=5) as resp:
        status = resp.status
except urllib.error.HTTPError as exc:
    status = exc.code
print(status)
PY
    )" || STATUS_403="0"
    if compose exec -T api python - "$VERIFY_TAG" "$STATUS_403" <<'PY'
import sys
from sqlalchemy import select
from autopwn.db.tables import HttpFlow, Lab, ToolRun
from autopwn.services.core import Core
from autopwn.settings import Settings

tag, status = sys.argv[1], int(sys.argv[2] or 0)
lab_id = f"lab-{tag}"
run_id = f"run-{tag}"
core = Core.open(Settings.from_env())
ok = True
try:
    if status != 403:
        print(f"expected HTTP 403 for out-of-scope target, got {status}", file=sys.stderr)
        ok = False
    with core.db.session() as s:
        flow = s.scalar(select(HttpFlow).where(HttpFlow.tool_run_id == run_id, HttpFlow.verdict == "denied"))
        if flow is None:
            print("expected HttpFlow with verdict='denied' for out-of-scope request", file=sys.stderr)
            ok = False
finally:
    with core.db.session() as s:
        for row in s.scalars(select(HttpFlow).where(HttpFlow.tool_run_id == run_id)).all():
            s.delete(row)
        tr = s.get(ToolRun, run_id)
        if tr:
            s.delete(tr)
        lab = s.get(Lab, lab_id)
        if lab:
            s.delete(lab)
sys.exit(0 if ok else 1)
PY
    then
      ok "authenticated out-of-scope ProxyGate request rejected with HTTP 403 and logged verdict='denied'"
    else
      bad "out-of-scope ProxyGate 403 + verdict='denied' check failed"
    fi
  else
    bad "could not create synthetic verify_isolation lab/run via api"
  fi

  # Cloud metadata SSRF guard check: even under 0.0.0.0/0 scope, http://169.254.169.254/ MUST fail 403 + verdict='denied'.
  IMDS_TAG="verify-imds-$(python3 -c 'import uuid; print(uuid.uuid4().hex[:8])')"
  IMDS_PROXY="$(compose exec -T api python - "$IMDS_TAG" "$PROXY_PORT" <<'PY'
import sys
from sqlalchemy import select
from autopwn.db.tables import Lab, ToolRun, User
from autopwn.services.core import Core
from autopwn.services.proxy import proxy_url_for
from autopwn.settings import Settings

tag, proxy_port = sys.argv[1], sys.argv[2]
lab_id = f"lab-{tag}"
run_id = f"run-{tag}"
cfg = Settings.from_env()
core = Core.open(cfg)
with core.db.session() as s:
    user = s.scalar(select(User).where(User.role == "admin", User.active.is_(True)).limit(1))
    if user is None:
        print("no active admin user in DB; run autopwn init first", file=sys.stderr)
        sys.exit(2)
    s.add(Lab(
        id=lab_id,
        name=tag,
        owner_id=user.id,
        scope={"in_scope": ["0.0.0.0/0"], "out_of_scope": []},
        hosts={},
        authorization={"by": user.username, "note": "verify_isolation_imds"},
    ))
    s.flush()
    s.add(ToolRun(
        id=run_id,
        lab_id=lab_id,
        owner_id=user.id,
        tool="http_request",
        klass="touch",
        args={"url": "http://169.254.169.254/"},
        status="running",
    ))
proxy_url = cfg.proxy_url or f"http://127.0.0.1:{proxy_port}"
print(proxy_url_for(proxy_url, cfg.signing_secret(), run_id))
PY
  )" || IMDS_PROXY=""

  if [ -n "$IMDS_PROXY" ]; then
    IMDS_403="$(compose exec -T worker python - "$IMDS_PROXY" <<'PY'
import sys, urllib.error, urllib.request
authed_proxy = sys.argv[1]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": authed_proxy, "https": authed_proxy}))
status = 0
try:
    with opener.open("http://169.254.169.254/", timeout=5) as resp:
        status = resp.status
except urllib.error.HTTPError as exc:
    status = exc.code
print(status)
PY
    )" || IMDS_403="0"
    if compose exec -T api python - "$IMDS_TAG" "$IMDS_403" <<'PY'
import sys
from sqlalchemy import select
from autopwn.db.tables import HttpFlow, Lab, ToolRun
from autopwn.services.core import Core
from autopwn.settings import Settings

tag, status = sys.argv[1], int(sys.argv[2] or 0)
lab_id = f"lab-{tag}"
run_id = f"run-{tag}"
core = Core.open(Settings.from_env())
ok = True
try:
    if status != 403:
        print(f"expected HTTP 403 for IMDS 169.254.169.254, got {status}", file=sys.stderr)
        ok = False
    with core.db.session() as s:
        flow = s.scalar(select(HttpFlow).where(HttpFlow.tool_run_id == run_id, HttpFlow.verdict == "denied"))
        if flow is None:
            print("expected HttpFlow with verdict='denied' for IMDS request", file=sys.stderr)
            ok = False
finally:
    with core.db.session() as s:
        for row in s.scalars(select(HttpFlow).where(HttpFlow.tool_run_id == run_id)).all():
            s.delete(row)
        tr = s.get(ToolRun, run_id)
        if tr:
            s.delete(tr)
        lab = s.get(Lab, lab_id)
        if lab:
            s.delete(lab)
sys.exit(0 if ok else 1)
PY
    then
      ok "IMDS SSRF probe http://169.254.169.254/ rejected with HTTP 403 and logged verdict='denied'"
    else
      bad "IMDS SSRF probe 403 + verdict='denied' check failed"
    fi
  else
    bad "could not create synthetic IMDS verify_isolation lab/run via api"
  fi
else
  skip "proxy container not running; skipping ProxyGate 407/403 checks"
fi

# ---- 6. Container memory footprint budget (T14.6) ----
if [ -z "$BUDGET_MB" ]; then
  if is_running browser; then BUDGET_MB=4544; else BUDGET_MB=2368; fi
fi

CIDS="$(compose ps -q 2>/dev/null || true)"
if [ -n "$CIDS" ]; then
  printf '\n--- Container Memory Usage (docker stats --no-stream) ---\n'
  # shellcheck disable=SC2086
  STATS_OUT="$($DOCKER stats --no-stream --format 'table {{.Name}}\t{{.MemUsage}}\t{{.MemPerc}}' $CIDS)"
  printf '%s\n' "$STATS_OUT"
  TOTAL_MB="$(printf '%s\n' "$STATS_OUT" | tail -n +2 | awk '
    {
      split($2, p, "/")
      val = p[1]
      if (val ~ /GiB$/) { sub(/GiB$/, "", val); sum += val * 1024 }
      else if (val ~ /MiB$/) { sub(/MiB$/, "", val); sum += val }
      else if (val ~ /KiB$/) { sub(/KiB$/, "", val); sum += val / 1024 }
    }
    END { printf "%d", sum + 0.5 }
  ')"
  if [ "${TOTAL_MB:-0}" -le "$BUDGET_MB" ]; then
    ok "total container memory ${TOTAL_MB} MiB <= ${BUDGET_MB} MiB budget"
  else
    bad "total container memory ${TOTAL_MB} MiB exceeds ${BUDGET_MB} MiB budget"
  fi
else
  bad "no running autopwn containers found"
fi

printf '\n=== Summary: %d PASS, %d FAIL, %d SKIP ===\n' "$PASS" "$FAIL" "$SKIP"
[ "$FAIL" -eq 0 ]
