# Deployment Guide — Universities & Small Security Teams

AutoPwn-AI ships as a self-contained Docker Compose stack with a single-command installer that works on **Ubuntu / Debian (`apt`)**, **RHEL / Rocky / Alma / Fedora (`dnf`/`yum`)**, and **openSUSE / SLES (`zypper`)** (`x86_64` and `arm64`).

> **Authorized Use Only:** Configure scope strictly for systems you own or have written authorization to test. See [SECURITY.md](../SECURITY.md).

---

## 1. Hardware Sizing

| Deployment Profile | Host RAM | Disk Free | Container Limits Applied |
|---|---|---|---|
| **Compact / 4 GB VM** | 4 GB (+ 2 GB swap) | 15 GB+ | Automatic 4 GB caps (`HOST_MEM_MB < 5500`) |
| **Standard Classroom / Team** | 8 GB | 25 GB+ | Default 8 GB caps in `deploy/server/compose.yaml` |
| **Heavy / Concurrent Browser + Scans** | 10–16 GB+ | 40 GB+ | Automatic `deploy/server/compose.elastic-10gb.yaml` overlay |

---

## 2. One-Command Setup

### Interactive Guided Setup (Recommended)

Run one command and choose **University Lab** or **Small Company Team** from the prompt:

```bash
curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/AutoPwn-AI/main/install.sh | bash
```

Prefer inspecting scripts before running them? Download first:

```bash
curl -fsSLO https://raw.githubusercontent.com/AshrafMostafaNmap/AutoPwn-AI/main/install.sh
less install.sh
bash install.sh
```

### University / Classroom Cyber Range (Non-Interactive)

Installs the core platform, isolated Pro-CDP browser & `ProxyGate` (zero outbound internet egress from the proxy), the isolated `172.30.66.0/24` cyber range (`web`, `ftp`, `ssh`, `redis`, `db`, `juice-shop`), seeds a ready-to-use authorized `Cyber Range` lab, and enables boot auto-start:

```bash
curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/AutoPwn-AI/main/install.sh | \
  bash -s -- --profile university --seed-lab --autostart --open-firewall --non-interactive
```

### Small Company / Internal Security Team (Non-Interactive)

Installs the clean production platform + Pro-CDP browser & `ProxyGate` with **zero vulnerable demo containers**. Add `--with-proxy-egress` (`ADR G98`) only if your team tests authorized external web targets through `ProxyGate`:

```bash
curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/AutoPwn-AI/main/install.sh | \
  bash -s -- --profile team --domain autopwn.corp.local --autostart --open-firewall --non-interactive
```

To build images locally from source instead of pulling pre-built multi-arch GHCR images, pass `--build`.

---

## 3. First Login & Classroom / Team Onboarding

1. Open `https://<server-ip-or-domain>:8443/` (self-signed TLS cert generated automatically unless `--tls-cert` / `--tls-key` were supplied).
2. Sign in with `admin` and the one-time generated password printed at the end of installation, then rotate it immediately.
3. **Configure AI Models (Optional — Pipeline Works Without an LLM):**
   - Go to **Models → Providers**, add a key for OpenRouter, OpenAI, Anthropic, NVIDIA NIM, Groq, or point to a local Ollama/vLLM server.
   - Fetch the live catalog, approve desired models, toggle `Vision` if needed, and set token budgets under **Defaults**.
4. **University Classroom Workflow:**
   - Open the pre-seeded **Cyber Range** lab (or create per-course labs under **Labs**).
   - Assign instructors (`supervisor`) and import students in bulk via **Members → Import CSV** (each student receives a one-time temporary password, their own isolated target slice, and optional AI/tool permissions).
   - Students can also discover labs under **My labs** and submit join requests approved by an admin in **Requests**.
5. **Small Company Workflow:**
   - Create an engagement lab under **Labs**, record written authorization under **Scope & rules**, set `in_scope` / `out_of_scope` CIDRs and testing windows, and invite team members (`supervisor`, `viewer`, or scoped `student`/operator roles).
   - Enable scoped external web testing only when authorized: `autopwn-server proxy-egress on` (IMDS/loopback/link-local SSRF stays unconditionally blocked).

---

## 4. Air-Gapped / Offline University Deployment

On a machine with internet access and built/pulled Docker images:

```bash
./tools/pack_release.sh ./autopwn-release
```

Copy `./autopwn-release` to the air-gapped server via USB/SCP, verify integrity, and install completely offline:

```bash
cd autopwn-release
sha256sum -c SHA256SUMS
bash install.sh --server --from ./autopwn.bundle --offline-images ./images.tar.gz --with-lab --with-proxy
```

---

## 5. Day-2 Operations (`autopwn-server`)

The installer links `/usr/local/bin/autopwn-server` globally:

```bash
autopwn-server status                       # Container health summary
autopwn-server doctor --isolation           # 10-point health, caps, audit-chain & ProxyGate SSRF suite
autopwn-server logs api                     # Tail service logs (api|worker|agent|proxy|browser|beat)
autopwn-server backup --encrypt --keep 7    # Encrypted PG dump + split volumes + SHA256SUMS
autopwn-server upgrade                      # Pull latest release images, migrate DB, re-apply roles
autopwn-server lab on|off                   # Toggle the isolated 172.30.66.0/24 cyber range
autopwn-server proxy-egress on|off          # Toggle scoped proxy-only internet egress (ADR G98)
autopwn-server elastic on|off               # Toggle 10 GB elastic memory ceiling overlay
autopwn-server refresh-ip                   # Sync host LAN IP into AUTOPWN_MCP_ALLOWED_HOSTS
autopwn-server reset-password <username>    # Issue a one-time temporary password
autopwn-server install-autostart            # Enable systemd autopwn.service on boot
autopwn-server uninstall                    # Stop stack and remove service/symlink (preserves data)
```

### Custom TLS Certificates (University / Corporate PKI)

```bash
deploy/server/install.sh --server --domain autopwn.univ.edu \
  --tls-cert /path/to/fullchain.pem --tls-key /path/to/privkey.pem
```

### Firewall Ports

| Port | Service | Exposure |
|---|---|---|
| `8443/tcp` | HTTPS Dashboard + REST/WS/SSE API | Campus / team LAN |
| `8444/tcp` | HTTPS MCP Server (PAT-authenticated) | Optional (`AUTOPWN_MCP_ENABLED=0` to disable) |
| `5433/tcp`, `6380/tcp`, `8080/tcp` | Postgres, Redis, ProxyGate | Bound strictly to `127.0.0.1` |
