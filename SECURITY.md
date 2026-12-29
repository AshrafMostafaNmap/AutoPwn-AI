# Security policy

## Authorized use only

AutoPwn performs real network actions. Use it **only** against systems you own or are
explicitly authorized in writing to test, inside the agreed scope. By default that means
the isolated cyber range (`172.30.66.0/24`). When the optional `compose.proxy-egress.yaml`
overlay (`ADR G98`) is enabled for authorized external web targets, every request from the
isolated browser still routes through `ProxyGate` (`mitmproxy`), which enforces resolved-IP
`lab ∩ slice` scope checks and unconditionally blocks cloud metadata/IMDS (`169.254.0.0/16`,
`metadata.google.internal`), loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/8`, `::`),
and IPv6 link-local (`fe80::/10`) addresses including IPv4-mapped IPv6 (`::ffff:*`) forms.

By design it has no exploitation, exfiltration or denial-of-service capability. Scope is
checked on resolved IP addresses before any network traffic, every action goes through one
policy check (`Policy.check`) and centralized permission resolution (`effective_permissions`),
and every change is recorded in a hash-chained (tamper-evident) `audit_events` trail hardened
with non-owner `REVOKE` and a `BEFORE UPDATE OR DELETE` trigger (`0003_user_permission_overrides.py`).

## Runtime isolation & keys

- **LLM provider keys** are written by an admin in the Models page and stored on the server only
  (`llm.json`, file mode `0600`, `/data/llm`). The API never returns, logs or audits a key and
  never calls a provider; `agent` mounts `/data/llm:ro` and is the only container calling providers.
- **Least-privilege worker:** `worker` drops via `setpriv` to `uid/gid 10001` with ambient
  `CAP_NET_RAW`/`CAP_NET_ADMIN` only (bounding set stripped via `--bounding-set=-all,+net_raw,+net_admin`),
  `no-new-privileges:true`, and `HOME=/data` / `XDG_CONFIG_HOME=/data/.config`.
- **Browser isolation:** `browser` and `browser-worker` stay strictly inside `agent_net`
  (`internal: true`, zero DB/Redis, zero direct internet). `browser` runs with `init: true`
  to reap exited Chromium child processes.
- **Image upload CDR:** User image attachments (PNG/JPEG/WEBP, `<=5 MB`, `<=4`/msg) are validated
  by magic bytes and pixel-re-encoded via `Pillow>=13` to strip EXIF/XMP/polyglots. SVG/HTML are
  rejected; `?download=1` serves `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`,
  and `Content-Security-Policy: default-src 'none'; sandbox`.
- **Secrets & untrusted data:** Sensitive tokens/cookies reach the model only as `«secret:…»`
  placeholders (benign short preference cookies like `language=en` are excluded to avoid corrupting
  URLs/text). Tool output is wrapped in randomized `envelope` frames and treated as untrusted data.
- **Tenant & historical isolation:** Each user's chat sessions, tool runs, traffic and results are
  isolated from other users. `viewer` is strictly read-only across all mutations (`400` on mutating
  overrides). Removed lab members keep owner-only read-only access to historical sessions (`G95`).

## Reporting a vulnerability

Please do not open a public issue for a security problem in the tool itself. Report it
privately to the project maintainer with what you found, how to reproduce it and the version.
In scope: anything that could leak provider keys or secrets, run commands outside the curated
toolset, bypass scope, SSRF/IMDS guards, authorization, roles, approvals or the audit log, let one
user reach another user's data, or let a target or a tool's output change the agent's safety behaviour.
