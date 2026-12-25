# Hosted MCP Streamable HTTP Service (`ra8-mcp`) Runbook

This guide covers deploying `ra8_emulator serve --mcp-http` (RFC 0001 Rev 2
Mode 3, `RA8EMU-1509`) behind either **Cloudflare orange-cloud + Kubernetes
Traefik** or **Tailscale Serve**, with **Authentik OIDC / JWKS** and optional
static SHA-256 `--auth-policy` tokens.

---

## 1. Architecture Overview

- **Loopback-only backend by default:** `ra8-mcp.service` invokes
  `ra8_emulator serve --mcp-http --bind 127.0.0.1 --port 8788` (override
  `ra8_mcp_bind_host` to a private mesh IP only when K8s Traefik runs on a
  separate host; `ra8_emulator` refuses non-loopback binds without auth).
- **Hardened systemd sandbox (`infra/ansible/ra8-mcp/`):** `DynamicUser=yes`,
  `ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateDevices=yes`,
  `ProtectHome=yes`, `MemoryDenyWriteExecute=yes` (optional `ra8_mcp_allow_jit`
  for W^X JIT `mprotect`), `UMask=0027`, empty capability sets, and
  `LoadCredential` for optional `0400` `auth-policy.json`.
- **Remote filesystem isolation:** Mode 3 keeps `elf_jail = null` (zero host
  filesystem path exposure). Supply startup firmware via optional
  `ra8_mcp_initial_elf` (mounted read-only) or upload ELF/bundle payloads over
  MCP.
- **Zero-buffering Ingress (`infra/k8s/mcp/`):** Traefik terminates TLS for
  `mcp.example.com` and forwards `/.well-known/oauth-protected-resource` and
  `/mcp` to `ra8-mcp-backend:8788` with SSE buffering disabled
  (`flushInterval: "-1"`). Authentik HTML ForwardAuth middleware is **never**
  attached to `/mcp`.
- **Canonical liveness endpoint:** `GET /.well-known/oauth-protected-resource`
  returns unauthenticated HTTP `200` JSON. Other paths (including `/healthz`)
  return `404`.

---

## 2. Ansible Deployment (`infra/ansible/ra8-mcp/`)

1. Build or install the `ra8_emulator` binary (`>= RA8EMU-1509`) at
   `/usr/local/bin/ra8_emulator`.
2. Create an operator-private inventory and vars file (never committed to Git):
   ```yaml
   ra8_mcp_public_host: "mcp.example.com"
   ra8_mcp_public_url: "https://mcp.example.com/mcp"
   ra8_mcp_allowed_origins:
     - "https://mcp.example.com"
   ra8_mcp_authentik_enabled: true
   ra8_mcp_authentik_issuer: "https://auth.example.com/application/o/ra8-mcp/"
   ra8_mcp_authentik_jwks_url: "https://auth.example.com/application/o/ra8-mcp/jwks/"
   ra8_mcp_authentik_audience: "https://mcp.example.com/mcp"
   ra8_mcp_sse_keepalive_ms: 20000
   ra8_mcp_max_sessions: 32
   ra8_mcp_session_ttl_ms: 900000
   ra8_mcp_rate_limit_per_min: 120
   ra8_mcp_ram_budget: "64MiB"
   ```
3. Run the role playbook:
   ```bash
   ansible-playbook -i /path/to/private-inventory.ini infra/ansible/ra8-mcp/site.yml
   ```
4. Verify the hardened unit:
   ```bash
   systemctl status ra8-mcp.service
   systemd-analyze security ra8-mcp.service
   journalctl -u ra8-mcp.service -n 50 --no-pager
   ```

---

## 3. Authentik OIDC / JWKS Provider Setup

1. Create an **OAuth2/OpenID Provider** in Authentik named `ra8-mcp`:
   - Signing key: EdDSA (Ed25519), ES256, or RS256 keypair exposed at the
     provider's JWKS URL (`ra8_mcp_authentik_jwks_url`).
   - Audience (`aud`): `https://mcp.example.com/mcp` (`ra8_mcp_public_url`).
   - Custom scope mappings (exact Mode 3 `http_auth.zig` scopes, always
     intersected with `mcp_hard_ceiling`):
     - `ra8:mcp:read` -> `mcp_observer` (read-only core inspection)
     - `ra8:mcp:analyst` -> `mcp_analyst` (default for AI clients; adds
       speculative forks and analysis)
     - `ra8:mcp:debug` -> `mcp_sandbox` (execution control / breakpoints /
       fault lab inside isolated session; host shell/workspace/custodian remain
       uncompiled and blocked by `mcp_hard_ceiling`)
2. Create an Authentik **Application** (`slug: ra8-mcp`) linked to that
   provider. Do **not** bind an Authentik Proxy Outpost / ForwardAuth
   middleware to the `/mcp` IngressRoute.
3. Verify `GET https://mcp.example.com/.well-known/oauth-protected-resource`
   returns HTTP `200` JSON advertising `resource`, `authorization_servers`,
   `scopes_supported`, `bearer_methods_supported`, and `jwks_uri`.

---

## 4. Ingress Options: Cloudflare Orange-Cloud + Traefik vs. Tailscale Serve

### Option A — Cloudflare Orange-Cloud Proxy + Kubernetes Traefik (`infra/k8s/mcp/`)

When proxying `mcp.example.com` through **Cloudflare orange-cloud**, four
controls keep Streamable HTTP SSE reliable and compliant:

1. **Disable SSE buffering in Traefik:** `infra/k8s/mcp/serverstransport.yaml`
   sets `responseHeaderTimeout: 0s` and `idleConnTimeout: 0s`, and
   `infra/k8s/mcp/ingress.example.yaml` sets
   `responseForwarding.flushInterval: "-1"` on `/mcp` and
   `/.well-known/oauth-protected-resource`.
2. **Pass through anti-buffering response headers:** Traefik's
   `ra8-mcp-sse-headers` middleware (alongside `ra8_emulator`'s own SSE
   headers) ensures `Cache-Control: no-cache` and `X-Accel-Buffering: no` reach
   Cloudflare edge proxies so chunks stream immediately.
3. **Zero Authentik HTML ForwardAuth on `/mcp`:** Never attach a ForwardAuth
   redirect middleware to `/mcp` or `/.well-known/oauth-protected-resource`.
   `ra8_emulator` validates Authentik JWTs via JWKS and optional
   `--auth-policy` tokens directly, returning RFC 9728 `401 Unauthorized` with
   `WWW-Authenticate: Bearer realm="ra8-mcp", resource_metadata="..."` on
   missing/invalid credentials.
4. **Cloudflare 100s idle read timeout mitigation:** Cloudflare orange-cloud
   closes proxied origin connections after **100 seconds** without response
   bytes. `ra8_emulator` emits SSE keepalive comments (`: keepalive\n\n`)
   every `20s` (`--sse-keepalive-ms 20000`) on open `GET /mcp` streams,
   preventing idle resets while keeping `Last-Event-ID` resume intact.

Copy `infra/k8s/mcp/service-endpoints.example.yaml` and
`infra/k8s/mcp/ingress.example.yaml` to operator-private files, substitute your
hostname and backend endpoint IP, and apply:

```bash
kubectl apply -f infra/k8s/mcp/namespace.yaml
kubectl apply -f infra/k8s/mcp/serverstransport.yaml
kubectl apply -f service-endpoints.yaml
kubectl apply -f ingress.yaml
```

### Option B — Private Mesh via Tailscale Serve (No Public Exposure)

For tailnet-only multi-agent access with automatic HTTPS certificates:

```bash
tailscale serve --bg --https=443 http://127.0.0.1:8788
tailscale serve status
```

---

## 5. Optional Static Policy Tokens (`--auth-policy`)

For service accounts or non-OIDC MCP clients, generate a high-entropy bearer
token, hash it with SHA-256, and supply the hash via private inventory
(`ra8_mcp_static_tokens`):

```bash
TOKEN=$(openssl rand -hex 32)
printf '%s' "$TOKEN" | sha256sum
```

```yaml
ra8_mcp_static_tokens:
  - principal: "ci-analyst"
    sha256: "<64-hex-sha256>"
    role: "mcp_analyst"
```

Ansible renders `/etc/ra8-mcp/auth-policy.json` (`0400`, root-owned, `no_log`)
and passes it into `ra8-mcp.service` via systemd `LoadCredential`
(`--auth-policy %d/ra8_mcp_auth_policy`). Operational logs are recorded to
systemd `journald`.

---

## 6. Post-Deployment Smoke Checks

```bash
# 1. RFC 9728 OAuth Protected Resource Metadata / liveness probe (HTTP 200 JSON)
curl -fsS https://mcp.example.com/.well-known/oauth-protected-resource

# 2. Unauthenticated POST /mcp MUST return HTTP 401 + WWW-Authenticate (never 302)
curl -i -X POST https://mcp.example.com/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'

# 3. Authenticated MCP initialize with Bearer token (returns 200 + Mcp-Session-Id)
curl -i -fsS -X POST https://mcp.example.com/mcp \
  -H "Authorization: Bearer ${RA8_MCP_TOKEN}" \
  -H 'Content-Type: application/json' \
  -H 'MCP-Protocol-Version: 2025-06-18' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"1.0"}}}'

# 4. SSE stream hygiene check (Cache-Control: no-cache, X-Accel-Buffering: no, : keepalive)
curl -N -i -H "Authorization: Bearer ${RA8_MCP_TOKEN}" \
  -H 'Accept: text/event-stream' \
  -H "Mcp-Session-Id: ${RA8_MCP_SESSION_ID}" \
  https://mcp.example.com/mcp

# 5. Session teardown (HTTP 204 No Content)
curl -i -X DELETE https://mcp.example.com/mcp \
  -H "Authorization: Bearer ${RA8_MCP_TOKEN}" \
  -H "Mcp-Session-Id: ${RA8_MCP_SESSION_ID}"
```
