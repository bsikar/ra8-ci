# Hosted MCP Streamable HTTP Service (`ra8-mcp`) Runbook

This guide covers deploying `ra8_emulator serve --mcp-http` (RFC 0001 Rev 2
Mode 3) as a hardened loopback systemd service behind Cloudflare orange-cloud
proxy + Traefik TLS + Authentik OIDC/JWKS (or Tailscale Serve for private
tailnet access).

---

## 1. Architecture & Security Boundaries

- **Loopback-only backend:** `ra8-mcp.service` binds strictly to
  `127.0.0.1:8788` (Streamable HTTP `/mcp`) and `127.0.0.1:8787` (RPC/WS).
- **Hardened systemd sandbox (`infra/ansible/ra8-mcp/`):** `DynamicUser=yes`,
  `ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateDevices=yes`,
  `ProtectHome=yes`, `MemoryDenyWriteExecute=yes`, empty Linux capabilities,
  and read-only `BindReadOnlyPaths` for `--elf-root` and `.ra8bundle` failure
  capsules.
- **Zero host execution:** `ra8_emulator` masks every MCP session with
  `Cap & mcp_hard_ceiling` (`shell.*`, `workspace.*`, `targets.*`,
  `custodian.*`, and `lease_preempt` are structurally absent) and defaults to
  `mcp_analyst` (read + bounded CoW `ShadowPool`).
- **No Authentik HTML ForwardAuth on `/mcp`:** Traefik terminates TLS and
  forwards `/mcp` and `/.well-known/oauth-protected-resource` directly to
  `ra8-mcp` with SSE buffering disabled (`flushInterval: "-1"`). Authentik
  RS256/EdDSA JWTs and `ra8t1.*` capability tokens are verified inside
  `ra8_emulator`.

---

## 2. Deployment: Ansible Service Role

1. Install the `ra8_emulator` binary (built with MCP support) at
   `/usr/local/bin/ra8_emulator` on the target host.
2. In an operator-private Ansible inventory (never committed to Git), set:
   ```yaml
   ra8_mcp_public_host: "mcp.example.com"
   ra8_mcp_allowed_origins:
     - "https://mcp.example.com"
   ra8_mcp_authentik_issuer: "https://auth.example.com/application/o/ra8-mcp/"
   ra8_mcp_authentik_jwks_url: "https://auth.example.com/application/o/ra8-mcp/jwks/"
   ra8_mcp_authentik_audience: "https://mcp.example.com/mcp"
   ra8_mcp_signing_key_enabled: true
   ra8_mcp_signing_key_b64: "<32+ random bytes base64 from OpenBao>"
   ```
3. Run the role playbook:
   ```bash
   ansible-playbook -i /path/to/private-inventory.ini infra/ansible/ra8-mcp/site.yml
   ```
4. Verify the hardened unit:
   ```bash
   systemctl status ra8-mcp.service
   systemd-analyze security ra8-mcp.service
   ```

---

## 3. Authentik OIDC / JWKS Provider Setup

1. Create an **OAuth2/OpenID Provider** in Authentik named `ra8-mcp`:
   - Signing key: Ed25519 or RS256 keypair exposed at the provider's JWKS URL.
   - Custom scope mappings:
     - `ra8:emu.read` -> `mcp_observer`
     - `ra8:emu.speculative` -> `mcp_analyst` (default for AI clients)
     - `ra8:emu.debug.lease` -> `mcp_live_debugger` (short-lived, human-preemptible)
     - `ra8:emu.fault` -> `mcp_live_fault_lab`
2. Create an Authentik **Application** (`slug: ra8-mcp`) linked to that
   provider. Do **not** bind an Authentik Proxy Outpost / ForwardAuth
   middleware to the `/mcp` IngressRoute.
3. Verify `GET https://mcp.example.com/.well-known/oauth-protected-resource`
   returns HTTP `200` JSON advertising `authorization_servers` and
   `scopes_supported`.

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
   `ra8_emulator` validates Authentik JWTs via JWKS and `ra8t1.*` tokens
   directly, returning RFC 9728 `401 Unauthorized` on missing/invalid bearer
   credentials.
4. **Cloudflare 100s idle read timeout mitigation:** Cloudflare orange-cloud
   closes proxied origin connections after **100 seconds** without response
   bytes. `ra8_emulator` emits SSE keepalive comments (`: keepalive\n\n`) every
   **20-25 seconds** on open `GET /mcp` and progress `POST /mcp` streams,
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

## 5. Minting `ra8t1.*` Capability Tokens & Audit Verification

- Mint a short-lived `mcp_analyst` token for an MCP client (e.g., Antigravity):
  ```bash
  ra8_emulator token mint \
    --role mcp_analyst \
    --ttl 4h \
    --key-file /etc/ra8-mcp/signing.key
  ```
- Audit events are written to `/var/log/ra8-mcp/audit.jsonl` with SHA-256 hash
  chaining (`prev_hash` -> `entry_hash`) and rotated daily via
  `/etc/logrotate.d/ra8-mcp` (30-day default retention, zero secrets logged).

---

## 6. Post-Deployment Smoke Checks

```bash
# 1. RFC 9728 OAuth Protected Resource Metadata discovery (HTTP 200 JSON)
curl -fsS https://mcp.example.com/.well-known/oauth-protected-resource

# 2. Unauthenticated POST /mcp MUST return HTTP 401 (never 302 HTML redirect)
curl -i -X POST https://mcp.example.com/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'

# 3. Authenticated MCP initialize with Bearer token
curl -fsS -X POST https://mcp.example.com/mcp \
  -H "Authorization: Bearer ${RA8_MCP_TOKEN}" \
  -H 'Content-Type: application/json' \
  -H 'MCP-Protocol-Version: 2025-06-18' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"1.0"}}}'
```
