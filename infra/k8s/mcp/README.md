# Kubernetes + Traefik Ingress for Hosted MCP (`infra/k8s/mcp/`)

Exposes `ra8_emulator serve --mcp-http` (RFC 0001 Mode 3) behind Traefik TLS
for `mcp.example.com` without Authentik HTML ForwardAuth redirect middleware
and with SSE response buffering disabled (`flushInterval: "-1"`).

## Why No Authentik ForwardAuth Middleware on `/mcp`

Unlike the browser-facing `infra/k8s/dashboard/` UI, MCP `2025-06-18` clients
authenticate via OAuth 2.1 `Authorization: Bearer <jwt>` tokens (discovered via
`GET /.well-known/oauth-protected-resource`) or signed `ra8t1.*` capability
tokens. Attaching an Authentik HTML ForwardAuth middleware converts missing
tokens into HTTP `302` HTML login redirects, breaking MCP clients. Instead,
`ra8_emulator` validates Authentik RS256/EdDSA JWTs directly against the
Authentik JWKS endpoint and enforces `Cap & mcp_hard_ceiling`.

## Apply Steps

1. Copy `service-endpoints.example.yaml` and `ingress.example.yaml` to
   operator-private files with your host DNS name and backend IP.
2. Apply the manifests:
   ```bash
   kubectl apply -f namespace.yaml
   kubectl apply -f serverstransport.yaml
   kubectl apply -f service-endpoints.yaml
   kubectl apply -f ingress.yaml
   ```
3. Run the automated policy check:
   ```bash
   python3 -B infra/k8s/mcp/verify_mcp_hosting.py
   ```
