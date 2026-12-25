# Ansible Role: Hosted `ra8-mcp` Service (`infra/ansible/ra8-mcp/`)

Deploys `ra8_emulator serve --mcp-http` (RFC 0001 Rev 2 Mode 3, `RA8EMU-1509`)
as a hardened loopback systemd service with Authentik OAuth 2.1 JWKS
authentication, optional static SHA-256 policy tokens loaded via systemd
`LoadCredential`, and Cloudflare-safe SSE keepalives (`20s`).

## Security Posture

- Runs under `DynamicUser=yes`, `ProtectSystem=strict`, `NoNewPrivileges=yes`,
  `PrivateDevices=yes`, `ProtectHome=yes`, `MemoryDenyWriteExecute=yes`
  (optional `ra8_mcp_allow_jit: true`), `UMask=0027`, and empty capability sets.
- Binds strictly to loopback (`--bind 127.0.0.1 --port 8788`) by default so TLS
  termination is handled by Traefik or Tailscale Serve.
- Remote Mode 3 sessions intentionally mount no host filesystem ELF jail;
  optional startup `ra8_mcp_initial_elf`, `ra8_mcp_prompts_dir`, or
  `ra8_mcp_authentik_jwks_file` paths are exposed strictly read-only via
  `BindReadOnlyPaths`.
- Optional `ra8_mcp_static_tokens` are rendered to `0400` root-owned
  `auth-policy.json` (`{"tokens":[{"principal","sha256","role"}]}`) and passed
  to `--auth-policy %d/ra8_mcp_auth_policy` via systemd `LoadCredential` (never
  world-readable, never stored in Git).
- Logs go to stderr and are captured by systemd `journald`.

## Usage

Supply host-specific variables and any private static token hashes in an
operator-private inventory, then run:

```bash
ansible-playbook -i /path/to/private-inventory.ini infra/ansible/ra8-mcp/site.yml
```

See [MCP_HOSTING.md](../../../docs/MCP_HOSTING.md) for Traefik Ingress,
Authentik OIDC/JWKS scopes, Cloudflare SSE hygiene, and smoke checks.
