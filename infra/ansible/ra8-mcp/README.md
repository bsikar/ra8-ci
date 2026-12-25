# Ansible Role: Hosted `ra8-mcp` Service (`infra/ansible/ra8-mcp/`)

Deploys `ra8_emulator serve --mcp-http` (RFC 0001 Rev 2 Mode 3) as a hardened
loopback systemd service with read-only ELF and `.ra8bundle` mounts, `ra8t1.*`
and Authentik OIDC/JWKS policy configuration, and daily log rotation for the
hash-chained JSONL audit log.

## Security Posture

- Runs under `DynamicUser=yes`, `ProtectSystem=strict`, `NoNewPrivileges=yes`,
  `PrivateDevices=yes`, `ProtectHome=yes`, `MemoryDenyWriteExecute=yes`, and
  empty capability sets.
- Binds strictly to loopback (`127.0.0.1:8788` for `/mcp` Streamable HTTP and
  `127.0.0.1:8787` for RPC/WS) so TLS termination is always performed by
  Traefik or Tailscale Serve.
- Mounts `--elf-root` and `.ra8bundle` paths read-only via `BindReadOnlyPaths`.
- Passes optional `ra8t1.*` signing key material through systemd
  `LoadCredential` (`0400` root-owned file; never stored in Git).

## Usage

Supply host-specific variables and optional OpenBao signing key material in an
operator-private inventory, then run:

```bash
ansible-playbook -i /path/to/private-inventory.ini infra/ansible/ra8-mcp/site.yml
```

See [MCP_HOSTING.md](../../../docs/MCP_HOSTING.md) for Traefik Ingress,
Authentik OIDC/JWKS, Cloudflare DNS, and Tailscale Serve configuration.
