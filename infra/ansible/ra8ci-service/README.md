# Protected control VM convergence

`site.yml` installs the verified `ra8-ci` binary and colocated PostgreSQL on a
reviewed Debian/Ubuntu control-plane VM (`ra8ci-plane`). It is not a CI runner
playbook and has no GitHub runner registration, checkout, repository shell
execution, Proxmox host SSH, Tailscale, or automatic VM lifecycle operation.
Run only against an exact `ra8ci_control` inventory host after its VM identity,
management address, and SSH host key are pinned. Do not use the disposable lab
inventory.

No agent TLS private key or task checkout is placed on this VM. Because the RA8
task catalog invokes `zig fmt` and `zig build` on checkout-controlled
`build.zig` files, untrusted pull-request dispatch must stay disabled until
tasks run inside a reviewed guest sandbox that prevents task code from reading
its agent key.

## Required Out-of-Band Inputs

- Review deployment, network, and failure routes before setting
  `ra8ci_deployment_approved`, `ra8ci_network_approved`, and
  `ra8ci_failure_route_accepted` to `true`.
- `ra8ci_data_device`: exact `/dev/disk/by-id/...` path of the separate
  `RA8CIDATA` disk (`ra8ci_data_disk_serial=RA8CIDATA`). Set
  `ra8ci_initialize_blank_disk=true` only on a brand-new empty disk; when
  converging an existing ext4 disk (`false`), supply `ra8ci_expected_data_uuid`
  matching `blkid`.
- `ra8ci_postgres_major`: reviewed distribution PostgreSQL major (refuses any
  unrelated existing cluster).
- `ra8ci_binary_src`, `ra8ci_binary_sha256`, `ra8ci_tls_cert_src`,
  `ra8ci_tls_key_src`, `ra8ci_client_ca_src`, `ra8ci_listen_addr`, and
  `ra8ci_agent_trusted_commit` (exact lowercase 40-char SHA). The binary is
  hashed before and after transfer, verified on the controller via read-only
  `tasks --digest`, and installed to `/usr/local/bin/ra8-ci` (managed by
  `ra8-ci.service`). Build `ra8ci_binary_src` with `just adapter-build` (never
  `just engine-build`) and sync `runner_package.agent_binary_sha256` across
  controller JSONs on upgrade per
  [`docs/PRODUCTION_READINESS.md`](../../../docs/PRODUCTION_READINESS.md#3-binary-build--runtime-pre-deployment-checks).
- `ra8ci_catalog_src` and `ra8ci_catalog_sha256`: absolute path and canonical
  SHA-256 of the reviewed task manifest, installed at `/etc/ra8-ci/tasks.json`
  and kept identical across server, controllers, and agents.
- `ra8ci_deployment_src`: private deployment YAML mapping `board_repositories`;
  omitting it disables board access.
- `ra8ci_board_agent_keys_src`: reviewed JSON keyring (`schema_version: 1`,
  non-empty `agents` array of `{ "key_id", "public_key_base64" }` 32-byte
  Ed25519 keys), installed at `/etc/ra8-ci/board-agent-keys.json`
  (`0640 root:ra8ci_service`). Overlap old and new keys during rotation until
  outstanding board challenges expire.
- `ra8ci_terraform_state_key_b64`: strict Base64 32-byte AES-256 key sourced
  from protected secret storage (never inventory or CLI extra-vars) to encrypt
  Terraform state before PostgreSQL writes.

## PostgreSQL Role & Table Boundary

The PostgreSQL cluster is named `ra8-ci` (database `ra8ci`, Unix socket only)
on the mounted `RA8CIDATA` disk, peer-authenticating three distinct roles
(matching `ra8ci_*` Unix accounts):

- `ra8_ci_migrate`: owns schema migrations.
- `ra8_ci_service`: serves runtime API requests without DDL or history mutation.
- `ra8_ci_operator`: reviewed principal and fixture maintenance.

Neither the server nor any guest receives migration or operator credentials.
`api_principals`, `api_grants`, `agents`, `board_fixture_profiles`, and
`schema_migrations` are runtime read-only; `audit`, `board_events`,
`run_events`, `local_runs`, `local_run_steps`, `hil_observations`,
`agent_artifact_chunks`, `board_yield_samples`, and `demand_deliveries` are
runtime append-only. Any new migration adding a mutable table requires
updating this playbook's write allowlist before restarting the server.

Install pinned collections (`just setup-ansible`), then run
`ansible-playbook --syntax-check` and a private reviewed `--check` before
applying. Never publish secret diffs or private inventory dumps.

## Provider-Suffixed Controllers & Azure Burst Deployment

`controller-units.yml` renders explicit provider-suffixed controller JSON files
(`/etc/ra8-ci/controller-<scale-set>-<provider>.json`, supporting
`-proxmox.json`, `-azure.json`, `-azure-students.json`, `-gcp.json`, and
`-hyperv.json`, mode `0600`). `/etc/ra8-ci/controller-<scale-set>.env` sets
`RA8_CI_CONTROLLER_CONFIG_FILE` to the controller's `active_provider` (default
`proxmox`), and `fallback_config_file` / `overflow_tiers` always point directly
at explicit provider-suffixed files (switched via
[`infra/azure/switch_provider.sh`](../../azure/switch_provider.sh)).

When `ra8_ci_azure_enabled=true`:

- Provide `ra8_ci_azure_subscription_id` and `ra8_ci_azure_tenant_id` (UUIDs).
- Supply the Azure Service Principal secret out-of-band via OpenBao or
  git-ignored `group_vars/all.yml` using `ra8_ci_azure_sp_src`,
  `ra8_ci_azure_sp_json`, or
  `ra8_ci_azure_sp_{tenant_id,subscription_id,client_id,client_secret}`.
- `azure-reaper.yml` installs `/etc/ra8-ci/azure-sp.json`
  (`0600 ra8ci_service:ra8ci_service`), `ra8ci-azure-reap.service`
  (`/usr/local/bin/ra8-ci github reap-orphans`), and enables
  `ra8ci-azure-reap.timer` (`10m` interval as `ra8ci_service`).
