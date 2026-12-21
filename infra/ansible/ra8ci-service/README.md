# Protected control VM convergence

`site.yml` installs the verified `ra8-ci` binary and colocated PostgreSQL on a
reviewed Debian/Ubuntu VM. It is not a CI runner playbook. It has no GitHub
runner registration, checkout, repository shell execution, Proxmox host SSH,
Tailscale, or automatic VM lifecycle operation. Run only against an exact
`ra8ci_control` inventory host after its VM identity, management address, and
SSH host key are pinned. Do not use the disposable lab inventory.

No agent TLS private key or task checkout is placed on this VM. The RA8
task catalog invokes `zig fmt` and `zig build` on checkout-controlled
`build.zig` files, so untrusted pull-request dispatch must stay disabled until
tasks run inside a reviewed guest sandbox that prevents task code from reading
its agent key. The control VM runs only the server and database.

The playbook requires these out-of-band inputs:

- Review the deployment, network, and failure route before setting
  `ra8ci_deployment_approved`, `ra8ci_network_approved`, and
  `ra8ci_failure_route_accepted` to true.
- `ra8ci_data_device` is the exact `/dev/disk/by-id/...` path of the separate
  `RA8CIDATA` disk; `ra8ci_data_disk_serial` must be `RA8CIDATA`.
  `ra8ci_initialize_blank_disk=true` is required only on a brand-new, empty
  disk. Existing signatures other than ext4 or any partition are rejected. When
  converging an existing ext4 data disk (`ra8ci_initialize_blank_disk=false`),
  supply `ra8ci_expected_data_uuid` matching its `blkid` UUID.
- `ra8ci_postgres_major` names the reviewed distribution package major.
  The playbook refuses an existing unrelated PostgreSQL cluster.
- `ra8ci_binary_src`, `ra8ci_binary_sha256`, `ra8ci_tls_cert_src`,
  `ra8ci_tls_key_src`, `ra8ci_client_ca_src`, and `ra8ci_listen_addr` are
  controller-supplied reviewed artifacts/settings. The binary is hashed both
  before and after transfer. `ra8ci_agent_trusted_commit` must be the exact
  lowercase 40-character commit SHA of the approved task checkout. The server
  uses `RA8_CI_AGENT_TRUSTED_COMMIT` to match the submitted run's source revision.
  One server configuration permits one such revision. Guests receive their own
  credentials. The listener must bind the approved management address, and
  host/firewall policy must limit 8443 (or the chosen port) to
  authorized mTLS clients.
- The server and migration command use `/usr/local/bin/ra8-ci`.
- Manage the API with `ra8-ci.service`.
- Build the adapter-enabled release with `just adapter-build /absolute/path/to/ra8-ci`
  (builds `tools/ra8-ci-adapter/ra8-ci`, registering the Azure, GCP, Proxmox, and
  Hyper-V providers required by `/usr/local/bin/ra8-ci github listen`). Do not
  deploy `just engine-build` here — that builds the adapter-free `engine/` binary
  with zero providers registered. Supply the executable as `ra8ci_binary_src` and
  verify its build revision separately with `go version -m`. Run Ansible on a
  controller that can execute the server artifact. The preflight runs its
  read-only `tasks --digest` command with the reviewed catalog inputs and
  requires the reported digest to match the configured pin before making changes
  to the VM.
- Whenever `/usr/local/bin/ra8-ci` is replaced on the control plane, update
  `runner_package.agent_binary_sha256` across all 8 Linux
  `/etc/ra8-ci/controller-*.json` files to match the new binary's `sha256sum`
  and restart the corresponding `ra8-ci-controller@*.service` units (otherwise
  controller startup/dispatch rejects the mismatched binary digest).
- For a standalone ra8-ci binary, provide `ra8ci_catalog_src` as the absolute
  path to the reviewed task manifest and `ra8ci_catalog_sha256` as the SHA-256 of
  its canonical JSON. Use the same catalog and pin on runner controllers and
  agents. The playbook installs the manifest at `/etc/ra8-ci/tasks.json`.
  The service environment sets the `RA8_CI_*` catalog and deployment
  variables. A legacy binary with an embedded catalog can omit both catalog
  values.
- `ra8ci_deployment_src` is the controller-local path to the private deployment
  YAML. Set it before upgrading a service that uses board leasing. List each
  existing board ID and its repository in `board_repositories`. An omitted
  declaration disables board access.
- `ra8ci_board_agent_keys_src` is a reviewed JSON keyring with schema version
  1 and a non-empty `agents` array of `{ "key_id", "public_key_base64" }`
  entries. Each public key is a 32-byte Ed25519 key from a trusted board agent;
  provision it from the board-agent trust process, never from runner jobs. This
  playbook installs it at `/etc/ra8-ci/board-agent-keys.json`
  (`0640 root:ra8ci_service`), and the server refuses to start if the allowlist
  is absent, writable by group/others, malformed, or contains duplicate/invalid
  keys. Rotation should overlap old and new public keys until outstanding board
  challenges have expired.
- `ra8ci_terraform_state_key_b64` is the strict Base64 encoding of a dedicated
  32-byte AES-256 key. Source it from the control-plane's protected secret
  manager, not from an inventory or command-line extra-vars. The server uses
  it to encrypt Terraform state before PostgreSQL writes; retain this key
  in protected storage while any encrypted state depends on it.

The PostgreSQL cluster is named `ra8-ci` and uses the mounted dedicated disk.
On an existing installation the playbook stops the API and uses
`pg_renamecluster` to rename the dedicated cluster and its paths. The SQL
database remains `ra8ci` on the same Unix socket. Use the canonical cluster
name for systemd and `pg_ctlcluster` administration.
PostgreSQL listens only on its Unix socket and peer-authenticates three
distinct database identities: `ra8_ci_migrate` owns the schema,
`ra8_ci_service` serves requests without DDL or history mutation, and
`ra8_ci_operator` is the separate identity for reviewed principal and
fixture maintenance. The corresponding `ra8ci_*` Unix accounts can peer
authenticate as the canonical database roles. Existing `ra8ci_*` database
logins remain available for their respective Unix accounts and inherit the
canonical privileges. Migrations using the former login create objects as
`ra8_ci_migrate`. Neither
the server nor any guest receives a migration or operator connection string.
`api_principals`, `api_grants`, `agents`, `board_fixture_profiles`, and
`schema_migrations` are runtime read-only. `audit`, `board_events`, `run_events`,
`local_runs`, `local_run_steps`, `hil_observations`, `agent_artifact_chunks`,
`board_yield_samples`, and `demand_deliveries` are runtime append-only. A new
migration that adds a mutable
table requires an explicit review of this playbook's write allowlist before
the server is restarted.

The API starts after the reviewed local cluster, schema and TLS files are ready.
Install the pinned collections from `requirements.yml`, then run
`ansible-playbook --syntax-check` and a private reviewed `--check` against the
exact inventory before apply. Never enable or publish secret diffs, inventory dumps, or private task output. A check run is not a substitute for a reviewed network and credential boundary.

## Provider-Suffixed Controllers & Azure Burst Deployment

`controller-units.yml` renders explicit provider-suffixed controller JSON files
(`/etc/ra8-ci/controller-<scale-set>-<provider>.json`, e.g., `-proxmox.json`
and `-azure.json`) and sets `RA8_CI_CONTROLLER_CONFIG_FILE` in
`/etc/ra8-ci/controller-<scale-set>.env` to the controller's `active_provider`
(default: `proxmox`).

When `ra8_ci_azure_enabled=true`:

- Provide `ra8_ci_azure_subscription_id` and `ra8_ci_azure_tenant_id` (UUIDs).
- Supply the Azure Service Principal secret out-of-band via OpenBao or git-ignored
  `group_vars/all.yml` (never commit secrets in Git) using one of:
  - `ra8_ci_azure_sp_src`: path to a reviewed JSON file on the Ansible controller
  - `ra8_ci_azure_sp_json`: full JSON string from OpenBao (`vault_kv2_get`)
  - `ra8_ci_azure_sp_{tenant_id,subscription_id,client_id,client_secret}`
- `azure-reaper.yml` installs `/etc/ra8-ci/azure-sp.json` (`0600 ra8ci_service:ra8ci_service`),
  `/usr/local/sbin/ra8ci-azure-reap.py` (`0755`), and enables
  `ra8ci-azure-reap.timer` (`10m` interval, running `ra8ci-azure-reap.service` as
  `ra8ci_service`).
