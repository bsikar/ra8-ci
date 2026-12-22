# OpenTofu lab & cloud environments (`infra/terraform/`)

OpenTofu roots in this directory:

- `environments/lab` & `lab-guest.sh`: disposable Proxmox lab guests (disabled
  by default; never manages host networking, storage pools, or production guests).
- [`environments/ra8ci-service/`](environments/ra8ci-service/README.md):
  drift-audit state tracking for the control-plane VM (`ra8ci-plane`); see
  [`RUNTIME.md`](environments/ra8ci-service/RUNTIME.md).
- [`environments/azure-lab/`](environments/azure-lab/README.md): static Azure
  runner networking, Compute Gallery definitions, RBAC, and consumption budgets.
- [`environments/gcp-burst/`](environments/gcp-burst/README.md): isolated GCP
  Spot burst project, net-zero billing kill-switch, and `:8445` HIL egress parity.

Read [`SECURITY.md`](SECURITY.md) before creating credentials or enabling any
Proxmox guest network — it is the single source of truth for the safety
contract, threat model, encryption key custody, network/API/template gates, and
token/AppRole rotation.

## Disposable Proxmox CI & Guest Lifecycles

Exposed through the repository root:

```text
just infra::lab::setup [target]
just infra::lab::check
just infra::lab::ci linux
just infra::lab::ci windows
```

- **`just infra::lab::ci linux`:** Uses run-local encrypted OpenTofu state, a
  localhost-only API tunnel through `pve`, a temporary SSH key, guest VMID
  `9000` cloned from reviewed Linux template `9001` (`RA8_LAB_TEMPLATE=linux-ci-v1`),
  and temporary `vmbr19` + per-run nftables firewall. Runs `HEAD` through
  `scripts/ci/devcontainer_run.sh -- just ci` and removes the matching guest in
  an exit trap (`--keep` for debugging).
- **`infra/terraform/lab-guest.sh`:** Short-lived Linux (`9020-9039` except
  `9021`, template `9001`) and Windows Server 2025 (`9021`, template `9012`)
  lifecycles selected via `RA8_TOFU_GUEST_PROFILE` and `RA8_TOFU_GUEST_VM_ID`
  (state dir overridden via `RA8_TOFU_GUEST_STATE_DIR`). Verifies template,
  bridge, pool, datastore, run marker, resource ceilings (VM capped at 4
  vCPU / 8192 MiB / 10 MB/s), and config digest before clearing protection and
  destroying.
- **Local policy selftest:** `infra/terraform/lab-guest.sh --selftest`.
- **Scheduled lab acceptance:** invoke `check`, `create`, `destroy` with
  `RA8_LAB_NETWORK_APPROVED=1`, `RA8_LAB_EGRESS_APPROVED=1`, and
  `RA8_LAB_NODE=pve1`.

## Provider Credentials & Wrapper

The provider (`bpg/proxmox` 0.83 line) and OpenTofu (`1.13.0`, lock file
committed) authenticate via `run-with-openbao.sh`, which fetches the
privilege-separated Proxmox API token from OpenBao KV v2 using a read-only
AppRole and injects each root's distinct AES-GCM state encryption key from
protected Keychain storage (`RA8_TOFU_ENV=lab-guest` for the standalone guest
entrypoint). Never put credentials in `.tfvars` files:

```text
TF_VAR_proxmox_endpoint
TF_VAR_openbao_address
TF_VAR_openbao_role_id
TF_VAR_openbao_secret_id
TF_VAR_state_encryption_passphrase
```

```sh
infra/terraform/run-with-openbao.sh validate
infra/terraform/run-with-openbao.sh plan
```

## Intended Lifecycle

1. Review the HCL and [`SECURITY.md`](SECURITY.md) gates.
2. Run `tofu fmt -check -recursive infra/terraform`, `validate`, and `plan` via
   `run-with-openbao.sh` against an isolated Proxmox lab.
3. Verify the saved plan creates only a stopped, disconnected `ra8-lab-*` guest
   in pool/datastore `ra8-tf-lab` (`9000-9099`, `vmbr19`), then apply explicitly
   (never `-auto-approve`).
4. Keep production environments strictly separate from `environments/lab`.
