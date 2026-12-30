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
Proxmox guest network -- it is the single source of truth for the safety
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
  `scripts/ci.sh --native` and removes the matching guest in an exit trap
  (`--keep` for debugging).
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

All environments (`lab`, `lab-guest`, `ra8ci-runner`, `azure-lab`, `gcp-burst`,
and `ra8ci-service`) enforce OpenTofu AES-GCM state and plan encryption and can
be invoked through `infra/terraform/run-with-openbao.sh` by setting
`RA8_TOFU_ENV`:

- **Proxmox roots (`lab`, `lab-guest`, `ra8ci-runner`):** Fetches the
  privilege-separated Proxmox API token from OpenBao KV v2 over **HTTPS**
  (plaintext `http://` is rejected by default; set `BAO_CACERT` for a private
  CA) using a read-only AppRole and injects the root's AES-GCM
  `TF_VAR_state_encryption_passphrase`.
- **Cloud roots (`azure-lab`, `gcp-burst`):** Injects the per-environment
  AES-GCM `TF_VAR_state_encryption_passphrase` without requiring Proxmox
  OpenBao AppRole credentials (Azure/GCP provider auth continues via `az`/OIDC
  or `gcloud`/ADC).
- **Control-plane root (`ra8ci-service`):** Delegates to `service_runtime.py`.

### Unified Credential Path & Linux Secret-Store Alternative

Both Linux and macOS default to `~/.config/ra8ci/openbao-terraform.env`
(override with `RA8_OPENBAO_ENV` or `RA8_TERRAFORM_CREDENTIALS`; macOS falls
back to legacy `~/.config/hil/openbao.env` when the unified file is absent):

- **macOS:** Reads `BAO_ADDR` (`https://...`) and optional `BAO_CACERT` from
  `~/.config/ra8ci/openbao-terraform.env`, and loads AppRole + per-environment
  state keys (`ra8-firmware/opentofu/state-encryption/<env>`) from macOS
  Keychain.
- **Linux (no Keychain):** Store all values in an owner-only (`chmod 0600` or
  `0400`, non-symlink) `~/.config/ra8ci/openbao-terraform.env` file, or populate
  it ephemerally from `secret-tool` / `pass` / `sops`:

```ini
BAO_ADDR=https://openbao.lab.internal
BAO_CACERT=/etc/ra8-ci/ca.crt
TERRAFORM_ROLE_ID=<approle-role-id>
TERRAFORM_SECRET_ID=<approle-secret-id>
STATE_KEY_LAB=<random-passphrase>
STATE_KEY_LAB_GUEST=<random-passphrase>
STATE_KEY_RA8CI_RUNNER=<random-passphrase>
STATE_KEY_AZURE_LAB=<random-passphrase>
STATE_KEY_GCP_BURST=<random-passphrase>
```

Never put credentials or state encryption passphrases in `.tfvars` files:

```sh
infra/terraform/run-with-openbao.sh validate
infra/terraform/run-with-openbao.sh plan
RA8_TOFU_ENV=azure-lab infra/terraform/run-with-openbao.sh plan
RA8_TOFU_ENV=gcp-burst infra/terraform/run-with-openbao.sh plan
```

## Intended Lifecycle

1. Review the HCL and [`SECURITY.md`](SECURITY.md) gates.
2. Run `tofu fmt -check -recursive infra/terraform`, `validate`, and `plan` via
   `run-with-openbao.sh` against an isolated Proxmox lab.
3. Verify the saved plan creates only a stopped, disconnected `ra8-lab-*` guest
   in pool/datastore `ra8-tf-lab` (`9000-9099`, `vmbr19`), then apply explicitly
   (never `-auto-approve`).
4. Keep production environments strictly separate from `environments/lab`.
