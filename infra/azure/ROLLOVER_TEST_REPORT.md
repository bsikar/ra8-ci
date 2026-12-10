# Azure for Students Rollover Verification Report

Live bootstrap, quota discovery, budget provisioning, cross-subscription gallery
test, 1-VM ephemeral dry-run, and zero-leftover verification executed against
Azure for Students subscription `00000000-0000-0000-0000-000000000002`.

## 1. Subscription & Provider State

- **Subscription ID**: `00000000-0000-0000-0000-000000000002` (`Azure for Students`)
- **Tenant ID**: `00000000-0000-0000-0000-000000000003`
- **Offer / Quota ID**: `AzureForStudents_2018-01-01`
- **Spending Limit**: `spendingLimit: On` (promotion end `2027-12-09T15:58:22.6397968Z`)
- **CLI Isolation**: All commands ran under `AZURE_CONFIG_DIR=/tmp/az-students-cfg`
  (removed after testing). Verified `~/.azure` default remained untouched on
  `00000000-0000-0000-0000-000000000001` (`Azure subscription 1`, `isDefault: true`).
- **Registered Providers**: `Microsoft.Compute`, `Microsoft.Network`,
  `Microsoft.Storage`, `Microsoft.ManagedIdentity`, `Microsoft.KeyVault`, and
  `Microsoft.Consumption` all verified `Registered`.

## 2. Policy, Quota, and SKU Probe Findings

### Subscription-Level Region Restriction Policy

`sys.regionrestriction` ("Allowed resource deployment regions") restricts all
resource deployments on `00000000-0000-0000-0000-000000000002` to five regions:

- `northcentralus` (only US region permitted)
- `canadacentral`
- `swedencentral`
- `denmarkeast`
- `norwayeast`

Deploying `nsg-ra8ci-runners-eastus` into `eastus` was rejected by Azure Policy
with `RequestDisallowedByAzure` (`eastus` RG cleaned up immediately).

### Per-Region Quota & Ephemeral-OS-Disk SKU Probe

Probed all 8 baseline US regions plus all 5 policy-allowed regions:

- **`Standard_D4alds_v7` / `Standard_D4ads_v7`**: `0 / 0` family quota across all probed regions.
- **US regions blocked by `sys.regionrestriction`**:
  - `centralus`, `eastus2`, `westus2`, `southcentralus`, `westus`: `0` unrestricted 2-4 vCPU SKUs (`Standard_D4ds_v4` shows `NotAvailableForSubscription` via `--all`).
  - `eastus`, `westcentralus`, `westus3`: `Standard_D4ds_v4` / `Standard_D4as_v4` show unrestricted at compute SKU level (`4` vCPUs, `ResourceDisk`/`CacheDisk`), but resource deployment is blocked by `sys.regionrestriction`.
- **Policy-allowed regions**:

| Region | Policy Allowed | Regional `cores` Cap | Viable 4-vCPU SKU | Ephemeral OS Support | Retail Rate (Linux) | Status |
|---|---|---|---|---|---|---|
| `denmarkeast` | Yes | `0 / 6` | `Standard_F4s_v2` (4c, 8 GiB) | `CacheDisk` (`64 GiB`), `ResourceDisk` (`32 GiB`) | `$0.194/hr` (EU/Sweden parity; DK retail meter unpopulated) | **Provisioned & dry-run verified** |
| `northcentralus` | Yes | `0 / 6` | `Standard_B4als_v2` (4c, 8 GiB) | None (`eph=False`; `32 GiB` managed OS disk) | `$0.133/hr` (compute) | **Provisioned (US primary)** |
| `swedencentral` | Yes | `0 / 6` | `Standard_B4als_v2` (4c, 8 GiB) | None (`eph=False`; `32 GiB` managed OS disk) | `$0.138/hr` (compute) | **Provisioned** |
| `canadacentral` | Yes | `0 / 6` | None (`0` unrestricted) | N/A | N/A | Excluded |
| `norwayeast` | Yes | `0 / 6` | None (`0` unrestricted) | N/A | N/A | Excluded |

(`denmarkeast` also exposes `Standard_DS3_v2` 4c/14 GiB and `Standard_B4ms` 4c/16 GiB with `CacheDisk`/`ResourceDisk` ephemeral support.)

## 3. Bootstrapped Students Infrastructure, RBAC, and Budget

Executed [`bootstrap_regions.sh`](bootstrap_regions.sh) with
`--subscription-id 00000000-0000-0000-0000-000000000002 --regions northcentralus,denmarkeast,swedencentral --image-region northcentralus --skip-sp --budget-name ra8ci-students-100 --budget-amount 100 --budget-end 2027-12-31`:

- **Resource Groups & Subnets (`0` NAT Gateways, `AllowLabSSH` 22/TCP + `DenyInternetInbound` 4000)**:
  - `rg-ra8ci-images` (`northcentralus`)
  - `rg-ra8ci-runners-northcentralus` -> `/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-ra8ci-runners-northcentralus/providers/Microsoft.Network/virtualNetworks/vnet-ra8ci-northcentralus/subnets/snet-runners` (`10.241.0.0/24`)
  - `rg-ra8ci-runners-denmarkeast` -> `/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-ra8ci-runners-denmarkeast/providers/Microsoft.Network/virtualNetworks/vnet-ra8ci-denmarkeast/subnets/snet-runners` (`10.241.1.0/24`)
  - `rg-ra8ci-runners-swedencentral` -> `/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-ra8ci-runners-swedencentral/providers/Microsoft.Network/virtualNetworks/vnet-ra8ci-swedencentral/subnets/snet-runners` (`10.241.2.0/24`)
- **Service Principal RBAC (`ra8-ci-azure-runner`, `00000000-0000-0000-0000-000000000004`, object ID `00000000-0000-0000-0000-000000000005`)**:
  - `Virtual Machine Contributor` + `Network Contributor` on each of the 3 `rg-ra8ci-runners-*` RGs
  - `Reader` on `rg-ra8ci-images`
  - `Cost Management Reader` on `/subscriptions/00000000-0000-0000-0000-000000000002`
- **Consumption Budget (`ra8ci-students-100`) & Go Spend Cap Config**:
  - Provisioned via `Microsoft.Consumption/budgets/ra8ci-students-100?api-version=2023-11-01` (`$100.0` Monthly, `2026-12-01`..`2027-12-31`, `Actual` notifications at `25%`, `50%`, `75%`, `90%` to `Owner`).
  - Verified live SP read via ARM token: `ra8ci-students-100 amount= 100.0 currentSpend= {'amount': 0.0, 'unit': 'USD'}`.
  - [`configs/controller-ra8-firmware-azure-students.example.json`](configs/controller-ra8-firmware-azure-students.example.json) configures `budget_limit_usd: 100.0`, `max_spend_usd: 90.0`, `max_budget_percent: 90.0`, `daily_spend_limit_usd: 15.0`, and `fallback_config_file: "/etc/ra8-ci/controller-ra8-firmware-proxmox.json"`.
  - **Estimated Burn Capacity**: Within the `$90` Go cap (`90%` of `$100`), `Standard_F4s_v2` (`~$0.194/hr`, ephemeral `CacheDisk`) supports `~463` runner-hours (`~1,110` 25-minute CI jobs), and `Standard_B4als_v2` (`~$0.133/hr` compute) supports `~676` compute-hours.

## 4. Live Cross-Subscription 1-VM Dry Run

1. **Cross-Subscription Gallery Reference Test**:
   - Attempted `az vm create` in `northcentralus` (`Standard_B4als_v2`) and `denmarkeast` (`Standard_F4s_v2`, `--ephemeral-os-disk true --ephemeral-os-disk-placement CacheDisk`) referencing `/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-ra8ci-images/providers/Microsoft.Compute/galleries/ra8ci_gallery/images/ra8ci-linux-ubuntu2404/versions/0.1.0`.
   - **Result**: ARM did **not** reject cross-subscription access with an RBAC error; preflight failed with `InvalidParameter` because version `0.1.0` on `59e2e966` is replicated only to `Central US`, `East US 2`, `West US 2`, and `East US`, and has no replica in `northcentralus` or `DenmarkEast`.
   - **Remediation**: Build/capture `ra8ci-linux-ubuntu2404` `0.1.0` directly into `ceeab7b7`'s `rg-ra8ci-images` (`northcentralus`, replicated to `denmarkeast` and `swedencentral`) as documented in [`ROLLOVER_RUNBOOK.md`](ROLLOVER_RUNBOOK.md) Step 3.
2. **Base Ubuntu 24.04 Ephemeral `CacheDisk` 1-VM Dry Run (`denmarkeast`, `Standard_F4s_v2`)**:
   - Deployed `ra8-students-dryrun` with `Canonical:ubuntu-24_04-lts:server:latest`, `--ephemeral-os-disk true --ephemeral-os-disk-placement CacheDisk`, `--public-ip-sku Standard`, `--os-disk-delete-option Delete`, `--nic-delete-option Delete`.
   - Instance view reached `Provisioning succeeded` / `VM running` (`10.241.1.4`).
   - Verified over SSH via `AllowLabSSH` NSG rule:
     - `uname -a`: `Linux ra8-students-dryrun 7.0.0-1020-azure #21~24.04.2-Ubuntu SMP PREEMPT Tue Nov 10 01:36:36 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux`
     - `lsblk`: `sda` (`30G`) ephemeral OS disk mounted on `/`, `sdb` (`32G`) resource disk mounted on `/mnt`.

## 5. Immediate Cleanup & Zero-Leftover Verification

Immediately after SSH verification, the cleanup trap deleted the VM (`--force-deletion yes`), NIC, PIP, and ephemeral SSH key. Post-cleanup verification on `00000000-0000-0000-0000-000000000002` confirmed:

- `VMs`: `0`
- `Disks` (`rg-ra8ci-runners-*`, `rg-ra8ci-images`, and subscription-wide `Microsoft.Compute/disks`): `0`
- `NICs`: `0`
- `PIPs`: `0`
- `NAT Gateways`: `0`
- Runner RGs contain only their `vnet-ra8ci-<region>` and `nsg-ra8ci-runners-<region>`.
