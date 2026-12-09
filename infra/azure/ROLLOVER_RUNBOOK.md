# Azure Credit Rollover Runbook ($200 Free Account -> $100 Students)

Procedure for migrating `ra8-ci` cloud runners from the expiring `$200` Free
Account subscription to the `$100` Azure for Students subscription before
`2027-01-08` (or automatically via `fallback_config_file` when budget caps hit).

## Subscription Inventory

| Role | Subscription ID | Offer | Notes |
|---|---|---|---|
| Current (`$200` Free Account) | `59e2e966-0863-4f91-a2a5-81a1879f6b06` | `FreeTrial_2014-09-01` | `spendingLimit: On`, expires `2027-01-08` |
| Target (`$100` Students) | `ceeab7b7-6a90-40a8-ad39-46b1d8951b47` | `AzureForStudents_2018-01-01` | `spendingLimit: On`, promotion ends `2027-12-09` |

Do **not** remove `spendingLimit: On` or convert either subscription to
Pay-As-You-Go; let each remain capped and fail over cleanly.

## Students Offer Constraints (Verified)

1. **Subscription-level region policy (`sys.regionrestriction`)**: Azure for
   Students restricts all deployments on `ceeab7b7-6a90-40a8-ad39-46b1d8951b47`
   to `northcentralus`, `canadacentral`, `swedencentral`, `denmarkeast`, and
   `norwayeast`. Attempting `eastus` or other US regions fails with
   `RequestDisallowedByAzure`.
2. **Quota & SKU availability inside policy-allowed regions**:
   - `Standard_D4alds_v7` / `Standard_D4ads_v7` have `0` vCPU quota on Students.
   - `canadacentral` and `norwayeast` have `0` unrestricted 2-4 vCPU SKUs with quota.
   - **`denmarkeast`**: `Standard_F4s_v2` (4 vCPU, 8 GiB, `64 GiB` `CacheDisk` ephemeral OS) and `Standard_DS3_v2` / `Standard_B4ms` are unrestricted (`4` vCPUs/region).
   - **`northcentralus`** (only policy-allowed US region) and **`swedencentral`**: `Standard_B4als_v2` (4 vCPU, 8 GiB, `EphemeralOSDiskSupported=False`, requires `32 GiB` managed OS disk with `DeleteOption=Delete`, `standardBasv2Family` cap `10`, regional `cores` cap `6`).
3. **Concurrent capacity**: `3 regions * 4 vCPUs = 12 vCPUs` (`3` concurrent 4-vCPU runners max).

## Step 1: Pre-Flight Verification on Target Subscription

Use an isolated `AZURE_CONFIG_DIR` when operating on `ceeab7b7-6a90-40a8-ad39-46b1d8951b47`
so the default `59e2e966-0863-4f91-a2a5-81a1879f6b06` CLI context is unaffected:

```sh
cp -a ~/.azure /tmp/az-students-cfg
chmod -R go-rwx /tmp/az-students-cfg
export AZURE_CONFIG_DIR=/tmp/az-students-cfg
az account set --subscription ceeab7b7-6a90-40a8-ad39-46b1d8951b47

az policy assignment show --name sys.regionrestriction \
  --query "parameters.listOfAllowedLocations.value" -o json

for r in northcentralus denmarkeast swedencentral; do
  echo "=== $r ==="
  az vm list-usage --location "$r" \
    --query "[?limit>'0' && (name.value=='cores' || name.value=='standardFSv2Family' || name.value=='standardBasv2Family')].{name:name.value,current:currentValue,limit:limit}" \
    -o table
done
```

## Step 2: Provision RGs, VNets, NSGs, RBAC, and $100 Budget

[`bootstrap_regions.sh`](bootstrap_regions.sh) has already been executed against
`ceeab7b7-6a90-40a8-ad39-46b1d8951b47` for `northcentralus,denmarkeast,swedencentral`
(`--image-region northcentralus --skip-sp --budget-name ra8ci-students-100 --budget-amount 100 --budget-end 2027-12-31`):

- Resource groups: `rg-ra8ci-images` (`northcentralus`), `rg-ra8ci-runners-northcentralus` (`10.241.0.0/24`), `rg-ra8ci-runners-denmarkeast` (`10.241.1.0/24`), `rg-ra8ci-runners-swedencentral` (`10.241.2.0/24`), with `0` NAT Gateways and `AllowLabSSH` + `DenyInternetInbound` NSGs.
- Existing shared-tenant SP `ra8-ci-azure-runner` (`ce801028-b9cb-4951-b0d0-ac20a5797ae9`, object ID `72ef518e-39f4-40b8-8253-4ef4b4bbb813`) has RG-scoped `Virtual Machine Contributor` + `Network Contributor` on all three runner RGs, `Reader` on `rg-ra8ci-images`, and subscription-scoped `Cost Management Reader` on `ceeab7b7-6a90-40a8-ad39-46b1d8951b47`.
- Passing `--skip-sp` avoids rotating the live Free Trial SP secret in `/home/bsikar/.config/ra8-ci/azure-sp.json`. To re-run from scratch with a new credential file, pass `--sp-file /home/bsikar/.config/ra8-ci/azure-sp-students.json`.

### Budget Alert Verification (CLI + 1-Click Portal Fallback)

`bootstrap_regions.sh` provisions `Microsoft.Consumption/budgets/ra8ci-students-100`
at `api-version=2023-11-01` (`$100` Monthly, `25%`, `50%`, `75%`, `90%` actual-cost
alerts notifying `Owner`). If an offer-specific billing API rejects programmatic
budget updates:

1. Open **Azure Portal -> Cost Management + Billing -> Budgets -> + Add** on
   subscription `ceeab7b7-6a90-40a8-ad39-46b1d8951b47`.
2. Set **Reset period**: `Monthly`, **Amount**: `$100`.
3. Add four `Actual` cost alert conditions at `25%` (`$25`), `50%` (`$50`),
   `75%` (`$75`), and `90%` (`$90`) with the owner email recipient.

## Step 3: Build/Replicate Compute Gallery Images in Target Subscription

Same-tenant cross-subscription Compute Gallery references are authorized by ARM,
but `59e2e966-0863-4f91-a2a5-81a1879f6b06`'s `ra8ci-linux-ubuntu2404/versions/0.1.0`
is replicated to `Central US`, `East US 2`, `West US 2`, and `East US`, so referencing
it from `northcentralus` or `denmarkeast` fails with `InvalidParameter` (replica not
present in region), and will break when `59e2e966` expires on `2027-01-08`.

Before cutover, populate `ceeab7b7-6a90-40a8-ad39-46b1d8951b47`'s own gallery in
`rg-ra8ci-images` (`northcentralus`) and replicate to `denmarkeast` and `swedencentral`:

```sh
export AZURE_CONFIG_DIR=/tmp/az-students-cfg
az account set --subscription ceeab7b7-6a90-40a8-ad39-46b1d8951b47
AZURE_IMAGE_REGION=northcentralus \
AZURE_REPLICA_REGIONS="northcentralus=1=Standard_LRS denmarkeast=1=Standard_LRS swedencentral=1=Standard_LRS" \
AZURE_BUILD_VM_SIZE=Standard_B4als_v2 \
  infra/azure/images/build_linux_image.sh
```

(Or temporarily add `North Central US` / `Denmark East` / `Sweden Central`
replicas on `59e2e966`'s `ra8ci_gallery` as a short-term bridge prior to `2027-01-08`.)

## Step 4: Cut Over Controller Configs and Reaper

1. Confirm zero active Azure runner VMs exist on the old subscription:
   ```sh
   python3 infra/azure/reap_orphans.py \
     --sp-file /home/bsikar/.config/ra8-ci/azure-sp.json \
     --max-age-minutes 0 --unattached-age-minutes 0 --dry-run
   ```
2. Stage the Students controller config from
   [`configs/controller-ra8-firmware-azure-students.example.json`](configs/controller-ra8-firmware-azure-students.example.json)
   into `/etc/ra8-ci/controller-ra8-firmware-azure-students.json` (preserving
   mode `0600`). All provider configs use explicit provider suffixes
   (`-proxmox.json`, `-azure.json`, `-azure-students.json`, `-gcp.json`), and
   `RA8_CI_CONTROLLER_CONFIG_FILE` in `/etc/ra8-ci/controller-<scale-set>.env`
   plus `fallback_config_file` always point directly at provider-suffixed files.
   The staged config includes:
   - `provider_config.budget` (`budget_name: "ra8ci-students-100"`,
     `budget_limit_usd: 100.0`, `max_spend_usd: 90.0`, `max_budget_percent: 90.0`,
     `daily_spend_limit_usd: 15.0`)
   - `fallback_config_file: "/etc/ra8-ci/controller-ra8-firmware-proxmox.json"`
3. Check budget readiness before activating:
   ```sh
   ra8-ci github budget-status --config /etc/ra8-ci/controller-ra8-firmware-azure-students.json
   ```
4. If keeping the shared SP (`ce801028-b9cb-4951-b0d0-ac20a5797ae9`), update
   `"subscription_id"` in `/home/bsikar/.config/ra8-ci/azure-sp.json` to
   `ceeab7b7-6a90-40a8-ad39-46b1d8951b47` (after backing up to
   `azure-sp.freetrial.bak`, mode `0600`); if using a separate SP JSON, swap
   atomically with `install -m 0600`.
5. Activate via [`switch_provider.sh`](switch_provider.sh) (`--provider azure-students --controller ra8-firmware`),
   which updates `RA8_CI_CONTROLLER_CONFIG_FILE` in
   `/etc/ra8-ci/controller-ra8-firmware.env` directly to
   `/etc/ra8-ci/controller-ra8-firmware-azure-students.json`, and verify
   `ra8ci-azure-reap.timer` targets `ceeab7b7-6a90-40a8-ad39-46b1d8951b47`.

## Step 5: Decommission Old Free Account Resources

Once `59e2e966-0863-4f91-a2a5-81a1879f6b06` has zero active jobs:

1. Run `reap_orphans.py --sp-file /home/bsikar/.config/ra8-ci/azure-sp.freetrial.bak --max-age-minutes 0 --unattached-age-minutes 0 --apply`
   to verify `0` leftover VMs/NICs/disks/PIPs.
2. Delete `rg-ra8ci-images` and `rg-ra8ci-runners-*` on `59e2e966-...` if
   no longer needed and remove `/home/bsikar/.config/ra8-ci/azure-sp.freetrial.bak`.
