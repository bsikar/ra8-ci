# Azure Credit Rollover Runbook ($200 Free Account -> $100 Students)

Procedure for migrating `ra8-ci` cloud runners from the expiring `$200` Free
Account subscription to the `$100` Azure for Students subscription before
`2027-01-08` (or automatically via `fallback_config_file` when budget caps hit).
See [`ROLLOVER_TEST_REPORT.md`](ROLLOVER_TEST_REPORT.md) for the full Students
region-policy, SKU quota, and 1-VM dry-run verification receipt.

## Subscription Inventory

| Role | Subscription ID (placeholder) | Offer | Notes |
|---|---|---|---|
| Current (`$200` Free Account) | `00000000-0000-0000-0000-000000000001` | `FreeTrial_2014-09-01` | `spendingLimit: On`, expires `2027-01-08` |
| Target (`$100` Students) | `00000000-0000-0000-0000-000000000002` | `AzureForStudents_2018-01-01` | `spendingLimit: On`, promotion ends `2027-12-09` |

Do **not** remove `spendingLimit: On` or convert either subscription to
Pay-As-You-Go; let each remain capped and fail over cleanly. Students capacity
is `3 regions * 4 vCPUs = 12 vCPUs` (`northcentralus`, `denmarkeast`,
`swedencentral`; see [`ROLLOVER_TEST_REPORT.md`](ROLLOVER_TEST_REPORT.md#2-policy-quota-and-sku-probe-findings)).

## Step 1: Pre-Flight Verification on Target Subscription

Use an isolated `AZURE_CONFIG_DIR` so the default CLI context stays on
`00000000-0000-0000-0000-000000000001`:

```sh
cp -a ~/.azure /tmp/az-students-cfg
chmod -R go-rwx /tmp/az-students-cfg
export AZURE_CONFIG_DIR=/tmp/az-students-cfg
az account set --subscription 00000000-0000-0000-0000-000000000002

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

Run [`bootstrap_regions.sh`](bootstrap_regions.sh) against
`00000000-0000-0000-0000-000000000002` for
`northcentralus,denmarkeast,swedencentral` (`--image-region northcentralus
--skip-sp --budget-name ra8ci-students-100 --budget-amount 100 --budget-end
2027-12-31`). Passing `--skip-sp` avoids creating or rotating the live Free Trial SP secret
while still assigning `Virtual Machine Contributor`, `Network Contributor`,
image RG `Reader`, and subscription-scoped `Cost Management Reader` RBAC to the
existing SP (pass `--sp-object-id <object-id>` if Graph lookup is unavailable,
or omit `--skip-sp` with `--sp-file /etc/ra8-ci/azure-sp-students.json` for a
separate credential file).

If an offer-specific billing API rejects programmatic budget updates, create a
Monthly `$100` budget in **Azure Portal -> Cost Management + Billing -> Budgets**
with `Actual` alerts at `25%`, `50%`, `75%`, and `90%` to `Owner`.

## Step 3: Build/Replicate Compute Gallery Images in Target Subscription

Populate `00000000-0000-0000-0000-000000000002`'s own gallery in
`rg-ra8ci-images` (`northcentralus`) and replicate to `denmarkeast` and
`swedencentral` before `00000000-0000-0000-0000-000000000001` expires on
`2027-01-08`:

```sh
export AZURE_CONFIG_DIR=/tmp/az-students-cfg
az account set --subscription 00000000-0000-0000-0000-000000000002
infra/azure/images/build_linux_image.sh \
  --subscription 00000000-0000-0000-0000-000000000002 \
  --location northcentralus \
  --regions northcentralus,denmarkeast,swedencentral \
  --vm-size Standard_B4als_v2
```

## Step 4: Cut Over Controller Configs and Reaper

1. Confirm zero active Azure runner VMs exist on the old subscription and reap
   any lingering managed orphans:
   ```sh
   ra8-ci github reap-orphans \
     --config /etc/ra8-ci/controller-ra8-firmware-azure.json \
     --max-age 1m
   ```
2. Stage [`configs/controller-ra8-firmware-azure-students.example.json`](configs/controller-ra8-firmware-azure-students.example.json)
   to `/etc/ra8-ci/controller-ra8-firmware-azure-students.json` (`0600`),
   following the provider-suffixed config convention in
   [`infra/ansible/ra8ci-service/README.md`](../ansible/ra8ci-service/README.md#provider-suffixed-controllers--azure-burst-deployment)
   (`budget_name: "ra8ci-students-100"`, `max_spend_usd: 90.0`,
   `daily_spend_limit_usd: 15.0`,
   `fallback_config_file: "/etc/ra8-ci/controller-ra8-firmware-proxmox.json"`).
3. Verify budget readiness:
   ```sh
   ra8-ci github budget-status --config /etc/ra8-ci/controller-ra8-firmware-azure-students.json
   ```
4. Update `"subscription_id"` in `~/.config/ra8-ci/azure-sp.json`
   (after backing up to `azure-sp.freetrial.bak`, mode `0600`), or atomically
   install a separate SP JSON (`install -m 0600`).
5. Activate via [`switch_provider.sh`](switch_provider.sh)
   (`--provider azure-students --controller ra8-firmware`) and confirm
   `ra8ci-azure-reap.timer` targets `00000000-0000-0000-0000-000000000002`.

## Step 5: Decommission Old Free Account Resources

Once `00000000-0000-0000-0000-000000000001` has zero active jobs:

1. Run `ra8-ci github reap-orphans --config /etc/ra8-ci/controller-ra8-firmware-azure.json --max-age 1m`
   (pointing `sp_credentials_file` at the backed-up Free Trial SP) and confirm `0` leftover VMs/NICs/disks/PIPs.
2. Delete `rg-ra8ci-images` and `rg-ra8ci-runners-*` on the retired subscription
   if no longer needed and remove `azure-sp.freetrial.bak`.
