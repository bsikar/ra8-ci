# Azure Credit Rollover Runbook ($200 Free Account -> $100 Students)

Procedure for migrating `ra8-ci` cloud runners from the expiring `$200` Free
Account subscription to the `$100` Azure for Students subscription before
`2027-01-08` (or immediately if the `$200` credit approaches exhaustion).

## Subscription Inventory

| Role | Subscription ID | Offer | Notes |
|---|---|---|---|
| Current (`$200` Free Account) | `00000000-0000-0000-0000-000000000001` | `FreeTrial_2014-09-01` | `spendingLimit: On`, expires `2027-01-08` |
| Target (`$100` Students) | `00000000-0000-0000-0000-000000000002` | `AzureForStudents_2018-01-01` | Target rollover subscription |

Do **not** remove `spendingLimit: On` or convert `00000000-0000-0000-0000-000000000001`
to Pay-As-You-Go; let it remain capped and drain cleanly.

## Step 1: Pre-Flight Verification on Target Subscription

1. Check regional compute quotas and SKU availability on `00000000-0000-0000-0000-000000000002`
   before switching traffic:
   ```sh
   az account set --subscription 00000000-0000-0000-0000-000000000002
   for r in centralus eastus2 westus2 northcentralus southcentralus eastus westus westcentralus; do
     echo "=== $r ==="
     az vm list-usage --location "$r" \
       --query "[?name.value=='cores' || name.value=='StandardDaldsv7Family' || name.value=='StandardDadsv7Family'].{name:name.value,current:currentValue,limit:limit}" \
       -o table
   done
   ```
2. Verify `Standard_D4alds_v7` and `Standard_D4ads_v7` show zero restrictions in
   each region you include in `regions[]`.

## Step 2: Provision RGs, VNets, NSGs, RBAC, and $100 Budget

Run [`bootstrap_regions.sh`](bootstrap_regions.sh) against the target
subscription with `--budget-amount 100` and a separate backup/rollover SP file
until cutover:

```sh
infra/azure/bootstrap_regions.sh \
  --subscription-id 00000000-0000-0000-0000-000000000002 \
  --sp-file /home/bsikar/.config/ra8-ci/azure-sp-students.json \
  --budget-name ra8ci-students-100 \
  --budget-amount 100 \
  --budget-end 2027-12-31
```

### Budget Alert Verification (CLI + 1-Click Portal Fallback)

`bootstrap_regions.sh` provisions `Microsoft.Consumption/budgets` at
`api-version=2023-11-01` with `25%`, `50%`, `75%`, and `90%` actual-cost alerts
notifying subscription `Owner` roles (`contactRoles: ["Owner"]`).

Note: `az consumption budget create` (preview CLI) rejects requests without the
`2019-05-01-preview` filter schema (`ERROR: (400) Invalid budget configuration`).
If an offer-specific billing API rejects programmatic budget creation during
rollover:

1. Open **Azure Portal -> Cost Management + Billing -> Budgets -> + Add** on
   subscription `00000000-0000-0000-0000-000000000002`.
2. Set **Reset period**: `Monthly`, **Amount**: `$100`.
3. Add four `Actual` cost alert conditions at `25%` (`$25`), `50%` (`$50`),
   `75%` (`$75`), and `90%` (`$90`) with the owner email recipient.

## Step 3: Build/Replicate Compute Gallery Images in Target Subscription

Compute Gallery image version IDs are subscription-scoped. Either:

- Re-run `infra/azure/images/build_linux_image.sh` (and `build_windows_image.sh`)
  with `az account set --subscription 00000000-0000-0000-0000-000000000002` to
  populate `rg-ra8ci-images` / `ra8ci_gallery` directly inside the target
  subscription (recommended so zero cross-subscription dependency remains once
  the `$200` Free Account expires), **or**
- Grant `ra8-ci-azure-runner` `Reader` on the source gallery until expiration.

## Step 4: Cut Over Controller Configs and Reaper

1. Confirm zero active Azure runner VMs exist on the old subscription:
   ```sh
   python3 infra/azure/reap_orphans.py \
     --sp-file /home/bsikar/.config/ra8-ci/azure-sp.json \
     --max-age-minutes 0 --unattached-age-minutes 0 --dry-run
   ```
2. Update controller configs (`/etc/ra8-ci/controller-*.json`) on `ra8ci-plane`:
   - `provider_config.subscription_id` -> `00000000-0000-0000-0000-000000000002`
   - `provider_config.gallery_image_id` -> new Compute Gallery image ID under `ceeab7b7-...`
   - `provider_config.regions[*].subnet_id` -> new `/subscriptions/ceeab7b7-.../subnets/snet-runners` IDs
3. Atomically swap credentials (preserving mode `0600`):
   ```sh
   install -m 0600 /home/bsikar/.config/ra8-ci/azure-sp.json /home/bsikar/.config/ra8-ci/azure-sp.freetrial.bak
   install -m 0600 /home/bsikar/.config/ra8-ci/azure-sp-students.json /home/bsikar/.config/ra8-ci/azure-sp.json
   ```
4. Restart the `ra8-ci-controller@*` systemd services and `ra8ci-azure-reap.timer`,
   then verify one real CI job provisions and destroys cleanly in the new
   subscription.

## Step 5: Decommission Old Free Account Resources

Once `00000000-0000-0000-0000-000000000001` has zero active jobs:

1. Run `reap_orphans.py --sp-file /home/bsikar/.config/ra8-ci/azure-sp.freetrial.bak --max-age-minutes 0 --unattached-age-minutes 0 --apply`
   to verify `0` leftover VMs/NICs/disks/PIPs.
2. Optionally delete `rg-ra8ci-images` and `rg-ra8ci-runners-*` on `59e2e966-...`
   and remove `/home/bsikar/.config/ra8-ci/azure-sp.freetrial.bak`.
