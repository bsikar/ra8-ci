# Azure Regional Quota Matrix and SKU Pricing

Verified against Azure Free Trial subscription `00000000-0000-0000-0000-000000000001`
(`FreeTrial_2014-09-01`, `spendingLimit: On`, expires `2027-01-08`).

## Live Provisioned Regions (14 Regions, 56 vCPUs)

Provisioned by [`bootstrap_regions.sh`](bootstrap_regions.sh) with uniform
per-region naming (`rg-ra8ci-runners-<region>`, `vnet-ra8ci-<region>` /
`snet-runners`, `nsg-ra8ci-runners-<region>`, zero NAT Gateways) and
non-overlapping `/24` CIDRs avoiding the Proxmox lab subnet and Tailscale CGNAT
(`100.64.0.0/10`). Every region carries `0 / 4` vCPU cap (`StandardDaldsv7Family`
/ `StandardDadsv7Family`, `25,000` VM quota, unrestricted `Standard_D4alds_v7`).
Shared image resource group: `rg-ra8ci-images` in `centralus`
(`ra8ci-linux-ubuntu2404/0.1.0` replicated across all 14 regions).

| Region | Wave | CIDR | `D4alds_v7` / `D4ads_v7` |
|---|---|---|---|
| `centralus` | US baseline (8) | `10.241.0.0/24` | Unrestricted / Unrestricted |
| `eastus2` | US baseline (8) | `10.241.1.0/24` | Unrestricted / Unrestricted |
| `westus2` | US baseline (8) | `10.241.2.0/24` | Unrestricted / Unrestricted |
| `northcentralus` | US baseline (8) | `10.241.3.0/24` | Unrestricted / Unrestricted |
| `southcentralus` | US baseline (8) | `10.241.4.0/24` | Unrestricted / Unrestricted |
| `eastus` | US baseline (8) | `10.241.5.0/24` | Unrestricted / Unrestricted |
| `westus` | US baseline (8) | `10.241.6.0/24` | Unrestricted / Unrestricted |
| `westcentralus` | US baseline (8) | `10.241.7.0/24` | Unrestricted / Unrestricted |
| `canadacentral` | International (6) | `10.242.0.0/24` | Unrestricted |
| `canadaeast` | International (6) | `10.242.1.0/24` | Unrestricted |
| `ukwest` | International (6) | `10.242.2.0/24` | Unrestricted |
| `swedencentral` | International (6) | `10.242.3.0/24` | Unrestricted |
| `italynorth` | International (6) | `10.242.4.0/24` | Unrestricted |
| `brazilsouth` | International (6) | `10.242.5.0/24` | Unrestricted |

- **Capacity:** `14 regions * 4 vCPUs = 56 vCPUs` (`14` concurrent 4-vCPU Linux
  runners max; `1` runner per region; `8` baseline US regions = `32 vCPUs`).

## SKU Specs and Retail Pricing Rationale

Queried from Azure Compute SKU capabilities and Retail Prices API (`centralus`,
`priceType eq 'Consumption'`, non-Spot):

| SKU | vCPUs | RAM | Ephemeral OS Placement | Local NVMe | Gen | Linux Retail | Windows Retail | Selection Role |
|---|---|---|---|---|---|---|---|---|
| `Standard_D4alds_v7` | `4` | `8 GiB` | `NvmeDisk` | `225280 MiB` (`220 GiB`) | `V2` | **`$0.190/hr`** | `$0.374/hr` | **Linux CI runners** |
| `Standard_D4ads_v7` | `4` | `16 GiB` | `NvmeDisk` | `225280 MiB` (`220 GiB`) | `V2` | `$0.228/hr` | **`$0.412/hr`** | **Windows CI runners** |

- **Zero persistent OS disk cost:** Ephemeral `NvmeDisk` placement eliminates
  managed Premium SSD charges (`~$0.00/hr`) and speeds boot/teardown.
- **Right-sized RAM & zero fixed idle network cost:** `8 GiB` fits Linux builds,
  `16 GiB` fits Windows Server 2025 toolchains; skipping Spot avoids multi-shard
  evictions and skipping NAT Gateways avoids `~$32/month`/region idle overhead.
  Idle cost is limited to Compute Gallery snapshots (`$0.00/hr` compute/VNets/NSGs);
  ephemeral Standard PIPs (`DeleteOption=Delete`) add `~$0.005/hr` only while live.

## Cost and Budget Math

- 25-minute Linux job (`Standard_D4alds_v7`): `~$0.08`; 20-minute Windows job
  (`Standard_D4ads_v7`): `~$0.14`.
- `$200` Free Account credit funds `~1,050` Linux runner-hours; guarded by
  monthly budget `ra8ci-free-trial-200` (`25%`/`50%`/`75%`/`90%` alerts),
  `spendingLimit: On`, and `ra8-ci github reap-orphans` (`ra8ci-azure-reap.timer`).

## Verified Next-Wave Expansion Regions (14 -> 22 Regions, Owner Provisioning)

Live probing across all 65 physical Azure regions confirmed 8 additional regions
with unrestricted `Standard_D4alds_v7` (`4 / 4` vCPUs, Gen2 `V2`, `220 GiB`
local NVMe, Accelerated Networking):

| Region | Geography | Planned CIDR | Linux Retail (`D4alds_v7`) | Regional vCPU Cap |
|---|---|---|---|---|
| `westeurope` | Europe | `10.242.6.0/24` | `$0.230/hr` | `4` |
| `francecentral` | Europe | `10.242.7.0/24` | `$0.224/hr` | `4` |
| `spaincentral` | Europe | `10.242.8.0/24` | `$0.224/hr` | `4` |
| `japaneast` | Asia Pacific | `10.242.9.0/24` | `$0.248/hr` | `4` |
| `japanwest` | Asia Pacific | `10.242.10.0/24` | `$0.248/hr` | `4` |
| `koreacentral` | Asia Pacific | `10.242.11.0/24` | `$0.235/hr` | `4` |
| `australiaeast` | Asia Pacific | `10.242.12.0/24` | `$0.239/hr` | `4` |
| `centralindia` | Asia Pacific | `10.242.13.0/24` | `$0.123/hr` | `4` |

Provisioning requires a subscription Owner `az login` session (the runtime SP
intentionally lacks subscription-level RG/gallery write RBAC):

```bash
# 1. Provision RGs, VNets, NSGs, and least-privilege SP RBAC (keeps $200 budget intact)
./infra/azure/bootstrap_regions.sh \
  --regions westeurope,francecentral,spaincentral,japaneast,japanwest,koreacentral,australiaeast,centralindia \
  --cidr-prefix 10.242 \
  --cidr-start-octet 6 \
  --skip-budget

# 2. Replicate the Linux gallery image across all 22 target regions
az sig image-version update \
  --resource-group rg-ra8ci-images \
  --gallery-name ra8ci_gallery \
  --gallery-image-definition ra8ci-linux-ubuntu2404 \
  --gallery-image-version 0.1.0 \
  --target-regions \
    centralus=1 eastus2=1 westus2=1 northcentralus=1 southcentralus=1 eastus=1 westus=1 westcentralus=1 \
    canadacentral=1 canadaeast=1 ukwest=1 swedencentral=1 italynorth=1 brazilsouth=1 \
    westeurope=1 francecentral=1 spaincentral=1 japaneast=1 japanwest=1 koreacentral=1 australiaeast=1 centralindia=1
```
