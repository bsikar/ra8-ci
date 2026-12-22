# Azure Regional Quota Matrix and SKU Pricing

Verified against Azure Free Trial subscription `00000000-0000-0000-0000-000000000001`
(`FreeTrial_2014-09-01`, `spendingLimit: On`, expires `2027-01-08`).

## Approved 8 US Regions and Network Inventory

Each region is provisioned by [`bootstrap_regions.sh`](bootstrap_regions.sh) with
an isolated resource group, zero-NAT-Gateway VNet, single `snet-runners` subnet,
and NSG. Non-overlapping `/24` CIDRs avoid collisions with the Proxmox lab
(private lab subnet) and Tailscale CGNAT (`100.64.0.0/10`).

| Region | Resource Group | VNet / Subnet | CIDR | NSG | Regional vCPU Cap | `D4alds_v7` / `D4ads_v7` |
|---|---|---|---|---|---|---|
| `centralus` | `rg-ra8ci-runners-centralus` | `vnet-ra8ci-centralus` / `snet-runners` | `10.241.0.0/24` | `nsg-ra8ci-runners-centralus` | `0 / 4` | Unrestricted |
| `eastus2` | `rg-ra8ci-runners-eastus2` | `vnet-ra8ci-eastus2` / `snet-runners` | `10.241.1.0/24` | `nsg-ra8ci-runners-eastus2` | `0 / 4` | Unrestricted |
| `westus2` | `rg-ra8ci-runners-westus2` | `vnet-ra8ci-westus2` / `snet-runners` | `10.241.2.0/24` | `nsg-ra8ci-runners-westus2` | `0 / 4` | Unrestricted |
| `northcentralus` | `rg-ra8ci-runners-northcentralus` | `vnet-ra8ci-northcentralus` / `snet-runners` | `10.241.3.0/24` | `nsg-ra8ci-runners-northcentralus` | `0 / 4` | Unrestricted |
| `southcentralus` | `rg-ra8ci-runners-southcentralus` | `vnet-ra8ci-southcentralus` / `snet-runners` | `10.241.4.0/24` | `nsg-ra8ci-runners-southcentralus` | `0 / 4` | Unrestricted |
| `eastus` | `rg-ra8ci-runners-eastus` | `vnet-ra8ci-eastus` / `snet-runners` | `10.241.5.0/24` | `nsg-ra8ci-runners-eastus` | `0 / 4` | Unrestricted |
| `westus` | `rg-ra8ci-runners-westus` | `vnet-ra8ci-westus` / `snet-runners` | `10.241.6.0/24` | `nsg-ra8ci-runners-westus` | `0 / 4` | Unrestricted |
| `westcentralus` | `rg-ra8ci-runners-westcentralus` | `vnet-ra8ci-westcentralus` / `snet-runners` | `10.241.7.0/24` | `nsg-ra8ci-runners-westcentralus` | `0 / 4` | Unrestricted |

- **Aggregate free-account capacity**: `8 regions * 4 vCPUs = 32 vCPUs` (`8`
  concurrent 4-vCPU runners max across regions, `1` runner per region at a time).
- **VM quota per region**: `25,000` (`virtualMachines`), `4` vCPUs for
  `StandardDaldsv7Family`, `4` vCPUs for `StandardDadsv7Family`.
- **Shared image resource group**: `rg-ra8ci-images` in `centralus`.

## SKU Specs and Retail Pricing Rationale

Queried from Azure Compute SKU capabilities (`centralus`) and Azure Retail Prices
API (`serviceName eq 'Virtual Machines'`, `armRegionName eq 'centralus'`,
`priceType eq 'Consumption'`, excluding Spot/Low Priority):

| SKU | vCPUs | RAM | Ephemeral OS Placement | Local NVMe | Hyper-V Gen | Linux Retail | Windows Retail | Selection Role |
|---|---|---|---|---|---|---|---|---|
| `Standard_D4alds_v7` | `4` | `8 GiB` | `NvmeDisk` | `225280 MiB` (`220 GiB`) | `V2` | **`$0.190/hr`** | `$0.374/hr` | **Linux CI runners** |
| `Standard_D4ads_v7` | `4` | `16 GiB` | `NvmeDisk` | `225280 MiB` (`220 GiB`) | `V2` | `$0.228/hr` | **`$0.412/hr`** | **Windows CI runners** |

### Why These Two SKUs

1. **Zero persistent OS disk cost**: Both `Standard_D4alds_v7` and
   `Standard_D4ads_v7` support `EphemeralOSDiskSupported=True` with
   `SupportedEphemeralOSDiskPlacements=NvmeDisk` (`220 GiB` local NVMe). Placing
   ephemeral OS disks on `NvmeDisk` eliminates managed Premium SSD OS disk
   charges (`~$0.00/hr` disk cost) and speeds image boot/teardown.
2. **Right-sized RAM**: Linux firmware/emulator builds fit comfortably in `8 GiB`
   on `Standard_D4alds_v7` (`$0.190/hr`), while Windows Server 2025 + toolchain
   jobs use `16 GiB` on `Standard_D4ads_v7` (`$0.412/hr`).
3. **No Spot VMs / No NAT Gateways**: Free Trial / Students subscriptions do not
   rely on Spot eviction risk for multi-job CI shards, and skipping NAT Gateways
   avoids `~$32/month` fixed idle overhead per region.
4. **Idle cost floor**: When zero CI jobs are running, only Compute Gallery
   image versions in `rg-ra8ci-images` incur small snapshot storage cost
   (`$0.00/hr` compute, `$0.00/hr` VNets/NSGs/RGs). An active ephemeral runner's
   Standard Public IP (`DeleteOption=Delete`) adds `~$0.005/hr` only while the
   VM exists.

## Cost and Budget Math

- A 25-minute Linux job on `Standard_D4alds_v7` costs `~$0.08` (`$0.190 * 25/60`).
- A 20-minute Windows job on `Standard_D4ads_v7` costs `~$0.14` (`$0.412 * 20/60`).
- A `$200` Free Account credit funds roughly `~1,050` Linux runner-hours (or
  mixed Linux + Windows CI runs across hundreds of builds).
- Monthly consumption budget `ra8ci-free-trial-200` (`$200`, thresholds at
  `25%`, `50%`, `75%`, `90%`) is paired with subscription `spendingLimit: On`
  and the automated orphan reaper ([`reap_orphans.py`](reap_orphans.py)).

## Provisioned International Expansion Regions (14 Live Total)

Beyond the 8 baseline US regions (`10.241.0.0/24`–`10.241.7.0/24`), 6 additional
international regions are provisioned and replicated on `ra8ci-linux-ubuntu2404/0.1.0`:

| Region | Resource Group | VNet / Subnet | CIDR | NSG | Regional vCPU Cap | `D4alds_v7` |
|---|---|---|---|---|---|---|
| `canadacentral` | `rg-ra8ci-runners-canadacentral` | `vnet-ra8ci-canadacentral` / `snet-runners` | `10.242.0.0/24` | `nsg-ra8ci-runners-canadacentral` | `0 / 4` | Unrestricted |
| `canadaeast` | `rg-ra8ci-runners-canadaeast` | `vnet-ra8ci-canadaeast` / `snet-runners` | `10.242.1.0/24` | `nsg-ra8ci-runners-canadaeast` | `0 / 4` | Unrestricted |
| `ukwest` | `rg-ra8ci-runners-ukwest` | `vnet-ra8ci-ukwest` / `snet-runners` | `10.242.2.0/24` | `nsg-ra8ci-runners-ukwest` | `0 / 4` | Unrestricted |
| `swedencentral` | `rg-ra8ci-runners-swedencentral` | `vnet-ra8ci-swedencentral` / `snet-runners` | `10.242.3.0/24` | `nsg-ra8ci-runners-swedencentral` | `0 / 4` | Unrestricted |
| `italynorth` | `rg-ra8ci-runners-italynorth` | `vnet-ra8ci-italynorth` / `snet-runners` | `10.242.4.0/24` | `nsg-ra8ci-runners-italynorth` | `0 / 4` | Unrestricted |
| `brazilsouth` | `rg-ra8ci-runners-brazilsouth` | `vnet-ra8ci-brazilsouth` / `snet-runners` | `10.242.5.0/24` | `nsg-ra8ci-runners-brazilsouth` | `0 / 4` | Unrestricted |

- **Current live Azure capacity**: `14 regions * 4 vCPUs = 56 vCPUs` (`14` concurrent Linux runners max).

## Verified Next-Wave Expansion Regions (14 -> 22 Regions, Owner Provisioning)

Live SKU and quota probing across all 65 physical Azure regions confirmed 8
additional verified-price regions with unrestricted `Standard_D4alds_v7` (`4 / 4`
vCPUs, Gen2 `V2`, `220 GiB` local NVMe ephemeral OS, Accelerated Networking):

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

Provisioning these 8 regions requires a subscription Owner `az login` session
(the runtime runner service principal intentionally lacks subscription-level
`resourcegroups/write` and gallery write RBAC):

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
