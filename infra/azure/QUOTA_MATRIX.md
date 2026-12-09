# Azure Regional Quota Matrix and SKU Pricing

Verified against Azure Free Trial subscription `59e2e966-0863-4f91-a2a5-81a1879f6b06`
(`FreeTrial_2014-09-01`, `spendingLimit: On`, expires `2027-01-08`).

## Approved 8 US Regions and Network Inventory

Each region is provisioned by [`bootstrap_regions.sh`](bootstrap_regions.sh) with
an isolated resource group, zero-NAT-Gateway VNet, single `snet-runners` subnet,
and NSG. Non-overlapping `/24` CIDRs avoid collisions with the Proxmox lab
(`10.250.0.0/16`) and Tailscale CGNAT (`100.64.0.0/10`).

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
   on `Standard_D4alds_v7` (`$0.190/hr`), while Windows Server 2022 + toolchain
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
