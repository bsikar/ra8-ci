# Azure Lab OpenTofu Environment (`azure-lab`)

Declarative OpenTofu HCL for the static Azure CI runner infrastructure across
both the `$200` Free Account (`free-trial.tfvars.example`) and the `$100`
Azure for Students rollover (`students.tfvars.example`).

## Managed Resources

- **Image & Dashboard Resource Group**: `rg-ra8ci-images`
- **Azure Compute Gallery & Definitions**: `ra8ci_gallery` plus Gen2/TrustedLaunch/NVMe
  definitions `ra8ci-linux-ubuntu2404` and `ra8ci-win-2025` (image *versions* such
  as `0.1.0` remain built by `infra/azure/images/build_*.sh`)
- **Per-Region Runner Networking (`var.regions`)**:
  - `rg-ra8ci-runners-<region>`
  - `vnet-ra8ci-<region>` + `snet-runners` (zero NAT Gateways)
  - `nsg-ra8ci-runners-<region>` with `AllowLabSSH` (`22/TCP`, priority `100`,
    `lifecycle { ignore_changes = [source_address_prefix] }` so `RA8CI-279`
    runtime IP auto-sync never causes OpenTofu drift) and `DenyInternetInbound`
    (priority `4000`)
- **Least-Privilege SP RBAC (`var.service_principal_object_id`)**:
  - `Virtual Machine Contributor` + `Network Contributor` scoped to each
    `rg-ra8ci-runners-<region>`
  - `Reader` scoped to `rg-ra8ci-images`
  - `Cost Management Reader` scoped to `/subscriptions/<subscription_id>`
- **Monthly Consumption Budget**: `azurerm_consumption_budget_subscription`
  with `25%`, `50%`, `75%`, `90%` Owner alerts
- **Dynamic Command Center Dashboard**: `Microsoft.Portal/dashboards/ra8-ci-command-center`
  using dynamic Azure Resource Graph (ARG) KQL queries (`Bootstrapped Regions`,
  `Active CI VMs`, `Active vCPUs`, `Orphaned Resources`, `Gallery Images`,
  `Compute Gallery Runner Images` with `ReplicaCount`, `Runner Regions & AllowLabSSH`,
  `Runner VNets & Capacity`) and Cost Management tiles parameterized by
  `var.subscription_id` (zero hardcoded region lists).

## Usage

1. Copy the target `.tfvars.example` to a git-ignored `.tfvars` file:
   ```bash
   cp free-trial.tfvars.example free-trial.tfvars
   ```
2. Authenticate Azure CLI (`az login` or SP env vars) and initialize OpenTofu:
   ```bash
   tofu init
   ```
3. Import existing bootstrapped resources (idempotent):
   ```bash
   ./import_existing.sh --var-file free-trial.tfvars
   ```
4. Verify zero unintended drift:
   ```bash
   tofu plan -var-file=free-trial.tfvars
   ```

Never commit `*.tfstate*` or `*.tfvars` files (already ignored by `infra/.gitignore`).
