# Declarative import guide for existing Azure subscriptions.
#
# Because this environment supports both the 14-region Free Account
# (`free-trial.tfvars.example`) and the 3-region Students subscription
# (`students.tfvars.example`), live state import is driven by
# `./import_existing.sh -var-file=<your>.tfvars` using the resource addresses
# below (safe across any subset of regions without hardcoding subscription IDs).
#
# If you prefer static HCL import blocks in a local override file
# (`imports.override.tf`, git-ignored if desired), each resource maps as:
#
#   azurerm_resource_group.images
#     -> /subscriptions/<sub_id>/resourceGroups/rg-ra8ci-images
#   azurerm_shared_image_gallery.runners[0]
#     -> /subscriptions/<sub_id>/resourceGroups/rg-ra8ci-images/providers/Microsoft.Compute/galleries/ra8ci_gallery
#   azurerm_shared_image.linux[0]
#     -> .../galleries/ra8ci_gallery/images/ra8ci-linux-ubuntu2404
#   azurerm_shared_image.windows[0]
#     -> .../galleries/ra8ci_gallery/images/ra8ci-win-2025
#   azurerm_portal_dashboard.command_center[0]
#     -> /subscriptions/<sub_id>/resourceGroups/rg-ra8ci-images/providers/Microsoft.Portal/dashboards/ra8-ci-command-center
#   azurerm_consumption_budget_subscription.monthly[0]
#     -> /subscriptions/<sub_id>/providers/Microsoft.Consumption/budgets/<budget_name>
#   azurerm_resource_group.runners["<region>"]
#     -> /subscriptions/<sub_id>/resourceGroups/rg-ra8ci-runners-<region>
#   azurerm_network_security_group.runners["<region>"]
#     -> .../networkSecurityGroups/nsg-ra8ci-runners-<region>
#   azurerm_network_security_rule.allow_lab_ssh["<region>"]
#     -> .../securityRules/AllowLabSSH
#   azurerm_network_security_rule.deny_internet_inbound["<region>"]
#     -> .../securityRules/DenyInternetInbound
#   azurerm_virtual_network.runners["<region>"]
#     -> .../virtualNetworks/vnet-ra8ci-<region>
#   azurerm_subnet.runners["<region>"]
#     -> .../virtualNetworks/vnet-ra8ci-<region>/subnets/snet-runners
#   azurerm_subnet_network_security_group_association.runners["<region>"]
#     -> .../virtualNetworks/vnet-ra8ci-<region>/subnets/snet-runners
