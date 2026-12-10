output "subscription_id" {
  description = "Azure subscription UUID targeted by this environment."
  value       = var.subscription_id
}

output "image_resource_group_name" {
  description = "Resource group containing the Azure Compute Gallery and Portal dashboard."
  value       = azurerm_resource_group.images.name
}

output "gallery_id" {
  description = "Resource ID of the Azure Compute Gallery (null if disabled)."
  value       = var.enable_gallery ? try(azurerm_shared_image_gallery.runners[0].id, null) : null
}

output "image_definition_ids" {
  description = "Resource IDs of the managed gallery image definitions."
  value = {
    linux   = var.enable_gallery && var.create_linux_image_definition ? try(azurerm_shared_image.linux[0].id, null) : null
    windows = var.enable_gallery && var.create_windows_image_definition ? try(azurerm_shared_image.windows[0].id, null) : null
  }
}

output "runner_regions" {
  description = "Per-region runner RG, VNet, subnet ID, and NSG ID map for controller provider_config."
  value = {
    for region, rg in azurerm_resource_group.runners : region => {
      resource_group = rg.name
      vnet_name      = try(azurerm_virtual_network.runners[region].name, null)
      subnet_id      = try(azurerm_subnet.runners[region].id, null)
      nsg_id         = try(azurerm_network_security_group.runners[region].id, null)
      cidr           = try(var.regions[region].cidr, null)
    }
  }
}

output "budget_id" {
  description = "Subscription consumption budget resource ID (null if disabled)."
  value       = var.enable_budget ? try(azurerm_consumption_budget_subscription.monthly[0].id, null) : null
}

output "dashboard_id" {
  description = "Azure Portal Command Center dashboard resource ID (null if disabled)."
  value       = var.enable_dashboard ? try(azurerm_portal_dashboard.command_center[0].id, null) : null
}
